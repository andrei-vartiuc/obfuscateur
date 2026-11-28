//! Chiffrement de fichiers : XChaCha20-Poly1305 en flux par morceaux (construction "STREAM").
//!
//! Format v2 du fichier .obf (en-tête de 72 octets) :
//!   [magic "OBF\x02" 4o][type 1o : 0 = clé, 1 = phrase][id fichier 16o][préfixe nonce 19o]
//!   [taille morceau u32 LE][sel Argon2 16o][Argon2 m_kib u32][t u32][p u32]
//!   puis les morceaux chiffrés (taille morceau + 16o de tag, le dernier peut être plus court).
//!
//! Nonce de chaque morceau = préfixe(19) || compteur u32 BE (4) || drapeau "dernier" (1).
//! L'en-tête entier sert de données associées (AAD) : le modifier casse tous les tags.
//! Le drapeau "dernier" empêche de tronquer le fichier ; le compteur empêche de réordonner.
//!
//! Clair chiffré (v2) = [longueur nom u16][nom d'origine][taille contenu u64][contenu][zéros]
//! Le bourrage "Padmé" arrondit la taille totale : la taille exacte de l'original ne fuit pas.
//!
//! Le format v1 (sans type, sans taille ni bourrage) reste lisible.

use argon2::{Algorithm, Argon2, Params, Version};
use base64::{engine::general_purpose::STANDARD as B64, Engine};
use chacha20poly1305::{
    aead::{Aead, KeyInit, Payload},
    XChaCha20Poly1305, XNonce,
};
use rand::{rngs::OsRng, Rng, RngCore};
use sha2::{Digest, Sha256};
use std::fs::{self, File, OpenOptions};
use std::io::{self, BufRead, BufReader, BufWriter, Cursor, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

const MAGIC_V1: &[u8; 4] = b"OBF\x01";
const MAGIC_V2: &[u8; 4] = b"OBF\x02";
const ID_LEN: usize = 16;
const PREFIX_LEN: usize = 19;
const SALT_LEN: usize = 16;
const HEADER_V1: usize = 4 + ID_LEN + PREFIX_LEN + 4;
const HEADER_V2: usize = 4 + 1 + ID_LEN + PREFIX_LEN + 4 + SALT_LEN + 12;
const TAG_LEN: usize = 16;
pub const CHUNK_SIZE: usize = 1 << 20;
const MIN_CHUNK: usize = 4096;
const MAX_CHUNK: usize = 64 << 20;
const MAX_NAME: usize = 1024;

const KEYFILE_TITLE: &str = "OBFUSCATEUR - CLE DE DECHIFFREMENT v2";
/// Alphabet base32 de Crockford : pas de I, L, O, U (évite les confusions en recopiant).
const B32: &[u8; 32] = b"0123456789ABCDEFGHJKMNPQRSTVWXYZ";
const HUMAN_LEN: usize = 55; // (32 o de clé + 2 o de contrôle) * 8 / 5, arrondi

/// Paramètres Argon2id (mémoire en Kio, itérations, parallélisme).
#[derive(Clone, Copy, PartialEq, Debug)]
pub struct Kdf {
    pub m_kib: u32,
    pub t: u32,
    pub p: u32,
}

/// 256 Mio, 3 passes : environ une seconde par essai, sur n'importe quel ordinateur.
pub const KDF_DEFAULT: Kdf = Kdf { m_kib: 256 * 1024, t: 3, p: 4 };

impl Kdf {
    /// Bornes acceptées à la lecture (un en-tête piégé ne doit pas pouvoir réclamer 100 Go de RAM).
    fn valid(&self) -> bool {
        (1..=64).contains(&self.p)
            && (1..=64).contains(&self.t)
            && self.m_kib >= 8 * self.p
            && self.m_kib <= 4 * 1024 * 1024
    }
}

#[derive(Clone, Copy, PartialEq, Debug)]
pub enum Kind {
    Key,
    Passphrase,
}

/// Clé aléatoire + identifiant (facultatif) du fichier auquel elle appartient.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct KeyFile {
    pub key: [u8; 32],
    pub file_id: Option<[u8; ID_LEN]>,
}

/// N'affiche jamais la clé, même dans un message de débogage.
impl std::fmt::Debug for KeyFile {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("KeyFile(<secret>)")
    }
}

impl KeyFile {
    /// Forme lisible : 55 caractères en 11 groupes, avec somme de contrôle anti-faute de frappe.
    pub fn human(&self) -> Zeroizing<String> {
        let mut data = Zeroizing::new([0u8; 34]);
        data[..32].copy_from_slice(&self.key);
        let sum = Sha256::digest(self.key);
        data[32] = sum[0];
        data[33] = sum[1];

        let mut chars = Zeroizing::new(Vec::with_capacity(HUMAN_LEN));
        let (mut acc, mut bits) = (0u32, 0u32);
        for &b in data.iter() {
            acc = (acc << 8) | b as u32;
            bits += 8;
            while bits >= 5 {
                bits -= 5;
                chars.push(B32[((acc >> bits) & 31) as usize]);
            }
            acc &= (1 << bits) - 1;
        }
        if bits > 0 {
            chars.push(B32[((acc << (5 - bits)) & 31) as usize]);
        }
        acc.zeroize();
        let mut out = Zeroizing::new(String::with_capacity(70));
        for (i, c) in chars.iter().enumerate() {
            if i > 0 && i % 5 == 0 {
                out.push('-');
            }
            out.push(*c as char);
        }
        out
    }

    /// Relit une clé recopiée à la main (tolère minuscules, tirets, espaces, O/0 et I/L/1).
    pub fn from_human(s: &str) -> Result<KeyFile, String> {
        let mut vals = Zeroizing::new(Vec::with_capacity(HUMAN_LEN));
        for c in s.chars().filter(|c| c.is_ascii_alphanumeric()) {
            let c = match c.to_ascii_uppercase() {
                'O' => '0',
                'I' | 'L' => '1',
                c => c,
            };
            let v = B32
                .iter()
                .position(|&x| x as char == c)
                .ok_or_else(|| format!("Caractère « {c} » invalide dans la clé."))?;
            vals.push(v as u8);
        }
        if vals.len() != HUMAN_LEN {
            return Err(format!("La clé doit faire {HUMAN_LEN} caractères (il y en a {}).", vals.len()));
        }
        let mut data = Zeroizing::new(Vec::with_capacity(35));
        let (mut acc, mut bits) = (0u32, 0u32);
        for &v in vals.iter() {
            acc = (acc << 5) | v as u32;
            bits += 5;
            if bits >= 8 {
                bits -= 8;
                data.push((acc >> bits) as u8);
                acc &= (1 << bits) - 1;
            }
        }
        acc.zeroize();
        let mut key = [0u8; 32];
        key.copy_from_slice(&data[..32]);
        let sum = Sha256::digest(key);
        if sum[0] != data[32] || sum[1] != data[33] {
            key.zeroize();
            return Err("Clé mal recopiée (faute de frappe ?).".into());
        }
        Ok(KeyFile { key, file_id: None })
    }

    pub fn to_text(&self) -> Zeroizing<String> {
        let id = self.file_id.map(|i| hex(&i)).unwrap_or_default();
        Zeroizing::new(format!(
            "{KEYFILE_TITLE}\r\n\
             Ne perds pas ce fichier : sans lui, le fichier chiffre est irrecuperable.\r\n\
             Ne le garde pas a cote du fichier chiffre.\r\n\
             \r\n\
             fichier: {id}\r\n\
             cle: {}\r\n",
            self.human().as_str()
        ))
    }

    /// Lit un fichier de clé v2 (clé lisible) ou v1 (base64).
    pub fn parse(text: &str) -> Result<Self, String> {
        let mut key = None;
        let mut id = None;
        for line in text.lines() {
            let line = line.trim();
            if let Some(v) = line.strip_prefix("cle:") {
                let v = v.trim();
                key = Some(match KeyFile::from_human(v) {
                    Ok(k) => k.key,
                    Err(e) => {
                        let bytes = Zeroizing::new(B64.decode(v).map_err(|_| e)?);
                        <[u8; 32]>::try_from(bytes.as_slice())
                            .map_err(|_| "Fichier de clé illisible (mauvaise longueur).".to_string())?
                    }
                });
            } else if let Some(v) = line.strip_prefix("fichier:") {
                id = Some(unhex16(v.trim()).ok_or("Fichier de clé illisible (identifiant).")?);
            }
        }
        match key {
            Some(key) => Ok(KeyFile { key, file_id: id }),
            None => Err("Ce n'est pas un fichier de clé de l'obfuscateur.".into()),
        }
    }
}

pub enum EncMode {
    RandomKey,
    Passphrase(Zeroizing<String>),
}

pub enum DecSecret {
    Key(KeyFile),
    Passphrase(Zeroizing<String>),
}

/// Progression partagée avec l'interface.
#[derive(Default)]
pub struct Progress {
    pub done: AtomicU64,
    pub total: AtomicU64,
    /// Vrai pendant le calcul Argon2 (qui ne donne pas de pourcentage).
    pub kdf: AtomicBool,
}

impl Progress {
    pub fn fraction(&self) -> f32 {
        let t = self.total.load(Ordering::Relaxed);
        if t == 0 {
            0.0
        } else {
            (self.done.load(Ordering::Relaxed) as f64 / t as f64).min(1.0) as f32
        }
    }
}

struct Header {
    raw: Vec<u8>,
    v2: bool,
    kind: Kind,
    file_id: [u8; ID_LEN],
    prefix: [u8; PREFIX_LEN],
    chunk: usize,
    salt: [u8; SALT_LEN],
    kdf: Kdf,
}

fn take<'a>(c: &mut &'a [u8], n: usize) -> &'a [u8] {
    let (a, b) = c.split_at(n);
    *c = b;
    a
}

fn u32_le(b: &[u8]) -> u32 {
    u32::from_le_bytes(b.try_into().unwrap())
}

fn read_header<R: Read>(r: &mut R) -> Result<Header, String> {
    let not_ours = || "Ce fichier n'a pas été chiffré par l'obfuscateur.".to_string();
    let corrupt = || "Fichier corrompu (en-tête invalide).".to_string();
    let mut magic = [0u8; 4];
    if read_full(r, &mut magic).map_err(|e| e.to_string())? != 4 {
        return Err(not_ours());
    }
    let v2 = match &magic {
        m if m == MAGIC_V2 => true,
        m if m == MAGIC_V1 => false,
        _ => return Err(not_ours()),
    };
    let len = if v2 { HEADER_V2 } else { HEADER_V1 };
    let mut raw = vec![0u8; len];
    raw[..4].copy_from_slice(&magic);
    if read_full(r, &mut raw[4..]).map_err(|e| e.to_string())? != len - 4 {
        return Err("Fichier tronqué ou corrompu.".into());
    }
    let mut c: &[u8] = &raw[4..];
    let kind = if v2 {
        match take(&mut c, 1)[0] {
            0 => Kind::Key,
            1 => Kind::Passphrase,
            _ => return Err(corrupt()),
        }
    } else {
        Kind::Key
    };
    let file_id: [u8; ID_LEN] = take(&mut c, ID_LEN).try_into().unwrap();
    let prefix: [u8; PREFIX_LEN] = take(&mut c, PREFIX_LEN).try_into().unwrap();
    let chunk = u32_le(take(&mut c, 4)) as usize;
    let (mut salt, mut kdf) = ([0u8; SALT_LEN], Kdf { m_kib: 0, t: 0, p: 0 });
    if v2 {
        salt.copy_from_slice(take(&mut c, SALT_LEN));
        kdf = Kdf { m_kib: u32_le(take(&mut c, 4)), t: u32_le(take(&mut c, 4)), p: u32_le(take(&mut c, 4)) };
    }
    if !(MIN_CHUNK..=MAX_CHUNK).contains(&chunk) || (kind == Kind::Passphrase && !kdf.valid()) {
        return Err(corrupt());
    }
    Ok(Header { raw, v2, kind, file_id, prefix, chunk, salt, kdf })
}

/// Type de protection d'un fichier .obf, ou None si ce n'est pas un fichier chiffré.
pub fn inspect(path: &Path) -> Option<Kind> {
    let mut f = File::open(path).ok()?;
    read_header(&mut f).ok().map(|h| h.kind)
}

/// Lit un fichier de clé (petit fichier texte) ; None si ce n'en est pas un.
pub fn read_key_file(path: &Path) -> Option<KeyFile> {
    if fs::metadata(path).ok()?.len() > 4096 {
        return None;
    }
    let text = Zeroizing::new(fs::read_to_string(path).ok()?);
    KeyFile::parse(&text).ok()
}

fn derive_key(pass: &str, salt: &[u8], kdf: Kdf) -> Result<Zeroizing<[u8; 32]>, String> {
    let params = Params::new(kdf.m_kib, kdf.t, kdf.p, Some(32)).map_err(|_| "Paramètres Argon2 invalides.")?;
    let mut out = Zeroizing::new([0u8; 32]);
    Argon2::new(Algorithm::Argon2id, Version::V0x13, params)
        .hash_password_into(pass.as_bytes(), salt, &mut *out)
        .map_err(|_| "Échec de la préparation de la clé (mémoire insuffisante ?).".to_string())?;
    Ok(out)
}

fn nonce(prefix: &[u8; PREFIX_LEN], counter: u32, last: bool) -> XNonce {
    let mut n = [0u8; 24];
    n[..PREFIX_LEN].copy_from_slice(prefix);
    n[PREFIX_LEN..PREFIX_LEN + 4].copy_from_slice(&counter.to_be_bytes());
    n[23] = last as u8;
    XNonce::from(n)
}

/// Lit jusqu'à remplir `buf` ou atteindre la fin. Renvoie le nombre d'octets lus.
fn read_full<R: Read>(r: &mut R, buf: &mut [u8]) -> io::Result<usize> {
    let mut n = 0;
    while n < buf.len() {
        match r.read(&mut buf[n..]) {
            Ok(0) => break,
            Ok(k) => n += k,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
            Err(e) => return Err(e),
        }
    }
    Ok(n)
}

/// Écrit dans un fichier temporaire ".part" puis le renomme seulement si tout a réussi.
fn write_atomically(
    dest: &Path,
    f: impl FnOnce(&mut BufWriter<File>) -> Result<(), String>,
) -> Result<(), String> {
    let mut tmp = dest.as_os_str().to_owned();
    tmp.push(".part");
    let tmp = PathBuf::from(tmp);
    let result = (|| {
        let file = File::create(&tmp).map_err(|e| format!("Impossible de créer le fichier : {e}"))?;
        let mut w = BufWriter::new(file);
        f(&mut w)?;
        w.flush().map_err(|e| format!("Erreur d'écriture : {e}"))?;
        w.get_ref().sync_all().map_err(|e| format!("Erreur d'écriture : {e}"))?;
        drop(w);
        fs::rename(&tmp, dest).map_err(|e| format!("Impossible de finaliser le fichier : {e}"))
    })();
    if result.is_err() {
        let _ = fs::remove_file(&tmp);
    }
    result
}

/// Taille "Padmé" : au plus ~12 % de bourrage, ne laisse fuir que O(log log n) bits sur la taille.
pub fn padme(l: u64) -> u64 {
    if l < 2 {
        return l;
    }
    let e = 63 - l.leading_zeros() as u64;
    let s = 64 - e.leading_zeros() as u64;
    let mask = (1u64 << (e - s)) - 1;
    (l + mask) & !mask
}

/// Chiffre `src` vers un fichier au nom aléatoire `xxxxxxxxxxxx.obf` dans le même dossier.
/// Renvoie la clé si elle est aléatoire (None en mode phrase secrète).
pub fn encrypt_file(src: &Path, mode: &EncMode, progress: &Progress) -> Result<(PathBuf, Option<KeyFile>), String> {
    let name = src
        .file_name()
        .and_then(|n| n.to_str())
        .ok_or("Nom de fichier invalide.")?
        .to_string();
    let dir = src.parent().unwrap_or(Path::new("."));
    let dest = loop {
        let mut r = [0u8; 6];
        OsRng.fill_bytes(&mut r);
        let p = dir.join(format!("{}.obf", hex(&r)));
        if !p.exists() {
            break p;
        }
    };
    let input = File::open(src).map_err(|e| format!("Impossible d'ouvrir le fichier : {e}"))?;
    let len = input.metadata().map(|m| m.len()).map_err(|e| e.to_string())?;
    let kf = encrypt_stream(&name, input, len, &dest, CHUNK_SIZE, mode, KDF_DEFAULT, progress)?;
    Ok((dest, kf))
}

#[allow(clippy::too_many_arguments)]
fn encrypt_stream<R: Read>(
    name: &str,
    input: R,
    content_len: u64,
    dest: &Path,
    chunk_size: usize,
    mode: &EncMode,
    kdf: Kdf,
    progress: &Progress,
) -> Result<Option<KeyFile>, String> {
    if name.len() > MAX_NAME {
        return Err("Nom de fichier trop long.".into());
    }
    let mut file_id = [0u8; ID_LEN];
    let mut prefix = [0u8; PREFIX_LEN];
    let mut salt = [0u8; SALT_LEN];
    OsRng.fill_bytes(&mut file_id);
    OsRng.fill_bytes(&mut prefix);
    OsRng.fill_bytes(&mut salt);

    let (kind, key, keyfile) = match mode {
        EncMode::RandomKey => {
            let mut k = Zeroizing::new([0u8; 32]);
            OsRng.fill_bytes(&mut *k);
            let kf = KeyFile { key: *k, file_id: Some(file_id) };
            (Kind::Key, k, Some(kf))
        }
        EncMode::Passphrase(p) => {
            progress.kdf.store(true, Ordering::Relaxed);
            let k = derive_key(p, &salt, kdf);
            progress.kdf.store(false, Ordering::Relaxed);
            (Kind::Passphrase, k?, None)
        }
    };
    let cipher = XChaCha20Poly1305::new((&*key).into());

    let mut header = Vec::with_capacity(HEADER_V2);
    header.extend_from_slice(MAGIC_V2);
    header.push(if kind == Kind::Passphrase { 1 } else { 0 });
    header.extend_from_slice(&file_id);
    header.extend_from_slice(&prefix);
    header.extend_from_slice(&(chunk_size as u32).to_le_bytes());
    if kind == Kind::Passphrase {
        header.extend_from_slice(&salt);
        for v in [kdf.m_kib, kdf.t, kdf.p] {
            header.extend_from_slice(&v.to_le_bytes());
        }
    } else {
        header.extend_from_slice(&[0u8; SALT_LEN + 12]);
    }

    let mut meta = Vec::with_capacity(2 + name.len() + 8);
    meta.extend_from_slice(&(name.len() as u16).to_le_bytes());
    meta.extend_from_slice(name.as_bytes());
    meta.extend_from_slice(&content_len.to_le_bytes());
    let plain_len = meta.len() as u64 + content_len;
    let padded = padme(plain_len);
    progress.total.store(padded, Ordering::Relaxed);
    let stream = Cursor::new(meta).chain(input.take(content_len)).chain(io::repeat(0).take(padded - plain_len));
    let mut reader = BufReader::with_capacity(chunk_size, stream);

    write_atomically(dest, |w| {
        w.write_all(&header).map_err(|e| format!("Erreur d'écriture : {e}"))?;
        let mut buf = Zeroizing::new(vec![0u8; chunk_size]);
        let mut counter: u32 = 0;
        let mut total: u64 = 0;
        loop {
            let n = read_full(&mut reader, &mut buf).map_err(|e| format!("Erreur de lecture : {e}"))?;
            let last = n < chunk_size
                || reader
                    .fill_buf()
                    .map_err(|e| format!("Erreur de lecture : {e}"))?
                    .is_empty();
            let ct = cipher
                .encrypt(&nonce(&prefix, counter, last), Payload { msg: &buf[..n], aad: &header })
                .map_err(|_| "Erreur de chiffrement.".to_string())?;
            w.write_all(&ct).map_err(|e| format!("Erreur d'écriture : {e}"))?;
            total += n as u64;
            progress.done.fetch_add(n as u64, Ordering::Relaxed);
            if last {
                break;
            }
            counter = counter.checked_add(1).ok_or("Fichier trop gros.")?;
        }
        if total != padded {
            return Err("Le fichier a été modifié pendant le chiffrement. Réessaie.".into());
        }
        Ok(())
    })?;
    Ok(keyfile)
}

/// Déchiffre `src` ; recrée le fichier d'origine dans le même dossier.
pub fn decrypt_file(src: &Path, secret: &DecSecret, progress: &Progress) -> Result<PathBuf, String> {
    let input = File::open(src).map_err(|e| format!("Impossible d'ouvrir le fichier : {e}"))?;
    let len = input.metadata().map(|m| m.len()).unwrap_or(0);
    progress.total.store(len, Ordering::Relaxed);
    let dir = src.parent().unwrap_or(Path::new(".")).to_path_buf();
    decrypt_stream(input, secret, &dir, progress)
}

fn decrypt_stream<R: Read>(input: R, secret: &DecSecret, out_dir: &Path, progress: &Progress) -> Result<PathBuf, String> {
    let mut reader = BufReader::new(input);
    let h = read_header(&mut reader)?;
    let key = match (h.kind, secret) {
        (Kind::Key, DecSecret::Key(kf)) => {
            if kf.file_id.is_some_and(|id| id != h.file_id) {
                return Err("Cette clé ne correspond pas à ce fichier.".into());
            }
            Zeroizing::new(kf.key)
        }
        (Kind::Passphrase, DecSecret::Passphrase(p)) => {
            progress.kdf.store(true, Ordering::Relaxed);
            let k = derive_key(p, &h.salt, h.kdf);
            progress.kdf.store(false, Ordering::Relaxed);
            k?
        }
        (Kind::Key, DecSecret::Passphrase(_)) => {
            return Err("Ce fichier s'ouvre avec une clé, pas avec une phrase secrète.".into())
        }
        (Kind::Passphrase, DecSecret::Key(_)) => {
            return Err("Ce fichier s'ouvre avec une phrase secrète, pas avec une clé.".into())
        }
    };
    let bad_msg = if h.kind == Kind::Passphrase {
        "Phrase secrète incorrecte, ou fichier modifié."
    } else {
        "Clé incorrecte, ou fichier corrompu/modifié."
    };
    let bad = || bad_msg.to_string();
    progress.done.fetch_add(h.raw.len() as u64, Ordering::Relaxed);
    let cipher = XChaCha20Poly1305::new((&*key).into());

    let mut buf = vec![0u8; h.chunk + TAG_LEN];
    let mut next_chunk = |reader: &mut BufReader<R>, counter: u32| -> Result<(Zeroizing<Vec<u8>>, bool), String> {
        let n = read_full(reader, &mut buf).map_err(|e| format!("Erreur de lecture : {e}"))?;
        if n < TAG_LEN {
            return Err("Fichier tronqué ou corrompu.".into());
        }
        let last = n < buf.len() || reader.fill_buf().map_err(|e| format!("Erreur de lecture : {e}"))?.is_empty();
        let pt = cipher
            .decrypt(&nonce(&h.prefix, counter, last), Payload { msg: &buf[..n], aad: &h.raw })
            .map_err(|_| bad())?;
        progress.done.fetch_add(n as u64, Ordering::Relaxed);
        Ok((Zeroizing::new(pt), last))
    };

    // Le premier morceau contient le nom (et en v2 la taille réelle du contenu).
    let mut counter: u32 = 0;
    let (first, mut last) = next_chunk(&mut reader, counter)?;
    let mut c: &[u8] = &first;
    if c.len() < 2 {
        return Err(bad());
    }
    let name_len = u16::from_le_bytes(take(&mut c, 2).try_into().unwrap()) as usize;
    if name_len > MAX_NAME || c.len() < name_len + if h.v2 { 8 } else { 0 } {
        return Err(bad());
    }
    let name = String::from_utf8(take(&mut c, name_len).to_vec()).map_err(|_| bad())?;
    let mut remaining = if h.v2 { Some(u64::from_le_bytes(take(&mut c, 8).try_into().unwrap())) } else { None };
    let dest = unique_path(out_dir, &safe_name(&name));

    let put = |w: &mut BufWriter<File>, data: &[u8], remaining: &mut Option<u64>| -> Result<(), String> {
        let n = match remaining {
            Some(r) => (*r).min(data.len() as u64) as usize,
            None => data.len(),
        };
        w.write_all(&data[..n]).map_err(|e| format!("Erreur d'écriture : {e}"))?;
        if let Some(r) = remaining {
            *r -= n as u64;
        }
        Ok(())
    };

    write_atomically(&dest, |w| {
        put(w, c, &mut remaining)?;
        while !last {
            counter = counter.checked_add(1).ok_or_else(bad)?;
            let (pt, l) = next_chunk(&mut reader, counter)?;
            put(w, &pt, &mut remaining)?;
            last = l;
        }
        if remaining.is_some_and(|r| r != 0) {
            return Err(bad());
        }
        Ok(())
    })?;
    Ok(dest)
}

/// Écrase le fichier avec des données aléatoires, le vide, le renomme puis le supprime.
/// Efficace sur disque dur ; sur SSD, le contrôleur peut garder d'anciennes copies.
pub fn shred(path: &Path, progress: &Progress) -> Result<(), String> {
    let err = |e: io::Error| format!("Impossible de détruire le fichier : {e}");
    let len = fs::metadata(path).map_err(err)?.len();
    progress.total.store(len, Ordering::Relaxed);
    {
        let mut f = OpenOptions::new().write(true).open(path).map_err(err)?;
        let mut buf = vec![0u8; 1 << 20];
        let mut left = len;
        while left > 0 {
            let n = left.min(buf.len() as u64) as usize;
            OsRng.fill_bytes(&mut buf[..n]);
            f.write_all(&buf[..n]).map_err(err)?;
            left -= n as u64;
            progress.done.fetch_add(n as u64, Ordering::Relaxed);
        }
        f.sync_all().map_err(err)?;
        f.set_len(0).map_err(err)?;
        f.sync_all().map_err(err)?;
    }
    let mut r = [0u8; 8];
    OsRng.fill_bytes(&mut r);
    let tmp = path.with_file_name(hex(&r));
    fs::rename(path, &tmp).map_err(err)?;
    fs::remove_file(&tmp).map_err(err)
}

/// Phrase aléatoire prononçable : 5 mots de 3 syllabes, ~93 bits d'entropie.
pub fn generate_passphrase() -> Zeroizing<String> {
    const CONS: &[u8] = b"bdfgjklmnprstvz";
    const VOW: &[u8] = b"aeiou";
    let mut out = Zeroizing::new(String::with_capacity(40));
    for w in 0..5 {
        if w > 0 {
            out.push('-');
        }
        for _ in 0..3 {
            out.push(CONS[OsRng.gen_range(0..CONS.len())] as char);
            out.push(VOW[OsRng.gen_range(0..VOW.len())] as char);
        }
    }
    out
}

/// Estimation grossière de la force d'une phrase (en bits).
pub fn passphrase_bits(s: &str) -> f64 {
    let len = s.chars().count();
    if len == 0 {
        return 0.0;
    }
    // Phrase générée par l'app : on connaît son entropie exacte (15 syllabes parmi 75).
    let words: Vec<&str> = s.split('-').collect();
    if words.len() == 5
        && words.iter().all(|w| {
            w.len() == 6
                && w.bytes().enumerate().all(|(i, b)| if i % 2 == 0 { b"bdfgjklmnprstvz".contains(&b) } else { b"aeiou".contains(&b) })
        })
    {
        return 15.0 * f64::log2(75.0);
    }
    let mut pool = 0.0;
    if s.chars().any(|c| c.is_ascii_lowercase()) {
        pool += 26.0;
    }
    if s.chars().any(|c| c.is_ascii_uppercase()) {
        pool += 26.0;
    }
    if s.chars().any(|c| c.is_ascii_digit()) {
        pool += 10.0;
    }
    if s.chars().any(|c| c.is_ascii_punctuation() || c == ' ') {
        pool += 33.0;
    }
    if s.chars().any(|c| !c.is_ascii()) {
        pool += 60.0;
    }
    let unique = s.chars().collect::<std::collections::HashSet<_>>().len();
    len as f64 * f64::log2(pool) * (unique as f64 / len as f64).sqrt()
}

/// Ne garde que le nom final (pas de "..\..\") et remplace les caractères interdits sous Windows.
fn safe_name(name: &str) -> String {
    let base = name.rsplit(['/', '\\']).next().unwrap_or("");
    let cleaned: String = base
        .chars()
        .map(|c| if c.is_control() || r#"<>:"|?*"#.contains(c) { '_' } else { c })
        .collect();
    let cleaned = cleaned.trim_matches(|c| c == '.' || c == ' ').to_string();
    if cleaned.is_empty() {
        "fichier_dechiffre".into()
    } else {
        cleaned
    }
}

/// "photo.jpg" -> "photo (1).jpg" si le fichier existe déjà.
fn unique_path(dir: &Path, name: &str) -> PathBuf {
    let p = dir.join(name);
    if !p.exists() {
        return p;
    }
    let (stem, ext) = match name.rfind('.') {
        Some(i) if i > 0 => (&name[..i], &name[i..]),
        _ => (name, ""),
    };
    (1..)
        .map(|i| dir.join(format!("{stem} ({i}){ext}")))
        .find(|p| !p.exists())
        .unwrap()
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn unhex16(s: &str) -> Option<[u8; ID_LEN]> {
    if s.len() != ID_LEN * 2 {
        return None;
    }
    let mut out = [0u8; ID_LEN];
    for (i, o) in out.iter_mut().enumerate() {
        *o = u8::from_str_radix(s.get(i * 2..i * 2 + 2)?, 16).ok()?;
    }
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    const FAST: Kdf = Kdf { m_kib: 64, t: 1, p: 1 };

    fn tmpdir(tag: &str) -> PathBuf {
        let mut r = [0u8; 4];
        OsRng.fill_bytes(&mut r);
        let d = std::env::temp_dir().join(format!("obf_test_{tag}_{}", hex(&r)));
        fs::create_dir_all(&d).unwrap();
        d
    }

    fn enc(data: &[u8], mode: &EncMode, dest: &Path) -> Option<KeyFile> {
        encrypt_stream("vidéo.mp4", Cursor::new(data.to_vec()), data.len() as u64, dest, MIN_CHUNK, mode, FAST, &Progress::default())
            .unwrap()
    }

    fn dec(bytes: Vec<u8>, secret: &DecSecret, dir: &Path) -> Result<PathBuf, String> {
        let out = dir.join("out");
        let _ = fs::remove_dir_all(&out);
        fs::create_dir_all(&out).unwrap();
        let r = decrypt_stream(Cursor::new(bytes), secret, &out, &Progress::default());
        if r.is_err() {
            assert_eq!(fs::read_dir(&out).unwrap().count(), 0, "fichier partiel laissé sur le disque");
        }
        r
    }

    fn pass(s: &str) -> Zeroizing<String> {
        Zeroizing::new(s.to_string())
    }

    #[test]
    fn roundtrip_key_sizes() {
        let d = tmpdir("rt");
        for len in [0, 1, 100, MIN_CHUNK - 21, MIN_CHUNK - 20, MIN_CHUNK, MIN_CHUNK * 3 + 7, 20_000] {
            let data: Vec<u8> = (0..len).map(|i| (i * 7 % 251) as u8).collect();
            let e = d.join("x.obf");
            let kf = enc(&data, &EncMode::RandomKey, &e).unwrap();
            let kf = KeyFile::parse(&kf.to_text()).unwrap();
            let out = dec(fs::read(&e).unwrap(), &DecSecret::Key(kf), &d).unwrap();
            assert_eq!(out.file_name().unwrap(), "vidéo.mp4");
            assert_eq!(fs::read(&out).unwrap(), data, "taille {len}");
        }
        fs::remove_dir_all(d).unwrap();
    }

    #[test]
    fn roundtrip_passphrase() {
        let d = tmpdir("pass");
        let data = b"contenu secret".repeat(500);
        let e = d.join("x.obf");
        assert!(enc(&data, &EncMode::Passphrase(pass("cheval-batterie-agrafe")), &e).is_none());
        let bytes = fs::read(&e).unwrap();
        let out = dec(bytes.clone(), &DecSecret::Passphrase(pass("cheval-batterie-agrafe")), &d).unwrap();
        assert_eq!(fs::read(&out).unwrap(), data);
        let err = dec(bytes.clone(), &DecSecret::Passphrase(pass("cheval-batterie-agrafE")), &d).unwrap_err();
        assert!(err.contains("Phrase secrète incorrecte"));
        let kf = KeyFile { key: [0; 32], file_id: None };
        assert!(dec(bytes, &DecSecret::Key(kf), &d).unwrap_err().contains("phrase secrète"));
        assert_eq!(inspect(&e), Some(Kind::Passphrase));
        fs::remove_dir_all(d).unwrap();
    }

    #[test]
    fn rejects_attacks() {
        let d = tmpdir("atk");
        let data = vec![42u8; 20_000];
        let e = d.join("x.obf");
        let kf = enc(&data, &EncMode::RandomKey, &e).unwrap();
        let good = fs::read(&e).unwrap();
        let key = |k: &KeyFile| DecSecret::Key(k.clone());

        let mut wrong = kf.clone();
        wrong.key[0] ^= 1;
        assert!(dec(good.clone(), &key(&wrong), &d).is_err());

        let mut other = kf.clone();
        other.file_id.as_mut().unwrap()[0] ^= 1;
        assert!(dec(good.clone(), &key(&other), &d).unwrap_err().contains("ne correspond pas"));

        // Clé recopiée à la main (sans identifiant) : fonctionne aussi.
        let typed = KeyFile::from_human(&kf.human()).unwrap();
        assert!(dec(good.clone(), &key(&typed), &d).is_ok());

        assert!(dec(good.clone(), &DecSecret::Passphrase(pass("x")), &d).unwrap_err().contains("avec une clé"));

        let mut t = good.clone();
        let mid = t.len() / 2;
        t[mid] ^= 1;
        assert!(dec(t, &key(&kf), &d).is_err(), "octet modifié");

        for i in [4, 5, HEADER_V2 - 20, HEADER_V2 - 1] {
            let mut t = good.clone();
            t[i] ^= 1;
            assert!(dec(t, &key(&kf), &d).is_err(), "en-tête modifié à l'octet {i}");
        }

        let c = MIN_CHUNK + TAG_LEN;
        let t = good[..HEADER_V2 + c].to_vec();
        assert!(dec(t, &key(&kf), &d).is_err(), "troncature sur frontière");

        let mut t = good[..HEADER_V2].to_vec();
        t.extend_from_slice(&good[HEADER_V2 + c..HEADER_V2 + 2 * c]);
        t.extend_from_slice(&good[HEADER_V2..HEADER_V2 + c]);
        t.extend_from_slice(&good[HEADER_V2 + 2 * c..]);
        assert!(dec(t, &key(&kf), &d).is_err(), "morceaux inversés");

        assert!(dec(good, &key(&kf), &d).is_ok());
        fs::remove_dir_all(d).unwrap();
    }

    #[test]
    fn hostile_kdf_params_rejected() {
        let d = tmpdir("kdf");
        let e = d.join("x.obf");
        enc(b"abc", &EncMode::Passphrase(pass("une-phrase-assez-longue")), &e);
        let mut t = fs::read(&e).unwrap();
        // m_kib = 0xFFFFFFFF : doit être refusé avant toute allocation.
        t[HEADER_V2 - 12..HEADER_V2 - 8].copy_from_slice(&u32::MAX.to_le_bytes());
        assert!(dec(t, &DecSecret::Passphrase(pass("une-phrase-assez-longue")), &d).unwrap_err().contains("en-tête"));
        fs::remove_dir_all(d).unwrap();
    }

    #[test]
    fn size_is_hidden() {
        let d = tmpdir("size");
        let (a, b) = (d.join("a.obf"), d.join("b.obf"));
        enc(&vec![1u8; 990], &EncMode::RandomKey, &a);
        enc(&vec![1u8; 1000], &EncMode::RandomKey, &b);
        assert_eq!(fs::metadata(&a).unwrap().len(), fs::metadata(&b).unwrap().len());
        for l in [2u64, 100, 1000, 123_456, 10_000_000_000] {
            let p = padme(l);
            assert!(p >= l && (p - l) as f64 <= l as f64 * 0.12 + 1.0, "padme({l}) = {p}");
        }
        fs::remove_dir_all(d).unwrap();
    }

    #[test]
    fn no_plaintext_leak() {
        let d = tmpdir("leak");
        let e = d.join("x.obf");
        enc(&b"SECRET SECRET SECRET".repeat(100), &EncMode::RandomKey, &e);
        let ct = fs::read(&e).unwrap();
        assert!(!ct.windows(6).any(|w| w == b"SECRET"));
        assert!(!ct.windows(5).any(|w| w == "vidéo".as_bytes()));
        fs::remove_dir_all(d).unwrap();
    }

    #[test]
    fn human_key() {
        let kf = KeyFile { key: [0xA7; 32], file_id: None };
        let h = kf.human();
        assert_eq!(h.chars().filter(|c| *c != '-').count(), HUMAN_LEN);
        assert_eq!(KeyFile::from_human(&h).unwrap().key, kf.key);
        // Tolérant : minuscules, espaces, O au lieu de 0.
        let sloppy = h.to_lowercase().replace('-', " ").replace('0', "o");
        assert_eq!(KeyFile::from_human(&sloppy).unwrap().key, kf.key);
        // Une faute de frappe est détectée.
        let mut typo: Vec<char> = h.chars().collect();
        typo[3] = if typo[3] == 'A' { 'B' } else { 'A' };
        let typo: String = typo.into_iter().collect();
        assert!(KeyFile::from_human(&typo).unwrap_err().contains("faute"));
        assert!(KeyFile::from_human("ABC").is_err());
    }

    #[test]
    fn reads_v1_files() {
        // Encodeur v1 minimal (format de la version 0.1.0).
        let kf = KeyFile { key: [9; 32], file_id: Some([3; ID_LEN]) };
        let prefix = [5u8; PREFIX_LEN];
        let mut header = MAGIC_V1.to_vec();
        header.extend_from_slice(&[3; ID_LEN]);
        header.extend_from_slice(&prefix);
        header.extend_from_slice(&(MIN_CHUNK as u32).to_le_bytes());
        let data: Vec<u8> = (0..10_000u32).map(|i| i as u8).collect();
        let mut pt = vec![5u8, 0];
        pt.extend_from_slice(b"a.txt");
        pt.extend_from_slice(&data);
        let cipher = XChaCha20Poly1305::new((&kf.key).into());
        let chunks: Vec<&[u8]> = pt.chunks(MIN_CHUNK).collect();
        let mut file = header.clone();
        for (i, ch) in chunks.iter().enumerate() {
            let n = nonce(&prefix, i as u32, i == chunks.len() - 1);
            file.extend(cipher.encrypt(&n, Payload { msg: ch, aad: &header }).unwrap());
        }
        let old_text = format!("fichier: {}\ncle: {}\n", hex(&[3; ID_LEN]), B64.encode(kf.key));
        let kf = KeyFile::parse(&old_text).unwrap();
        let d = tmpdir("v1");
        let out = dec(file, &DecSecret::Key(kf), &d).unwrap();
        assert_eq!(fs::read(out).unwrap(), data);
        fs::remove_dir_all(d).unwrap();
    }

    #[test]
    fn shred_removes_file() {
        let d = tmpdir("shred");
        let f = d.join("secret.txt");
        fs::write(&f, vec![7u8; 3 << 20]).unwrap();
        shred(&f, &Progress::default()).unwrap();
        assert!(!f.exists());
        assert_eq!(fs::read_dir(&d).unwrap().count(), 0);
        fs::remove_dir_all(d).unwrap();
    }

    #[test]
    fn passphrase_strength() {
        let g = generate_passphrase();
        assert_eq!(g.len(), 34);
        assert!(passphrase_bits(&g) >= 80.0);
        assert!(passphrase_bits("aaaaaaaaaaaa") < 60.0);
        assert!(passphrase_bits("motdepasse12") < 60.0);
    }

    #[test]
    fn safe_names() {
        assert_eq!(safe_name("..\\..\\Windows\\evil.exe"), "evil.exe");
        assert_eq!(safe_name("../x"), "x");
        assert_eq!(safe_name(".."), "fichier_dechiffre");
        assert_eq!(safe_name("a:b?.txt"), "a_b_.txt");
    }
}
