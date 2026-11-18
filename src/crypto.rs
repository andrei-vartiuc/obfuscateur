//! Chiffrement de fichiers : XChaCha20-Poly1305 en flux par morceaux (construction "STREAM").
//!
//! Format du fichier .obf :
//!   [magic "OBF\x01" 4o][id fichier 16o][préfixe nonce 19o][taille morceau u32 LE 4o]
//!   puis les morceaux chiffrés (taille morceau + 16o de tag, le dernier peut être plus court).
//!
//! Nonce de chaque morceau = préfixe(19) || compteur u32 BE (4) || drapeau "dernier" (1).
//! L'en-tête entier sert de données associées (AAD) : le modifier casse tous les tags.
//! Le drapeau "dernier" empêche de tronquer le fichier ; le compteur empêche de réordonner.
//!
//! Le clair chiffré = [longueur nom u16 LE][nom d'origine UTF-8][contenu du fichier],
//! donc ni le nom ni l'extension d'origine ne sont visibles.

use base64::{engine::general_purpose::STANDARD as B64, Engine};
use chacha20poly1305::{
    aead::{Aead, KeyInit, Payload},
    XChaCha20Poly1305, XNonce,
};
use rand::{rngs::OsRng, RngCore};
use std::fs::{self, File};
use std::io::{self, BufRead, BufReader, BufWriter, Cursor, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;

const MAGIC: &[u8; 4] = b"OBF\x01";
const ID_LEN: usize = 16;
const PREFIX_LEN: usize = 19;
const HEADER_LEN: usize = 4 + ID_LEN + PREFIX_LEN + 4;
const TAG_LEN: usize = 16;
pub const CHUNK_SIZE: usize = 1024 * 1024;
const MIN_CHUNK: usize = 1024;
const MAX_CHUNK: usize = 64 * 1024 * 1024;
const MAX_NAME: usize = 1024;

const KEYFILE_TITLE: &str = "OBFUSCATEUR - CLE DE DECHIFFREMENT v1";

/// Clé + identifiant du fichier auquel elle appartient.
#[derive(Clone)]
pub struct KeyFile {
    pub key: [u8; 32],
    pub file_id: [u8; ID_LEN],
}

impl KeyFile {
    pub fn to_text(&self) -> String {
        format!(
            "{KEYFILE_TITLE}\r\n\
             Ne perds pas ce fichier : sans lui, le fichier chiffre est irrecuperable.\r\n\
             Ne le partage pas avec le fichier chiffre.\r\n\
             \r\n\
             fichier: {}\r\n\
             cle: {}\r\n",
            hex(&self.file_id),
            B64.encode(self.key)
        )
    }

    pub fn parse(text: &str) -> Result<Self, String> {
        let mut key = None;
        let mut id = None;
        for line in text.lines() {
            let line = line.trim();
            if let Some(v) = line.strip_prefix("cle:") {
                let bytes = B64
                    .decode(v.trim())
                    .map_err(|_| "Fichier de clé illisible (clé mal formée).".to_string())?;
                key = Some(
                    <[u8; 32]>::try_from(bytes.as_slice())
                        .map_err(|_| "Fichier de clé illisible (mauvaise longueur).".to_string())?,
                );
            } else if let Some(v) = line.strip_prefix("fichier:") {
                id = Some(unhex16(v.trim()).ok_or("Fichier de clé illisible (identifiant).")?);
            }
        }
        match (key, id) {
            (Some(key), Some(file_id)) => Ok(KeyFile { key, file_id }),
            _ => Err("Ce n'est pas un fichier de clé de l'obfuscateur.".into()),
        }
    }
}

/// Vrai si le fichier commence par l'en-tête de l'obfuscateur.
pub fn looks_encrypted(path: &Path) -> bool {
    let mut m = [0u8; 4];
    File::open(path).and_then(|mut f| f.read_exact(&mut m)).is_ok() && &m == MAGIC
}

/// Lit un fichier de clé (petit fichier texte) ; None si ce n'en est pas un.
pub fn read_key_file(path: &Path) -> Option<KeyFile> {
    if fs::metadata(path).ok()?.len() > 4096 {
        return None;
    }
    KeyFile::parse(&fs::read_to_string(path).ok()?).ok()
}

/// Progression partagée avec l'interface (octets traités / total).
#[derive(Default)]
pub struct Progress {
    pub done: AtomicU64,
    pub total: AtomicU64,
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

/// Chiffre `src` vers un fichier au nom aléatoire `xxxxxxxxxxxx.obf` dans le même dossier.
pub fn encrypt_file(src: &Path, progress: &Arc<Progress>) -> Result<(PathBuf, KeyFile), String> {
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
    let len = input.metadata().map(|m| m.len()).unwrap_or(0);
    progress.total.store(len, Ordering::Relaxed);
    let kf = encrypt_stream(&name, input, &dest, CHUNK_SIZE, progress)?;
    Ok((dest, kf))
}

fn encrypt_stream<R: Read>(
    name: &str,
    input: R,
    dest: &Path,
    chunk_size: usize,
    progress: &Progress,
) -> Result<KeyFile, String> {
    if name.len() > MAX_NAME {
        return Err("Nom de fichier trop long.".into());
    }
    let mut key = [0u8; 32];
    let mut file_id = [0u8; ID_LEN];
    let mut prefix = [0u8; PREFIX_LEN];
    OsRng.fill_bytes(&mut key);
    OsRng.fill_bytes(&mut file_id);
    OsRng.fill_bytes(&mut prefix);
    let cipher = XChaCha20Poly1305::new(&key.into());

    let mut header = Vec::with_capacity(HEADER_LEN);
    header.extend_from_slice(MAGIC);
    header.extend_from_slice(&file_id);
    header.extend_from_slice(&prefix);
    header.extend_from_slice(&(chunk_size as u32).to_le_bytes());

    let mut meta = Vec::with_capacity(2 + name.len());
    meta.extend_from_slice(&(name.len() as u16).to_le_bytes());
    meta.extend_from_slice(name.as_bytes());
    let mut reader = BufReader::with_capacity(chunk_size, Cursor::new(meta).chain(input));

    write_atomically(dest, |w| {
        w.write_all(&header).map_err(|e| format!("Erreur d'écriture : {e}"))?;
        let mut buf = vec![0u8; chunk_size];
        let mut counter: u32 = 0;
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
            progress.done.fetch_add(n as u64, Ordering::Relaxed);
            if last {
                return Ok(());
            }
            counter = counter.checked_add(1).ok_or("Fichier trop gros.")?;
        }
    })?;
    Ok(KeyFile { key, file_id })
}

/// Déchiffre `src` avec la clé ; recrée le fichier d'origine dans le même dossier.
pub fn decrypt_file(src: &Path, kf: &KeyFile, progress: &Arc<Progress>) -> Result<PathBuf, String> {
    let input = File::open(src).map_err(|e| format!("Impossible d'ouvrir le fichier : {e}"))?;
    let len = input.metadata().map(|m| m.len()).unwrap_or(0);
    progress.total.store(len, Ordering::Relaxed);
    let dir = src.parent().unwrap_or(Path::new(".")).to_path_buf();
    decrypt_stream(input, kf, &dir, progress)
}

fn decrypt_stream<R: Read>(
    input: R,
    kf: &KeyFile,
    out_dir: &Path,
    progress: &Progress,
) -> Result<PathBuf, String> {
    let mut reader = BufReader::new(input);
    let mut header = [0u8; HEADER_LEN];
    if read_full(&mut reader, &mut header).map_err(|e| e.to_string())? != HEADER_LEN
        || &header[..4] != MAGIC
    {
        return Err("Ce fichier n'a pas été chiffré par l'obfuscateur.".into());
    }
    let file_id: [u8; ID_LEN] = header[4..4 + ID_LEN].try_into().unwrap();
    let prefix: [u8; PREFIX_LEN] = header[4 + ID_LEN..4 + ID_LEN + PREFIX_LEN].try_into().unwrap();
    let chunk_size = u32::from_le_bytes(header[HEADER_LEN - 4..].try_into().unwrap()) as usize;
    if file_id != kf.file_id {
        return Err("Cette clé ne correspond pas à ce fichier.".into());
    }
    if !(MIN_CHUNK..=MAX_CHUNK).contains(&chunk_size) {
        return Err("Fichier corrompu (en-tête invalide).".into());
    }
    progress.done.fetch_add(HEADER_LEN as u64, Ordering::Relaxed);
    let cipher = XChaCha20Poly1305::new(&kf.key.into());
    let bad = || "Clé incorrecte ou fichier corrompu/modifié.".to_string();

    let mut buf = vec![0u8; chunk_size + TAG_LEN];
    let mut counter: u32 = 0;
    let mut next_chunk = |reader: &mut BufReader<R>, counter: u32| -> Result<(Vec<u8>, bool), String> {
        let n = read_full(reader, &mut buf).map_err(|e| format!("Erreur de lecture : {e}"))?;
        if n < TAG_LEN {
            return Err("Fichier tronqué ou corrompu.".into());
        }
        let last = n < buf.len()
            || reader.fill_buf().map_err(|e| format!("Erreur de lecture : {e}"))?.is_empty();
        let pt = cipher
            .decrypt(&nonce(&prefix, counter, last), Payload { msg: &buf[..n], aad: &header })
            .map_err(|_| bad())?;
        progress.done.fetch_add(n as u64, Ordering::Relaxed);
        Ok((pt, last))
    };

    // Le premier morceau contient le nom d'origine.
    let (first, mut last) = next_chunk(&mut reader, counter)?;
    if first.len() < 2 {
        return Err(bad());
    }
    let name_len = u16::from_le_bytes([first[0], first[1]]) as usize;
    if name_len > MAX_NAME || first.len() < 2 + name_len {
        return Err(bad());
    }
    let name = String::from_utf8(first[2..2 + name_len].to_vec()).map_err(|_| bad())?;
    let dest = unique_path(out_dir, &safe_name(&name));

    write_atomically(&dest, |w| {
        w.write_all(&first[2 + name_len..]).map_err(|e| format!("Erreur d'écriture : {e}"))?;
        while !last {
            counter = counter.checked_add(1).ok_or_else(bad)?;
            let (pt, l) = next_chunk(&mut reader, counter)?;
            w.write_all(&pt).map_err(|e| format!("Erreur d'écriture : {e}"))?;
            last = l;
        }
        Ok(())
    })?;
    Ok(dest)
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

    fn tmpdir(tag: &str) -> PathBuf {
        let mut r = [0u8; 4];
        OsRng.fill_bytes(&mut r);
        let d = std::env::temp_dir().join(format!("obf_test_{tag}_{}", hex(&r)));
        fs::create_dir_all(&d).unwrap();
        d
    }

    fn roundtrip(data: &[u8], chunk: usize) {
        let d = tmpdir("rt");
        let enc = d.join("x.obf");
        let p = Progress::default();
        let kf = encrypt_stream("vidéo.mp4", Cursor::new(data.to_vec()), &enc, chunk, &p).unwrap();
        let kf = KeyFile::parse(&kf.to_text()).unwrap();
        let out_dir = d.join("out");
        fs::create_dir_all(&out_dir).unwrap();
        let out = decrypt_stream(File::open(&enc).unwrap(), &kf, &out_dir, &p).unwrap();
        assert_eq!(out.file_name().unwrap(), "vidéo.mp4");
        assert_eq!(fs::read(&out).unwrap(), data);
        fs::remove_dir_all(d).unwrap();
    }

    #[test]
    fn roundtrip_sizes() {
        let chunk = MIN_CHUNK;
        let name_meta = 2 + "vidéo.mp4".len();
        for len in [0, 1, chunk - name_meta, chunk - name_meta + 1, chunk * 3 - name_meta, 5000] {
            let data: Vec<u8> = (0..len).map(|i| (i * 7 % 256) as u8).collect();
            roundtrip(&data, chunk);
        }
    }

    fn encrypted(data: &[u8]) -> (PathBuf, PathBuf, KeyFile) {
        let d = tmpdir("atk");
        let enc = d.join("x.obf");
        let kf = encrypt_stream("a.bin", Cursor::new(data.to_vec()), &enc, MIN_CHUNK, &Progress::default()).unwrap();
        (d, enc, kf)
    }

    fn try_decrypt(bytes: Vec<u8>, kf: &KeyFile, dir: &Path) -> Result<PathBuf, String> {
        let out = dir.join("out");
        fs::create_dir_all(&out).unwrap();
        let r = decrypt_stream(Cursor::new(bytes), kf, &out, &Progress::default());
        // Aucun fichier partiel ne doit rester en cas d'échec.
        if r.is_err() {
            assert_eq!(fs::read_dir(&out).unwrap().count(), 0);
        }
        r
    }

    #[test]
    fn rejects_attacks() {
        let data = vec![42u8; 5000];
        let (d, enc, kf) = encrypted(&data);
        let good = fs::read(&enc).unwrap();

        // Mauvaise clé (même identifiant)
        let mut wrong = kf.clone();
        wrong.key[0] ^= 1;
        assert!(try_decrypt(good.clone(), &wrong, &d).is_err());

        // Clé d'un autre fichier
        let mut other = kf.clone();
        other.file_id[0] ^= 1;
        assert!(try_decrypt(good.clone(), &other, &d).unwrap_err().contains("ne correspond pas"));

        // Un octet modifié
        let mut t = good.clone();
        let mid = t.len() / 2;
        t[mid] ^= 1;
        assert!(try_decrypt(t, &kf, &d).is_err());

        // Taille de morceau modifiée dans l'en-tête
        let mut t = good.clone();
        t[HEADER_LEN - 4] ^= 1;
        assert!(try_decrypt(t, &kf, &d).is_err());

        // Troncature pile sur une frontière de morceau
        let t = good[..HEADER_LEN + MIN_CHUNK + TAG_LEN].to_vec();
        assert!(try_decrypt(t, &kf, &d).is_err());

        // Morceaux inversés
        let c = MIN_CHUNK + TAG_LEN;
        let mut t = good[..HEADER_LEN].to_vec();
        t.extend_from_slice(&good[HEADER_LEN + c..HEADER_LEN + 2 * c]);
        t.extend_from_slice(&good[HEADER_LEN..HEADER_LEN + c]);
        t.extend_from_slice(&good[HEADER_LEN + 2 * c..]);
        assert!(try_decrypt(t, &kf, &d).is_err());

        // Le bon fichier passe toujours
        assert!(try_decrypt(good, &kf, &d).is_ok());
        fs::remove_dir_all(d).unwrap();
    }

    #[test]
    fn no_plaintext_leak() {
        let data = b"SECRET SECRET SECRET SECRET".repeat(100);
        let (d, enc, _) = encrypted(&data);
        let ct = fs::read(&enc).unwrap();
        assert!(!ct.windows(6).any(|w| w == b"SECRET"));
        assert!(!ct.windows(5).any(|w| w == b"a.bin"));
        fs::remove_dir_all(d).unwrap();
    }

    #[test]
    fn safe_names() {
        assert_eq!(safe_name("..\\..\\Windows\\evil.exe"), "evil.exe");
        assert_eq!(safe_name("../x"), "x");
        assert_eq!(safe_name(".."), "fichier_dechiffre");
        assert_eq!(safe_name("a:b?.txt"), "a_b_.txt");
    }
}
