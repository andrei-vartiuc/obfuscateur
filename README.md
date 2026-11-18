# 🔒 Obfuscateur

**Chiffre n'importe quel fichier en un glisser-déposer.** Vidéo, photo, archive, document… le fichier devient une suite d'octets indéchiffrable, sans nom ni extension visibles, qu'on ne peut restaurer qu'avec son fichier de clé.

Application de bureau en Rust, 100 % locale : rien n'est envoyé sur Internet.

<p align="center">
  <img src="docs/accueil.png" width="45%" alt="Écran d'accueil">
  <img src="docs/chiffre.png" width="45%" alt="Fichier chiffré, clé à enregistrer">
</p>
<p align="center">
  <img src="docs/pret.png" width="45%" alt="Fichier et clé prêts">
  <img src="docs/dechiffrer.png" width="45%" alt="Déchiffrement">
</p>

## Fonctionnalités

- **Glisser-déposer** : dépose un fichier pour le chiffrer, ou dépose un `.obf` et sa clé pour le déchiffrer. L'app reconnaît toute seule quel fichier est lequel.
- **Une clé unique par fichier** (256 bits aléatoires), enregistrée dans un petit fichier `.txt` que tu ranges où tu veux.
- **Impossible d'oublier la clé** : tant qu'elle n'est pas enregistrée, l'app refuse de se fermer (et propose de supprimer le fichier chiffré devenu inutile).
- **Nom et extension cachés** : `vacances.mp4` devient `95211467d8a1.obf`. Le nom d'origine est chiffré à l'intérieur et restauré au déchiffrement.
- **Gros fichiers** : traitement en flux par morceaux de 1 Mo, une vidéo de plusieurs Go passe sans saturer la mémoire.
- **Original intact** : le fichier d'origine n'est jamais modifié ni supprimé.
- **Détection de toute modification** : un seul octet changé, un fichier tronqué ou des morceaux réordonnés et le déchiffrement est refusé. Aucun fichier partiel n'est laissé sur le disque.

## Comment ça marche

Pas d'algorithme « maison » : l'Obfuscateur s'appuie sur des briques cryptographiques standard et éprouvées.

| Élément | Choix |
|---|---|
| Chiffrement | **XChaCha20-Poly1305** (chiffrement authentifié, crate [`chacha20poly1305`](https://crates.io/crates/chacha20poly1305)) |
| Clé | 256 bits tirés du générateur aléatoire du système (`OsRng`) |
| Découpage | Construction **STREAM** : morceaux de 1 Mo, chacun avec son propre nonce |
| Nonce | préfixe aléatoire 19 o ‖ compteur 32 bits ‖ drapeau « dernier morceau » |
| Intégrité | l'en-tête entier est authentifié (AAD) dans chaque morceau |

Le compteur empêche de réordonner les morceaux, le drapeau « dernier » empêche de tronquer le fichier, et l'en-tête authentifié empêche de le modifier.

### Format d'un fichier `.obf`

```
[ "OBF" + 0x01 ][ id fichier 16 o ][ préfixe nonce 19 o ][ taille morceau u32 ]
[ morceau chiffré 1 + tag 16 o ][ morceau chiffré 2 + tag ] ... [ dernier morceau + tag ]
```

Contenu chiffré : `[longueur du nom u16][nom d'origine UTF-8][contenu du fichier]`.

### Fichier de clé

Un simple fichier texte :

```
OBFUSCATEUR - CLE DE DECHIFFREMENT v1
...
fichier: <identifiant du fichier en hexadécimal>
cle: <clé 256 bits en base64>
```

L'identifiant permet d'afficher clairement « cette clé ne correspond pas à ce fichier » au lieu d'un échec silencieux.

## Installation

### Depuis les sources

Il faut [Rust](https://rustup.rs) (édition 2021).

```bash
git clone <url-du-depot>
cd obfuscateur
cargo build --release
```

L'exécutable se trouve dans `target/release/obfuscateur.exe` (un seul fichier, aucune dépendance à installer).

> **Windows avec la toolchain GNU** (`x86_64-pc-windows-gnu`) : il faut aussi MinGW pour `dlltool` et `windres`, par exemple via
> `winget install BrechtSanders.WinLibs.POSIX.UCRT`. Avec la toolchain MSVC, les Visual Studio Build Tools suffisent.

L'icône de l'application est générée par calcul au moment de la compilation (`build.rs` + `src/icon.rs`) : aucune image binaire dans le dépôt.

## Utilisation

**Chiffrer**
1. Onglet **Chiffrer**, glisse ton fichier dans la zone (ou clique pour le choisir).
2. Le fichier `xxxxxxxxxxxx.obf` est créé à côté de l'original.
3. Clique sur **Enregistrer le fichier de clé** et range-le **ailleurs** que le fichier chiffré (clé USB, autre dossier, gestionnaire de mots de passe…).

**Déchiffrer**
1. Onglet **Déchiffrer**, glisse le `.obf` et son fichier de clé (ensemble ou l'un après l'autre).
2. Clique sur **Déchiffrer** : le fichier d'origine réapparaît avec son nom, dans le dossier du `.obf`.

## Tests

```bash
cargo test --release
```

Les tests couvrent l'aller-retour sur différentes tailles (vide, frontières de morceaux…), le rejet d'une mauvaise clé, d'un octet modifié, d'un fichier tronqué ou de morceaux inversés, l'absence de fuite du contenu ou du nom en clair, et la protection contre les noms de fichier malveillants (`..\..\`).

## Avertissements

- **Sans le fichier de clé, le fichier chiffré est définitivement perdu.** Il n'existe aucune porte dérobée.
- Garder la clé à côté du fichier chiffré annule tout l'intérêt : range-la ailleurs.
- Projet personnel, non audité par des professionnels de la sécurité. Les primitives utilisées sont standard, mais pour des données critiques, préfère un outil audité (par exemple [age](https://github.com/FiloSottile/age) ou VeraCrypt).

## Structure du projet

```
src/
  main.rs    interface (eframe/egui) et logique des écrans
  crypto.rs  format .obf, chiffrement en flux, fichier de clé, tests
  theme.rs   couleurs, polices, icônes vectorielles et widgets
  icon.rs    icône de l'app dessinée par calcul
build.rs     génère l'icône .ico et l'intègre à l'exécutable Windows
docs/        captures d'écran du README
```

## Licence

[MIT](LICENSE)
