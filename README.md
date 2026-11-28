# 🔒 Obfuscateur

**Chiffre n'importe quel fichier en un glisser-déposer.** Vidéo, photo, archive, document… le fichier devient une suite d'octets indéchiffrable, sans nom, sans extension et sans taille exacte visibles. Seul celui qui a la clé (ou la phrase secrète) peut le restaurer.

Application de bureau en Rust, 100 % locale : rien n'est envoyé sur Internet.

<p align="center">
  <img src="docs/accueil.png" width="45%" alt="Écran d'accueil : choix entre clé aléatoire et phrase secrète">
  <img src="docs/cle.png" width="45%" alt="Clé à mettre en lieu sûr : enregistrer, copier ou afficher">
</p>
<p align="center">
  <img src="docs/phrase.png" width="45%" alt="Mode phrase secrète avec générateur et jauge de solidité">
  <img src="docs/detruire.png" width="45%" alt="Destruction de l'original, avec ses limites expliquées">
</p>

## ⚠️ À lire avant tout

**Pour qu'un fichier soit vraiment protégé, il ne doit jamais avoir existé en clair sur la machine.**

Chiffrer un fichier ne fait pas disparaître ce qui a déjà existé sur le disque : copies temporaires, miniatures, fichiers récents, sauvegardes, synchronisation cloud, anciens blocs d'un SSD… Un spécialiste en analyse forensique peut retrouver ces traces, même après suppression.

Dans l'idéal :
- le fichier arrive **déjà chiffré** sur la machine (par exemple chiffré ailleurs, puis copié) ;
- ou il est créé directement sur un **disque chiffré** (BitLocker, VeraCrypt…).

L'Obfuscateur protège très bien un fichier **qui voyage** (clé USB, cloud, envoi à quelqu'un). En revanche, il ne peut pas effacer le passé d'une machine. Le bouton « Détruire l'original » fait ce qui est possible, et l'application explique honnêtement ses limites.

## Fonctionnalités

**Deux façons de protéger un fichier**
- **Clé aléatoire** (256 bits) : la plus sûre. Tu choisis comment la garder :
  - **Enregistrer le fichier de clé**, idéalement sur une clé USB plutôt que sur le même disque ;
  - **Copier la clé** pour la coller dans un gestionnaire de mots de passe. Rien n'est écrit sur le disque (voir « Presse-papier sécurisé ») ;
  - **L'afficher** pour la noter sur papier, sous une forme lisible : `44FCK-CVTPW-DDW92-…` (55 caractères, sans I/L/O/U ambigus, avec somme de contrôle qui détecte les fautes de frappe).
- **Phrase secrète** : rien n'est stocké nulle part, la clé est dans ta tête. Le bouton « Générer » propose une phrase aléatoire prononçable d'environ 93 bits (`pobebo-junuki-bafime-jasine-lufova`). Une jauge refuse les phrases trop faibles.

**Sécurité**
- **Rien ne fuit** : le nom, l'extension et la taille exacte de l'original sont cachés (`vacances.mp4` devient `c756b13dabd5.obf`).
- **Destruction de l'original** : il est écrasé par des données aléatoires, vidé, renommé, puis supprimé.
- **Impossible d'oublier la clé** : l'app refuse de se fermer tant que la clé n'est pas en lieu sûr.
- **Détection de toute modification** : un octet changé, un fichier tronqué ou des morceaux réordonnés suffisent pour que le déchiffrement soit refusé. Aucun fichier partiel n'est laissé.
- **Gros fichiers** : traitement en flux par morceaux de 1 Mo.

**Simplicité**
- Glisser-déposer partout : l'app reconnaît toute seule un fichier chiffré, un fichier de clé ou un fichier à chiffrer.
- Au déchiffrement, elle sait si le fichier attend une clé ou une phrase, et affiche le bon champ.

## Presse-papier sécurisé

Quand tu copies la clé, l'Obfuscateur fait comme les gestionnaires de mots de passe :
- la clé est marquée **exclue de l'historique** du presse-papier (Win+V) et de la **synchronisation cloud** de Windows ;
- elle est signalée « à ne pas enregistrer » aux gestionnaires de presse-papier tiers ;
- elle est **effacée automatiquement au bout de 30 secondes**, et aussi à la fermeture de l'app (sauf si tu as copié autre chose entre-temps).

En mémoire, les clés et phrases sont effacées (`zeroize`) dès qu'elles ne servent plus. Mais Windows peut avoir recopié une partie de la mémoire sur le disque (fichier d'échange, hibernation) : c'est une raison de plus de chiffrer le disque entier.

## Comment ça marche

Pas d'algorithme « maison » : uniquement des briques cryptographiques standard et éprouvées.

| Élément | Choix |
|---|---|
| Chiffrement | **XChaCha20-Poly1305** (chiffrement authentifié, crate [`chacha20poly1305`](https://crates.io/crates/chacha20poly1305)) |
| Clé aléatoire | 256 bits tirés du générateur aléatoire du système (`OsRng`) |
| Phrase secrète | **Argon2id**, 256 Mio de mémoire, 3 passes, sel aléatoire de 16 o : chaque essai coûte environ une seconde et 256 Mio de RAM |
| Découpage | Construction **STREAM** : morceaux de 1 Mo, chacun avec son propre nonce |
| Nonce | préfixe aléatoire 19 o ‖ compteur 32 bits ‖ drapeau « dernier morceau » |
| Intégrité | l'en-tête entier (y compris les paramètres Argon2) est authentifié dans chaque morceau |
| Taille | bourrage **Padmé** : la taille réelle est arrondie (au plus ~12 % de plus) |

### Format d'un fichier `.obf` (v2)

```
[ "OBF" 0x02 ][ type : 0 = clé, 1 = phrase ][ id fichier 16 o ][ préfixe nonce 19 o ]
[ taille morceau u32 ][ sel Argon2 16 o ][ m_kio u32 ][ t u32 ][ p u32 ]
[ morceau chiffré 1 + tag 16 o ] ... [ dernier morceau + tag ]
```

Contenu chiffré : `[longueur du nom u16][nom d'origine][taille u64][contenu][bourrage]`.

Les paramètres Argon2 lus dans un fichier sont bornés : un fichier piégé ne peut pas réclamer des gigaoctets de mémoire. Les fichiers v1 (version 0.1.0) restent lisibles.

## Installation

### Télécharger

Va dans les [Releases](../../releases) et télécharge le `.exe` (Windows 10/11, 64 bits). C'est un seul fichier, rien à installer.

### Depuis les sources

Il faut [Rust](https://rustup.rs) (édition 2021).

```bash
git clone <url-du-depot>
cd obfuscateur
cargo build --release
```

L'exécutable se trouve dans `target/release/obfuscateur.exe`.

> **Windows avec la toolchain GNU** (`x86_64-pc-windows-gnu`) : il faut aussi MinGW pour `dlltool` et `windres`, par exemple via
> `winget install BrechtSanders.WinLibs.POSIX.UCRT`. Avec la toolchain MSVC, les Visual Studio Build Tools suffisent.

## Tests

```bash
cargo test --release
```

Les tests couvrent :
- l'aller-retour en mode clé et en mode phrase ;
- le rejet d'une mauvaise clé, d'une mauvaise phrase, d'un octet modifié, d'un en-tête modifié, d'un fichier tronqué ou de morceaux inversés ;
- le refus de paramètres Argon2 hostiles ;
- le masquage de la taille et l'absence de fuite du contenu ou du nom ;
- la clé lisible (tolérance aux minuscules et à O/0, détection des fautes de frappe) ;
- la lecture des anciens fichiers v1 ;
- la destruction de fichier ;
- la protection contre les noms malveillants (`..\..\`).

## Limites honnêtes

- **Sans la clé ou la phrase, le fichier est définitivement perdu.** Il n'existe aucune porte dérobée.
- Aucun logiciel ne protège contre un **espion déjà présent sur le PC** (keylogger, logiciel malveillant) ni contre quelqu'un qui regarde l'écran.
- Sur un **SSD**, l'écrasement d'un fichier n'est pas garanti à 100 % : le contrôleur du disque peut garder d'anciennes copies.
- Projet personnel, **non audité** par des professionnels de la sécurité. Les primitives utilisées sont standard, mais pour des données critiques, préfère un outil audité (par exemple [age](https://github.com/FiloSottile/age) ou VeraCrypt).

## Structure du projet

```
src/
  main.rs       interface (eframe/egui) et logique des écrans
  crypto.rs     format .obf, chiffrement en flux, Argon2id, clé lisible, destruction, tests
  clipboard.rs  copie sécurisée dans le presse-papier Windows
  theme.rs      couleurs, polices, icônes vectorielles et widgets
  icon.rs       icône de l'app dessinée par calcul
build.rs        génère l'icône .ico et l'intègre à l'exécutable Windows
docs/           captures d'écran du README
```

## Licence

[MIT](LICENSE)
