#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

mod clipboard;
mod crypto;
mod icon;
mod theme;

use crypto::{DecSecret, EncMode, KeyFile, Kind, Progress};
use eframe::egui::{self, Align2, Color32, Margin, Pos2, Rect, RichText, Sense, Ui, Vec2};
use std::path::{Path, PathBuf};
use std::sync::atomic::Ordering;
use std::sync::mpsc::{channel, Receiver};
use std::sync::Arc;
use std::time::Instant;
use theme::*;
use zeroize::{Zeroize, Zeroizing};

/// Durée pendant laquelle une clé copiée reste dans le presse-papier.
const CLIP_SECONDS: f64 = 30.0;

fn main() -> eframe::Result<()> {
    let options = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default()
            .with_title("Obfuscateur")
            .with_inner_size([720.0, 720.0])
            .with_min_inner_size([600.0, 640.0])
            .with_icon(Arc::new(egui::IconData { rgba: icon::render(64), width: 64, height: 64 }))
            .with_drag_and_drop(true),
        ..Default::default()
    };
    eframe::run_native(
        "Obfuscateur",
        options,
        Box::new(|cc| {
            theme::setup(&cc.egui_ctx);
            Ok(Box::new(App::new(&cc.egui_ctx)))
        }),
    )
}

#[derive(PartialEq, Clone, Copy)]
enum Mode {
    Encrypt,
    Decrypt,
}

#[derive(PartialEq, Clone, Copy)]
enum Protect {
    Key,
    Pass,
}

enum Outcome {
    Encrypted(PathBuf, u64, Result<(PathBuf, Option<KeyFile>), String>),
    Decrypted(Result<PathBuf, String>),
    Shredded(Result<(), String>),
}

struct Job {
    progress: Arc<Progress>,
    rx: Receiver<Outcome>,
    title: &'static str,
    file: String,
    icon: Icon,
    started: Instant,
}

/// Où se trouve le secret qui ouvre le fichier chiffré.
enum KeyHome {
    File(PathBuf),
    Manual,
    Head,
}

struct Encrypted {
    original: PathBuf,
    size: u64,
    obf: PathBuf,
    /// Clé aléatoire (None en mode phrase secrète).
    key: Option<KeyFile>,
    /// None tant que la clé n'est pas mise en lieu sûr.
    home: Option<KeyHome>,
    copied: bool,
    revealed: bool,
    ack: bool,
    shredded: bool,
}

struct App {
    logo: egui::TextureHandle,
    mode: Mode,
    job: Option<Job>,
    error: Option<String>,
    success_at: f64,
    confirm_close: bool,
    allow_close: bool,
    confirm_shred: bool,
    /// Effacement prévu du presse-papier : (instant, numéro de séquence Windows).
    clip: Option<(f64, u32)>,

    protect: Protect,
    pass1: Zeroizing<String>,
    pass2: Zeroizing<String>,
    show_pass: bool,
    encrypted: Option<Encrypted>,

    dec_file: Option<(PathBuf, u64, Kind)>,
    dec_keyfile: Option<(PathBuf, KeyFile)>,
    key_text: Zeroizing<String>,
    dec_pass: Zeroizing<String>,
    show_dec_pass: bool,
    decrypted: Option<PathBuf>,
}

impl App {
    fn new(ctx: &egui::Context) -> Self {
        let img = egui::ColorImage::from_rgba_unmultiplied([128, 128], &icon::render(128));
        Self {
            logo: ctx.load_texture("logo", img, egui::TextureOptions::LINEAR),
            mode: Mode::Encrypt,
            job: None,
            error: None,
            success_at: 0.0,
            confirm_close: false,
            allow_close: false,
            confirm_shred: false,
            clip: None,
            protect: Protect::Key,
            pass1: Zeroizing::new(String::new()),
            pass2: Zeroizing::new(String::new()),
            show_pass: false,
            encrypted: None,
            dec_file: None,
            dec_keyfile: None,
            key_text: Zeroizing::new(String::new()),
            dec_pass: Zeroizing::new(String::new()),
            show_dec_pass: false,
            decrypted: None,
        }
    }

    fn key_unsaved(&self) -> bool {
        self.encrypted.as_ref().is_some_and(|e| e.home.is_none())
    }

    fn pass_check(&self) -> Result<(), &'static str> {
        if self.pass1.chars().count() < 12 {
            Err("Au moins 12 caractères.")
        } else if crypto::passphrase_bits(&self.pass1) < 60.0 {
            Err("Trop facile à deviner : allonge-la ou clique sur Générer.")
        } else if *self.pass1 != *self.pass2 {
            Err("Les deux saisies ne sont pas identiques.")
        } else {
            Ok(())
        }
    }

    /// La clé à utiliser pour déchiffrer : fichier de clé en priorité, sinon clé collée.
    fn typed_key(&self) -> Option<KeyFile> {
        match &self.dec_keyfile {
            Some((_, kf)) => Some(kf.clone()),
            None => KeyFile::from_human(&self.key_text).ok(),
        }
    }

    /// Range un fichier glissé au bon endroit selon ce qu'il contient.
    fn handle_file(&mut self, path: PathBuf) {
        if self.job.is_some() {
            return;
        }
        if let Some(kind) = crypto::inspect(&path) {
            let size = std::fs::metadata(&path).map(|m| m.len()).unwrap_or(0);
            self.mode = Mode::Decrypt;
            self.dec_file = Some((path, size, kind));
            self.decrypted = None;
            self.error = None;
        } else if let Some(kf) = crypto::read_key_file(&path) {
            self.mode = Mode::Decrypt;
            self.dec_keyfile = Some((path, kf));
            self.key_text.zeroize();
            self.decrypted = None;
            self.error = None;
        } else if self.mode == Mode::Decrypt {
            self.error = Some("Ce fichier n'est ni un fichier chiffré (.obf) ni un fichier de clé.".into());
        } else {
            self.start_encrypt(path);
        }
    }

    fn start_job(&mut self, title: &'static str, file: String, icon: Icon, work: impl FnOnce(&Progress) -> Outcome + Send + 'static) {
        let progress = Arc::new(Progress::default());
        let (tx, rx) = channel();
        let p = progress.clone();
        std::thread::spawn(move || {
            let _ = tx.send(work(&p));
        });
        self.job = Some(Job { progress, rx, title, file, icon, started: Instant::now() });
    }

    fn start_encrypt(&mut self, path: PathBuf) {
        if self.key_unsaved() {
            self.error = Some("Mets d'abord en lieu sûr la clé du fichier précédent !".into());
            return;
        }
        if !path.is_file() {
            self.error = Some("Glisse un fichier, pas un dossier.".into());
            return;
        }
        let mode = match self.protect {
            Protect::Key => EncMode::RandomKey,
            Protect::Pass => {
                if let Err(e) = self.pass_check() {
                    self.error = Some(format!("Phrase secrète : {e}"));
                    return;
                }
                let p = Zeroizing::new(self.pass1.to_string());
                self.pass1.zeroize();
                self.pass2.zeroize();
                self.show_pass = false;
                EncMode::Passphrase(p)
            }
        };
        self.encrypted = None;
        self.error = None;
        let size = std::fs::metadata(&path).map(|m| m.len()).unwrap_or(0);
        self.start_job("Chiffrement en cours", file_name(&path), Icon::Lock, move |p| {
            let r = crypto::encrypt_file(&path, &mode, p);
            Outcome::Encrypted(path, size, r)
        });
    }

    fn start_decrypt(&mut self) {
        let Some((file, _, kind)) = self.dec_file.clone() else { return };
        let secret = match kind {
            Kind::Passphrase => DecSecret::Passphrase(Zeroizing::new(self.dec_pass.to_string())),
            Kind::Key => match self.typed_key() {
                Some(k) => DecSecret::Key(k),
                None => return,
            },
        };
        self.decrypted = None;
        self.error = None;
        let name = file_name(&file);
        self.start_job("Déchiffrement en cours", name, Icon::Unlock, move |p| {
            Outcome::Decrypted(crypto::decrypt_file(&file, &secret, p))
        });
    }

    fn start_shred(&mut self) {
        let Some(enc) = &self.encrypted else { return };
        let original = enc.original.clone();
        let name = file_name(&original);
        self.start_job("Destruction de l'original", name, Icon::Trash, move |p| {
            Outcome::Shredded(crypto::shred(&original, p))
        });
    }

    fn poll_job(&mut self, now: f64) {
        let Some(job) = &self.job else { return };
        let Ok(outcome) = job.rx.try_recv() else { return };
        self.job = None;
        match outcome {
            Outcome::Encrypted(original, size, Ok((obf, key))) => {
                let home = if key.is_none() { Some(KeyHome::Head) } else { None };
                self.encrypted = Some(Encrypted {
                    original,
                    size,
                    obf,
                    key,
                    home,
                    copied: false,
                    revealed: false,
                    ack: false,
                    shredded: false,
                });
                self.success_at = now;
            }
            Outcome::Decrypted(Ok(path)) => {
                self.decrypted = Some(path);
                self.dec_file = None;
                self.dec_keyfile = None;
                self.key_text.zeroize();
                self.dec_pass.zeroize();
                self.show_dec_pass = false;
                self.success_at = now;
            }
            Outcome::Shredded(Ok(())) => {
                if let Some(enc) = &mut self.encrypted {
                    enc.shredded = true;
                }
            }
            Outcome::Encrypted(_, _, Err(e)) | Outcome::Decrypted(Err(e)) | Outcome::Shredded(Err(e)) => {
                self.error = Some(e)
            }
        }
    }

    /// Ouvre « Enregistrer sous… » pour la clé. Renvoie true si elle a été enregistrée.
    fn save_key(&mut self, now: f64) -> bool {
        let Some(enc) = &mut self.encrypted else { return false };
        let Some(key) = &enc.key else { return false };
        let stem = enc.obf.file_stem().and_then(|s| s.to_str()).unwrap_or("fichier");
        let Some(dest) = rfd::FileDialog::new()
            .set_title("Où ranger la clé ? (idéalement une clé USB)")
            .set_file_name(format!("{stem}.cle.txt"))
            .add_filter("Fichier texte", &["txt"])
            .save_file()
        else {
            return false;
        };
        match std::fs::write(&dest, key.to_text().as_bytes()) {
            Ok(()) => {
                enc.home = Some(KeyHome::File(dest));
                enc.revealed = false;
                self.success_at = now;
                true
            }
            Err(e) => {
                self.error = Some(format!("Impossible d'enregistrer la clé : {e}"));
                false
            }
        }
    }

    fn copy_key(&mut self, now: f64) {
        let Some(enc) = &mut self.encrypted else { return };
        let Some(key) = &enc.key else { return };
        match clipboard::copy_secret(&key.human()) {
            Ok(seq) => {
                self.clip = Some((now + CLIP_SECONDS, seq));
                enc.copied = true;
            }
            Err(e) => self.error = Some(e),
        }
    }

    fn tick_clipboard(&mut self, ctx: &egui::Context, now: f64) {
        if let Some((at, seq)) = self.clip {
            if now >= at {
                clipboard::clear_if_unchanged(seq);
                self.clip = None;
            } else {
                ctx.request_repaint_after(std::time::Duration::from_millis(250));
            }
        }
    }

    fn badge_t(&self, ui: &Ui) -> f32 {
        let t = ((ui.input(|i| i.time) - self.success_at) / 0.55) as f32;
        if t < 1.0 {
            ui.ctx().request_repaint();
        }
        t.clamp(0.0, 1.0)
    }

    fn success_header(&self, ui: &mut Ui, title: &str, subtitle: &str) {
        let t = self.badge_t(ui);
        ui.set_min_width(ui.available_width());
        ui.horizontal(|ui| {
            let (rect, _) = ui.allocate_exact_size(Vec2::splat(56.0), Sense::hover());
            success_badge(ui.painter(), rect.center(), 22.0, t, GREEN);
            ui.add_space(4.0);
            ui.vertical(|ui| {
                ui.add_space(6.0);
                ui.spacing_mut().item_spacing.y = 2.0;
                ui.label(RichText::new(title).font(bold(21.0)));
                ui.label(RichText::new(subtitle).color(MUTED));
            });
        });
    }

    // ---------- Écrans ----------

    fn job_ui(&self, ui: &mut Ui, job: &Job) {
        ui.add_space(30.0);
        card(None).show(ui, |ui| {
            ui.vertical_centered(|ui| {
                spinner_icon(ui, job.icon, 36.0);
                if job.progress.kdf.load(Ordering::Relaxed) {
                    ui.label(RichText::new("Préparation de la clé…").font(bold(19.0)));
                    ui.label(
                        RichText::new(
                            "Argon2id prend volontairement du temps et de la mémoire :\n\
                             c'est ce qui rend ta phrase impossible à deviner par force brute.",
                        )
                        .color(MUTED),
                    );
                    return;
                }
                ui.label(RichText::new(job.title).font(bold(19.0)));
                ui.label(RichText::new(&job.file).color(MUTED));
                ui.add_space(10.0);
                let frac = job.progress.fraction();
                progress_bar(ui, frac);
                let done = job.progress.done.load(Ordering::Relaxed);
                let total = job.progress.total.load(Ordering::Relaxed);
                let secs = job.started.elapsed().as_secs_f64().max(0.001);
                ui.label(
                    RichText::new(format!(
                        "{} %   ·   {} / {}   ·   {}/s",
                        (frac * 100.0) as u32,
                        human_size(done),
                        human_size(total),
                        human_size((done as f64 / secs) as u64)
                    ))
                    .font(regular(12.5))
                    .color(MUTED),
                );
            });
        });
    }

    fn encrypt_setup_ui(&mut self, ui: &mut Ui, hovering: bool, room: f32) {
        ui.columns(2, |cols| {
            if choice_card(&mut cols[0], Icon::Key, "Clé aléatoire", "La plus sûre · un code à garder", self.protect == Protect::Key)
                .clicked()
            {
                self.protect = Protect::Key;
            }
            if choice_card(&mut cols[1], Icon::Quote, "Phrase secrète", "Rien à stocker · à retenir", self.protect == Protect::Pass)
                .clicked()
            {
                self.protect = Protect::Pass;
            }
        });
        ui.add_space(4.0);

        let mut ready = true;
        let mut used = 92.0;
        if self.protect == Protect::Pass {
            ready = self.passphrase_ui(ui);
            used += 228.0;
        }
        let h = (room - used - if self.error.is_some() { 80.0 } else { 0.0 }).clamp(160.0, 340.0);
        let (title, subtitle) = if ready {
            ("Dépose ton fichier ici", "ou clique pour parcourir  ·  vidéo, photo, archive… tout passe")
        } else {
            ("Termine d'abord ta phrase secrète", "elle doit être solide et saisie deux fois")
        };
        let z = drop_zone(ui, "enc", ZoneContent { icon: Icon::Upload, title, subtitle, filled: None }, hovering && ready, h);
        if z.clicked && ready {
            if let Some(p) = rfd::FileDialog::new().set_title("Fichier à chiffrer").pick_file() {
                self.handle_file(p);
            }
        }
    }

    /// Saisie de la phrase secrète. Renvoie true si elle est valide.
    fn passphrase_ui(&mut self, ui: &mut Ui) -> bool {
        let mut ok = false;
        card(None).inner_margin(Margin::same(16.0)).show(ui, |ui| {
            ui.set_min_width(ui.available_width());
            ui.horizontal(|ui| {
                ui.label(RichText::new("Ta phrase secrète").font(bold(15.5)));
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    if ghost_button(ui, Icon::Dice, "Générer").on_hover_text("Crée une phrase aléatoire solide (~93 bits)").clicked() {
                        let g = crypto::generate_passphrase();
                        *self.pass1 = g.to_string();
                        *self.pass2 = g.to_string();
                        self.show_pass = true;
                    }
                });
            });
            let w = ui.available_width() - 52.0 - 24.0;
            ui.horizontal(|ui| {
                text_field(ui, &mut self.pass1, "Au moins 12 caractères, idéalement plusieurs mots", !self.show_pass, w, false);
                let (ic, tip) = if self.show_pass { (Icon::EyeOff, "Masquer") } else { (Icon::Eye, "Afficher") };
                if icon_button(ui, ic, tip).clicked() {
                    self.show_pass = !self.show_pass;
                }
            });
            text_field(ui, &mut self.pass2, "Confirme la phrase", !self.show_pass, w, false);
            strength_bar(ui, crypto::passphrase_bits(&self.pass1));
            match self.pass_check() {
                Ok(()) => {
                    ok = true;
                    ui.label(
                        RichText::new("✔ Retiens-la bien : elle n'est enregistrée nulle part, personne ne pourra la retrouver.")
                            .font(regular(12.5))
                            .color(GREEN),
                    );
                }
                Err(e) if !self.pass1.is_empty() => {
                    ui.label(RichText::new(e).font(regular(12.5)).color(AMBER));
                }
                Err(_) => {}
            }
        });
        ok
    }

    fn encrypt_ui(&mut self, ui: &mut Ui, hovering: bool, room: f32) {
        let now = ui.input(|i| i.time);
        let Some(enc) = &self.encrypted else {
            self.encrypt_setup_ui(ui, hovering, room);
            return;
        };
        let (original, obf, size) = (enc.original.clone(), enc.obf.clone(), enc.size);

        if enc.home.is_none() {
            card(None).show(ui, |ui| {
                self.success_header(ui, "Fichier chiffré", &format!("{}  ·  {}", file_name(&original), human_size(size)));
                ui.add_space(6.0);
                info_row(ui, Icon::Lock, VIOLET, "Fichier chiffré créé", &short_path(&obf));
            });
            ui.add_space(6.0);
            self.key_card(ui, now);
            return;
        }

        card(None).show(ui, |ui| {
            let enc = self.encrypted.as_ref().unwrap();
            let sub = match enc.home {
                Some(KeyHome::Head) => "Protégé par ta phrase secrète.",
                Some(KeyHome::Manual) => "Ta clé est entre tes mains, rien sur le disque.",
                _ => "Ton fichier est protégé.",
            };
            self.success_header(ui, "Tout est prêt", sub);
            ui.add_space(6.0);
            info_row(ui, Icon::Lock, VIOLET, "Fichier chiffré", &short_path(&obf));
            match &enc.home {
                Some(KeyHome::File(p)) => info_row(ui, Icon::Key, AMBER, "Clé", &short_path(p)),
                Some(KeyHome::Manual) => info_row(ui, Icon::Key, AMBER, "Clé", "copiée ou notée par toi, aucune trace sur le disque"),
                _ => info_row(ui, Icon::Quote, AMBER, "Phrase secrète", "uniquement dans ta tête, aucune trace sur le disque"),
            }
            if enc.shredded {
                info_row(ui, Icon::Trash, GREEN, "Original", "détruit : écrasé puis supprimé");
            }
            ui.add_space(8.0);
            ui.horizontal(|ui| {
                if ghost_button(ui, Icon::Folder, "Ouvrir le dossier").clicked() {
                    reveal(&obf);
                }
                if ghost_button(ui, Icon::Plus, "Chiffrer un autre fichier").clicked() {
                    self.encrypted = None;
                }
            });
        });

        if self.encrypted.as_ref().is_some_and(|e| !e.shredded) {
            ui.add_space(6.0);
            card(Some(RED)).show(ui, |ui| {
                ui.set_min_width(ui.available_width());
                ui.horizontal(|ui| {
                    icon_ui(ui, Icon::Warning, 28.0, RED);
                    ui.vertical(|ui| {
                        ui.spacing_mut().item_spacing.y = 3.0;
                        ui.label(RichText::new("L'original est toujours là, en clair").font(bold(16.0)));
                        ui.label(
                            RichText::new(format!(
                                "« {} » reste lisible sur ton disque. Détruis-le pour ne garder que la version chiffrée.",
                                file_name(&original)
                            ))
                            .color(MUTED),
                        );
                    });
                });
                ui.add_space(6.0);
                let w = ui.available_width();
                if danger_button(ui, Icon::Trash, "Détruire l'original", w).clicked() {
                    self.confirm_shred = true;
                }
            });
        }
    }

    /// Carte « mets ta clé en lieu sûr » : enregistrer, copier, afficher.
    fn key_card(&mut self, ui: &mut Ui, now: f64) {
        card(Some(AMBER)).show(ui, |ui| {
            ui.set_min_width(ui.available_width());
            ui.horizontal(|ui| {
                let (rect, _) = ui.allocate_exact_size(Vec2::splat(44.0), Sense::hover());
                ui.painter().rect_filled(rect, 12.0, AMBER.gamma_multiply(0.15));
                icon(ui.painter(), Icon::Key, rect.center(), 24.0, AMBER);
                ui.vertical(|ui| {
                    ui.spacing_mut().item_spacing.y = 3.0;
                    ui.label(RichText::new("Mets ta clé en lieu sûr").font(bold(16.5)).color(AMBER));
                    ui.label(RichText::new("Sans elle, le fichier est perdu pour toujours. Garde-la ailleurs que sur ce disque.").color(MUTED));
                });
            });
            ui.add_space(8.0);
            let w = ui.available_width();
            if primary_button(ui, Icon::Key, "Enregistrer le fichier de clé", true, w)
                .on_hover_text("Idéalement sur une clé USB : un fichier supprimé d'un disque peut se récupérer.")
                .clicked()
            {
                self.save_key(now);
            }
            let (copied, revealed) = {
                let e = self.encrypted.as_ref().unwrap();
                (e.copied, e.revealed)
            };
            ui.horizontal(|ui| {
                if ghost_button(ui, Icon::Copy, "Copier la clé")
                    .on_hover_text("Pour la coller dans un gestionnaire de mots de passe. Rien n'est écrit sur le disque.")
                    .clicked()
                {
                    self.copy_key(now);
                }
                let (ic, label) = if revealed { (Icon::EyeOff, "Masquer la clé") } else { (Icon::Eye, "Afficher pour la noter") };
                if ghost_button(ui, ic, label).clicked() {
                    if let Some(e) = &mut self.encrypted {
                        e.revealed = !e.revealed;
                    }
                }
            });

            if revealed {
                if let Some(k) = self.encrypted.as_ref().and_then(|e| e.key.as_ref()) {
                    egui::Frame::none().fill(BG).rounding(10.0).inner_margin(Margin::same(12.0)).show(ui, |ui| {
                        ui.set_min_width(ui.available_width());
                        let h = k.human();
                        let groups: Vec<&str> = h.split('-').collect();
                        let shown = Zeroizing::new(format!("{}\n{}", groups[..6].join("-"), groups[6..].join("-")));
                        ui.label(RichText::new(shown.as_str()).font(egui::FontId::monospace(17.0)).color(TEXT));
                    });
                }
            }
            if copied {
                let text = match self.clip {
                    Some((at, _)) => format!(
                        "Copiée · exclue de l'historique Windows et du cloud · effacée du presse-papier dans {} s",
                        (at - now).ceil().max(0.0) as u32
                    ),
                    None => "Presse-papier effacé.".to_string(),
                };
                ui.horizontal(|ui| {
                    icon_ui(ui, Icon::Shield, 18.0, GREEN);
                    ui.label(RichText::new(text).font(regular(12.5)).color(MUTED));
                });
            }
            if copied || revealed {
                ui.add_space(2.0);
                let e = self.encrypted.as_mut().unwrap();
                ui.checkbox(&mut e.ack, "J'ai rangé ma clé en lieu sûr (gestionnaire de mots de passe, papier…)");
                if e.ack {
                    let w = ui.available_width();
                    if primary_button(ui, Icon::Check, "C'est fait", true, w).clicked() {
                        e.home = Some(KeyHome::Manual);
                        e.revealed = false;
                        self.success_at = now;
                    }
                }
            }
        });
    }

    fn decrypt_ui(&mut self, ui: &mut Ui, hovering: bool, room: f32) {
        if let Some(out) = self.decrypted.clone() {
            card(None).show(ui, |ui| {
                self.success_header(ui, "Fichier restauré", &file_name(&out));
                ui.add_space(6.0);
                info_row(ui, Icon::File, GREEN, "Emplacement", &short_path(&out));
                ui.label(
                    RichText::new("Il est de nouveau en clair : pense à le détruire quand tu as fini.")
                        .font(regular(12.5))
                        .color(MUTED),
                );
                ui.add_space(8.0);
                ui.horizontal(|ui| {
                    if ghost_button(ui, Icon::Folder, "Ouvrir le dossier").clicked() {
                        reveal(&out);
                    }
                    if ghost_button(ui, Icon::Unlock, "Déchiffrer un autre fichier").clicked() {
                        self.decrypted = None;
                    }
                });
            });
            return;
        }

        let h = (room - 90.0 - if self.error.is_some() { 80.0 } else { 0.0 }).clamp(220.0, 330.0);
        let kind = self.dec_file.as_ref().map(|f| f.2);
        let file_detail = self.dec_file.as_ref().map(|(p, s, k)| {
            let what = if *k == Kind::Passphrase { "Phrase secrète" } else { "Clé" };
            (file_name(p), format!("Protégé par : {what}  ·  {}", human_size(*s)))
        });
        let mut pick = None; // Some(true) = fichier chiffré, Some(false) = clé
        ui.columns(2, |cols| {
            let z = drop_zone(
                &mut cols[0],
                "dec_file",
                ZoneContent {
                    icon: if file_detail.is_some() { Icon::Lock } else { Icon::Upload },
                    title: "Fichier chiffré",
                    subtitle: "le fichier .obf",
                    filled: file_detail.as_ref().map(|(n, d)| (n.as_str(), d.as_str())),
                },
                hovering,
                h,
            );
            if z.cleared {
                self.dec_file = None;
            }
            if z.clicked {
                pick = Some(true);
            }
            if kind == Some(Kind::Passphrase) {
                self.pass_entry_ui(&mut cols[1], h);
            } else if self.key_entry_ui(&mut cols[1], hovering, h) {
                pick = Some(false);
            }
        });
        if let Some(encrypted_slot) = pick {
            let dialog = if encrypted_slot {
                rfd::FileDialog::new().set_title("Fichier chiffré").add_filter("Fichier chiffré", &["obf"])
            } else {
                rfd::FileDialog::new().set_title("Fichier de clé").add_filter("Fichier de clé", &["txt"])
            };
            if let Some(p) = dialog.add_filter("Tous les fichiers", &["*"]).pick_file() {
                self.handle_file(p);
            }
        }

        ui.add_space(8.0);
        let secret_ready = match kind {
            Some(Kind::Passphrase) => !self.dec_pass.is_empty(),
            _ => self.typed_key().is_some(),
        };
        let label = match (self.dec_file.is_some(), secret_ready) {
            (true, true) => "Déchiffrer",
            (false, true) => "Il manque le fichier chiffré",
            (true, false) if kind == Some(Kind::Passphrase) => "Saisis la phrase secrète",
            (true, false) => "Il manque la clé",
            (false, false) => "Glisse le fichier chiffré",
        };
        let w = ui.available_width();
        let ready = self.dec_file.is_some() && secret_ready;
        if primary_button(ui, Icon::Unlock, label, ready, w).clicked() {
            self.start_decrypt();
        }
    }

    /// Colonne de droite pour un fichier protégé par clé : déposer le fichier ou coller la clé.
    /// Renvoie true si l'utilisateur a cliqué pour choisir un fichier de clé.
    fn key_entry_ui(&mut self, ui: &mut Ui, hovering: bool, h: f32) -> bool {
        let key_name = self.dec_keyfile.as_ref().map(|(p, _)| file_name(p));
        let z = drop_zone(
            ui,
            "dec_key",
            ZoneContent {
                icon: Icon::Key,
                title: "Fichier de clé",
                subtitle: "le .txt de la clé",
                filled: key_name.as_deref().map(|n| (n, "Clé prête")),
            },
            hovering,
            h - 78.0,
        );
        if z.cleared {
            self.dec_keyfile = None;
        }
        if self.dec_keyfile.is_none() {
            let w = ui.available_width() - 24.0;
            text_field(ui, &mut self.key_text, "ou colle la clé : XXXXX-XXXXX-…", false, w, true);
            if !self.key_text.is_empty() {
                let (msg, col) = match KeyFile::from_human(&self.key_text) {
                    Ok(_) => ("✔ Clé valide".to_string(), GREEN),
                    Err(e) => (e, AMBER),
                };
                ui.label(RichText::new(msg).font(regular(12.5)).color(col));
            }
        }
        z.clicked
    }

    fn pass_entry_ui(&mut self, ui: &mut Ui, h: f32) {
        egui::Frame::none()
            .fill(SURFACE)
            .stroke(egui::Stroke::new(1.0_f32, BORDER))
            .rounding(18.0)
            .inner_margin(Margin::same(18.0))
            .show(ui, |ui| {
                ui.set_min_size(Vec2::new(ui.available_width(), h - 36.0));
                ui.vertical_centered(|ui| {
                    ui.add_space(12.0);
                    let (rect, _) = ui.allocate_exact_size(Vec2::splat(68.0), Sense::hover());
                    ui.painter().circle_filled(rect.center(), 34.0, VIOLET.gamma_multiply(0.14));
                    icon(ui.painter(), Icon::Quote, rect.center(), 30.0, VIOLET);
                    ui.label(RichText::new("Phrase secrète").font(bold(17.0)));
                    ui.label(RichText::new("ce fichier s'ouvre avec une phrase").font(regular(13.0)).color(MUTED));
                });
                ui.add_space(8.0);
                let w = ui.available_width() - 52.0 - 24.0;
                ui.horizontal(|ui| {
                    let r = text_field(ui, &mut self.dec_pass, "Ta phrase secrète", !self.show_dec_pass, w, false);
                    if r.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter)) && !self.dec_pass.is_empty() {
                        self.start_decrypt();
                    }
                    let (ic, tip) = if self.show_dec_pass { (Icon::EyeOff, "Masquer") } else { (Icon::Eye, "Afficher") };
                    if icon_button(ui, ic, tip).clicked() {
                        self.show_dec_pass = !self.show_dec_pass;
                    }
                });
            });
    }

    fn error_ui(&mut self, ui: &mut Ui) {
        let Some(msg) = self.error.clone() else { return };
        ui.add_space(10.0);
        card(Some(RED)).inner_margin(Margin::symmetric(16.0, 12.0)).show(ui, |ui| {
            ui.set_min_width(ui.available_width());
            ui.horizontal(|ui| {
                icon_ui(ui, Icon::Warning, 22.0, RED);
                ui.label(RichText::new(msg).color(TEXT));
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    let (rect, resp) = ui.allocate_exact_size(Vec2::splat(24.0), Sense::click());
                    if resp.hovered() {
                        ui.painter().circle_filled(rect.center(), 12.0, SURFACE2);
                    }
                    icon(ui.painter(), Icon::Close, rect.center(), 12.0, MUTED);
                    if resp.clicked() {
                        self.error = None;
                    }
                });
            });
        });
    }

    fn header(&self, ctx: &egui::Context) {
        egui::TopBottomPanel::top("header")
            .show_separator_line(false)
            .frame(egui::Frame::none().fill(BG).inner_margin(Margin { left: 24.0, right: 24.0, top: 18.0, bottom: 8.0 }))
            .show(ctx, |ui| {
                ui.horizontal(|ui| {
                    let (rect, _) = ui.allocate_exact_size(Vec2::splat(46.0), Sense::hover());
                    ui.painter().image(self.logo.id(), rect, Rect::from_min_max(Pos2::ZERO, Pos2::new(1.0, 1.0)), Color32::WHITE);
                    ui.add_space(4.0);
                    ui.vertical(|ui| {
                        ui.spacing_mut().item_spacing.y = 0.0;
                        ui.add_space(3.0);
                        ui.label(RichText::new("Obfuscateur").font(bold(22.0)));
                        ui.label(RichText::new("Chiffre n'importe quel fichier, illisible sans sa clé").font(regular(13.0)).color(MUTED));
                    });
                });
            });
    }

    fn footer(&self, ctx: &egui::Context) {
        egui::TopBottomPanel::bottom("footer")
            .show_separator_line(false)
            .frame(egui::Frame::none().fill(BG).inner_margin(Margin::symmetric(24.0, 12.0)))
            .show(ctx, |ui| {
                let (rect, _) = ui.allocate_exact_size(Vec2::new(ui.available_width(), 18.0), Sense::hover());
                let text = "XChaCha20-Poly1305   ·   Argon2id   ·   100 % local, rien n'est envoyé";
                let g = galley_line(ui.painter(), text, regular(12.0), MUTED, rect.width() - 30.0);
                let x0 = rect.center().x - (g.size().x + 22.0) / 2.0;
                icon(ui.painter(), Icon::Shield, Pos2::new(x0 + 7.0, rect.center().y), 14.0, GREEN.gamma_multiply(0.8));
                ui.painter().galley(Pos2::new(x0 + 22.0, rect.center().y - g.size().y / 2.0), g, MUTED);
            });
    }

    fn close_dialog(&mut self, ctx: &egui::Context) {
        let now = ctx.input(|i| i.time);
        modal(ctx, "close", |ui| {
            if self.job.is_some() {
                modal_title(ui, Icon::Lock, VIOLET_LIGHT, "Opération en cours");
                ui.label(RichText::new("Attends qu'elle se termine avant de quitter.").color(MUTED));
                ui.add_space(6.0);
                if ghost_button(ui, Icon::Check, "D'accord").clicked() {
                    self.confirm_close = false;
                }
                return;
            }
            modal_title(ui, Icon::Warning, AMBER, "Ta clé n'est pas en lieu sûr");
            ui.label(RichText::new("Sans elle, le fichier chiffré ne pourra jamais être ouvert.").color(MUTED));
            ui.add_space(8.0);
            let w = ui.available_width();
            if primary_button(ui, Icon::Key, "Enregistrer la clé et quitter", true, w).clicked() && self.save_key(now) {
                self.quit(ctx);
            }
            ui.add_space(2.0);
            ui.horizontal(|ui| {
                if ghost_button(ui, Icon::Close, "Quitter sans clé").clicked() {
                    if let Some(enc) = &self.encrypted {
                        let _ = std::fs::remove_file(&enc.obf);
                    }
                    self.quit(ctx);
                }
                if ghost_button(ui, Icon::Arrow, "Revenir").clicked() {
                    self.confirm_close = false;
                }
            });
            ui.label(
                RichText::new("« Quitter sans clé » supprime le fichier chiffré. Ton original reste intact.")
                    .font(regular(12.0))
                    .color(MUTED),
            );
        });
    }

    fn shred_dialog(&mut self, ctx: &egui::Context) {
        let name = self.encrypted.as_ref().map(|e| file_name(&e.original)).unwrap_or_default();
        modal(ctx, "shred", |ui| {
            modal_title(ui, Icon::Trash, RED, "Détruire l'original ?");
            ui.label(format!(
                "« {name} » va être écrasé avec des données aléatoires, puis supprimé. \
                 C'est irréversible : seule la version chiffrée restera."
            ));
            ui.add_space(4.0);
            egui::Frame::none().fill(BG).rounding(10.0).inner_margin(Margin::same(12.0)).show(ui, |ui| {
                ui.set_min_width(ui.available_width());
                ui.spacing_mut().item_spacing.y = 6.0;
                ui.label(RichText::new("Ce que ça ne peut pas effacer").font(bold(13.5)).color(AMBER));
                for line in [
                    "Sur un SSD, l'écrasement n'est pas garanti à 100 % : le disque répartit lui-même ses écritures.",
                    "Les copies déjà faites par Windows ou d'autres logiciels : miniatures, fichiers récents, sauvegardes, cloud, corbeille…",
                    "Pour une protection vraiment complète, le fichier ne doit jamais avoir existé en clair sur cette machine (ou le disque doit être chiffré, par exemple avec BitLocker).",
                ] {
                    ui.label(RichText::new(format!("•  {line}")).font(regular(12.5)).color(MUTED));
                }
            });
            ui.add_space(8.0);
            let w = ui.available_width();
            if danger_button(ui, Icon::Trash, "Détruire définitivement", w).clicked() {
                self.confirm_shred = false;
                self.start_shred();
            }
            ui.add_space(2.0);
            if ghost_button(ui, Icon::Arrow, "Annuler").clicked() {
                self.confirm_shred = false;
            }
        });
    }

    fn quit(&mut self, ctx: &egui::Context) {
        self.allow_close = true;
        ctx.send_viewport_cmd(egui::ViewportCommand::Close);
    }
}

fn modal(ctx: &egui::Context, id: &str, add: impl FnOnce(&mut Ui)) {
    let screen = ctx.screen_rect();
    egui::Area::new(egui::Id::new((id, "dim")))
        .order(egui::Order::Foreground)
        .fixed_pos(screen.min)
        .show(ctx, |ui| {
            ui.allocate_rect(screen, Sense::click());
            ui.painter().rect_filled(screen, 0.0, Color32::from_black_alpha(170));
        });
    egui::Area::new(egui::Id::new((id, "modal")))
        .order(egui::Order::Tooltip)
        .anchor(Align2::CENTER_CENTER, Vec2::ZERO)
        .show(ctx, |ui| {
            ui.set_width(480.0);
            card(None)
                .shadow(egui::epaint::Shadow { offset: Vec2::new(0.0, 12.0), blur: 40.0, spread: 0.0, color: Color32::from_black_alpha(140) })
                .show(ui, |ui| {
                    ui.set_width(440.0);
                    add(ui);
                });
        });
}

fn modal_title(ui: &mut Ui, ic: Icon, col: Color32, text: &str) {
    ui.horizontal(|ui| {
        icon_ui(ui, ic, 30.0, col);
        ui.label(RichText::new(text).font(bold(19.0)));
    });
}

impl eframe::App for App {
    fn update(&mut self, ctx: &egui::Context, _frame: &mut eframe::Frame) {
        let now = ctx.input(|i| i.time);
        self.poll_job(now);
        self.tick_clipboard(ctx, now);
        if self.job.is_some() {
            ctx.request_repaint();
        }

        // Fermeture : bloquée tant que la clé n'est pas en lieu sûr.
        if ctx.input(|i| i.viewport().close_requested())
            && !self.allow_close
            && (self.key_unsaved() || self.job.is_some())
        {
            ctx.send_viewport_cmd(egui::ViewportCommand::CancelClose);
            self.confirm_close = true;
        }

        let dropped: Vec<PathBuf> = ctx.input(|i| i.raw.dropped_files.iter().filter_map(|f| f.path.clone()).collect());
        if !self.confirm_close && !self.confirm_shred {
            for p in dropped {
                self.handle_file(p);
            }
        }
        let hovering = ctx.input(|i| !i.raw.hovered_files.is_empty());

        self.header(ctx);
        self.footer(ctx);

        egui::CentralPanel::default()
            .frame(egui::Frame::none().fill(BG).inner_margin(Margin { left: 24.0, right: 24.0, top: 8.0, bottom: 4.0 }))
            .show(ctx, |ui| {
                if let Some(to_decrypt) = segmented(ui, self.mode == Mode::Decrypt, self.job.is_none()) {
                    self.mode = if to_decrypt { Mode::Decrypt } else { Mode::Encrypt };
                    self.error = None;
                }
                ui.add_space(14.0);
                let room = ui.available_height();
                egui::ScrollArea::vertical().auto_shrink([false, false]).show(ui, |ui| {
                    if let Some(job) = &self.job {
                        self.job_ui(ui, job);
                    } else {
                        match self.mode {
                            Mode::Encrypt => self.encrypt_ui(ui, hovering, room),
                            Mode::Decrypt => self.decrypt_ui(ui, hovering, room),
                        }
                    }
                    self.error_ui(ui);
                });
            });

        if self.confirm_close {
            self.close_dialog(ctx);
        } else if self.confirm_shred {
            self.shred_dialog(ctx);
        }
    }

    fn on_exit(&mut self, _gl: Option<&eframe::glow::Context>) {
        // Ne jamais laisser une clé traîner dans le presse-papier après la fermeture.
        if let Some((_, seq)) = self.clip.take() {
            clipboard::clear_if_unchanged(seq);
        }
    }
}

fn file_name(p: &Path) -> String {
    p.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default()
}

/// « …\dossier\fichier.ext » : on garde la fin du chemin, la plus utile.
fn short_path(p: &Path) -> String {
    let parts: Vec<String> = p.components().map(|c| c.as_os_str().to_string_lossy().into_owned()).collect();
    if parts.len() <= 3 {
        return p.display().to_string();
    }
    format!("…\\{}\\{}", parts[parts.len() - 2], parts[parts.len() - 1])
}

/// Ouvre l'explorateur avec le fichier sélectionné.
fn reveal(p: &Path) {
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        let _ = std::process::Command::new("explorer").raw_arg(format!("/select,\"{}\"", p.display())).spawn();
    }
    #[cfg(not(windows))]
    if let Some(dir) = p.parent() {
        let _ = std::process::Command::new("xdg-open").arg(dir).spawn();
    }
}
