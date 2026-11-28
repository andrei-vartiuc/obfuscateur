#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

mod clipboard;
mod crypto;
mod icon;
mod theme;

use crypto::{DecSecret, EncMode, KeyFile, Kind, Progress};
use eframe::egui::{self, Align2, Color32, Margin, RichText, Sense, Ui, Vec2};
use std::path::{Path, PathBuf};
use std::sync::atomic::Ordering;
use std::sync::mpsc::{channel, Receiver};
use std::sync::Arc;
use theme::*;
use zeroize::{Zeroize, Zeroizing};

/// Durée pendant laquelle une clé copiée reste dans le presse-papier.
const CLIP_SECONDS: f64 = 30.0;

fn main() -> eframe::Result<()> {
    let options = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default()
            .with_title("Obfuscateur")
            .with_inner_size([600.0, 400.0])
            .with_min_inner_size([520.0, 360.0])
            .with_icon(Arc::new(egui::IconData { rgba: icon::render(64), width: 64, height: 64 }))
            .with_drag_and_drop(true),
        ..Default::default()
    };
    eframe::run_native(
        "Obfuscateur",
        options,
        Box::new(|cc| {
            theme::setup(&cc.egui_ctx);
            Ok(Box::<App>::default())
        }),
    )
}

#[derive(PartialEq, Clone, Copy, Default)]
enum Mode {
    #[default]
    Encrypt,
    Decrypt,
}

#[derive(PartialEq, Clone, Copy, Default)]
enum Protect {
    #[default]
    Key,
    Pass,
}

enum Outcome {
    Encrypted(PathBuf, Result<(PathBuf, Option<KeyFile>), String>),
    Decrypted(Result<PathBuf, String>),
    Shredded(Result<(), String>),
}

struct Job {
    progress: Arc<Progress>,
    rx: Receiver<Outcome>,
    file: String,
}

/// Où se trouve le secret qui ouvre le fichier chiffré.
enum KeyHome {
    File(PathBuf),
    Manual,
    Head,
}

struct Encrypted {
    original: PathBuf,
    obf: PathBuf,
    /// Clé aléatoire (None en mode phrase secrète).
    key: Option<KeyFile>,
    /// None tant que la clé n'est pas en lieu sûr.
    home: Option<KeyHome>,
    copied: bool,
    revealed: bool,
    shredded: bool,
}

#[derive(Default)]
struct App {
    mode: Mode,
    job: Option<Job>,
    error: Option<String>,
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
    fn key_unsaved(&self) -> bool {
        self.encrypted.as_ref().is_some_and(|e| e.home.is_none())
    }

    fn pass_check(&self) -> Result<(), &'static str> {
        if self.pass1.chars().count() < 12 {
            Err("12 caractères minimum")
        } else if crypto::passphrase_bits(&self.pass1) < 60.0 {
            Err("Trop faible")
        } else if *self.pass1 != *self.pass2 {
            Err("Différentes")
        } else {
            Ok(())
        }
    }

    /// Clé pour déchiffrer : fichier de clé en priorité, sinon clé collée.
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
        self.error = None;
        if let Some(kind) = crypto::inspect(&path) {
            let size = std::fs::metadata(&path).map(|m| m.len()).unwrap_or(0);
            self.mode = Mode::Decrypt;
            self.dec_file = Some((path, size, kind));
            self.decrypted = None;
        } else if let Some(kf) = crypto::read_key_file(&path) {
            self.mode = Mode::Decrypt;
            self.dec_keyfile = Some((path, kf));
            self.key_text.zeroize();
            self.decrypted = None;
        } else if self.mode == Mode::Decrypt {
            self.error = Some("Ni un fichier chiffré, ni une clé.".into());
        } else {
            self.start_encrypt(path);
        }
    }

    fn start_job(&mut self, file: String, work: impl FnOnce(&Progress) -> Outcome + Send + 'static) {
        let progress = Arc::new(Progress::default());
        let (tx, rx) = channel();
        let p = progress.clone();
        std::thread::spawn(move || {
            let _ = tx.send(work(&p));
        });
        self.job = Some(Job { progress, rx, file });
    }

    fn start_encrypt(&mut self, path: PathBuf) {
        if self.key_unsaved() {
            self.error = Some("Range d'abord la clé du fichier précédent.".into());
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
                    self.error = Some(format!("Phrase secrète : {}.", e.to_lowercase()));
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
        self.start_job(file_name(&path), move |p| {
            let r = crypto::encrypt_file(&path, &mode, p);
            Outcome::Encrypted(path, r)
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
        self.error = None;
        self.start_job(file_name(&file), move |p| Outcome::Decrypted(crypto::decrypt_file(&file, &secret, p)));
    }

    fn start_shred(&mut self) {
        let Some(enc) = &self.encrypted else { return };
        let original = enc.original.clone();
        self.start_job(file_name(&original), move |p| Outcome::Shredded(crypto::shred(&original, p)));
    }

    fn poll_job(&mut self) {
        let Some(job) = &self.job else { return };
        let Ok(outcome) = job.rx.try_recv() else { return };
        self.job = None;
        match outcome {
            Outcome::Encrypted(original, Ok((obf, key))) => {
                let home = if key.is_none() { Some(KeyHome::Head) } else { None };
                self.encrypted = Some(Encrypted { original, obf, key, home, copied: false, revealed: false, shredded: false });
            }
            Outcome::Decrypted(Ok(path)) => {
                self.decrypted = Some(path);
                self.dec_file = None;
                self.dec_keyfile = None;
                self.key_text.zeroize();
                self.dec_pass.zeroize();
                self.show_dec_pass = false;
            }
            Outcome::Shredded(Ok(())) => {
                if let Some(enc) = &mut self.encrypted {
                    enc.shredded = true;
                }
            }
            Outcome::Encrypted(_, Err(e)) | Outcome::Decrypted(Err(e)) | Outcome::Shredded(Err(e)) => self.error = Some(e),
        }
    }

    /// « Enregistrer sous… » pour la clé. Renvoie true si elle a été enregistrée.
    fn save_key(&mut self) -> bool {
        let Some(enc) = &mut self.encrypted else { return false };
        let Some(key) = &enc.key else { return false };
        let stem = enc.obf.file_stem().and_then(|s| s.to_str()).unwrap_or("fichier");
        let Some(dest) = rfd::FileDialog::new()
            .set_title("Enregistrer la clé")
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

    // ---------- Écrans ----------

    fn job_ui(&self, ui: &mut Ui, job: &Job) {
        ui.add_space(ui.available_height() / 2.0 - 40.0);
        ui.vertical_centered(|ui| {
            ui.label(RichText::new(&job.file).font(bold(14.0)));
            if job.progress.kdf.load(Ordering::Relaxed) {
                ui.label(RichText::new("Préparation de la clé…").color(MUTED));
            } else {
                let frac = job.progress.fraction();
                progress_bar(ui, frac);
                ui.label(RichText::new(format!("{} %", (frac * 100.0) as u32)).color(MUTED));
            }
        });
    }

    fn encrypt_ui(&mut self, ui: &mut Ui, hovering: bool, now: f64) {
        if self.encrypted.is_none() {
            return self.encrypt_setup_ui(ui, hovering);
        }
        let enc = self.encrypted.as_ref().unwrap();
        icon_line(ui, Icon::Check, GREEN, format!("{}  →  {}", file_name(&enc.original), file_name(&enc.obf)));
        ui.add_space(4.0);
        if enc.home.is_none() {
            self.key_ui(ui, now);
        } else {
            self.done_ui(ui);
        }
    }

    fn encrypt_setup_ui(&mut self, ui: &mut Ui, hovering: bool) {
        let sel = if self.protect == Protect::Key { 0 } else { 1 };
        if let Some(i) = tabs(ui, ["Clé aléatoire", "Phrase secrète"], sel, true, 32.0, false) {
            self.protect = if i == 0 { Protect::Key } else { Protect::Pass };
        }
        let mut ready = true;
        if self.protect == Protect::Pass {
            ready = self.passphrase_ui(ui);
        }
        let h = ui.available_height() - if self.error.is_some() { 30.0 } else { 0.0 };
        let text = if ready { "Dépose un fichier ou clique" } else { "Saisis d'abord une phrase secrète" };
        let z = drop_zone(ui, "enc", Icon::Upload, text, None, hovering && ready, h.max(80.0));
        if z.clicked && ready {
            if let Some(p) = rfd::FileDialog::new().pick_file() {
                self.handle_file(p);
            }
        }
    }

    /// Saisie de la phrase secrète. Renvoie true si elle est valide.
    fn passphrase_ui(&mut self, ui: &mut Ui) -> bool {
        let w = ui.available_width() - 2.0 * (H + 8.0);
        ui.horizontal(|ui| {
            text_field(ui, &mut self.pass1, "Phrase secrète", !self.show_pass, w, false);
            let ic = if self.show_pass { Icon::EyeOff } else { Icon::Eye };
            if icon_button(ui, ic, "Afficher / masquer").clicked() {
                self.show_pass = !self.show_pass;
            }
            if icon_button(ui, Icon::Dice, "Générer une phrase solide").clicked() {
                let g = crypto::generate_passphrase();
                *self.pass1 = g.to_string();
                *self.pass2 = g.to_string();
                self.show_pass = true;
            }
        });
        let check = self.pass_check();
        ui.horizontal(|ui| {
            text_field(ui, &mut self.pass2, "Confirmation", !self.show_pass, w, false);
            if !self.pass1.is_empty() {
                let (text, col) = match check {
                    Ok(()) if crypto::passphrase_bits(&self.pass1) >= 80.0 => ("Solide", GREEN),
                    Ok(()) => ("Correcte", AMBER),
                    Err(e) => (e, AMBER),
                };
                ui.label(RichText::new(text).font(regular(12.5)).color(col));
            }
        });
        check.is_ok()
    }

    /// La clé aléatoire tant qu'elle n'est pas en lieu sûr.
    fn key_ui(&mut self, ui: &mut Ui, now: f64) {
        let (copied, revealed) = {
            let e = self.encrypted.as_ref().unwrap();
            (e.copied, e.revealed)
        };
        frame().show(ui, |ui| {
            ui.set_min_width(ui.available_width());
            ui.label(RichText::new("Clé").font(regular(12.5)).color(MUTED));
            if revealed {
                if let Some(k) = self.encrypted.as_ref().and_then(|e| e.key.as_ref()) {
                    let h = k.human();
                    let g: Vec<&str> = h.split('-').collect();
                    let shown = Zeroizing::new(format!("{}\n{}", g[..6].join("-"), g[6..].join("-")));
                    ui.label(RichText::new(shown.as_str()).font(egui::FontId::monospace(15.0)).color(TEXT));
                }
            }
            ui.horizontal(|ui| {
                if button(ui, Some(Icon::Key), "Enregistrer…", Style::Primary, true, None).clicked() {
                    self.save_key();
                }
                if button(ui, Some(Icon::Copy), "Copier", Style::Ghost, true, None).clicked() {
                    self.copy_key(now);
                }
                let ic = if revealed { Icon::EyeOff } else { Icon::Eye };
                if icon_button(ui, ic, "Afficher pour la noter").clicked() {
                    if let Some(e) = &mut self.encrypted {
                        e.revealed = !e.revealed;
                    }
                }
                if copied {
                    let t = match self.clip {
                        Some((at, _)) => format!("Copiée · effacée dans {} s", (at - now).ceil().max(0.0) as u32),
                        None => "Presse-papier effacé".into(),
                    };
                    ui.label(RichText::new(t).font(regular(12.5)).color(MUTED));
                }
            });
        });
        if copied || revealed {
            ui.add_space(4.0);
            if button(ui, Some(Icon::Check), "J'ai rangé la clé", Style::Ghost, true, None).clicked() {
                let e = self.encrypted.as_mut().unwrap();
                e.home = Some(KeyHome::Manual);
                e.revealed = false;
            }
        }
    }

    fn done_ui(&mut self, ui: &mut Ui) {
        let enc = self.encrypted.as_ref().unwrap();
        let where_key = match &enc.home {
            Some(KeyHome::File(p)) => format!("Clé : {}", short_path(p)),
            Some(KeyHome::Manual) => "Clé : gardée par toi".into(),
            _ => "Phrase secrète".into(),
        };
        icon_line(ui, Icon::Key, MUTED, RichText::new(where_key).color(MUTED));
        if enc.shredded {
            icon_line(ui, Icon::Trash, MUTED, RichText::new("Original détruit").color(MUTED));
        }
        let (obf, shredded) = (enc.obf.clone(), enc.shredded);
        ui.add_space(6.0);
        ui.horizontal(|ui| {
            if button(ui, Some(Icon::Folder), "Ouvrir le dossier", Style::Ghost, true, None).clicked() {
                reveal(&obf);
            }
            if !shredded && button(ui, Some(Icon::Trash), "Détruire l'original", Style::Danger, true, None).clicked() {
                self.confirm_shred = true;
            }
            if button(ui, Some(Icon::Plus), "Nouveau", Style::Ghost, true, None).clicked() {
                self.encrypted = None;
            }
        });
    }

    fn decrypt_ui(&mut self, ui: &mut Ui, hovering: bool) {
        if let Some(out) = self.decrypted.clone() {
            icon_line(ui, Icon::Check, GREEN, format!("{} restauré", file_name(&out)));
            icon_line(ui, Icon::Folder, MUTED, RichText::new(short_path(&out)).color(MUTED));
            ui.add_space(6.0);
            ui.horizontal(|ui| {
                if button(ui, Some(Icon::Folder), "Ouvrir le dossier", Style::Ghost, true, None).clicked() {
                    reveal(&out);
                }
                if button(ui, Some(Icon::Plus), "Nouveau", Style::Ghost, true, None).clicked() {
                    self.decrypted = None;
                }
            });
            return;
        }

        let kind = self.dec_file.as_ref().map(|f| f.2);
        let h = ui.available_height() - H - 8.0 - if self.error.is_some() { 30.0 } else { 0.0 };
        let file_info = self.dec_file.as_ref().map(|(p, s, _)| (file_name(p), human_size(*s)));
        let mut pick = None; // Some(true) = fichier chiffré, Some(false) = clé
        ui.columns(2, |cols| {
            let z = drop_zone(
                &mut cols[0],
                "dec_file",
                if file_info.is_some() { Icon::Lock } else { Icon::Upload },
                "Fichier chiffré (.obf)",
                file_info.as_ref().map(|(n, s)| (n.as_str(), s.as_str())),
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
                rfd::FileDialog::new().add_filter("Fichier chiffré", &["obf"])
            } else {
                rfd::FileDialog::new().add_filter("Fichier de clé", &["txt"])
            };
            if let Some(p) = dialog.add_filter("Tous les fichiers", &["*"]).pick_file() {
                self.handle_file(p);
            }
        }

        let (ready, label) = match (self.dec_file.is_some(), kind) {
            (false, _) => (false, "Déchiffrer".to_string()),
            (true, Some(Kind::Passphrase)) => (!self.dec_pass.is_empty(), "Déchiffrer".into()),
            _ => match (&self.dec_keyfile, self.key_text.is_empty()) {
                (Some(_), _) => (true, "Déchiffrer".into()),
                (None, true) => (false, "Déchiffrer".into()),
                (None, false) => match KeyFile::from_human(&self.key_text) {
                    Ok(_) => (true, "Déchiffrer".into()),
                    Err(e) => (false, e),
                },
            },
        };
        let w = ui.available_width();
        if button(ui, Some(Icon::Unlock), &label, Style::Primary, ready, Some(w)).clicked() {
            self.start_decrypt();
        }
    }

    /// Colonne de droite pour un fichier à clé : déposer le fichier de clé ou coller la clé.
    fn key_entry_ui(&mut self, ui: &mut Ui, hovering: bool, h: f32) -> bool {
        let key_name = self.dec_keyfile.as_ref().map(|(p, _)| file_name(p));
        let z = drop_zone(ui, "dec_key", Icon::Key, "Fichier de clé (.txt)", key_name.as_deref().map(|n| (n, "clé")), hovering, h - H - 8.0);
        if z.cleared {
            self.dec_keyfile = None;
        }
        if self.dec_keyfile.is_none() {
            let w = ui.available_width();
            text_field(ui, &mut self.key_text, "ou colle la clé", false, w, true);
        }
        z.clicked
    }

    fn pass_entry_ui(&mut self, ui: &mut Ui, h: f32) {
        let (rect, _) = ui.allocate_exact_size(Vec2::new(ui.available_width(), h), Sense::hover());
        ui.painter().rect(rect, R, SURFACE, egui::Stroke::new(1.0_f32, BORDER));
        let inner = rect.shrink(12.0);
        let field_y = rect.center().y - H / 2.0;
        let mut child = ui.new_child(
            egui::UiBuilder::new()
                .max_rect(egui::Rect::from_min_size(egui::pos2(inner.left(), field_y), Vec2::new(inner.width(), H)))
                .layout(egui::Layout::left_to_right(egui::Align::Center)),
        );
        let w = inner.width() - H - 8.0;
        let r = text_field(&mut child, &mut self.dec_pass, "Phrase secrète", !self.show_dec_pass, w, false);
        if r.lost_focus() && child.input(|i| i.key_pressed(egui::Key::Enter)) && !self.dec_pass.is_empty() {
            self.start_decrypt();
        }
        let ic = if self.show_dec_pass { Icon::EyeOff } else { Icon::Eye };
        if icon_button(&mut child, ic, "Afficher / masquer").clicked() {
            self.show_dec_pass = !self.show_dec_pass;
        }
    }

    fn error_ui(&mut self, ui: &mut Ui) {
        let Some(msg) = self.error.clone() else { return };
        ui.add_space(4.0);
        if icon_line(ui, Icon::Close, RED, RichText::new(msg).color(RED)).interact(Sense::click()).clicked() {
            self.error = None;
        }
    }

    fn close_dialog(&mut self, ctx: &egui::Context) {
        modal(ctx, "close", |ui| {
            if self.job.is_some() {
                ui.label(RichText::new("Opération en cours, patiente.").font(bold(15.0)));
                if button(ui, None, "OK", Style::Ghost, true, None).clicked() {
                    self.confirm_close = false;
                }
                return;
            }
            ui.label(RichText::new("La clé n'est pas rangée").font(bold(15.0)));
            ui.label(RichText::new("Sans elle, le fichier chiffré est perdu.").color(MUTED));
            ui.add_space(4.0);
            ui.horizontal(|ui| {
                if button(ui, Some(Icon::Key), "Enregistrer la clé", Style::Primary, true, None).clicked() && self.save_key() {
                    self.quit(ctx);
                }
                if button(ui, None, "Quitter sans clé", Style::Danger, true, None)
                    .on_hover_text("Supprime le fichier chiffré. L'original reste intact.")
                    .clicked()
                {
                    if let Some(enc) = &self.encrypted {
                        let _ = std::fs::remove_file(&enc.obf);
                    }
                    self.quit(ctx);
                }
                if button(ui, None, "Annuler", Style::Ghost, true, None).clicked() {
                    self.confirm_close = false;
                }
            });
        });
    }

    fn shred_dialog(&mut self, ctx: &egui::Context) {
        let name = self.encrypted.as_ref().map(|e| file_name(&e.original)).unwrap_or_default();
        modal(ctx, "shred", |ui| {
            ui.label(RichText::new(format!("Détruire {name} ?")).font(bold(15.0)));
            ui.label(RichText::new("Écrasé puis supprimé, irréversible.").color(MUTED));
            ui.label(
                RichText::new("Sur SSD, ou si des copies existent ailleurs, des traces peuvent rester.")
                    .font(regular(12.5))
                    .color(MUTED),
            );
            ui.add_space(4.0);
            ui.horizontal(|ui| {
                if button(ui, Some(Icon::Trash), "Détruire", Style::Danger, true, None).clicked() {
                    self.confirm_shred = false;
                    self.start_shred();
                }
                if button(ui, None, "Annuler", Style::Ghost, true, None).clicked() {
                    self.confirm_shred = false;
                }
            });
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
            ui.painter().rect_filled(screen, 0.0, Color32::from_black_alpha(150));
        });
    egui::Area::new(egui::Id::new((id, "modal")))
        .order(egui::Order::Tooltip)
        .anchor(Align2::CENTER_CENTER, Vec2::ZERO)
        .show(ctx, |ui| {
            frame().inner_margin(Margin::same(16.0)).show(ui, |ui| {
                ui.set_max_width(440.0);
                add(ui);
            });
        });
}

impl eframe::App for App {
    fn update(&mut self, ctx: &egui::Context, _frame: &mut eframe::Frame) {
        let now = ctx.input(|i| i.time);
        self.poll_job();
        self.tick_clipboard(ctx, now);
        if self.job.is_some() {
            ctx.request_repaint();
        }

        // Fermeture bloquée tant que la clé n'est pas en lieu sûr.
        if ctx.input(|i| i.viewport().close_requested()) && !self.allow_close && (self.key_unsaved() || self.job.is_some()) {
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

        egui::CentralPanel::default()
            .frame(egui::Frame::none().fill(BG).inner_margin(Margin::same(14.0)))
            .show(ctx, |ui| {
                let sel = if self.mode == Mode::Encrypt { 0 } else { 1 };
                if let Some(i) = tabs(ui, ["Chiffrer", "Déchiffrer"], sel, self.job.is_none(), 38.0, true) {
                    self.mode = if i == 0 { Mode::Encrypt } else { Mode::Decrypt };
                    self.error = None;
                }
                ui.add_space(4.0);
                if let Some(job) = &self.job {
                    self.job_ui(ui, job);
                } else {
                    match self.mode {
                        Mode::Encrypt => self.encrypt_ui(ui, hovering, now),
                        Mode::Decrypt => self.decrypt_ui(ui, hovering),
                    }
                }
                self.error_ui(ui);
            });

        if self.confirm_close {
            self.close_dialog(ctx);
        } else if self.confirm_shred {
            self.shred_dialog(ctx);
        }
    }

    fn on_exit(&mut self, _gl: Option<&eframe::glow::Context>) {
        // Ne jamais laisser une clé dans le presse-papier après la fermeture.
        if let Some((_, seq)) = self.clip.take() {
            clipboard::clear_if_unchanged(seq);
        }
    }
}

fn file_name(p: &Path) -> String {
    p.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default()
}

/// « …\dossier\fichier.ext » : on garde la fin du chemin.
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
