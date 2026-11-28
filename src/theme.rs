//! Thème visuel : couleurs, polices, icônes vectorielles et widgets sur mesure.

use eframe::egui::{
    self, text::LayoutJob, Color32, FontData, FontDefinitions, FontFamily,
    FontId, Galley, Painter, Pos2, Rect, Response, Rounding, Sense, Shape, Stroke, Ui, Vec2,
};
use std::f32::consts::{PI, TAU};
use std::sync::Arc;

pub const BG: Color32 = Color32::from_rgb(13, 15, 21);
pub const SURFACE: Color32 = Color32::from_rgb(21, 24, 33);
pub const SURFACE2: Color32 = Color32::from_rgb(30, 35, 47);
pub const BORDER: Color32 = Color32::from_rgb(42, 48, 64);
pub const TEXT: Color32 = Color32::from_rgb(232, 234, 242);
pub const MUTED: Color32 = Color32::from_rgb(138, 145, 166);
pub const VIOLET: Color32 = Color32::from_rgb(128, 90, 245);
pub const VIOLET_LIGHT: Color32 = Color32::from_rgb(167, 139, 250);
pub const GREEN: Color32 = Color32::from_rgb(52, 211, 153);
pub const RED: Color32 = Color32::from_rgb(248, 113, 113);
pub const AMBER: Color32 = Color32::from_rgb(251, 191, 36);

pub fn bold(size: f32) -> FontId {
    FontId::new(size, FontFamily::Name("bold".into()))
}

pub fn regular(size: f32) -> FontId {
    FontId::proportional(size)
}

/// Polices Segoe UI de Windows si disponibles + couleurs et arrondis.
pub fn setup(ctx: &egui::Context) {
    let mut fonts = FontDefinitions::default();
    let fallback = fonts.families[&FontFamily::Proportional].clone();
    let mut bold_family = fallback.clone();
    if let Ok(b) = std::fs::read("C:/Windows/Fonts/segoeui.ttf") {
        fonts.font_data.insert("segoe".into(), FontData::from_owned(b));
        fonts.families.get_mut(&FontFamily::Proportional).unwrap().insert(0, "segoe".into());
    }
    if let Ok(b) = std::fs::read("C:/Windows/Fonts/seguisb.ttf") {
        fonts.font_data.insert("segoe_sb".into(), FontData::from_owned(b));
        bold_family.insert(0, "segoe_sb".into());
    }
    fonts.families.insert(FontFamily::Name("bold".into()), bold_family);
    ctx.set_fonts(fonts);

    let mut v = egui::Visuals::dark();
    v.panel_fill = BG;
    v.window_fill = SURFACE;
    v.extreme_bg_color = BG;
    v.faint_bg_color = SURFACE;
    v.override_text_color = Some(TEXT);
    v.selection.bg_fill = VIOLET.gamma_multiply(0.6);
    v.selection.stroke = Stroke::new(1.0_f32, VIOLET);
    v.window_rounding = Rounding::same(16.0);
    v.window_stroke = Stroke::new(1.0_f32, BORDER);
    for w in [&mut v.widgets.inactive, &mut v.widgets.hovered, &mut v.widgets.active] {
        w.rounding = Rounding::same(10.0);
    }
    // Champs de saisie et cases à cocher bien visibles.
    v.extreme_bg_color = Color32::from_rgb(17, 19, 27);
    v.widgets.inactive.bg_stroke = Stroke::new(1.0_f32, BORDER);
    v.widgets.inactive.bg_fill = SURFACE2;
    v.widgets.hovered.bg_stroke = Stroke::new(1.0_f32, VIOLET.gamma_multiply(0.6));
    ctx.set_visuals(v);
    ctx.style_mut(|s| {
        s.spacing.item_spacing = Vec2::new(10.0, 10.0);
        s.text_styles.insert(egui::TextStyle::Body, regular(15.0));
        s.text_styles.insert(egui::TextStyle::Button, regular(15.0));
        s.text_styles.insert(egui::TextStyle::Small, regular(12.5));
    });
}

// ---------- Dessin de base ----------

pub fn lerp_color(a: Color32, b: Color32, t: f32) -> Color32 {
    let t = t.clamp(0.0, 1.0);
    let l = |x: u8, y: u8| (x as f32 + (y as f32 - x as f32) * t).round() as u8;
    Color32::from_rgba_unmultiplied(l(a.r(), b.r()), l(a.g(), b.g()), l(a.b(), b.b()), l(a.a(), b.a()))
}

fn rrect_points(rect: Rect, r: f32) -> Vec<Pos2> {
    let r = r.min(rect.width() / 2.0).min(rect.height() / 2.0);
    let corners = [
        (Pos2::new(rect.left() + r, rect.top() + r), PI),
        (Pos2::new(rect.right() - r, rect.top() + r), 1.5 * PI),
        (Pos2::new(rect.right() - r, rect.bottom() - r), 0.0),
        (Pos2::new(rect.left() + r, rect.bottom() - r), 0.5 * PI),
    ];
    let mut pts = Vec::with_capacity(4 * 9);
    for (c, start) in corners {
        for i in 0..=8 {
            let a = start + 0.5 * PI * i as f32 / 8.0;
            pts.push(c + Vec2::new(a.cos(), a.sin()) * r);
        }
    }
    pts
}

pub fn dashed_rrect(p: &Painter, rect: Rect, r: f32, stroke: Stroke) {
    let mut pts = rrect_points(rect, r);
    pts.push(pts[0]);
    p.extend(Shape::dashed_line(&pts, stroke, 9.0, 6.0));
}

/// Texte sur une ligne, coupé avec « … » s'il dépasse.
pub fn galley_line(p: &Painter, text: &str, font: FontId, color: Color32, max_w: f32) -> Arc<Galley> {
    let mut job = LayoutJob::simple_singleline(text.to_string(), font, color);
    job.wrap.max_width = max_w;
    job.wrap.max_rows = 1;
    job.wrap.break_anywhere = true;
    job.wrap.overflow_character = Some('…');
    p.layout_job(job)
}

pub fn text_centered(p: &Painter, center: Pos2, text: &str, font: FontId, color: Color32, max_w: f32) {
    let g = galley_line(p, text, font, color, max_w);
    p.galley(center - g.size() / 2.0, g, color);
}

pub fn arc(p: &Painter, c: Pos2, r: f32, from: f32, to: f32, stroke: Stroke) {
    let n = ((to - from).abs() / TAU * 48.0).ceil().max(4.0) as usize;
    let pts: Vec<Pos2> = (0..=n)
        .map(|i| {
            let a = from + (to - from) * i as f32 / n as f32;
            c + Vec2::new(a.cos(), a.sin()) * r
        })
        .collect();
    p.add(Shape::line(pts, stroke));
}

// ---------- Icônes vectorielles ----------

#[derive(Clone, Copy)]
pub enum Icon {
    Lock,
    Unlock,
    Key,
    File,
    Upload,
    Check,
    Folder,
    Warning,
    Close,
    Shield,
    Arrow,
    Plus,
    Copy,
    Eye,
    EyeOff,
    Trash,
    Dice,
    Quote,
}

pub fn icon(p: &Painter, icon: Icon, c: Pos2, s: f32, col: Color32) {
    let st = Stroke::new((s * 0.09).max(1.4), col);
    let pt = |x: f32, y: f32| c + Vec2::new(x * s, y * s);
    match icon {
        Icon::Lock | Icon::Unlock => {
            let body = Rect::from_center_size(pt(0.0, 0.17), Vec2::new(0.72 * s, 0.52 * s));
            let lift = if matches!(icon, Icon::Unlock) { 0.13 } else { 0.0 };
            let (r, top) = (0.21, -0.17 - lift);
            arc(p, pt(0.0, top), r * s, PI, TAU, st);
            p.line_segment([pt(r, top), pt(r, -0.09)], st);
            if lift == 0.0 {
                p.line_segment([pt(-r, top), pt(-r, -0.09)], st);
            }
            p.rect_filled(body, 0.12 * s, col);
            p.circle_filled(pt(0.0, 0.14), 0.06 * s, BG);
            p.line_segment([pt(0.0, 0.16), pt(0.0, 0.28)], Stroke::new(0.06 * s, BG));
        }
        Icon::Key => {
            p.circle_stroke(pt(-0.22, 0.0), 0.2 * s, st);
            p.line_segment([pt(-0.02, 0.0), pt(0.45, 0.0)], st);
            p.line_segment([pt(0.3, 0.0), pt(0.3, 0.16)], st);
            p.line_segment([pt(0.43, 0.0), pt(0.43, 0.13)], st);
        }
        Icon::File | Icon::Upload => {
            let f = 0.2;
            let pts = vec![pt(-0.32, -0.44), pt(0.32 - f, -0.44), pt(0.32, -0.44 + f), pt(0.32, 0.44), pt(-0.32, 0.44)];
            p.add(Shape::closed_line(pts, st));
            p.add(Shape::line(vec![pt(0.32 - f, -0.44), pt(0.32 - f, -0.44 + f), pt(0.32, -0.44 + f)], st));
            if matches!(icon, Icon::Upload) {
                p.line_segment([pt(0.0, 0.28), pt(0.0, -0.12)], st);
                p.add(Shape::line(vec![pt(-0.14, 0.02), pt(0.0, -0.12), pt(0.14, 0.02)], st));
            }
        }
        Icon::Check => {
            p.add(Shape::line(vec![pt(-0.32, 0.02), pt(-0.1, 0.24), pt(0.34, -0.22)], st));
        }
        Icon::Folder => {
            let pts = vec![
                pt(-0.45, -0.32), pt(-0.12, -0.32), pt(-0.02, -0.2), pt(0.45, -0.2),
                pt(0.45, 0.34), pt(-0.45, 0.34),
            ];
            p.add(Shape::closed_line(pts, st));
        }
        Icon::Warning => {
            p.add(Shape::closed_line(vec![pt(0.0, -0.42), pt(0.46, 0.38), pt(-0.46, 0.38)], st));
            p.line_segment([pt(0.0, -0.12), pt(0.0, 0.12)], st);
            p.circle_filled(pt(0.0, 0.25), st.width * 0.6, col);
        }
        Icon::Close => {
            p.line_segment([pt(-0.3, -0.3), pt(0.3, 0.3)], st);
            p.line_segment([pt(0.3, -0.3), pt(-0.3, 0.3)], st);
        }
        Icon::Plus => {
            p.line_segment([pt(-0.32, 0.0), pt(0.32, 0.0)], st);
            p.line_segment([pt(0.0, -0.32), pt(0.0, 0.32)], st);
        }
        Icon::Shield => {
            let pts = vec![
                pt(0.0, -0.45), pt(0.38, -0.3), pt(0.36, 0.05), pt(0.2, 0.3), pt(0.0, 0.45),
                pt(-0.2, 0.3), pt(-0.36, 0.05), pt(-0.38, -0.3),
            ];
            p.add(Shape::closed_line(pts, st));
            p.add(Shape::line(vec![pt(-0.15, 0.0), pt(-0.03, 0.12), pt(0.17, -0.1)], st));
        }
        Icon::Arrow => {
            p.line_segment([pt(-0.4, 0.0), pt(0.4, 0.0)], st);
            p.add(Shape::line(vec![pt(0.18, -0.2), pt(0.4, 0.0), pt(0.18, 0.2)], st));
        }
        Icon::Copy => {
            p.rect_stroke(Rect::from_min_max(pt(-0.14, -0.42), pt(0.42, 0.18)), 0.08 * s, st);
            p.add(Shape::line(vec![pt(-0.42, -0.14), pt(-0.42, 0.42), pt(0.14, 0.42)], st));
        }
        Icon::Eye | Icon::EyeOff => {
            let n = 16;
            let mut pts = Vec::with_capacity(2 * n + 2);
            for i in 0..=n {
                let x = -0.46 + 0.92 * i as f32 / n as f32;
                pts.push(pt(x, -0.3 * (1.0 - (x / 0.46).powi(2))));
            }
            for i in (0..=n).rev() {
                let x = -0.46 + 0.92 * i as f32 / n as f32;
                pts.push(pt(x, 0.3 * (1.0 - (x / 0.46).powi(2))));
            }
            p.add(Shape::closed_line(pts, st));
            p.circle_filled(c, 0.13 * s, col);
            if matches!(icon, Icon::EyeOff) {
                p.line_segment([pt(-0.4, -0.4), pt(0.4, 0.4)], Stroke::new(st.width * 1.8, BG));
                p.line_segment([pt(-0.4, -0.4), pt(0.4, 0.4)], st);
            }
        }
        Icon::Trash => {
            p.line_segment([pt(-0.42, -0.28), pt(0.42, -0.28)], st);
            p.add(Shape::line(vec![pt(-0.14, -0.28), pt(-0.1, -0.42), pt(0.1, -0.42), pt(0.14, -0.28)], st));
            p.add(Shape::line(vec![pt(-0.32, -0.28), pt(-0.26, 0.44), pt(0.26, 0.44), pt(0.32, -0.28)], st));
            p.line_segment([pt(-0.08, -0.1), pt(-0.06, 0.28)], st);
            p.line_segment([pt(0.08, -0.1), pt(0.06, 0.28)], st);
        }
        Icon::Dice => {
            p.rect_stroke(Rect::from_center_size(c, Vec2::splat(0.84 * s)), 0.16 * s, st);
            for (x, y) in [(-0.2, -0.2), (0.0, 0.0), (0.2, 0.2)] {
                p.circle_filled(pt(x, y), 0.07 * s, col);
            }
        }
        Icon::Quote => {
            p.rect_stroke(Rect::from_min_max(pt(-0.44, -0.38), pt(0.44, 0.22)), 0.14 * s, st);
            p.add(Shape::line(vec![pt(-0.2, 0.22), pt(-0.26, 0.44), pt(0.02, 0.22)], st));
            for x in [-0.2, 0.0, 0.2] {
                p.circle_filled(pt(x, -0.08), 0.05 * s, col);
            }
        }
    }
}

/// Icône posée dans le flux de l'interface.
pub fn icon_ui(ui: &mut Ui, ic: Icon, size: f32, col: Color32) {
    let (rect, _) = ui.allocate_exact_size(Vec2::splat(size), Sense::hover());
    icon(ui.painter(), ic, rect.center(), size * 0.8, col);
}

/// Cercle plein avec une coche, qui « pop » à l'apparition (t de 0 à 1).
pub fn success_badge(p: &Painter, c: Pos2, r: f32, t: f32, color: Color32) {
    let k = ease_out_back(t);
    p.circle_filled(c, r * k, color);
    if t > 0.3 {
        icon(p, Icon::Check, c, r * 1.1 * k, BG);
    }
}

pub fn ease_out_back(t: f32) -> f32 {
    let t = t.clamp(0.0, 1.0);
    let (c1, c3) = (1.70158, 2.70158);
    1.0 + c3 * (t - 1.0).powi(3) + c1 * (t - 1.0).powi(2)
}

// ---------- Widgets ----------

/// Gros bouton principal violet.
pub fn primary_button(ui: &mut Ui, ic: Icon, text: &str, enabled: bool, width: f32) -> Response {
    solid_button(ui, ic, text, enabled, width, VIOLET)
}

/// Gros bouton rouge pour les actions irréversibles.
pub fn danger_button(ui: &mut Ui, ic: Icon, text: &str, width: f32) -> Response {
    solid_button(ui, ic, text, true, width, Color32::from_rgb(220, 70, 70))
}

fn solid_button(ui: &mut Ui, ic: Icon, text: &str, enabled: bool, width: f32, color: Color32) -> Response {
    let (rect, resp) = ui.allocate_exact_size(Vec2::new(width, 50.0), if enabled { Sense::click() } else { Sense::hover() });
    let hover = ui.ctx().animate_bool_with_time(resp.id, enabled && resp.hovered(), 0.15);
    let p = ui.painter();
    if enabled {
        let lift = Color32::from_white_alpha((25.0 * hover) as u8);
        p.rect_filled(rect, 14.0, color);
        p.rect_filled(rect, 14.0, lift);
    } else {
        p.rect(rect, 14.0, SURFACE2, Stroke::new(1.0_f32, BORDER));
    }
    let col = if enabled { Color32::WHITE } else { MUTED };
    let g = galley_line(p, text, bold(16.5), col, rect.width() - 60.0);
    let total = 22.0 + 10.0 + g.size().x;
    let x0 = rect.center().x - total / 2.0;
    icon(p, ic, Pos2::new(x0 + 11.0, rect.center().y), 20.0, col);
    p.galley(Pos2::new(x0 + 32.0, rect.center().y - g.size().y / 2.0), g, col);
    if enabled {
        resp.on_hover_cursor(egui::CursorIcon::PointingHand)
    } else {
        resp
    }
}

/// Bouton secondaire discret avec icône.
pub fn ghost_button(ui: &mut Ui, ic: Icon, text: &str) -> Response {
    let g = galley_line(ui.painter(), text, regular(14.5), TEXT, 400.0);
    let size = Vec2::new(16.0 + 18.0 + 8.0 + g.size().x + 16.0, 40.0);
    let (rect, resp) = ui.allocate_exact_size(size, Sense::click());
    let hover = ui.ctx().animate_bool_with_time(resp.id, resp.hovered(), 0.12);
    let p = ui.painter();
    p.rect(rect, 10.0, lerp_color(SURFACE, SURFACE2, hover), Stroke::new(1.0_f32, lerp_color(BORDER, VIOLET, hover * 0.7)));
    icon(p, ic, Pos2::new(rect.left() + 16.0 + 9.0, rect.center().y), 16.0, lerp_color(MUTED, VIOLET_LIGHT, hover));
    p.galley(Pos2::new(rect.left() + 16.0 + 18.0 + 8.0, rect.center().y - g.size().y / 2.0), g, TEXT);
    resp.on_hover_cursor(egui::CursorIcon::PointingHand)
}

/// Sélecteur Chiffrer / Déchiffrer avec surbrillance glissante. Renvoie le nouvel onglet si clic.
pub fn segmented(ui: &mut Ui, decrypt: bool, enabled: bool) -> Option<bool> {
    let w = ui.available_width().min(380.0);
    let (outer, _) = ui.allocate_exact_size(Vec2::new(ui.available_width(), 48.0), Sense::hover());
    let track = Rect::from_center_size(outer.center(), Vec2::new(w, 48.0));
    let t = ui.ctx().animate_value_with_time(ui.id().with("seg"), decrypt as u8 as f32, 0.22);
    let p = ui.painter();
    p.rect(track, 24.0, SURFACE, Stroke::new(1.0_f32, BORDER));
    let half = (track.width() - 8.0) / 2.0;
    let hl = Rect::from_min_size(Pos2::new(track.left() + 4.0 + t * half, track.top() + 4.0), Vec2::new(half, 40.0));
    p.rect_filled(hl, 20.0, VIOLET);

    let mut clicked = None;
    for (i, (ic, label)) in [(Icon::Lock, "Chiffrer"), (Icon::Unlock, "Déchiffrer")].into_iter().enumerate() {
        let r = Rect::from_min_size(Pos2::new(track.left() + 4.0 + i as f32 * half, track.top() + 4.0), Vec2::new(half, 40.0));
        let resp = ui.interact(r, ui.id().with(("seg", i)), if enabled { Sense::click() } else { Sense::hover() });
        let sel = if i == 0 { 1.0 - t } else { t };
        let hover = if resp.hovered() && sel < 0.5 { 0.4 } else { 0.0 };
        let col = lerp_color(MUTED, Color32::WHITE, sel.max(hover));
        let g = galley_line(ui.painter(), label, bold(15.5), col, half);
        let total = 18.0 + 8.0 + g.size().x;
        let x0 = r.center().x - total / 2.0;
        icon(ui.painter(), ic, Pos2::new(x0 + 9.0, r.center().y), 17.0, col);
        ui.painter().galley(Pos2::new(x0 + 26.0, r.center().y - g.size().y / 2.0), g, col);
        if resp.clicked() {
            clicked = Some(i == 1);
        }
        if enabled && sel < 0.5 {
            resp.on_hover_cursor(egui::CursorIcon::PointingHand);
        }
    }
    clicked
}

pub struct ZoneContent<'a> {
    pub icon: Icon,
    pub title: &'a str,
    pub subtitle: &'a str,
    /// Fichier déjà choisi : (nom, détail).
    pub filled: Option<(&'a str, &'a str)>,
}

pub struct ZoneResponse {
    pub clicked: bool,
    pub cleared: bool,
}

/// Zone de dépôt en pointillés, qui s'illumine au survol ou quand un fichier est glissé.
pub fn drop_zone(ui: &mut Ui, id: &str, z: ZoneContent, files_hovering: bool, height: f32) -> ZoneResponse {
    let (rect, resp) = ui.allocate_exact_size(Vec2::new(ui.available_width(), height), Sense::click());
    let active = files_hovering || resp.hovered();
    let a = ui.ctx().animate_bool_with_time(ui.id().with(id), active, 0.18);
    
    let p = ui.painter().clone();
    let mut cleared = false;

    match z.filled {
        None => {
            p.rect_filled(rect, 18.0, lerp_color(SURFACE, Color32::from_rgb(30, 26, 52), a));
            dashed_rrect(&p, rect.shrink(1.0), 18.0, Stroke::new(1.6_f32, lerp_color(BORDER, VIOLET, a)));
            let c = rect.center() - Vec2::new(0.0, 22.0);
            p.circle_filled(c, 34.0 + 3.0 * a, VIOLET.gamma_multiply(0.14 + 0.1 * a));
            icon(&p, z.icon, c, 30.0, lerp_color(VIOLET, VIOLET_LIGHT, a));
            text_centered(&p, rect.center() + Vec2::new(0.0, 30.0), z.title, bold(17.0), TEXT, rect.width() - 24.0);
            text_centered(&p, rect.center() + Vec2::new(0.0, 54.0), z.subtitle, regular(13.0), MUTED, rect.width() - 24.0);
        }
        Some((name, detail)) => {
            p.rect(rect, 18.0, Color32::from_rgb(18, 34, 32), Stroke::new(1.5_f32, lerp_color(GREEN.gamma_multiply(0.5), GREEN, a)));
            let c = rect.center() - Vec2::new(0.0, 22.0);
            p.circle_filled(c, 34.0, GREEN.gamma_multiply(0.15));
            icon(&p, z.icon, c, 30.0, GREEN);
            text_centered(&p, rect.center() + Vec2::new(0.0, 30.0), name, bold(16.0), TEXT, rect.width() - 24.0);
            text_centered(&p, rect.center() + Vec2::new(0.0, 53.0), detail, regular(12.5), MUTED, rect.width() - 24.0);
            // Petit bouton pour retirer le fichier.
            let x = Rect::from_center_size(rect.right_top() + Vec2::new(-22.0, 22.0), Vec2::splat(26.0));
            let xr = ui.interact(x, ui.id().with((id, "x")), Sense::click());
            if xr.hovered() {
                p.circle_filled(x.center(), 13.0, SURFACE2);
            }
            icon(&p, Icon::Close, x.center(), 13.0, if xr.hovered() { TEXT } else { MUTED });
            cleared = xr.clicked();
        }
    }
    let clicked = resp.clicked() && !cleared;
    resp.on_hover_cursor(egui::CursorIcon::PointingHand);
    ZoneResponse { clicked, cleared }
}

pub fn progress_bar(ui: &mut Ui, frac: f32) {
    let (rect, _) = ui.allocate_exact_size(Vec2::new(ui.available_width(), 12.0), Sense::hover());
    let p = ui.painter();
    p.rect_filled(rect, 6.0, SURFACE2);
    let w = (rect.width() * frac.clamp(0.0, 1.0)).max(12.0);
    let fill = Rect::from_min_size(rect.min, Vec2::new(w, rect.height()));
    p.rect_filled(fill, 6.0, VIOLET);
}

/// Anneau qui tourne autour d'une icône (pendant les opérations).
pub fn spinner_icon(ui: &mut Ui, ic: Icon, r: f32) {
    let (rect, _) = ui.allocate_exact_size(Vec2::new(ui.available_width(), r * 2.0 + 16.0), Sense::hover());
    let c = rect.center();
    let t = ui.input(|i| i.time) as f32 * 4.0;
    let p = ui.painter();
    p.circle_filled(c, r, VIOLET.gamma_multiply(0.12));
    p.circle_stroke(c, r, Stroke::new(3.0_f32, SURFACE2));
    arc(p, c, r, t, t + 1.6, Stroke::new(3.0_f32, VIOLET_LIGHT));
    arc(p, c, r, t + PI, t + PI + 0.9, Stroke::new(3.0_f32, VIOLET));
    icon(p, ic, c, r * 0.9, TEXT);
}

pub fn card(tint: Option<Color32>) -> egui::Frame {
    let (fill, stroke) = match tint {
        Some(c) => (lerp_color(SURFACE, c, 0.07), c.gamma_multiply(0.45)),
        None => (SURFACE, BORDER),
    };
    egui::Frame::none()
        .fill(fill)
        .stroke(Stroke::new(1.0_f32, stroke))
        .rounding(16.0)
        .inner_margin(egui::Margin::same(20.0))
}

/// Ligne « icône + libellé + valeur » utilisée dans les récapitulatifs.
pub fn info_row(ui: &mut Ui, ic: Icon, color: Color32, label: &str, value: &str) {
    ui.horizontal(|ui| {
        let (rect, _) = ui.allocate_exact_size(Vec2::new(36.0, 36.0), Sense::hover());
        ui.painter().rect_filled(rect, 10.0, color.gamma_multiply(0.14));
        icon(ui.painter(), ic, rect.center(), 18.0, color);
        ui.vertical(|ui| {
            ui.spacing_mut().item_spacing.y = 1.0;
            ui.label(egui::RichText::new(label).font(regular(12.5)).color(MUTED));
            let w = ui.available_width();
            let g = galley_line(ui.painter(), value, regular(14.5), TEXT, w);
            ui.label(g).on_hover_text(value);
        });
    });
}

/// Petit bouton carré avec une icône (œil, copier…).
pub fn icon_button(ui: &mut Ui, ic: Icon, tip: &str) -> Response {
    let (rect, resp) = ui.allocate_exact_size(Vec2::splat(42.0), Sense::click());
    let hover = ui.ctx().animate_bool_with_time(resp.id, resp.hovered(), 0.12);
    let p = ui.painter();
    p.rect(rect, 10.0, lerp_color(SURFACE, SURFACE2, hover), Stroke::new(1.0_f32, BORDER));
    icon(p, ic, rect.center(), 18.0, lerp_color(MUTED, TEXT, hover));
    resp.on_hover_cursor(egui::CursorIcon::PointingHand).on_hover_text(tip)
}

/// Carte d'option sélectionnable (icône, titre, description, pastille radio).
pub fn choice_card(ui: &mut Ui, ic: Icon, title: &str, sub: &str, selected: bool) -> Response {
    let (rect, resp) = ui.allocate_exact_size(Vec2::new(ui.available_width(), 70.0), Sense::click());
    let hover = ui.ctx().animate_bool_with_time(resp.id, resp.hovered(), 0.12);
    let p = ui.painter();
    let (fill, stroke) = if selected {
        (lerp_color(SURFACE, VIOLET, 0.12), VIOLET)
    } else {
        (lerp_color(SURFACE, SURFACE2, hover), lerp_color(BORDER, VIOLET, hover * 0.5))
    };
    p.rect(rect, 14.0, fill, Stroke::new(1.5_f32, stroke));
    let ib = Rect::from_center_size(Pos2::new(rect.left() + 34.0, rect.center().y), Vec2::splat(40.0));
    p.rect_filled(ib, 10.0, if selected { VIOLET } else { SURFACE2 });
    icon(p, ic, ib.center(), 20.0, if selected { Color32::WHITE } else { MUTED });
    let tw = rect.width() - 64.0 - 40.0;
    let g = galley_line(p, title, bold(15.5), TEXT, tw);
    p.galley(Pos2::new(rect.left() + 64.0, rect.center().y - 19.0), g, TEXT);
    let g = galley_line(p, sub, regular(12.5), MUTED, tw);
    p.galley(Pos2::new(rect.left() + 64.0, rect.center().y + 2.0), g, MUTED);
    let dot = Pos2::new(rect.right() - 22.0, rect.center().y);
    p.circle_stroke(dot, 8.0, Stroke::new(1.5_f32, if selected { VIOLET } else { BORDER }));
    if selected {
        p.circle_filled(dot, 4.5, VIOLET);
    }
    resp.on_hover_cursor(egui::CursorIcon::PointingHand)
}

/// Champ de saisie sur une ligne, masqué si `hidden`.
pub fn text_field(ui: &mut Ui, text: &mut String, hint: &str, hidden: bool, width: f32, mono: bool) -> Response {
    let font = if mono { FontId::monospace(15.0) } else { regular(15.0) };
    ui.add(
        egui::TextEdit::singleline(text)
            .password(hidden)
            .hint_text(egui::RichText::new(hint).color(MUTED.gamma_multiply(0.8)))
            .font(font)
            .margin(egui::Margin::symmetric(12.0, 11.0))
            .desired_width(width),
    )
}

/// Jauge de solidité d'une phrase secrète.
pub fn strength_bar(ui: &mut Ui, bits: f64) {
    let (label, col) = match bits {
        b if b < 1.0 => ("", MUTED),
        b if b < 60.0 => ("Trop faible", RED),
        b if b < 80.0 => ("Correcte", AMBER),
        _ => ("Solide", GREEN),
    };
    ui.horizontal(|ui| {
        let w = ui.available_width() - 150.0;
        let (rect, _) = ui.allocate_exact_size(Vec2::new(w, 6.0), Sense::hover());
        let p = ui.painter();
        p.rect_filled(rect, 3.0, SURFACE2);
        let frac = (bits / 100.0).clamp(0.0, 1.0) as f32;
        if frac > 0.0 {
            p.rect_filled(Rect::from_min_size(rect.min, Vec2::new(rect.width() * frac, 6.0)), 3.0, col);
        }
        if !label.is_empty() {
            ui.label(egui::RichText::new(format!("{label} · ~{} bits", bits as u32)).font(regular(12.5)).color(col));
        }
    });
}

pub fn human_size(n: u64) -> String {
    const U: [&str; 5] = ["o", "Ko", "Mo", "Go", "To"];
    let mut v = n as f64;
    let mut i = 0;
    while v >= 1024.0 && i < U.len() - 1 {
        v /= 1024.0;
        i += 1;
    }
    if i == 0 {
        format!("{n} o")
    } else {
        format!("{:.1} {}", v, U[i]).replace('.', ",")
    }
}

