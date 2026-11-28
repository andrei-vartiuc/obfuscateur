//! Thème sobre : couleurs, polices, icônes vectorielles et quelques widgets.
//! Une seule forme partout : le rectangle aux coins arrondis (rayon R).

use eframe::egui::{
    self, text::LayoutJob, Color32, FontData, FontDefinitions, FontFamily, FontId, Galley, Painter, Pos2, Rect,
    Response, Rounding, Sense, Shape, Stroke, Ui, Vec2,
};
use std::f32::consts::{PI, TAU};
use std::sync::Arc;

pub const BG: Color32 = Color32::from_rgb(16, 17, 22);
pub const SURFACE: Color32 = Color32::from_rgb(24, 26, 33);
pub const SURFACE2: Color32 = Color32::from_rgb(34, 37, 46);
pub const BORDER: Color32 = Color32::from_rgb(46, 50, 62);
pub const TEXT: Color32 = Color32::from_rgb(230, 231, 236);
pub const MUTED: Color32 = Color32::from_rgb(130, 135, 150);
pub const VIOLET: Color32 = Color32::from_rgb(128, 90, 245);
pub const GREEN: Color32 = Color32::from_rgb(70, 200, 140);
pub const RED: Color32 = Color32::from_rgb(235, 95, 95);
pub const AMBER: Color32 = Color32::from_rgb(240, 180, 50);

/// Rayon d'arrondi unique pour tout.
pub const R: f32 = 8.0;
/// Hauteur standard des boutons et champs.
pub const H: f32 = 34.0;

pub fn bold(size: f32) -> FontId {
    FontId::new(size, FontFamily::Name("bold".into()))
}

pub fn regular(size: f32) -> FontId {
    FontId::proportional(size)
}

pub fn setup(ctx: &egui::Context) {
    let mut fonts = FontDefinitions::default();
    let mut bold_family = fonts.families[&FontFamily::Proportional].clone();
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
    v.extreme_bg_color = SURFACE;
    v.faint_bg_color = SURFACE;
    v.override_text_color = Some(TEXT);
    v.selection.bg_fill = VIOLET.gamma_multiply(0.6);
    v.selection.stroke = Stroke::new(1.0_f32, VIOLET);
    v.window_rounding = Rounding::same(R);
    v.window_stroke = Stroke::new(1.0_f32, BORDER);
    for w in [&mut v.widgets.inactive, &mut v.widgets.hovered, &mut v.widgets.active] {
        w.rounding = Rounding::same(R);
    }
    v.widgets.inactive.bg_stroke = Stroke::new(1.0_f32, BORDER);
    v.widgets.inactive.bg_fill = SURFACE2;
    v.widgets.hovered.bg_stroke = Stroke::new(1.0_f32, MUTED);
    ctx.set_visuals(v);
    ctx.style_mut(|s| {
        s.spacing.item_spacing = Vec2::new(8.0, 8.0);
        s.text_styles.insert(egui::TextStyle::Body, regular(14.0));
        s.text_styles.insert(egui::TextStyle::Button, regular(14.0));
        s.text_styles.insert(egui::TextStyle::Small, regular(12.5));
    });
}

// ---------- Dessin de base ----------

pub fn lerp_color(a: Color32, b: Color32, t: f32) -> Color32 {
    let t = t.clamp(0.0, 1.0);
    let l = |x: u8, y: u8| (x as f32 + (y as f32 - x as f32) * t).round() as u8;
    Color32::from_rgba_unmultiplied(l(a.r(), b.r()), l(a.g(), b.g()), l(a.b(), b.b()), l(a.a(), b.a()))
}

fn dashed_rrect(p: &Painter, rect: Rect, r: f32, stroke: Stroke) {
    let corners = [
        (Pos2::new(rect.left() + r, rect.top() + r), PI),
        (Pos2::new(rect.right() - r, rect.top() + r), 1.5 * PI),
        (Pos2::new(rect.right() - r, rect.bottom() - r), 0.0),
        (Pos2::new(rect.left() + r, rect.bottom() - r), 0.5 * PI),
    ];
    let mut pts = Vec::with_capacity(4 * 7 + 1);
    for (c, start) in corners {
        for i in 0..=6 {
            let a = start + 0.5 * PI * i as f32 / 6.0;
            pts.push(c + Vec2::new(a.cos(), a.sin()) * r);
        }
    }
    pts.push(pts[0]);
    p.extend(Shape::dashed_line(&pts, stroke, 6.0, 5.0));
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

fn text_centered(p: &Painter, center: Pos2, text: &str, font: FontId, color: Color32, max_w: f32) {
    let g = galley_line(p, text, font, color, max_w);
    p.galley(center - g.size() / 2.0, g, color);
}

fn arc(p: &Painter, c: Pos2, r: f32, from: f32, to: f32, stroke: Stroke) {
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
    Upload,
    Check,
    Folder,
    Close,
    Copy,
    Eye,
    EyeOff,
    Trash,
    Dice,
    Plus,
}

pub fn icon(p: &Painter, icon: Icon, c: Pos2, s: f32, col: Color32) {
    let st = Stroke::new((s * 0.09).max(1.3), col);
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
        }
        Icon::Key => {
            p.circle_stroke(pt(-0.22, 0.0), 0.2 * s, st);
            p.line_segment([pt(-0.02, 0.0), pt(0.45, 0.0)], st);
            p.line_segment([pt(0.3, 0.0), pt(0.3, 0.16)], st);
            p.line_segment([pt(0.43, 0.0), pt(0.43, 0.13)], st);
        }
        Icon::Upload => {
            let f = 0.2;
            let pts = vec![pt(-0.32, -0.44), pt(0.32 - f, -0.44), pt(0.32, -0.44 + f), pt(0.32, 0.44), pt(-0.32, 0.44)];
            p.add(Shape::closed_line(pts, st));
            p.line_segment([pt(0.0, 0.28), pt(0.0, -0.12)], st);
            p.add(Shape::line(vec![pt(-0.14, 0.02), pt(0.0, -0.12), pt(0.14, 0.02)], st));
        }
        Icon::Check => {
            p.add(Shape::line(vec![pt(-0.32, 0.02), pt(-0.1, 0.24), pt(0.34, -0.22)], st));
        }
        Icon::Folder => {
            let pts = vec![pt(-0.45, -0.32), pt(-0.12, -0.32), pt(-0.02, -0.2), pt(0.45, -0.2), pt(0.45, 0.34), pt(-0.45, 0.34)];
            p.add(Shape::closed_line(pts, st));
        }
        Icon::Close => {
            p.line_segment([pt(-0.3, -0.3), pt(0.3, 0.3)], st);
            p.line_segment([pt(0.3, -0.3), pt(-0.3, 0.3)], st);
        }
        Icon::Plus => {
            p.line_segment([pt(-0.32, 0.0), pt(0.32, 0.0)], st);
            p.line_segment([pt(0.0, -0.32), pt(0.0, 0.32)], st);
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
                p.line_segment([pt(-0.4, -0.4), pt(0.4, 0.4)], Stroke::new(st.width * 2.2, SURFACE));
                p.line_segment([pt(-0.4, -0.4), pt(0.4, 0.4)], st);
            }
        }
        Icon::Trash => {
            p.line_segment([pt(-0.42, -0.28), pt(0.42, -0.28)], st);
            p.add(Shape::line(vec![pt(-0.14, -0.28), pt(-0.1, -0.42), pt(0.1, -0.42), pt(0.14, -0.28)], st));
            p.add(Shape::line(vec![pt(-0.32, -0.28), pt(-0.26, 0.44), pt(0.26, 0.44), pt(0.32, -0.28)], st));
        }
        Icon::Dice => {
            p.rect_stroke(Rect::from_center_size(c, Vec2::splat(0.84 * s)), 0.16 * s, st);
            for (x, y) in [(-0.2, -0.2), (0.0, 0.0), (0.2, 0.2)] {
                p.circle_filled(pt(x, y), 0.07 * s, col);
            }
        }
    }
}

// ---------- Widgets ----------

#[derive(Clone, Copy, PartialEq)]
pub enum Style {
    Primary,
    Ghost,
    Danger,
}

/// Bouton rectangle arrondi, icône facultative. `width` = None : largeur du contenu.
pub fn button(ui: &mut Ui, ic: Option<Icon>, text: &str, style: Style, enabled: bool, width: Option<f32>) -> Response {
    let font = if style == Style::Primary { bold(14.0) } else { regular(14.0) };
    let g = galley_line(ui.painter(), text, font, TEXT, 400.0);
    let icon_w = if ic.is_some() { 16.0 + 7.0 } else { 0.0 };
    let w = width.unwrap_or(icon_w + g.size().x + 28.0);
    let (rect, resp) = ui.allocate_exact_size(Vec2::new(w, H), if enabled { Sense::click() } else { Sense::hover() });
    let hover = enabled && resp.hovered();
    let (fill, stroke, col) = match (style, enabled) {
        (_, false) => (SURFACE, BORDER, MUTED),
        (Style::Primary, _) => (if hover { lerp_color(VIOLET, Color32::WHITE, 0.1) } else { VIOLET }, Color32::TRANSPARENT, Color32::WHITE),
        (Style::Danger, _) => (if hover { RED.gamma_multiply(0.18) } else { SURFACE }, RED.gamma_multiply(0.7), RED),
        (Style::Ghost, _) => (if hover { SURFACE2 } else { SURFACE }, BORDER, TEXT),
    };
    let p = ui.painter();
    p.rect(rect, R, fill, Stroke::new(1.0_f32, stroke));
    let g = galley_line(p, text, if style == Style::Primary { bold(14.0) } else { regular(14.0) }, col, w - 20.0);
    let x0 = rect.center().x - (icon_w + g.size().x) / 2.0;
    if let Some(ic) = ic {
        icon(p, ic, Pos2::new(x0 + 8.0, rect.center().y), 15.0, col);
    }
    p.galley(Pos2::new(x0 + icon_w, rect.center().y - g.size().y / 2.0), g, col);
    if enabled {
        resp.on_hover_cursor(egui::CursorIcon::PointingHand)
    } else {
        resp
    }
}

pub fn icon_button(ui: &mut Ui, ic: Icon, tip: &str) -> Response {
    let (rect, resp) = ui.allocate_exact_size(Vec2::splat(H), Sense::click());
    let p = ui.painter();
    p.rect(rect, R, if resp.hovered() { SURFACE2 } else { SURFACE }, Stroke::new(1.0_f32, BORDER));
    icon(p, ic, rect.center(), 15.0, if resp.hovered() { TEXT } else { MUTED });
    resp.on_hover_cursor(egui::CursorIcon::PointingHand).on_hover_text(tip)
}

/// Deux onglets côte à côte dans un rectangle arrondi. Renvoie l'index cliqué.
/// `accent` : onglet actif en violet (navigation principale) ou en gris (choix secondaire).
pub fn tabs(ui: &mut Ui, labels: [&str; 2], selected: usize, enabled: bool, height: f32, accent: bool) -> Option<usize> {
    let (rect, _) = ui.allocate_exact_size(Vec2::new(ui.available_width(), height), Sense::hover());
    ui.painter().rect(rect, R, SURFACE, Stroke::new(1.0_f32, BORDER));
    let half = (rect.width() - 6.0) / 2.0;
    let mut clicked = None;
    for (i, label) in labels.iter().enumerate() {
        let r = Rect::from_min_size(Pos2::new(rect.left() + 3.0 + i as f32 * half, rect.top() + 3.0), Vec2::new(half, height - 6.0));
        let resp = ui.interact(r, ui.id().with(("tab", label)), if enabled { Sense::click() } else { Sense::hover() });
        let sel = i == selected;
        if sel {
            ui.painter().rect_filled(r, R - 2.0, if accent { VIOLET } else { SURFACE2 });
        } else if resp.hovered() && enabled {
            ui.painter().rect_filled(r, R - 2.0, SURFACE2);
        }
        let col = if sel { if accent { Color32::WHITE } else { TEXT } } else if enabled { MUTED } else { BORDER };
        text_centered(ui.painter(), r.center(), label, if sel { bold(14.0) } else { regular(14.0) }, col, half);
        if resp.clicked() && !sel {
            clicked = Some(i);
        }
        if enabled && !sel {
            resp.on_hover_cursor(egui::CursorIcon::PointingHand);
        }
    }
    clicked
}

pub struct ZoneResponse {
    pub clicked: bool,
    pub cleared: bool,
}

/// Zone de dépôt : pointillés si vide, cadre plein avec le nom du fichier sinon.
pub fn drop_zone(ui: &mut Ui, id: &str, ic: Icon, empty: &str, filled: Option<(&str, &str)>, hovering: bool, height: f32) -> ZoneResponse {
    let (rect, resp) = ui.allocate_exact_size(Vec2::new(ui.available_width(), height), Sense::click());
    let active = hovering || resp.hovered();
    let p = ui.painter().clone();
    let mut cleared = false;
    let max_w = rect.width() - 24.0;
    match filled {
        None => {
            p.rect_filled(rect, R, if active { SURFACE2 } else { SURFACE });
            dashed_rrect(&p, rect.shrink(0.5), R, Stroke::new(1.2_f32, if active { VIOLET } else { BORDER }));
            icon(&p, ic, rect.center() - Vec2::new(0.0, 14.0), 24.0, if active { VIOLET } else { MUTED });
            text_centered(&p, rect.center() + Vec2::new(0.0, 18.0), empty, regular(13.5), MUTED, max_w);
        }
        Some((name, detail)) => {
            p.rect(rect, R, SURFACE, Stroke::new(1.0_f32, GREEN.gamma_multiply(0.6)));
            icon(&p, ic, rect.center() - Vec2::new(0.0, 22.0), 22.0, GREEN);
            text_centered(&p, rect.center() + Vec2::new(0.0, 8.0), name, bold(14.0), TEXT, max_w);
            text_centered(&p, rect.center() + Vec2::new(0.0, 28.0), detail, regular(12.5), MUTED, max_w);
            let x = Rect::from_center_size(rect.right_top() + Vec2::new(-16.0, 16.0), Vec2::splat(22.0));
            let xr = ui.interact(x, ui.id().with((id, "x")), Sense::click());
            if xr.hovered() {
                p.rect_filled(x, R - 3.0, SURFACE2);
            }
            icon(&p, Icon::Close, x.center(), 10.0, if xr.hovered() { TEXT } else { MUTED });
            cleared = xr.clicked();
        }
    }
    let clicked = resp.clicked() && !cleared;
    resp.on_hover_cursor(egui::CursorIcon::PointingHand);
    ZoneResponse { clicked, cleared }
}

/// Champ de saisie sur une ligne, masqué si `hidden`.
pub fn text_field(ui: &mut Ui, text: &mut String, hint: &str, hidden: bool, width: f32, mono: bool) -> Response {
    let font = if mono { FontId::monospace(13.5) } else { regular(14.0) };
    ui.add(
        egui::TextEdit::singleline(text)
            .password(hidden)
            .hint_text(egui::RichText::new(hint).color(MUTED))
            .font(font)
            .margin(egui::Margin::symmetric(10.0, 8.0))
            .desired_width(width - 20.0),
    )
}

pub fn progress_bar(ui: &mut Ui, frac: f32) {
    let (rect, _) = ui.allocate_exact_size(Vec2::new(ui.available_width(), 8.0), Sense::hover());
    let p = ui.painter();
    p.rect_filled(rect, 4.0, SURFACE2);
    let w = (rect.width() * frac.clamp(0.0, 1.0)).max(8.0);
    p.rect_filled(Rect::from_min_size(rect.min, Vec2::new(w, rect.height())), 4.0, VIOLET);
}

/// Ligne « icône + texte ».
pub fn icon_line(ui: &mut Ui, ic: Icon, col: Color32, text: impl Into<egui::WidgetText>) -> Response {
    ui.horizontal(|ui| {
        let (rect, _) = ui.allocate_exact_size(Vec2::splat(18.0), Sense::hover());
        icon(ui.painter(), ic, rect.center(), 14.0, col);
        ui.label(text)
    })
    .inner
}

pub fn frame() -> egui::Frame {
    egui::Frame::none()
        .fill(SURFACE)
        .stroke(Stroke::new(1.0_f32, BORDER))
        .rounding(R)
        .inner_margin(egui::Margin::same(12.0))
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
