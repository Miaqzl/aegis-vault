use eframe::egui::{
    self, epaint::Shadow, pos2, vec2, Align2, Color32, FontId, Frame, Margin, Pos2,
    Rect, Response, RichText, Rounding, Sense, Stroke, Ui,
};

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum M3Seed {
    Indigo,
    Ocean,
    Sage,
    Terracotta,
}

impl M3Seed {
    pub const ALL: [M3Seed; 4] = [
        M3Seed::Indigo,
        M3Seed::Ocean,
        M3Seed::Sage,
        M3Seed::Terracotta,
    ];

    pub fn label(self) -> &'static str {
        match self {
            M3Seed::Indigo => "靛蓝紫",
            M3Seed::Ocean => "深海蓝",
            M3Seed::Sage => "鼠尾草绿",
            M3Seed::Terracotta => "赤陶橙",
        }
    }

    pub fn key(self) -> &'static str {
        match self {
            M3Seed::Indigo => "Indigo",
            M3Seed::Ocean => "Ocean",
            M3Seed::Sage => "Sage",
            M3Seed::Terracotta => "Terracotta",
        }
    }

    pub fn from_key(s: &str) -> Self {
        match s {
            "Ocean" => M3Seed::Ocean,
            "Sage" => M3Seed::Sage,
            "Terracotta" => M3Seed::Terracotta,
            _ => M3Seed::Indigo,
        }
    }

    pub fn swatch(self) -> Color32 {
        match self {
            M3Seed::Indigo => Color32::from_rgb(0x4F, 0x37, 0x8B),
            M3Seed::Ocean => Color32::from_rgb(0x00, 0x61, 0xA4),
            M3Seed::Sage => Color32::from_rgb(0x1E, 0x6B, 0x47),
            M3Seed::Terracotta => Color32::from_rgb(0x9A, 0x45, 0x22),
        }
    }
}

#[derive(Clone, Copy)]
pub enum IconKind {
    Shield,
    Key,
    Star,
    StarFilled,
    Sliders,
    Settings,
    Trash,
    Search,
    Plus,
    Lock,
    Sun,
    Moon,
    Edit,
    Refresh,
    Copy,
    Eye,
    Sync,
    Logout,
}

#[derive(Clone, Copy)]
pub struct M3Palette {
    pub primary: Color32,
    pub on_primary: Color32,
    pub primary_container: Color32,
    pub on_primary_container: Color32,
    pub secondary_container: Color32,
    pub on_secondary_container: Color32,
    pub tertiary_container: Color32,
    pub on_tertiary_container: Color32,
    pub error: Color32,
    pub error_container: Color32,
    pub on_error_container: Color32,
    pub success: Color32,
    pub success_container: Color32,
    pub surface: Color32,
    pub surface_lowest: Color32,
    pub surface_low: Color32,
    pub surface_container: Color32,
    pub surface_high: Color32,
    pub surface_highest: Color32,
    pub outline: Color32,
    pub outline_variant: Color32,
    pub text: Color32,
    pub text_muted: Color32,
    pub hover_tint: Color32,
    pub selection_tint: Color32,
    pub card_shadow: Shadow,
}

fn hex(r: u8, g: u8, b: u8) -> Color32 {
    Color32::from_rgb(r, g, b)
}

impl M3Palette {
    pub fn get(seed: M3Seed, dark: bool) -> Self {
        let hover_tint = if dark {
            Color32::from_rgba_unmultiplied(255, 255, 255, 16)
        } else {
            Color32::from_rgba_unmultiplied(29, 27, 32, 14)
        };
        let card_shadow = if dark {
            Shadow {
                offset: vec2(0.0, 2.0),
                blur: 10.0,
                spread: 0.0,
                color: Color32::from_rgba_unmultiplied(0, 0, 0, 70),
            }
        } else {
            Shadow {
                offset: vec2(0.0, 1.5),
                blur: 8.0,
                spread: 0.0,
                color: Color32::from_rgba_unmultiplied(0, 0, 0, 14),
            }
        };

        let (
            primary,
            on_primary,
            primary_container,
            on_primary_container,
            secondary_container,
            on_secondary_container,
            tertiary_container,
            on_tertiary_container,
            error_container,
            on_error_container,
            surface,
            surface_lowest,
            surface_low,
            surface_container,
            surface_high,
            surface_highest,
            outline,
            outline_variant,
            text,
            text_muted,
        ) = match (seed, dark) {
            (M3Seed::Indigo, false) => (
                hex(0x4F, 0x37, 0x8B), hex(0xFF, 0xFF, 0xFF),
                hex(0xEA, 0xDD, 0xFF), hex(0x21, 0x00, 0x5D),
                hex(0xE8, 0xDE, 0xF8), hex(0x1D, 0x19, 0x2B),
                hex(0xFF, 0xD8, 0xE4), hex(0x31, 0x11, 0x1D),
                hex(0xF9, 0xDE, 0xDC), hex(0x41, 0x0E, 0x0B),
                hex(0xFE, 0xF7, 0xFF), hex(0xFF, 0xFF, 0xFF),
                hex(0xF7, 0xF2, 0xFA), hex(0xF3, 0xED, 0xF7),
                hex(0xEC, 0xE6, 0xF0), hex(0xE6, 0xE0, 0xE9),
                hex(0x79, 0x74, 0x7E), hex(0xCA, 0xC4, 0xD0),
                hex(0x1D, 0x1B, 0x20), hex(0x49, 0x45, 0x4F),
            ),
            (M3Seed::Indigo, true) => (
                hex(0xD0, 0xBC, 0xFF), hex(0x38, 0x1E, 0x72),
                hex(0x4F, 0x37, 0x8B), hex(0xEA, 0xDD, 0xFF),
                hex(0x4A, 0x44, 0x58), hex(0xE8, 0xDE, 0xF8),
                hex(0x63, 0x3B, 0x48), hex(0xFF, 0xD8, 0xE4),
                hex(0x8C, 0x1D, 0x18), hex(0xF9, 0xDE, 0xDC),
                hex(0x14, 0x12, 0x18), hex(0x0F, 0x0D, 0x13),
                hex(0x1D, 0x1B, 0x20), hex(0x21, 0x1F, 0x26),
                hex(0x2B, 0x29, 0x30), hex(0x36, 0x34, 0x3B),
                hex(0x93, 0x8F, 0x99), hex(0x49, 0x45, 0x4F),
                hex(0xE6, 0xE0, 0xE9), hex(0xCA, 0xC4, 0xD0),
            ),
            (M3Seed::Ocean, false) => (
                hex(0x00, 0x61, 0xA4), hex(0xFF, 0xFF, 0xFF),
                hex(0xD1, 0xE4, 0xFF), hex(0x00, 0x1D, 0x36),
                hex(0xD7, 0xE3, 0xF7), hex(0x10, 0x1C, 0x2B),
                hex(0xF2, 0xDA, 0xFF), hex(0x25, 0x14, 0x31),
                hex(0xFF, 0xDA, 0xD6), hex(0x41, 0x00, 0x02),
                hex(0xF8, 0xF9, 0xFF), hex(0xFF, 0xFF, 0xFF),
                hex(0xF2, 0xF3, 0xFA), hex(0xEC, 0xEE, 0xF4),
                hex(0xE6, 0xE8, 0xEE), hex(0xE0, 0xE2, 0xE8),
                hex(0x73, 0x77, 0x7F), hex(0xC3, 0xC7, 0xCF),
                hex(0x19, 0x1C, 0x20), hex(0x43, 0x47, 0x4E),
            ),
            (M3Seed::Ocean, true) => (
                hex(0x9E, 0xCA, 0xFF), hex(0x00, 0x32, 0x58),
                hex(0x00, 0x49, 0x7D), hex(0xD1, 0xE4, 0xFF),
                hex(0x3B, 0x48, 0x58), hex(0xD7, 0xE3, 0xF7),
                hex(0x52, 0x3F, 0x5F), hex(0xF2, 0xDA, 0xFF),
                hex(0x93, 0x00, 0x0A), hex(0xFF, 0xDA, 0xD6),
                hex(0x11, 0x13, 0x18), hex(0x0C, 0x0E, 0x13),
                hex(0x19, 0x1C, 0x20), hex(0x1D, 0x20, 0x24),
                hex(0x28, 0x2A, 0x2F), hex(0x33, 0x35, 0x3A),
                hex(0x8D, 0x91, 0x99), hex(0x43, 0x47, 0x4E),
                hex(0xE2, 0xE2, 0xE9), hex(0xC3, 0xC7, 0xCF),
            ),
            (M3Seed::Sage, false) => (
                hex(0x1E, 0x6B, 0x47), hex(0xFF, 0xFF, 0xFF),
                hex(0xA8, 0xF2, 0xC7), hex(0x00, 0x21, 0x12),
                hex(0xD5, 0xE8, 0xDA), hex(0x10, 0x1F, 0x16),
                hex(0xCB, 0xE6, 0xFF), hex(0x00, 0x1E, 0x30),
                hex(0xFF, 0xDA, 0xD6), hex(0x41, 0x00, 0x02),
                hex(0xF6, 0xFB, 0xF5), hex(0xFF, 0xFF, 0xFF),
                hex(0xF0, 0xF5, 0xEE), hex(0xEA, 0xEF, 0xE8),
                hex(0xE4, 0xEA, 0xE3), hex(0xDE, 0xE4, 0xDD),
                hex(0x71, 0x79, 0x72), hex(0xC1, 0xC9, 0xC0),
                hex(0x18, 0x1D, 0x19), hex(0x41, 0x49, 0x42),
            ),
            (M3Seed::Sage, true) => (
                hex(0x8C, 0xD5, 0xAC), hex(0x00, 0x38, 0x21),
                hex(0x00, 0x52, 0x33), hex(0xA8, 0xF2, 0xC7),
                hex(0x39, 0x4B, 0x3F), hex(0xD5, 0xE8, 0xDA),
                hex(0x21, 0x4B, 0x65), hex(0xCB, 0xE6, 0xFF),
                hex(0x93, 0x00, 0x0A), hex(0xFF, 0xDA, 0xD6),
                hex(0x10, 0x15, 0x11), hex(0x0B, 0x0F, 0x0C),
                hex(0x18, 0x1D, 0x19), hex(0x1C, 0x21, 0x1D),
                hex(0x26, 0x2B, 0x27), hex(0x31, 0x36, 0x32),
                hex(0x8B, 0x93, 0x8B), hex(0x41, 0x49, 0x42),
                hex(0xE0, 0xE4, 0xDE), hex(0xC1, 0xC9, 0xC0),
            ),
            (M3Seed::Terracotta, false) => (
                hex(0x9A, 0x45, 0x22), hex(0xFF, 0xFF, 0xFF),
                hex(0xFF, 0xDB, 0xCE), hex(0x38, 0x0D, 0x00),
                hex(0xF5, 0xDD, 0xD5), hex(0x2B, 0x16, 0x0E),
                hex(0xF0, 0xE3, 0xA8), hex(0x22, 0x1B, 0x00),
                hex(0xFF, 0xDA, 0xD6), hex(0x41, 0x00, 0x02),
                hex(0xFF, 0xF8, 0xF6), hex(0xFF, 0xFF, 0xFF),
                hex(0xFD, 0xF1, 0xED), hex(0xF7, 0xEB, 0xE7),
                hex(0xF1, 0xE5, 0xE1), hex(0xEB, 0xE0, 0xDC),
                hex(0x85, 0x73, 0x6D), hex(0xD8, 0xC2, 0xBB),
                hex(0x22, 0x1A, 0x17), hex(0x53, 0x43, 0x3E),
            ),
            (M3Seed::Terracotta, true) => (
                hex(0xFF, 0xB5, 0x99), hex(0x5B, 0x1B, 0x00),
                hex(0x7B, 0x2F, 0x0D), hex(0xFF, 0xDB, 0xCE),
                hex(0x5D, 0x40, 0x36), hex(0xF5, 0xDD, 0xD5),
                hex(0x51, 0x47, 0x1A), hex(0xF0, 0xE3, 0xA8),
                hex(0x93, 0x00, 0x0A), hex(0xFF, 0xDA, 0xD6),
                hex(0x1A, 0x11, 0x0E), hex(0x14, 0x0C, 0x0A),
                hex(0x22, 0x1A, 0x17), hex(0x27, 0x1E, 0x1B),
                hex(0x32, 0x28, 0x24), hex(0x3D, 0x33, 0x2F),
                hex(0xA0, 0x8D, 0x86), hex(0x53, 0x43, 0x3E),
                hex(0xF0, 0xDF, 0xDA), hex(0xD8, 0xC2, 0xBB),
            ),
        };

        let [pr, pg, pb, _] = primary.to_array();
        Self {
            primary,
            on_primary,
            primary_container,
            on_primary_container,
            secondary_container,
            on_secondary_container,
            tertiary_container,
            on_tertiary_container,
            error: if dark { hex(0xFF, 0x89, 0x7D) } else { hex(0xBA, 0x1A, 0x1A) },
            error_container,
            on_error_container,
            success: if dark { hex(0x6E, 0xE7, 0xB7) } else { hex(0x05, 0x96, 0x69) },
            success_container: if dark { hex(0x06, 0x4E, 0x3B) } else { hex(0xD1, 0xFA, 0xE5) },
            surface,
            surface_lowest,
            surface_low,
            surface_container,
            surface_high,
            surface_highest,
            outline,
            outline_variant,
            text,
            text_muted,
            hover_tint,
            selection_tint: Color32::from_rgba_unmultiplied(pr, pg, pb, 52),
            card_shadow,
        }
    }
}

/// Applies genuine Material Design 3 visuals — zero ImGui hover blue boxes, zero accidental label drag-select!
pub fn apply_m3_style(ctx: &egui::Context, p: &M3Palette, dark: bool) {
    let mut style = (*ctx.style()).clone();
    style.spacing.item_spacing = vec2(8.0, 8.0);
    style.spacing.button_padding = vec2(14.0, 7.0);
    style.spacing.scroll.bar_width = 5.0;
    style.spacing.scroll.floating = true;
    style.interaction.selectable_labels = false;

    let mut v = if dark { egui::Visuals::dark() } else { egui::Visuals::light() };
    v.panel_fill = p.surface;
    v.window_fill = p.surface_high;
    v.extreme_bg_color = p.surface_lowest;
    v.faint_bg_color = p.surface_low;
    v.override_text_color = Some(p.text);

    // Subtle M3 translucent text selection (NEVER opaque neon blue!)
    v.selection.bg_fill = p.selection_tint;
    v.selection.stroke = Stroke::new(1.0_f32, p.primary);

    // Zero blue hover borders, zero widget expansion jump!
    v.widgets.noninteractive.rounding = Rounding::same(12.0);
    v.widgets.noninteractive.bg_stroke = Stroke::new(0.75_f32, p.outline_variant);
    v.widgets.noninteractive.expansion = 0.0;

    v.widgets.inactive.rounding = Rounding::same(12.0);
    v.widgets.inactive.weak_bg_fill = p.surface_high;
    v.widgets.inactive.bg_fill = p.surface_high;
    v.widgets.inactive.bg_stroke = Stroke::NONE;
    v.widgets.inactive.expansion = 0.0;

    v.widgets.hovered.rounding = Rounding::same(12.0);
    v.widgets.hovered.weak_bg_fill = p.hover_tint;
    v.widgets.hovered.bg_fill = p.hover_tint;
    v.widgets.hovered.bg_stroke = Stroke::NONE;
    v.widgets.hovered.expansion = 0.0;

    v.widgets.active.rounding = Rounding::same(12.0);
    v.widgets.active.weak_bg_fill = p.secondary_container;
    v.widgets.active.bg_fill = p.secondary_container;
    v.widgets.active.bg_stroke = Stroke::NONE;
    v.widgets.active.expansion = 0.0;

    v.widgets.open.rounding = Rounding::same(12.0);
    v.widgets.open.bg_stroke = Stroke::NONE;
    v.widgets.open.expansion = 0.0;

    style.visuals = v;
    ctx.set_style(style);
}

/// Crisp Material Symbols-inspired geometric vector icons painted directly on GPU.
pub fn draw_icon(ui: &mut Ui, kind: IconKind, size: f32, color: Color32) {
    let (rect, _) = ui.allocate_exact_size(vec2(size, size), Sense::hover());
    paint_icon(ui.painter(), rect.center(), size, kind, color);
}

pub fn paint_icon(painter: &egui::Painter, c: Pos2, size: f32, kind: IconKind, color: Color32) {
    let r = size * 0.42;
    let st = Stroke::new((size * 0.11).max(1.4_f32), color);
    match kind {
        IconKind::Shield => {
            let pts = vec![
                pos2(c.x, c.y - r),
                pos2(c.x + r * 0.85, c.y - r * 0.55),
                pos2(c.x + r * 0.72, c.y + r * 0.3),
                pos2(c.x, c.y + r),
                pos2(c.x - r * 0.72, c.y + r * 0.3),
                pos2(c.x - r * 0.85, c.y - r * 0.55),
            ];
            painter.add(egui::Shape::closed_line(pts, st));
        }
        IconKind::Key => {
            painter.circle_stroke(pos2(c.x - r * 0.38, c.y), r * 0.42, st);
            painter.line_segment([pos2(c.x + r * 0.04, c.y), pos2(c.x + r * 0.95, c.y)], st);
            painter.line_segment([pos2(c.x + r * 0.62, c.y), pos2(c.x + r * 0.62, c.y + r * 0.36)], st);
            painter.line_segment([pos2(c.x + r * 0.9, c.y), pos2(c.x + r * 0.9, c.y + r * 0.36)], st);
        }
        IconKind::Star | IconKind::StarFilled => {
            let mut pts = Vec::with_capacity(10);
            for i in 0..10 {
                let rad = if i % 2 == 0 { r } else { r * 0.46 };
                let ang = -std::f32::consts::FRAC_PI_2 + (i as f32) * std::f32::consts::PI / 5.0;
                pts.push(pos2(c.x + rad * ang.cos(), c.y + rad * ang.sin()));
            }
            if matches!(kind, IconKind::StarFilled) {
                painter.add(egui::Shape::convex_polygon(pts, color, Stroke::NONE));
            } else {
                painter.add(egui::Shape::closed_line(pts, st));
            }
        }
        IconKind::Sliders => {
            for (dy, cx_off) in [(-r * 0.55, -r * 0.25), (0.0, r * 0.35), (r * 0.55, -r * 0.1)] {
                painter.line_segment([pos2(c.x - r * 0.85, c.y + dy), pos2(c.x + r * 0.85, c.y + dy)], st);
                painter.circle_filled(pos2(c.x + cx_off, c.y + dy), r * 0.24, color);
            }
        }
        IconKind::Settings => {
            painter.circle_stroke(c, r * 0.45, st);
            for i in 0..6 {
                let a = (i as f32) * std::f32::consts::PI / 3.0;
                painter.line_segment(
                    [pos2(c.x + r * 0.58 * a.cos(), c.y + r * 0.58 * a.sin()), pos2(c.x + r * 0.95 * a.cos(), c.y + r * 0.95 * a.sin())],
                    st,
                );
            }
        }
        IconKind::Trash => {
            painter.line_segment([pos2(c.x - r * 0.85, c.y - r * 0.55), pos2(c.x + r * 0.85, c.y - r * 0.55)], st);
            painter.line_segment([pos2(c.x - r * 0.3, c.y - r * 0.85), pos2(c.x + r * 0.3, c.y - r * 0.85)], st);
            let body = Rect::from_min_max(pos2(c.x - r * 0.62, c.y - r * 0.55), pos2(c.x + r * 0.62, c.y + r * 0.85));
            painter.rect_stroke(body, Rounding::same(2.0), st);
        }
        IconKind::Search => {
            let cc = pos2(c.x - r * 0.18, c.y - r * 0.18);
            painter.circle_stroke(cc, r * 0.65, st);
            painter.line_segment([pos2(cc.x + r * 0.45, cc.y + r * 0.45), pos2(c.x + r * 0.88, c.y + r * 0.88)], st);
        }
        IconKind::Plus => {
            painter.line_segment([pos2(c.x, c.y - r * 0.72), pos2(c.x, c.y + r * 0.72)], st);
            painter.line_segment([pos2(c.x - r * 0.72, c.y), pos2(c.x + r * 0.72, c.y)], st);
        }
        IconKind::Lock => {
            let body = Rect::from_min_max(pos2(c.x - r * 0.68, c.y - r * 0.08), pos2(c.x + r * 0.68, c.y + r * 0.85));
            painter.rect_stroke(body, Rounding::same(2.5), st);
            painter.circle_stroke(pos2(c.x, c.y - r * 0.38), r * 0.38, st);
        }
        IconKind::Sun => {
            painter.circle_stroke(c, r * 0.44, st);
            for i in 0..8 {
                let a = (i as f32) * std::f32::consts::FRAC_PI_4;
                painter.line_segment(
                    [pos2(c.x + r * 0.68 * a.cos(), c.y + r * 0.68 * a.sin()), pos2(c.x + r * a.cos(), c.y + r * a.sin())],
                    st,
                );
            }
        }
        IconKind::Moon => {
            // Crisp crescent moon using two clean arcs
            let mut outer = Vec::with_capacity(14);
            for i in 0..=12 {
                let t = (i as f32) / 12.0;
                let ang = -std::f32::consts::FRAC_PI_3 + t * (std::f32::consts::PI * 1.38);
                outer.push(pos2(c.x + r * 0.80 * ang.cos(), c.y + r * 0.80 * ang.sin()));
            }
            for i in (0..=10).rev() {
                let t = (i as f32) / 10.0;
                let ang = -std::f32::consts::FRAC_PI_4 + t * (std::f32::consts::PI * 1.15);
                outer.push(pos2(c.x + r * 0.34 + r * 0.60 * ang.cos(), c.y - r * 0.14 + r * 0.60 * ang.sin()));
            }
            painter.add(egui::Shape::closed_line(outer, st));
        }
        IconKind::Edit => {
            // Clean diagonal pencil body + tip + baseline
            let p1 = pos2(c.x - r * 0.52, c.y + r * 0.16);
            let p2 = pos2(c.x + r * 0.34, c.y - r * 0.70);
            let p3 = pos2(c.x + r * 0.70, c.y - r * 0.34);
            let p4 = pos2(c.x - r * 0.16, c.y + r * 0.52);
            let tip = pos2(c.x - r * 0.70, c.y + r * 0.70);
            painter.add(egui::Shape::closed_line(vec![tip, p1, p2, p3, p4], st));
            painter.line_segment([pos2(c.x + r * 0.10, c.y + r * 0.74), pos2(c.x + r * 0.76, c.y + r * 0.74)], st);
        }
        IconKind::Refresh | IconKind::Sync => {
            painter.circle_stroke(c, r * 0.68, st);
            painter.line_segment([pos2(c.x + r * 0.35, c.y - r * 0.82), pos2(c.x + r * 0.78, c.y - r * 0.42)], st);
        }
        IconKind::Copy => {
            let r1 = Rect::from_min_max(pos2(c.x - r * 0.25, c.y - r * 0.72), pos2(c.x + r * 0.75, c.y + r * 0.42));
            let r2 = Rect::from_min_max(pos2(c.x - r * 0.75, c.y - r * 0.3), pos2(c.x + r * 0.28, c.y + r * 0.8));
            painter.rect_stroke(r1, Rounding::same(2.0), st);
            painter.rect_stroke(r2, Rounding::same(2.0), st);
        }
        IconKind::Eye => {
            painter.circle_stroke(c, r * 0.30, st);
            painter.line_segment([pos2(c.x - r * 0.88, c.y), pos2(c.x, c.y - r * 0.54)], st);
            painter.line_segment([pos2(c.x, c.y - r * 0.54), pos2(c.x + r * 0.88, c.y)], st);
            painter.line_segment([pos2(c.x - r * 0.88, c.y), pos2(c.x, c.y + r * 0.54)], st);
            painter.line_segment([pos2(c.x, c.y + r * 0.54), pos2(c.x + r * 0.88, c.y)], st);
        }
        IconKind::Logout => {
            painter.line_segment([pos2(c.x - r * 0.7, c.y - r * 0.7), pos2(c.x - r * 0.7, c.y + r * 0.7)], st);
            painter.line_segment([pos2(c.x - r * 0.2, c.y), pos2(c.x + r * 0.82, c.y)], st);
            painter.line_segment([pos2(c.x + r * 0.45, c.y - r * 0.38), pos2(c.x + r * 0.82, c.y)], st);
            painter.line_segment([pos2(c.x + r * 0.45, c.y + r * 0.38), pos2(c.x + r * 0.82, c.y)], st);
        }
    }
}

/// M3 Tonal Surface Card (`surface_container_low`, radius `18px`, zero harsh border).
pub fn tonal_card(p: &M3Palette) -> Frame {
    Frame::none()
        .fill(p.surface_low)
        .rounding(Rounding::same(18.0))
        .inner_margin(Margin::same(16.0))
}

/// M3 Elevated Surface Card (`surface_container`, radius `24px`, used for Generator / Auth).
pub fn elevated_card(p: &M3Palette) -> Frame {
    Frame::none()
        .fill(p.surface_container)
        .rounding(Rounding::same(24.0))
        .inner_margin(Margin::same(20.0))
}

/// M3 subtle hairline divider (`outline_variant` at 50% alpha).
pub fn divider(ui: &mut Ui, p: &M3Palette) {
    ui.add_space(4.0);
    let [r, g, b, _] = p.outline_variant.to_array();
    let col = Color32::from_rgba_unmultiplied(r, g, b, 130);
    let (rect, _) = ui.allocate_exact_size(vec2(ui.available_width(), 1.0), Sense::hover());
    ui.painter().line_segment(
        [Pos2::new(rect.left(), rect.center().y), Pos2::new(rect.right(), rect.center().y)],
        Stroke::new(0.75_f32, col),
    );
    ui.add_space(4.0);
}

/// Blends two colors by factor `t` in 0.0..=1.0 for smooth hover/active transitions.
fn blend_color(a: Color32, b: Color32, t: f32) -> Color32 {
    let t = t.clamp(0.0, 1.0);
    let lerp_u8 = |x: u8, y: u8| ((x as f32) + ((y as f32) - (x as f32)) * t).round().clamp(0.0, 255.0) as u8;
    Color32::from_rgba_unmultiplied(
        lerp_u8(a.r(), b.r()),
        lerp_u8(a.g(), b.g()),
        lerp_u8(a.b(), b.b()),
        lerp_u8(a.a(), b.a()),
    )
}

/// M3 Floating Action Button (`48x48`, radius `16px`, `primary_container`, smooth hover + pointing hand).
pub fn fab_button(ui: &mut Ui, p: &M3Palette, icon: IconKind, tooltip: &str) -> Response {
    let (rect, resp) = ui.allocate_exact_size(vec2(48.0, 48.0), Sense::click());
    let hover_t = ui.ctx().animate_bool_with_time(resp.id.with("hov"), resp.hovered(), 0.12);
    let bg = blend_color(p.primary_container, p.primary, hover_t * 0.14);
    ui.painter().rect_filled(rect, Rounding::same(16.0), bg);
    paint_icon(ui.painter(), rect.center(), 20.0, icon, p.on_primary_container);
    resp.on_hover_cursor(egui::CursorIcon::PointingHand).on_hover_text(tooltip)
}

/// M3 Navigation Rail Destination: `56x30` pill indicator (`secondary_container` when active) + icon + label below.
pub fn nav_rail_item(
    ui: &mut Ui,
    p: &M3Palette,
    icon: IconKind,
    label: &str,
    badge: Option<usize>,
    active: bool,
) -> Response {
    let (rect, resp) = ui.allocate_exact_size(vec2(64.0, 52.0), Sense::click());
    let pill_rect = Rect::from_center_size(pos2(rect.center().x, rect.top() + 17.0), vec2(54.0, 30.0));
    let hover_t = ui.ctx().animate_bool_with_time(resp.id.with("hov"), resp.hovered(), 0.12);
    if active {
        ui.painter().rect_filled(pill_rect, Rounding::same(15.0), p.secondary_container);
    } else if hover_t > 0.01 {
        let [r, g, b, a] = p.hover_tint.to_array();
        ui.painter().rect_filled(
            pill_rect,
            Rounding::same(15.0),
            Color32::from_rgba_unmultiplied(r, g, b, ((a as f32) * hover_t).round() as u8),
        );
    }

    let icon_col = if active { p.on_secondary_container } else { p.text_muted };
    paint_icon(ui.painter(), pill_rect.center(), 17.0, icon, icon_col);

    if let Some(cnt) = badge.filter(|&c| c > 0) {
        let badge_c = pos2(pill_rect.right() - 10.0, pill_rect.top() + 6.0);
        let b_rect = Rect::from_center_size(badge_c, vec2(16.0, 14.0));
        ui.painter().rect_filled(b_rect, Rounding::same(7.0), Color32::from_rgb(0xE1, 0x1D, 0x48));
        ui.painter().text(
            b_rect.center(),
            Align2::CENTER_CENTER,
            cnt.min(99).to_string(),
            FontId::proportional(9.5),
            Color32::WHITE,
        );
    }

    let lbl_col = if active { p.text } else { p.text_muted };
    ui.painter().text(
        pos2(rect.center().x, rect.bottom() - 8.0),
        Align2::CENTER_CENTER,
        label,
        FontId::proportional(11.0),
        lbl_col,
    );
    resp.on_hover_cursor(egui::CursorIcon::PointingHand)
}

/// Exact-measured custom M3 pill button (zero wrap glitch, zero edge overlap, smooth hover & pointing hand).
fn custom_pill_btn(
    ui: &mut Ui,
    text: &str,
    font_size: f32,
    fill: Color32,
    hover_fill: Color32,
    fg: Color32,
    stroke: Stroke,
    rounding: f32,
    height: f32,
    pad_x: f32,
    full_width: bool,
) -> Response {
    let galley = ui.painter().layout_no_wrap(text.to_string(), FontId::proportional(font_size), fg);
    let w = if full_width {
        ui.available_width().max(galley.size().x + pad_x * 2.0)
    } else {
        (galley.size().x + pad_x * 2.0).max(40.0)
    };
    let (rect, resp) = ui.allocate_exact_size(vec2(w, height), Sense::click());
    let hover_t = ui.ctx().animate_bool_with_time(resp.id.with("hov"), resp.hovered(), 0.10);
    let bg = if resp.is_pointer_button_down_on() {
        blend_color(fill, hover_fill, 1.0)
    } else {
        blend_color(fill, hover_fill, hover_t)
    };
    ui.painter().rect_filled(rect, Rounding::same(rounding), bg);
    if stroke.width > 0.0 {
        ui.painter().rect_stroke(rect.shrink(0.5), Rounding::same(rounding), stroke);
    }
    let text_pos = pos2(rect.center().x - galley.size().x * 0.5, rect.center().y - galley.size().y * 0.5);
    ui.painter().galley(text_pos, galley, fg);
    resp.on_hover_cursor(egui::CursorIcon::PointingHand)
}

/// M3 Filled Pill Button (`primary` / `on_primary`, radius `999px`).
pub fn filled_btn(ui: &mut Ui, p: &M3Palette, text: &str, full_width: bool) -> Response {
    let hover = blend_color(p.primary, Color32::WHITE, 0.14);
    custom_pill_btn(
        ui,
        text,
        12.5,
        p.primary,
        hover,
        p.on_primary,
        Stroke::NONE,
        999.0,
        if full_width { 38.0 } else { 33.0 },
        16.0,
        full_width,
    )
}

/// M3 Tonal Pill Button (`primary_container` / `on_primary_container`, radius `999px`).
pub fn tonal_btn(ui: &mut Ui, p: &M3Palette, text: &str, full_width: bool) -> Response {
    let hover = blend_color(p.primary_container, p.primary, 0.14);
    custom_pill_btn(
        ui,
        text,
        12.5,
        p.primary_container,
        hover,
        p.on_primary_container,
        Stroke::NONE,
        999.0,
        if full_width { 36.0 } else { 32.0 },
        14.0,
        full_width,
    )
}

/// M3 Subtle Pill Button (`surface_lowest`, radius `999px`).
pub fn surface_pill_btn(ui: &mut Ui, p: &M3Palette, text: &str) -> Response {
    custom_pill_btn(
        ui,
        text,
        12.0,
        p.surface_lowest,
        p.surface_high,
        p.text,
        Stroke::new(0.85_f32, p.outline_variant),
        999.0,
        30.0,
        13.0,
        false,
    )
}

/// M3 Error Tonal Pill Button (`error_container` / `on_error_container`).
pub fn danger_pill_btn(ui: &mut Ui, p: &M3Palette, text: &str, full_width: bool) -> Response {
    let hover = blend_color(p.error_container, p.error, 0.16);
    custom_pill_btn(
        ui,
        text,
        12.0,
        p.error_container,
        hover,
        p.on_error_container,
        Stroke::NONE,
        999.0,
        if full_width { 36.0 } else { 30.0 },
        13.0,
        full_width,
    )
}

/// M3 Circular Icon Button (`32x32` circle, `surface_low` fill).
pub fn icon_btn(ui: &mut Ui, p: &M3Palette, icon: IconKind, tint: Color32, fill: Color32, tooltip: &str) -> Response {
    let (rect, resp) = ui.allocate_exact_size(vec2(32.0, 32.0), Sense::click());
    let hover_t = ui.ctx().animate_bool_with_time(resp.id.with("hov"), resp.hovered(), 0.10);
    let bg = blend_color(fill, p.surface_high, hover_t);
    ui.painter().circle_filled(rect.center(), 16.0, bg);
    paint_icon(ui.painter(), rect.center(), 15.0, icon, tint);
    resp.on_hover_cursor(egui::CursorIcon::PointingHand).on_hover_text(tooltip)
}

/// M3 Exact-Measured Filter / Account Chip (`secondary_container` when selected, radius `10px`).
/// Uses exact galley sizing so multiple account chips NEVER overlap or intersect edges!
pub fn filter_chip(ui: &mut Ui, p: &M3Palette, label: &str, active: bool) -> Response {
    let (fill, hover_fill, fg, stroke) = if active {
        (
            p.secondary_container,
            blend_color(p.secondary_container, p.primary, 0.10),
            p.on_secondary_container,
            Stroke::NONE,
        )
    } else {
        (
            p.surface_lowest,
            p.surface_high,
            p.text_muted,
            Stroke::new(0.85_f32, p.outline_variant),
        )
    };
    custom_pill_btn(ui, label, 12.0, fill, hover_fill, fg, stroke, 10.0, 30.0, 13.0, false)
}

/// M3 Switch (`44x26` capsule, `primary` when ON with larger white thumb, `outline` ring when OFF).
pub fn m3_switch(ui: &mut Ui, on: &mut bool, p: &M3Palette) -> Response {
    let (rect, mut resp) = ui.allocate_exact_size(vec2(44.0, 26.0), Sense::click());
    if resp.clicked() {
        *on = !*on;
        resp.mark_changed();
    }
    let anim = ui.ctx().animate_bool(resp.id, *on);
    let r = rect.height() * 0.5;
    if *on {
        ui.painter().rect_filled(rect, Rounding::same(r), p.primary);
    } else {
        ui.painter().rect_filled(rect, Rounding::same(r), p.surface_highest);
        ui.painter().rect_stroke(rect, Rounding::same(r), Stroke::new(1.5_f32, p.outline));
    }
    let knob_r = egui::lerp(7.0..=10.0, anim);
    let cx = egui::lerp((rect.left() + r)..=(rect.right() - r), anim);
    let knob_col = if *on { p.on_primary } else { p.outline };
    ui.painter().circle_filled(pos2(cx, rect.center().y), knob_r, knob_col);
    resp.on_hover_cursor(egui::CursorIcon::PointingHand)
}

/// M3 Outlined / Surface Input Field with explicit unique salt ID (fixes multi-field focus collision!).
pub fn m3_input_id(
    ui: &mut Ui,
    p: &M3Palette,
    id_salt: impl std::hash::Hash,
    value: &mut String,
    hint: &str,
    password: bool,
    mono: bool,
    desired_w: Option<f32>,
) -> Response {
    let id = ui.make_persistent_id(id_salt);
    let focused = ui.ctx().memory(|m| m.has_focus(id));
    let stroke = if focused {
        Stroke::new(1.6_f32, p.primary)
    } else {
        Stroke::new(1.0_f32, p.outline_variant)
    };
    let mut inner: Option<Response> = None;
    Frame::none()
        .fill(p.surface_lowest)
        .stroke(stroke)
        .rounding(Rounding::same(14.0))
        .inner_margin(Margin::symmetric(13.0, 9.0))
        .show(ui, |ui| {
            let w = desired_w.unwrap_or_else(|| ui.available_width());
            let mut te = egui::TextEdit::singleline(value)
                .id(id)
                .frame(false)
                .password(password)
                .desired_width(w)
                .hint_text(RichText::new(hint).color(p.text_muted));
            if mono {
                te = te.code_editor();
            }
            inner = Some(ui.add(te));
        });
    inner.unwrap()
}

/// M3 Outlined / Surface Input Field (`surface_lowest`, `outline_variant` border, `primary` ring when focused).
pub fn m3_input(ui: &mut Ui, p: &M3Palette, value: &mut String, hint: &str, password: bool, mono: bool) -> Response {
    m3_input_id(ui, p, hint, value, hint, password, mono, None)
}

/// M3 Segmented Pill Switch (`surface_container` track, `secondary_container` active pill).
pub fn segmented_pill(ui: &mut Ui, p: &M3Palette, left: &str, right: &str, is_left: bool) -> Option<bool> {
    let mut clicked = None;
    Frame::none()
        .fill(p.surface_container)
        .stroke(Stroke::new(0.75_f32, p.outline_variant))
        .rounding(Rounding::same(999.0))
        .inner_margin(Margin::same(3.0))
        .show(ui, |ui| {
            let half = (ui.available_width() - 4.0) / 2.0;
            ui.horizontal(|ui| {
                ui.spacing_mut().item_spacing.x = 4.0;
                for (lbl, active, val) in [(left, is_left, true), (right, !is_left, false)] {
                    let frame = Frame::none()
                        .fill(if active { p.secondary_container } else { Color32::TRANSPARENT })
                        .rounding(Rounding::same(999.0))
                        .inner_margin(Margin::symmetric(8.0, 6.0));
                    let resp = frame
                        .show(ui, |ui| {
                            ui.set_width((half - 16.0).max(40.0));
                            ui.vertical_centered(|ui| {
                                let txt = RichText::new(lbl)
                                    .size(12.5)
                                    .color(if active { p.on_secondary_container } else { p.text_muted });
                                ui.label(if active { txt.strong() } else { txt });
                            });
                        })
                        .response
                        .interact(Sense::click())
                        .on_hover_cursor(egui::CursorIcon::PointingHand);
                    if resp.clicked() {
                        clicked = Some(val);
                    }
                }
            });
        });
    clicked
}

/// M3 Entry List Tile (`16px` rounded, exact right-aligned badges so long titles & multi-account pills NEVER collide!).
pub fn entry_list_tile(
    ui: &mut Ui,
    p: &M3Palette,
    badge_color: Color32,
    glyph: &str,
    title: &str,
    subtitle: &str,
    favorite: bool,
    account_count: usize,
    risk_dot: Option<Color32>,
    selected: bool,
) -> Response {
    let (rect, resp) = ui.allocate_exact_size(vec2(ui.available_width(), 58.0), Sense::click());
    let hover_t = ui.ctx().animate_bool_with_time(resp.id.with("hov"), resp.hovered(), 0.10);
    let bg = if selected {
        p.secondary_container
    } else if hover_t > 0.01 {
        let [r, g, b, a] = p.hover_tint.to_array();
        Color32::from_rgba_unmultiplied(r, g, b, ((a as f32) * hover_t).round() as u8)
    } else {
        Color32::TRANSPARENT
    };
    ui.painter().rect_filled(rect, Rounding::same(16.0), bg);

    // Paint brand badge directly (zero nested child widget clipping or overlap!)
    let badge_rect = Rect::from_min_size(pos2(rect.left() + 11.0, rect.center().y - 18.0), vec2(36.0, 36.0));
    ui.painter().rect_filled(badge_rect, Rounding::same(11.0), badge_color);
    ui.painter().text(
        badge_rect.center(),
        Align2::CENTER_CENTER,
        glyph,
        FontId::proportional(13.5),
        Color32::WHITE,
    );

    // Reserve exact right-hand width for risk dot + multi-account badge pill + favorite star
    let mut right_x = rect.right() - 10.0;
    if let Some(dot_col) = risk_dot {
        right_x -= 6.0;
        ui.painter().circle_filled(pos2(right_x, rect.center().y), 4.0, dot_col);
        right_x -= 10.0;
    }
    if account_count > 1 {
        let tag = format!("{}号", account_count);
        let tag_galley = ui.painter().layout_no_wrap(tag, FontId::proportional(10.0), p.on_primary_container);
        let pill_w = tag_galley.size().x + 12.0;
        let pill_rect = Rect::from_min_size(
            pos2(right_x - pill_w, rect.top() + 10.0),
            vec2(pill_w, 18.0),
        );
        ui.painter().rect_filled(
            pill_rect,
            Rounding::same(999.0),
            if selected { p.surface_lowest } else { p.primary_container },
        );
        ui.painter().galley(
            pos2(pill_rect.center().x - tag_galley.size().x * 0.5, pill_rect.center().y - tag_galley.size().y * 0.5),
            tag_galley,
            if selected { p.primary } else { p.on_primary_container },
        );
        right_x -= pill_w + 6.0;
    }
    if favorite {
        let star_g = ui.painter().layout_no_wrap("★".into(), FontId::proportional(12.0), Color32::from_rgb(0xF5, 0x9E, 0x0B));
        ui.painter().galley(
            pos2(right_x - star_g.size().x, rect.top() + 11.0),
            star_g.clone(),
            Color32::from_rgb(0xF5, 0x9E, 0x0B),
        );
        right_x -= star_g.size().x + 5.0;
    }

    // Paint title & subtitle strictly clipped to [text_left .. right_x] so they NEVER touch right badges!
    let text_left = badge_rect.right() + 10.0;
    let title_clip = Rect::from_min_max(pos2(text_left, rect.top() + 8.0), pos2(right_x.max(text_left + 20.0), rect.center().y + 1.0));
    let sub_clip = Rect::from_min_max(pos2(text_left, rect.center().y + 1.0), pos2((rect.right() - 12.0).max(text_left + 20.0), rect.bottom() - 8.0));

    let title_col = if selected { p.on_secondary_container } else { p.text };
    let title_g = ui.painter().layout_no_wrap(title.to_string(), FontId::proportional(13.0), title_col);
    ui.painter().with_clip_rect(title_clip).galley(
        pos2(title_clip.left(), title_clip.center().y - title_g.size().y * 0.5),
        title_g,
        title_col,
    );

    let sub = if subtitle.is_empty() { "未填写用户名" } else { subtitle };
    let sub_g = ui.painter().layout_no_wrap(sub.to_string(), FontId::proportional(11.0), p.text_muted);
    ui.painter().with_clip_rect(sub_clip).galley(
        pos2(sub_clip.left(), sub_clip.center().y - sub_g.size().y * 0.5),
        sub_g,
        p.text_muted,
    );

    resp.on_hover_cursor(egui::CursorIcon::PointingHand)
}

pub fn status_pill(ui: &mut Ui, ok: bool, ok_text: &str, warn_text: &str, p: &M3Palette) {
    let (bg, fg, txt) = if ok {
        (p.success_container, p.success, ok_text)
    } else {
        (p.error_container, p.on_error_container, warn_text)
    };
    Frame::none()
        .fill(bg)
        .rounding(Rounding::same(999.0))
        .inner_margin(Margin::symmetric(10.0, 3.0))
        .show(ui, |ui| {
            ui.label(RichText::new(txt).color(fg).strong().size(11.0));
        });
}
