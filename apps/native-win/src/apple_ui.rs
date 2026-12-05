use eframe::egui::{
    self, epaint::Shadow, pos2, vec2, Align, Color32, Frame, Layout, Margin, Pos2, Rect, Response,
    RichText, Rounding, Sense, Stroke, Ui,
};

#[derive(Clone, Copy)]
pub enum IconKind {
    Shield,
    Key,
    Star,
    Globe,
    Card,
    Note,
    Trash,
    Sparkles,
    Search,
    Sun,
    Moon,
    Plus,
    Lock,
}

pub struct ApplePalette {
    pub canvas: Color32,
    pub sidebar: Color32,
    pub list_bg: Color32,
    pub surface: Color32,
    pub surface_secondary: Color32,
    pub surface_hover: Color32,
    pub border: Color32,
    pub hairline: Color32,
    pub text_primary: Color32,
    pub text_secondary: Color32,
    pub text_tertiary: Color32,
    pub accent: Color32,
    pub accent_soft: Color32,
    pub accent_ring: Color32,
    pub success: Color32,
    pub success_soft: Color32,
    pub danger: Color32,
    pub danger_soft: Color32,
    pub card_shadow: Shadow,
    pub pill_shadow: Shadow,
}

impl ApplePalette {
    pub fn get(dark: bool) -> Self {
        if dark {
            Self {
                canvas: Color32::from_rgb(20, 20, 22),
                sidebar: Color32::from_rgb(28, 28, 30),
                list_bg: Color32::from_rgb(32, 32, 35),
                surface: Color32::from_rgb(38, 38, 42),
                surface_secondary: Color32::from_rgb(48, 48, 52),
                surface_hover: Color32::from_rgba_unmultiplied(255, 255, 255, 16),
                border: Color32::from_rgba_unmultiplied(255, 255, 255, 22),
                hairline: Color32::from_rgba_unmultiplied(255, 255, 255, 16),
                text_primary: Color32::from_rgb(245, 245, 247),
                text_secondary: Color32::from_rgb(152, 152, 159),
                text_tertiary: Color32::from_rgb(108, 108, 114),
                accent: Color32::from_rgb(10, 132, 255),
                accent_soft: Color32::from_rgba_unmultiplied(10, 132, 255, 38),
                accent_ring: Color32::from_rgba_unmultiplied(10, 132, 255, 160),
                success: Color32::from_rgb(48, 209, 88),
                success_soft: Color32::from_rgba_unmultiplied(48, 209, 88, 28),
                danger: Color32::from_rgb(255, 69, 58),
                danger_soft: Color32::from_rgba_unmultiplied(255, 69, 58, 30),
                card_shadow: Shadow {
                    offset: vec2(0.0, 2.0),
                    blur: 12.0,
                    spread: 0.0,
                    color: Color32::from_rgba_unmultiplied(0, 0, 0, 55),
                },
                pill_shadow: Shadow {
                    offset: vec2(0.0, 1.0),
                    blur: 3.0,
                    spread: 0.0,
                    color: Color32::from_rgba_unmultiplied(0, 0, 0, 50),
                },
            }
        } else {
            Self {
                canvas: Color32::from_rgb(245, 245, 247),
                sidebar: Color32::from_rgb(242, 242, 245),
                list_bg: Color32::from_rgb(255, 255, 255),
                surface: Color32::from_rgb(255, 255, 255),
                surface_secondary: Color32::from_rgb(242, 242, 247),
                surface_hover: Color32::from_rgba_unmultiplied(0, 0, 0, 11),
                border: Color32::from_rgba_unmultiplied(0, 0, 0, 18),
                hairline: Color32::from_rgba_unmultiplied(0, 0, 0, 14),
                text_primary: Color32::from_rgb(29, 29, 31),
                text_secondary: Color32::from_rgb(110, 110, 115),
                text_tertiary: Color32::from_rgb(142, 142, 147),
                accent: Color32::from_rgb(0, 122, 255),
                accent_soft: Color32::from_rgba_unmultiplied(0, 122, 255, 24),
                accent_ring: Color32::from_rgba_unmultiplied(0, 122, 255, 140),
                success: Color32::from_rgb(40, 167, 69),
                success_soft: Color32::from_rgba_unmultiplied(52, 199, 89, 24),
                danger: Color32::from_rgb(255, 59, 48),
                danger_soft: Color32::from_rgba_unmultiplied(255, 59, 48, 22),
                card_shadow: Shadow {
                    offset: vec2(0.0, 2.0),
                    blur: 10.0,
                    spread: 0.0,
                    color: Color32::from_rgba_unmultiplied(0, 0, 0, 10),
                },
                pill_shadow: Shadow {
                    offset: vec2(0.0, 1.0),
                    blur: 3.0,
                    spread: 0.0,
                    color: Color32::from_rgba_unmultiplied(0, 0, 0, 18),
                },
            }
        }
    }
}

/// Applies genuine macOS Sequoia HIG defaults — eliminates ALL Dear-ImGui blue hover boxes,
/// opaque blue text selection highlights, accidental label drag-selecting, and hover expansion jumps.
pub fn apply_apple_style(ctx: &egui::Context, dark: bool) {
    let p = ApplePalette::get(dark);
    let mut style = (*ctx.style()).clone();
    style.spacing.item_spacing = vec2(8.0, 8.0);
    style.spacing.button_padding = vec2(12.0, 6.0);
    style.spacing.scroll.bar_width = 5.0;
    style.spacing.scroll.floating = true;

    // Critical native feel: UI labels should NEVER accidentally drag-select into blue boxes!
    style.interaction.selectable_labels = false;

    let mut v = if dark { egui::Visuals::dark() } else { egui::Visuals::light() };
    v.panel_fill = p.canvas;
    v.window_fill = p.surface;
    v.extreme_bg_color = p.surface_secondary;
    v.faint_bg_color = p.surface_secondary;
    v.override_text_color = Some(p.text_primary);

    // Translucent Apple text selection tint (18% opacity, NEVER solid neon blue!)
    v.selection.bg_fill = Color32::from_rgba_unmultiplied(0, 122, 255, 48);
    v.selection.stroke = Stroke::new(1.0_f32, p.accent);

    // Remove ALL ugly hover/active blue outlines and widget expansion jumps!
    v.widgets.noninteractive.rounding = Rounding::same(9.0);
    v.widgets.noninteractive.bg_stroke = Stroke::new(0.75_f32, p.hairline);
    v.widgets.noninteractive.expansion = 0.0;

    v.widgets.inactive.rounding = Rounding::same(9.0);
    v.widgets.inactive.weak_bg_fill = p.surface_secondary;
    v.widgets.inactive.bg_fill = p.surface_secondary;
    v.widgets.inactive.bg_stroke = Stroke::NONE;
    v.widgets.inactive.expansion = 0.0;

    v.widgets.hovered.rounding = Rounding::same(9.0);
    v.widgets.hovered.weak_bg_fill = p.surface_hover;
    v.widgets.hovered.bg_fill = p.surface_hover;
    v.widgets.hovered.bg_stroke = Stroke::NONE;
    v.widgets.hovered.expansion = 0.0;

    v.widgets.active.rounding = Rounding::same(9.0);
    v.widgets.active.weak_bg_fill = p.accent_soft;
    v.widgets.active.bg_fill = p.accent_soft;
    v.widgets.active.bg_stroke = Stroke::NONE;
    v.widgets.active.expansion = 0.0;

    v.widgets.open.rounding = Rounding::same(9.0);
    v.widgets.open.bg_stroke = Stroke::NONE;
    v.widgets.open.expansion = 0.0;

    style.visuals = v;
    ctx.set_style(style);
}

/// Crisp SF-Symbol-inspired geometric vector icons painted directly on GPU.
pub fn draw_icon(ui: &mut Ui, kind: IconKind, size: f32, color: Color32) {
    let (rect, _) = ui.allocate_exact_size(vec2(size, size), Sense::hover());
    let p = ui.painter();
    let c = rect.center();
    let r = size * 0.42;
    let st = Stroke::new((size * 0.105).max(1.3_f32), color);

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
            p.add(egui::Shape::closed_line(pts, st));
        }
        IconKind::Key => {
            p.circle_stroke(pos2(c.x - r * 0.38, c.y), r * 0.42, st);
            p.line_segment([pos2(c.x + r * 0.04, c.y), pos2(c.x + r * 0.95, c.y)], st);
            p.line_segment([pos2(c.x + r * 0.62, c.y), pos2(c.x + r * 0.62, c.y + r * 0.35)], st);
            p.line_segment([pos2(c.x + r * 0.9, c.y), pos2(c.x + r * 0.9, c.y + r * 0.35)], st);
        }
        IconKind::Star => {
            let mut pts = Vec::with_capacity(10);
            for i in 0..10 {
                let rad = if i % 2 == 0 { r } else { r * 0.46 };
                let ang = -std::f32::consts::FRAC_PI_2 + (i as f32) * std::f32::consts::PI / 5.0;
                pts.push(pos2(c.x + rad * ang.cos(), c.y + rad * ang.sin()));
            }
            p.add(egui::Shape::closed_line(pts, st));
        }
        IconKind::Globe => {
            p.circle_stroke(c, r, st);
            p.line_segment([pos2(c.x - r, c.y), pos2(c.x + r, c.y)], st);
            p.line_segment([pos2(c.x, c.y - r), pos2(c.x, c.y + r)], st);
        }
        IconKind::Card => {
            let box_r = Rect::from_center_size(c, vec2(r * 2.0, r * 1.45));
            p.rect_stroke(box_r, Rounding::same(2.5), st);
            p.line_segment([pos2(box_r.left(), c.y - r * 0.2), pos2(box_r.right(), c.y - r * 0.2)], st);
        }
        IconKind::Note => {
            let box_r = Rect::from_center_size(c, vec2(r * 1.5, r * 1.9));
            p.rect_stroke(box_r, Rounding::same(2.5), st);
            p.line_segment([pos2(c.x - r * 0.4, c.y - r * 0.3), pos2(c.x + r * 0.4, c.y - r * 0.3)], st);
            p.line_segment([pos2(c.x - r * 0.4, c.y + r * 0.15), pos2(c.x + r * 0.4, c.y + r * 0.15)], st);
        }
        IconKind::Trash => {
            p.line_segment([pos2(c.x - r * 0.85, c.y - r * 0.55), pos2(c.x + r * 0.85, c.y - r * 0.55)], st);
            p.line_segment([pos2(c.x - r * 0.3, c.y - r * 0.85), pos2(c.x + r * 0.3, c.y - r * 0.85)], st);
            let body = Rect::from_min_max(pos2(c.x - r * 0.62, c.y - r * 0.55), pos2(c.x + r * 0.62, c.y + r * 0.85));
            p.rect_stroke(body, Rounding::same(2.0), st);
        }
        IconKind::Sparkles => {
            p.line_segment([pos2(c.x, c.y - r), pos2(c.x, c.y + r)], st);
            p.line_segment([pos2(c.x - r, c.y), pos2(c.x + r, c.y)], st);
            let d = r * 0.55;
            p.line_segment([pos2(c.x - d, c.y - d), pos2(c.x + d, c.y + d)], st);
            p.line_segment([pos2(c.x + d, c.y - d), pos2(c.x - d, c.y + d)], st);
        }
        IconKind::Search => {
            let cc = pos2(c.x - r * 0.18, c.y - r * 0.18);
            p.circle_stroke(cc, r * 0.65, st);
            p.line_segment([pos2(cc.x + r * 0.45, cc.y + r * 0.45), pos2(c.x + r * 0.88, c.y + r * 0.88)], st);
        }
        IconKind::Sun => {
            p.circle_stroke(c, r * 0.45, st);
            for i in 0..8 {
                let a = (i as f32) * std::f32::consts::FRAC_PI_4;
                p.line_segment(
                    [pos2(c.x + r * 0.68 * a.cos(), c.y + r * 0.68 * a.sin()), pos2(c.x + r * a.cos(), c.y + r * a.sin())],
                    st,
                );
            }
        }
        IconKind::Moon => {
            p.circle_stroke(c, r * 0.72, st);
        }
        IconKind::Plus => {
            p.line_segment([pos2(c.x, c.y - r * 0.75), pos2(c.x, c.y + r * 0.75)], st);
            p.line_segment([pos2(c.x - r * 0.75, c.y), pos2(c.x + r * 0.75, c.y)], st);
        }
        IconKind::Lock => {
            let body = Rect::from_min_max(pos2(c.x - r * 0.68, c.y - r * 0.1), pos2(c.x + r * 0.68, c.y + r * 0.88));
            p.rect_stroke(body, Rounding::same(2.5), st);
            p.circle_stroke(pos2(c.x, c.y - r * 0.38), r * 0.38, st);
        }
    }
}

/// Clean macOS Sequoia inset grouped card — subtle border, soft elevation.
pub fn card_frame(p: &ApplePalette) -> Frame {
    Frame::none()
        .fill(p.surface)
        .stroke(Stroke::new(0.75_f32, p.border))
        .rounding(Rounding::same(14.0))
        .shadow(p.card_shadow)
        .inner_margin(Margin::same(18.0))
}

pub fn hairline(ui: &mut Ui, p: &ApplePalette) {
    ui.add_space(4.0);
    let (rect, _) = ui.allocate_exact_size(vec2(ui.available_width(), 1.0), Sense::hover());
    ui.painter().line_segment(
        [Pos2::new(rect.left(), rect.center().y), Pos2::new(rect.right(), rect.center().y)],
        Stroke::new(0.75_f32, p.hairline),
    );
    ui.add_space(4.0);
}

/// Authentic macOS Sequoia Toggle Switch (replaces ugly square ImGui checkboxes).
pub fn apple_switch(ui: &mut Ui, on: &mut bool, p: &ApplePalette) -> Response {
    let desired = vec2(40.0, 22.0);
    let (rect, mut resp) = ui.allocate_exact_size(desired, Sense::click());
    if resp.clicked() {
        *on = !*on;
        resp.mark_changed();
    }
    let anim = ui.ctx().animate_bool(resp.id, *on);
    let bg = if *on {
        p.success
    } else {
        p.surface_secondary
    };
    let radius = rect.height() * 0.5;
    ui.painter().rect_filled(rect, Rounding::same(radius), bg);
    if !*on {
        ui.painter().rect_stroke(rect, Rounding::same(radius), Stroke::new(0.75_f32, p.border));
    }
    let knob_r = radius - 2.5;
    let cx = egui::lerp((rect.left() + radius)..=(rect.right() - radius), anim);
    let center = pos2(cx, rect.center().y);
    ui.painter().circle_filled(center + vec2(0.0, 0.8), knob_r, Color32::from_rgba_unmultiplied(0, 0, 0, 28));
    ui.painter().circle_filled(center, knob_r, Color32::WHITE);
    resp
}

/// Clean Apple-style text input with smooth focus ring ONLY when actively focused.
pub fn apple_input(ui: &mut Ui, p: &ApplePalette, value: &mut String, hint: &str, password: bool, mono: bool) -> Response {
    let id = ui.make_persistent_id(hint);
    let focused = ui.ctx().memory(|m| m.has_focus(id));
    let fill = if focused { p.surface } else { p.surface_secondary };
    let stroke = if focused {
        Stroke::new(1.5_f32, p.accent_ring)
    } else {
        Stroke::new(0.75_f32, p.border)
    };
    let mut inner_resp: Option<Response> = None;
    Frame::none()
        .fill(fill)
        .stroke(stroke)
        .rounding(Rounding::same(10.0))
        .inner_margin(Margin::symmetric(11.0, 8.0))
        .show(ui, |ui| {
            let mut te = egui::TextEdit::singleline(value)
                .id(id)
                .frame(false)
                .password(password)
                .desired_width(ui.available_width())
                .hint_text(RichText::new(hint).color(p.text_tertiary));
            if mono {
                te = te.code_editor();
            }
            inner_resp = Some(ui.add(te));
        });
    inner_resp.unwrap()
}

/// Genuine Apple Segmented Control (macOS / iOS style).
pub fn segmented_two(ui: &mut Ui, p: &ApplePalette, left: &str, right: &str, is_left: bool) -> Option<bool> {
    let mut clicked = None;
    Frame::none()
        .fill(p.surface_secondary)
        .rounding(Rounding::same(10.0))
        .inner_margin(Margin::same(3.0))
        .show(ui, |ui| {
            let half = (ui.available_width() - 4.0) / 2.0;
            ui.horizontal(|ui| {
                ui.spacing_mut().item_spacing.x = 4.0;
                for (label, active, val) in [(left, is_left, true), (right, !is_left, false)] {
                    let frame = if active {
                        Frame::none()
                            .fill(p.surface)
                            .rounding(Rounding::same(7.5))
                            .shadow(p.pill_shadow)
                            .inner_margin(Margin::symmetric(8.0, 6.0))
                    } else {
                        Frame::none()
                            .fill(Color32::TRANSPARENT)
                            .rounding(Rounding::same(7.5))
                            .inner_margin(Margin::symmetric(8.0, 6.0))
                    };
                    let resp = frame
                        .show(ui, |ui| {
                            ui.set_width((half - 16.0).max(40.0));
                            ui.vertical_centered(|ui| {
                                let txt = RichText::new(label)
                                    .size(12.5)
                                    .color(if active { p.text_primary } else { p.text_secondary });
                                ui.label(if active { txt.strong() } else { txt });
                            });
                        })
                        .response
                        .interact(Sense::click());
                    if resp.clicked() {
                        clicked = Some(val);
                    }
                }
            });
        });
    clicked
}

pub fn primary_btn(ui: &mut Ui, p: &ApplePalette, text: &str, full_width: bool) -> Response {
    let btn = egui::Button::new(RichText::new(text).color(Color32::WHITE).strong().size(13.0))
        .fill(p.accent)
        .stroke(Stroke::NONE)
        .rounding(Rounding::same(10.0));
    if full_width {
        ui.add_sized([ui.available_width(), 38.0], btn)
    } else {
        ui.add_sized([0.0, 32.0], btn)
    }
}

pub fn secondary_btn(ui: &mut Ui, p: &ApplePalette, text: &str) -> Response {
    ui.add_sized(
        [0.0, 31.0],
        egui::Button::new(RichText::new(text).color(p.text_primary).size(12.5))
            .fill(p.surface_secondary)
            .stroke(Stroke::new(0.75_f32, p.border))
            .rounding(Rounding::same(9.0)),
    )
}

pub fn danger_btn(ui: &mut Ui, p: &ApplePalette, text: &str, full_width: bool) -> Response {
    let btn = egui::Button::new(RichText::new(text).color(p.danger).strong().size(12.5))
        .fill(p.danger_soft)
        .stroke(Stroke::NONE)
        .rounding(Rounding::same(9.0));
    if full_width {
        ui.add_sized([ui.available_width(), 34.0], btn)
    } else {
        ui.add_sized([0.0, 31.0], btn)
    }
}

pub fn pill_chip(ui: &mut Ui, p: &ApplePalette, text: &str, active: bool) -> Response {
    let (fill, txt, stroke) = if active {
        (p.accent, Color32::WHITE, Stroke::NONE)
    } else {
        (p.surface, p.text_primary, Stroke::new(0.75_f32, p.border))
    };
    ui.add_sized(
        [0.0, 28.0],
        egui::Button::new(RichText::new(text).color(txt).strong().size(12.0))
            .fill(fill)
            .stroke(stroke)
            .rounding(Rounding::same(999.0)),
    )
}

pub fn nav_row(ui: &mut Ui, p: &ApplePalette, icon: IconKind, label: &str, count: Option<usize>, active: bool) -> Response {
    let (rect, resp) = ui.allocate_exact_size(vec2(ui.available_width(), 31.0), Sense::click());
    let bg = if active {
        p.accent_soft
    } else if resp.hovered() {
        p.surface_hover
    } else {
        Color32::TRANSPARENT
    };
    ui.painter().rect_filled(rect, Rounding::same(8.0), bg);

    let fg = if active { p.accent } else { p.text_primary };
    let icon_col = if active { p.accent } else { p.text_secondary };
    let inner = rect.shrink2(vec2(10.0, 0.0));
    ui.allocate_new_ui(egui::UiBuilder::new().max_rect(inner), |ui| {
        ui.with_layout(Layout::left_to_right(Align::Center), |ui| {
            draw_icon(ui, icon, 14.5, icon_col);
            ui.add_space(2.0);
            let txt = RichText::new(label).color(fg).size(13.0);
            ui.label(if active { txt.strong() } else { txt });
            if let Some(c) = count {
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    ui.label(RichText::new(c.to_string()).size(11.5).color(if active { p.accent } else { p.text_tertiary }));
                });
            }
        });
    });
    resp
}

/// Clean macOS Passwords service list item with smooth hover and soft selection tint (zero box borders!).
pub fn service_list_row(
    ui: &mut Ui,
    p: &ApplePalette,
    badge_color: Color32,
    glyph: &str,
    title: &str,
    subtitle: &str,
    account_count: usize,
    selected: bool,
) -> Response {
    let (rect, resp) = ui.allocate_exact_size(vec2(ui.available_width(), 54.0), Sense::click());
    let bg = if selected {
        p.accent_soft
    } else if resp.hovered() {
        p.surface_hover
    } else {
        Color32::TRANSPARENT
    };
    ui.painter().rect_filled(rect, Rounding::same(10.0), bg);

    let inner = rect.shrink2(vec2(10.0, 8.0));
    ui.allocate_new_ui(egui::UiBuilder::new().max_rect(inner), |ui| {
        ui.horizontal_centered(|ui| {
            let (badge_rect, _) = ui.allocate_exact_size(vec2(34.0, 34.0), Sense::hover());
            ui.painter().rect_filled(badge_rect, Rounding::same(9.0), badge_color);
            ui.painter().text(
                badge_rect.center(),
                egui::Align2::CENTER_CENTER,
                glyph,
                egui::FontId::proportional(13.0),
                Color32::WHITE,
            );
            ui.add_space(4.0);
            ui.vertical(|ui| {
                ui.spacing_mut().item_spacing.y = 2.0;
                ui.horizontal(|ui| {
                    ui.label(
                        RichText::new(title)
                            .size(13.5)
                            .strong()
                            .color(if selected { p.accent } else { p.text_primary }),
                    );
                    if account_count > 1 {
                        ui.label(RichText::new(format!("· {}号", account_count)).size(11.0).color(p.accent));
                    }
                });
                let sub = if subtitle.is_empty() { "未填写用户名" } else { subtitle };
                ui.label(RichText::new(sub).size(11.5).color(p.text_secondary));
            });
        });
    });
    resp
}

pub fn status_pill(ui: &mut Ui, ok: bool, ok_text: &str, warn_text: &str, p: &ApplePalette) {
    let (bg, fg, txt) = if ok {
        (p.success_soft, p.success, ok_text)
    } else {
        (p.danger_soft, p.danger, warn_text)
    };
    Frame::none()
        .fill(bg)
        .rounding(Rounding::same(999.0))
        .inner_margin(Margin::symmetric(9.0, 3.0))
        .show(ui, |ui| {
            ui.label(RichText::new(txt).color(fg).strong().size(11.0));
        });
}
