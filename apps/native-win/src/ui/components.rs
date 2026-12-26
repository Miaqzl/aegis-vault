use crate::ui::spring::lerp_color;
use crate::ui::theme::{badge_box_style, Palette};
use iced::font::Weight;
use iced::widget::canvas::{self, Canvas, Geometry, Path, Stroke};
use iced::widget::{container, rich_text, row, span, svg, text, Column, Row, Space};
use iced::{Alignment, Color, Element, Font, Length, Point, Rectangle, Renderer, Size, Theme};
use std::sync::OnceLock;

const MONO_BOLD: Font = Font {
    weight: Weight::Semibold,
    ..Font::MONOSPACE
};

/// Crisp embedded Lucide-inspired vector SVG icons (pre-cached OnceLock handles for zero per-frame hashing).
#[derive(Debug, Clone, Copy)]
#[repr(usize)]
pub enum Icon {
    Shield = 0,
    Key,
    Star,
    Search,
    Plus,
    Lock,
    Copy,
    Check,
    Eye,
    EyeOff,
    Refresh,
    Settings,
    Trash,
    Sparkles,
    Smartphone,
    Maximize,
    Sun,
    Moon,
    Zap,
    AlertTriangle,
    Edit,
    Fingerprint,
    Download,
    Upload,
    WinMinimize,
    WinMaximize,
    WinRestore,
    WinClose,
}

impl Icon {
    const ALL: [Icon; 28] = [
        Icon::Shield,
        Icon::Key,
        Icon::Star,
        Icon::Search,
        Icon::Plus,
        Icon::Lock,
        Icon::Copy,
        Icon::Check,
        Icon::Eye,
        Icon::EyeOff,
        Icon::Refresh,
        Icon::Settings,
        Icon::Trash,
        Icon::Sparkles,
        Icon::Smartphone,
        Icon::Maximize,
        Icon::Sun,
        Icon::Moon,
        Icon::Zap,
        Icon::AlertTriangle,
        Icon::Edit,
        Icon::Fingerprint,
        Icon::Download,
        Icon::Upload,
        Icon::WinMinimize,
        Icon::WinMaximize,
        Icon::WinRestore,
        Icon::WinClose,
    ];

    fn svg_bytes(self) -> &'static [u8] {
        match self {
            Icon::Shield => br#"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"/></svg>"#,
            Icon::Key => br#"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><circle cx="7.5" cy="15.5" r="5.5"/><path d="m21 2-9.6 9.6"/><path d="m15.5 7.5 3 3L22 7l-3-3"/></svg>"#,
            Icon::Star => br#"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><polygon points="12 2 15.09 8.26 22 9.27 17 14.14 18.18 21.02 12 17.77 5.82 21.02 7 14.14 2 9.27 8.91 8.26 12 2"/></svg>"#,
            Icon::Search => br#"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><circle cx="11" cy="11" r="8"/><path d="m21 21-4.3-4.3"/></svg>"#,
            Icon::Plus => br#"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round"><path d="M5 12h14"/><path d="M12 5v14"/></svg>"#,
            Icon::Lock => br#"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><rect width="18" height="11" x="3" y="11" rx="2" ry="2"/><path d="M7 11V7a5 5 0 0 1 10 0v4"/></svg>"#,
            Icon::Copy => br#"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><rect width="14" height="14" x="8" y="8" rx="2" ry="2"/><path d="M4 16c-1.1 0-2-.9-2-2V4c0-1.1.9-2 2-2h10c1.1 0 2 .9 2 2"/></svg>"#,
            Icon::Check => br#"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.5" stroke-linecap="round" stroke-linejoin="round"><path d="M20 6 9 17l-5-5"/></svg>"#,
            Icon::Eye => br#"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M2 12s3-7 10-7 10 7 10 7-3 7-10 7-10-7-10-7Z"/><circle cx="12" cy="12" r="3"/></svg>"#,
            Icon::EyeOff => br#"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M9.88 9.88a3 3 0 1 0 4.24 4.24"/><path d="M10.73 5.08A10.43 10.43 0 0 1 12 5c7 0 10 7 10 7a13.16 13.16 0 0 1-1.67 2.68"/><path d="M6.61 6.61A13.526 13.526 0 0 0 2 12s3 7 10 7a9.74 9.74 0 0 0 5.39-1.61"/><line x1="2" x2="22" y1="2" y2="22"/></svg>"#,
            Icon::Refresh => br#"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M3 12a9 9 0 0 1 9-9 9.75 9.75 0 0 1 6.74 2.74L21 8"/><path d="M21 3v5h-5"/><path d="M21 12a9 9 0 0 1-9 9 9.75 9.75 0 0 1-6.74-2.74L3 16"/><path d="M8 16H3v5"/></svg>"#,
            Icon::Settings => br#"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><circle cx="12" cy="12" r="3"/><path d="M19.4 15a1.65 1.65 0 0 0 .33 1.82l.06.06a2 2 0 1 1-2.83 2.83l-.06-.06a1.65 1.65 0 0 0-1.82-.33 1.65 1.65 0 0 0-1 1.51V21a2 2 0 1 1-4 0v-.09A1.65 1.65 0 0 0 9 19.4a1.65 1.65 0 0 0-1.82.33l-.06.06a2 2 0 1 1-2.83-2.83l.06-.06a1.65 1.65 0 0 0 .33-1.82 1.65 1.65 0 0 0-1.51-1H3a2 2 0 1 1 0-4h.09A1.65 1.65 0 0 0 4.6 9a1.65 1.65 0 0 0-.33-1.82l-.06-.06a2 2 0 1 1 2.83-2.83l.06.06a1.65 1.65 0 0 0 1.82.33H9a1.65 1.65 0 0 0 1-1.51V3a2 2 0 1 1 4 0v.09a1.65 1.65 0 0 0 1 1.51 1.65 1.65 0 0 0 1.82-.33l.06-.06a2 2 0 1 1 2.83 2.83l-.06.06a1.65 1.65 0 0 0-.33 1.82V9c.26.604.852.997 1.51 1H21a2 2 0 1 1 0 4h-.09a1.65 1.65 0 0 0-1.51 1Z"/></svg>"#,
            Icon::Trash => br#"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M3 6h18"/><path d="M19 6v14c0 1-1 2-2 2H7c-1 0-2-1-2-2V6"/><path d="M8 6V4c0-1 1-2 2-2h4c1 0 2 1 2 2v2"/></svg>"#,
            Icon::Sparkles => br#"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="m12 3-1.9 5.8a2 2 0 0 1-1.3 1.3L3 12l5.8 1.9a2 2 0 0 1 1.3 1.3L12 21l1.9-5.8a2 2 0 0 1 1.3-1.3L21 12l-5.8-1.9a2 2 0 0 1-1.3-1.3L12 3Z"/></svg>"#,
            Icon::Smartphone => br#"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><rect width="14" height="20" x="5" y="2" rx="2" ry="2"/><path d="M12 18h.01"/></svg>"#,
            Icon::Maximize => br#"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M8 3H5a2 2 0 0 0-2 2v3"/><path d="M21 8V5a2 2 0 0 0-2-2h-3"/><path d="M3 16v3a2 2 0 0 0 2 2h3"/><path d="M16 21h3a2 2 0 0 0 2-2v-3"/></svg>"#,
            Icon::Sun => br#"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><circle cx="12" cy="12" r="4"/><path d="M12 2v2"/><path d="M12 20v2"/><path d="m4.93 4.93 1.41 1.41"/><path d="m17.66 17.66 1.41 1.41"/><path d="M2 12h2"/><path d="M20 12h2"/><path d="m6.34 17.66-1.41 1.41"/><path d="m19.07 4.93-1.41 1.41"/></svg>"#,
            Icon::Moon => br#"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M12 3a6 6 0 0 0 9 9 9 9 0 1 1-9-9Z"/></svg>"#,
            Icon::Zap => br#"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><polygon points="13 2 3 14 12 14 11 22 21 10 12 10 13 2"/></svg>"#,
            Icon::AlertTriangle => br#"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="m21.73 18-8-14a2 2 0 0 0-3.48 0l-8 14A2 2 0 0 0 4 21h16a2 2 0 0 0 1.73-3Z"/><path d="M12 9v4"/><path d="M12 17h.01"/></svg>"#,
            Icon::Edit => br#"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M17 3a2.85 2.83 0 1 1 4 4L7.5 20.5 2 22l1.5-5.5Z"/></svg>"#,
            Icon::Fingerprint => br#"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><rect width="18" height="18" x="3" y="3" rx="3"/><circle cx="8" cy="8" r="1"/><circle cx="12" cy="8" r="1"/><circle cx="16" cy="8" r="1"/><circle cx="8" cy="12" r="1"/><circle cx="12" cy="12" r="1"/><circle cx="16" cy="12" r="1"/><circle cx="12" cy="16" r="1"/></svg>"#,
            Icon::Download => br#"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M21 15v4a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2v-4"/><polyline points="7 10 12 15 17 10"/><line x1="12" x2="12" y1="15" y2="3"/></svg>"#,
            Icon::Upload => br#"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M21 15v4a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2v-4"/><polyline points="17 8 12 3 7 8"/><line x1="12" x2="12" y1="3" y2="15"/></svg>"#,
            Icon::WinMinimize => br#"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 16 16" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round"><line x1="3" y1="8.5" x2="13" y2="8.5"/></svg>"#,
            Icon::WinMaximize => br#"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 16 16" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linejoin="round"><rect x="3" y="3" width="10" height="10" rx="1.6"/></svg>"#,
            Icon::WinRestore => br#"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 16 16" fill="none" stroke="currentColor" stroke-width="1.45" stroke-linejoin="round"><rect x="2.8" y="4.8" width="8.4" height="8.4" rx="1.4"/><path d="M5.2 4.8V3.6A1.2 1.2 0 0 1 6.4 2.4h6a1.2 1.2 0 0 1 1.2 1.2v6a1.2 1.2 0 0 1-1.2 1.2h-1.2"/></svg>"#,
            Icon::WinClose => br#"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 16 16" fill="none" stroke="currentColor" stroke-width="1.7" stroke-linecap="round"><line x1="3.5" y1="3.5" x2="12.5" y2="12.5"/><line x1="12.5" y1="3.5" x2="3.5" y2="12.5"/></svg>"#,
        }
    }

    fn handle(self) -> svg::Handle {
        static CACHE: OnceLock<[svg::Handle; 28]> = OnceLock::new();
        let table =
            CACHE.get_or_init(|| Icon::ALL.map(|ic| svg::Handle::from_memory(ic.svg_bytes())));
        table[self as usize].clone()
    }
}

pub fn icon_svg<'a, M: 'a>(kind: Icon, size: f32, color: Color) -> Element<'a, M> {
    svg(kind.handle())
        .width(size)
        .height(size)
        .style(move |_, _| svg::Style { color: Some(color) })
        .into()
}

/// 1Password / Proton Pass-style syntax-colored monospace password display:
/// Letters -> neutral high-contrast, Digits -> Cyan/Blue, Symbols -> Coral/Amber.
pub fn color_coded_password<'a, M: Clone + 'static>(
    pw: &str,
    p: Palette,
    size: f32,
) -> Element<'a, M> {
    let mut spans: Vec<iced::widget::text::Span<'a, M>> = Vec::with_capacity(pw.len());
    for ch in pw.chars() {
        let color = if ch.is_ascii_digit() {
            p.digit_accent
        } else if !ch.is_ascii_alphabetic() {
            p.symbol_accent
        } else {
            p.text
        };
        spans.push(span(ch.to_string()).font(MONO_BOLD).size(size).color(color));
    }
    rich_text(spans).into()
}

/// Large Type character-indexed grid for reading complex passwords aloud or typing on BIOS/TV/phone.
pub fn large_type_grid<'a, M: 'a>(pw: &str, p: Palette) -> Element<'a, M> {
    let chars: Vec<char> = pw.chars().collect();
    let mut col = Column::new().spacing(8);
    for (row_idx, chunk) in chars.chunks(8).enumerate() {
        let mut r = Row::new().spacing(6);
        for (i, &ch) in chunk.iter().enumerate() {
            let idx = row_idx * 8 + i + 1;
            let color = if ch.is_ascii_digit() {
                p.digit_accent
            } else if !ch.is_ascii_alphabetic() {
                p.symbol_accent
            } else {
                p.text
            };
            let cell = container(
                Column::new()
                    .align_x(Alignment::Center)
                    .spacing(2)
                    .push(text(ch.to_string()).font(MONO_BOLD).size(24).color(color))
                    .push(text(format!("{}", idx)).size(10).color(p.text_muted)),
            )
            .width(46)
            .padding([6, 4])
            .style(badge_box_style(p.surface_elevated, 10.0));
            r = r.push(cell);
        }
        col = col.push(r);
    }
    col.into()
}

/// Smooth 60fps Canvas circular TOTP countdown ring (morphs Accent -> Amber -> Danger in final 5s).
pub struct TotpRing {
    pub fraction: f32,
    pub secs_left: u64,
    pub palette: Palette,
}

impl<M> canvas::Program<M> for TotpRing {
    type State = ();

    fn draw(
        &self,
        _state: &Self::State,
        renderer: &Renderer,
        _theme: &Theme,
        bounds: Rectangle,
        _cursor: iced::mouse::Cursor,
    ) -> Vec<Geometry> {
        let mut frame = canvas::Frame::new(renderer, bounds.size());
        let center = Point::new(bounds.width / 2.0, bounds.height / 2.0);
        let radius = (bounds.width.min(bounds.height) / 2.0) - 3.5;

        // Track ring
        let track = Path::circle(center, radius);
        frame.stroke(
            &track,
            Stroke::default()
                .with_width(3.2)
                .with_color(self.palette.border_strong),
        );

        // Smooth color interpolation for danger zone (< 7s)
        let ring_color = if self.secs_left <= 5 {
            self.palette.danger
        } else if self.secs_left <= 9 {
            lerp_color(
                self.palette.warning,
                self.palette.primary,
                (self.secs_left - 5) as f32 / 4.0,
            )
        } else {
            self.palette.primary
        };

        // Smooth arc sweeping clockwise from 12 o'clock
        let frac = self.fraction.clamp(0.0, 1.0);
        if frac > 0.005 {
            let steps = ((frac * 48.0).ceil() as usize).max(2);
            let start_ang = -std::f32::consts::FRAC_PI_2;
            let sweep = std::f32::consts::TAU * frac;
            let arc = Path::new(|b| {
                for i in 0..=steps {
                    let a = start_ang + sweep * (i as f32 / steps as f32);
                    let pt = Point::new(center.x + radius * a.cos(), center.y + radius * a.sin());
                    if i == 0 {
                        b.move_to(pt);
                    } else {
                        b.line_to(pt);
                    }
                }
            });
            frame.stroke(
                &arc,
                Stroke::default()
                    .with_width(3.4)
                    .with_color(ring_color)
                    .with_line_cap(canvas::LineCap::Round),
            );
        }

        // Centered countdown seconds
        frame.fill_text(canvas::Text {
            content: format!("{}s", self.secs_left),
            position: center,
            color: if self.secs_left <= 5 {
                self.palette.danger
            } else {
                self.palette.text
            },
            size: 11.0.into(),
            font: MONO_BOLD,
            horizontal_alignment: iced::alignment::Horizontal::Center,
            vertical_alignment: iced::alignment::Vertical::Center,
            ..Default::default()
        });

        vec![frame.into_geometry()]
    }
}

pub fn totp_ring_widget<'a, M: 'a>(fraction: f32, secs_left: u64, p: Palette) -> Element<'a, M> {
    Canvas::new(TotpRing {
        fraction,
        secs_left,
        palette: p,
    })
    .width(42)
    .height(42)
    .into()
}

/// Smooth spring-interpolated strength / clipboard countdown horizontal progress bar.
pub struct ProgressBarCanvas {
    pub progress: f32,
    pub fill: Color,
    pub track: Color,
}

impl<M> canvas::Program<M> for ProgressBarCanvas {
    type State = ();

    fn draw(
        &self,
        _state: &Self::State,
        renderer: &Renderer,
        _theme: &Theme,
        bounds: Rectangle,
        _cursor: iced::mouse::Cursor,
    ) -> Vec<Geometry> {
        let mut frame = canvas::Frame::new(renderer, bounds.size());
        let h = bounds.height;
        let bg = Path::rounded_rectangle(Point::ORIGIN, bounds.size(), (h / 2.0).into());
        frame.fill(&bg, self.track);

        let w = (bounds.width * self.progress.clamp(0.0, 1.0)).max(0.0);
        if w > 1.0 {
            let fg = Path::rounded_rectangle(Point::ORIGIN, Size::new(w, h), (h / 2.0).into());
            frame.fill(&fg, self.fill);
        }
        vec![frame.into_geometry()]
    }
}

pub fn progress_bar<'a, M: 'a>(
    progress: f32,
    fill: Color,
    track: Color,
    height: f32,
) -> Element<'a, M> {
    Canvas::new(ProgressBarCanvas {
        progress,
        fill,
        track,
    })
    .width(Length::Fill)
    .height(height)
    .into()
}

pub fn status_pill<'a, M: 'a>(label: impl Into<String>, fg: Color, bg: Color) -> Element<'a, M> {
    container(text(label.into()).size(11).color(fg))
        .padding([3, 10])
        .style(badge_box_style(bg, 999.0))
        .into()
}

pub fn brand_squircle<'a, M: 'a>(bg: Color, glyph: &str, size: f32) -> Element<'a, M> {
    container(
        text(glyph.to_string())
            .size((size * 0.42).round())
            .color(Color::WHITE),
    )
    .width(size)
    .height(size)
    .align_x(Alignment::Center)
    .align_y(Alignment::Center)
    .style(badge_box_style(bg, (size * 0.28).round()))
    .into()
}

pub fn kv_status_row<'a, M: 'a>(
    title: &'a str,
    ok: bool,
    ok_label: &'a str,
    warn_label: &'a str,
    p: Palette,
) -> Element<'a, M> {
    let pill = if ok {
        status_pill(ok_label, p.success, p.success_bg)
    } else {
        status_pill(warn_label, p.danger, p.danger_bg)
    };
    row![
        text(title).size(13).color(p.text),
        Space::with_width(Length::Fill),
        pill,
    ]
    .align_y(Alignment::Center)
    .into()
}
