use crate::i18n::{t, Lang};
use iced::widget::{button, container, text_editor, text_input};
use iced::{Background, Border, Color, Shadow, Theme};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum M3Seed {
    PureWhite,
    Indigo,
    Ocean,
    Sage,
    Terracotta,
}

impl M3Seed {
    pub const ALL: [M3Seed; 5] = [
        M3Seed::PureWhite,
        M3Seed::Ocean,
        M3Seed::Indigo,
        M3Seed::Sage,
        M3Seed::Terracotta,
    ];

    pub fn label(self, lang: Lang) -> &'static str {
        match self {
            M3Seed::PureWhite => t(lang, "theme.pure_white"),
            M3Seed::Indigo => t(lang, "theme.indigo"),
            M3Seed::Ocean => t(lang, "theme.ocean"),
            M3Seed::Sage => t(lang, "theme.sage"),
            M3Seed::Terracotta => t(lang, "theme.terracotta"),
        }
    }

    pub fn key(self) -> &'static str {
        match self {
            M3Seed::PureWhite => "PureWhite",
            M3Seed::Indigo => "Indigo",
            M3Seed::Ocean => "Ocean",
            M3Seed::Sage => "Sage",
            M3Seed::Terracotta => "Terracotta",
        }
    }

    pub fn from_key(s: &str) -> Self {
        match s {
            "Indigo" => M3Seed::Indigo,
            "Ocean" => M3Seed::Ocean,
            "Sage" => M3Seed::Sage,
            "Terracotta" => M3Seed::Terracotta,
            _ => M3Seed::PureWhite,
        }
    }

    pub fn swatch(self) -> Color {
        match self {
            M3Seed::PureWhite => rgb(0xFF, 0xFF, 0xFF),
            M3Seed::Ocean => rgb(0x25, 0x63, 0xEB),
            M3Seed::Indigo => rgb(0x5E, 0x6A, 0xD2),
            M3Seed::Sage => rgb(0x2E, 0x7D, 0x5B),
            M3Seed::Terracotta => rgb(0xA8, 0x5D, 0x38),
        }
    }
}

pub const fn rgb(r: u8, g: u8, b: u8) -> Color {
    Color::from_rgb(r as f32 / 255.0, g as f32 / 255.0, b as f32 / 255.0)
}

pub const fn rgba(r: u8, g: u8, b: u8, a: f32) -> Color {
    Color::from_rgba(r as f32 / 255.0, g as f32 / 255.0, b as f32 / 255.0, a)
}

#[derive(Debug, Clone, Copy)]
pub struct Palette {
    pub primary: Color,
    pub on_primary: Color,
    pub primary_container: Color,
    pub on_primary_container: Color,
    pub secondary_container: Color,
    pub on_secondary_container: Color,
    pub surface_base: Color,
    pub surface_rail: Color,
    pub surface_card: Color,
    pub surface_elevated: Color,
    pub surface_input: Color,
    pub border_subtle: Color,
    pub border_strong: Color,
    pub text: Color,
    pub text_muted: Color,
    pub digit_accent: Color,
    pub symbol_accent: Color,
    pub success: Color,
    pub success_bg: Color,
    pub warning: Color,
    pub danger: Color,
    pub danger_bg: Color,
    pub hover_bg: Color,
}

impl Palette {
    /// Curated, eye-friendly desktop themes with full tonal surface harmony (zero clashing neons):
    /// 1. PureWhite  - Crisp Apple/Notion pure white & neutral graphite
    /// 2. Ocean      - Calm 1Password/macOS cobalt blue on mist-blue canvas
    /// 3. Indigo     - Linear-inspired muted slate-violet
    /// 4. Sage       - Organic eucalyptus paper-mint
    /// 5. Terracotta - Warm editorial sand & espresso
    pub fn get(seed: M3Seed, dark: bool) -> Self {
        match (seed, dark) {
            // ===== 1. PURE WHITE (Default) =====
            (M3Seed::PureWhite, false) => Self {
                primary: rgb(0x24, 0x29, 0x2F),
                on_primary: Color::WHITE,
                primary_container: rgb(0xF3, 0xF4, 0xF6),
                on_primary_container: rgb(0x1F, 0x23, 0x28),
                secondary_container: rgb(0xEA, 0xEE, 0xF2),
                on_secondary_container: rgb(0x11, 0x18, 0x27),
                surface_base: Color::WHITE,
                surface_rail: rgb(0xF8, 0xF9, 0xFA),
                surface_card: Color::WHITE,
                surface_elevated: rgb(0xF6, 0xF8, 0xFA),
                surface_input: Color::WHITE,
                border_subtle: rgb(0xE5, 0xE7, 0xEB),
                border_strong: rgb(0xD0, 0xD7, 0xDE),
                text: rgb(0x11, 0x18, 0x27),
                text_muted: rgb(0x4B, 0x55, 0x63),
                digit_accent: rgb(0x09, 0x69, 0xDA),
                symbol_accent: rgb(0xB4, 0x53, 0x09),
                success: rgb(0x1A, 0x7F, 0x37),
                success_bg: rgb(0xDC, 0xFC, 0xE7),
                warning: rgb(0x9A, 0x67, 0x00),
                danger: rgb(0xCF, 0x22, 0x2E),
                danger_bg: rgb(0xFF, 0xEB, 0xE9),
                hover_bg: rgb(0xF3, 0xF4, 0xF6),
            },
            (M3Seed::PureWhite, true) => Self {
                primary: rgb(0xE6, 0xED, 0xF3),
                on_primary: rgb(0x11, 0x13, 0x17),
                primary_container: rgb(0x21, 0x26, 0x2D),
                on_primary_container: rgb(0xE6, 0xED, 0xF3),
                secondary_container: rgb(0x26, 0x2C, 0x36),
                on_secondary_container: rgb(0xF0, 0xF6, 0xFC),
                surface_base: rgb(0x11, 0x13, 0x17),
                surface_rail: rgb(0x16, 0x19, 0x1F),
                surface_card: rgb(0x1B, 0x1F, 0x26),
                surface_elevated: rgb(0x22, 0x27, 0x30),
                surface_input: rgb(0x14, 0x17, 0x1D),
                border_subtle: rgb(0x29, 0x2E, 0x37),
                border_strong: rgb(0x3B, 0x42, 0x4F),
                text: rgb(0xE6, 0xED, 0xF3),
                text_muted: rgb(0x8D, 0x96, 0xA0),
                digit_accent: rgb(0x79, 0xC0, 0xFF),
                symbol_accent: rgb(0xF2, 0xA3, 0x65),
                success: rgb(0x3F, 0xB9, 0x50),
                success_bg: rgba(0x2E, 0xA0, 0x43, 0.16),
                warning: rgb(0xD2, 0x99, 0x22),
                danger: rgb(0xF8, 0x51, 0x49),
                danger_bg: rgba(0xF8, 0x51, 0x49, 0.16),
                hover_bg: rgba(255, 255, 255, 0.05),
            },

            // ===== 2. COBALT BLUE (1Password / macOS inspired) =====
            (M3Seed::Ocean, false) => Self {
                primary: rgb(0x25, 0x63, 0xEB),
                on_primary: Color::WHITE,
                primary_container: rgb(0xEB, 0xF2, 0xFF),
                on_primary_container: rgb(0x1E, 0x40, 0xAF),
                secondary_container: rgb(0xE0, 0xEC, 0xFF),
                on_secondary_container: rgb(0x1D, 0x4E, 0xD8),
                surface_base: rgb(0xF9, 0xFB, 0xFE),
                surface_rail: rgb(0xF1, 0xF5, 0xFB),
                surface_card: Color::WHITE,
                surface_elevated: rgb(0xF4, 0xF7, 0xFC),
                surface_input: Color::WHITE,
                border_subtle: rgb(0xDF, 0xE7, 0xF3),
                border_strong: rgb(0xC3, 0xD3, 0xE9),
                text: rgb(0x0F, 0x17, 0x2A),
                text_muted: rgb(0x47, 0x55, 0x69),
                digit_accent: rgb(0x1D, 0x4E, 0xD8),
                symbol_accent: rgb(0xB4, 0x53, 0x09),
                success: rgb(0x16, 0x80, 0x4A),
                success_bg: rgb(0xDC, 0xFC, 0xE7),
                warning: rgb(0xB4, 0x69, 0x0E),
                danger: rgb(0xDC, 0x26, 0x26),
                danger_bg: rgb(0xFE, 0xE2, 0xE2),
                hover_bg: rgb(0xEC, 0xF2, 0xFA),
            },
            (M3Seed::Ocean, true) => Self {
                primary: rgb(0x60, 0xA5, 0xFA),
                on_primary: rgb(0x0B, 0x19, 0x2C),
                primary_container: rgb(0x1B, 0x2C, 0x47),
                on_primary_container: rgb(0xDB, 0xEA, 0xFE),
                secondary_container: rgb(0x1E, 0x33, 0x52),
                on_secondary_container: rgb(0xE0, 0xF2, 0xFE),
                surface_base: rgb(0x0E, 0x13, 0x1D),
                surface_rail: rgb(0x13, 0x1A, 0x27),
                surface_card: rgb(0x18, 0x21, 0x31),
                surface_elevated: rgb(0x1F, 0x2A, 0x3E),
                surface_input: rgb(0x11, 0x17, 0x23),
                border_subtle: rgb(0x25, 0x32, 0x48),
                border_strong: rgb(0x36, 0x48, 0x66),
                text: rgb(0xE8, 0xF0, 0xFA),
                text_muted: rgb(0x8E, 0x9F, 0xB8),
                digit_accent: rgb(0x7D, 0xC4, 0xFF),
                symbol_accent: rgb(0xF2, 0xA3, 0x65),
                success: rgb(0x4A, 0xDE, 0x80),
                success_bg: rgba(0x22, 0xC5, 0x5E, 0.16),
                warning: rgb(0xFB, 0xBF, 0x24),
                danger: rgb(0xF8, 0x71, 0x71),
                danger_bg: rgba(0xEF, 0x44, 0x44, 0.16),
                hover_bg: rgba(255, 255, 255, 0.05),
            },

            // ===== 3. SLATE VIOLET (Linear calm indigo) =====
            (M3Seed::Indigo, false) => Self {
                primary: rgb(0x5E, 0x6A, 0xD2),
                on_primary: Color::WHITE,
                primary_container: rgb(0xEE, 0xF0, 0xFC),
                on_primary_container: rgb(0x3C, 0x45, 0x99),
                secondary_container: rgb(0xE6, 0xE9, 0xFA),
                on_secondary_container: rgb(0x36, 0x3F, 0x8E),
                surface_base: rgb(0xFA, 0xFA, 0xFD),
                surface_rail: rgb(0xF3, 0xF4, 0xFA),
                surface_card: Color::WHITE,
                surface_elevated: rgb(0xF6, 0xF6, 0xFC),
                surface_input: Color::WHITE,
                border_subtle: rgb(0xE3, 0xE5, 0xF2),
                border_strong: rgb(0xCA, 0xCE, 0xE6),
                text: rgb(0x13, 0x15, 0x24),
                text_muted: rgb(0x4C, 0x51, 0x6B),
                digit_accent: rgb(0x43, 0x55, 0xC8),
                symbol_accent: rgb(0xB4, 0x53, 0x09),
                success: rgb(0x16, 0x80, 0x4A),
                success_bg: rgb(0xDC, 0xFC, 0xE7),
                warning: rgb(0xB4, 0x69, 0x0E),
                danger: rgb(0xDC, 0x26, 0x26),
                danger_bg: rgb(0xFE, 0xE2, 0xE2),
                hover_bg: rgb(0xEE, 0xF0, 0xF8),
            },
            (M3Seed::Indigo, true) => Self {
                primary: rgb(0x8B, 0x95, 0xF2),
                on_primary: rgb(0x12, 0x14, 0x29),
                primary_container: rgb(0x23, 0x26, 0x42),
                on_primary_container: rgb(0xE2, 0xE5, 0xFF),
                secondary_container: rgb(0x28, 0x2C, 0x4C),
                on_secondary_container: rgb(0xEB, 0xED, 0xFF),
                surface_base: rgb(0x11, 0x12, 0x1B),
                surface_rail: rgb(0x16, 0x18, 0x24),
                surface_card: rgb(0x1C, 0x1E, 0x2D),
                surface_elevated: rgb(0x23, 0x26, 0x39),
                surface_input: rgb(0x14, 0x16, 0x21),
                border_subtle: rgb(0x2A, 0x2D, 0x42),
                border_strong: rgb(0x3D, 0x42, 0x5E),
                text: rgb(0xEC, 0xEE, 0xF8),
                text_muted: rgb(0x94, 0x99, 0xB3),
                digit_accent: rgb(0x88, 0xB8, 0xFF),
                symbol_accent: rgb(0xF2, 0xA3, 0x65),
                success: rgb(0x4A, 0xDE, 0x80),
                success_bg: rgba(0x22, 0xC5, 0x5E, 0.16),
                warning: rgb(0xFB, 0xBF, 0x24),
                danger: rgb(0xF8, 0x71, 0x71),
                danger_bg: rgba(0xEF, 0x44, 0x44, 0.16),
                hover_bg: rgba(255, 255, 255, 0.05),
            },

            // ===== 4. EUCALYPTUS SAGE (Organic calm forest) =====
            (M3Seed::Sage, false) => Self {
                primary: rgb(0x2E, 0x7D, 0x5B),
                on_primary: Color::WHITE,
                primary_container: rgb(0xE6, 0xF3, 0xEC),
                on_primary_container: rgb(0x1B, 0x52, 0x3A),
                secondary_container: rgb(0xDC, 0xEE, 0xE4),
                on_secondary_container: rgb(0x16, 0x4B, 0x34),
                surface_base: rgb(0xF8, 0xFB, 0xF9),
                surface_rail: rgb(0xF0, 0xF6, 0xF2),
                surface_card: Color::WHITE,
                surface_elevated: rgb(0xF3, 0xF8, 0xF5),
                surface_input: Color::WHITE,
                border_subtle: rgb(0xDC, 0xE7, 0xE0),
                border_strong: rgb(0xC0, 0xD3, 0xC7),
                text: rgb(0x10, 0x1C, 0x16),
                text_muted: rgb(0x44, 0x58, 0x4D),
                digit_accent: rgb(0x1D, 0x5F, 0xB4),
                symbol_accent: rgb(0xB4, 0x53, 0x09),
                success: rgb(0x1F, 0x7A, 0x4E),
                success_bg: rgb(0xDC, 0xFC, 0xE7),
                warning: rgb(0xB4, 0x69, 0x0E),
                danger: rgb(0xCF, 0x2E, 0x2E),
                danger_bg: rgb(0xFE, 0xE2, 0xE2),
                hover_bg: rgb(0xEB, 0xF3, 0xEE),
            },
            (M3Seed::Sage, true) => Self {
                primary: rgb(0x6B, 0xC4, 0x9B),
                on_primary: rgb(0x0B, 0x21, 0x17),
                primary_container: rgb(0x1C, 0x33, 0x29),
                on_primary_container: rgb(0xD8, 0xF3, 0xE5),
                secondary_container: rgb(0x21, 0x3B, 0x2F),
                on_secondary_container: rgb(0xE2, 0xF8, 0xEC),
                surface_base: rgb(0x0F, 0x16, 0x13),
                surface_rail: rgb(0x14, 0x1D, 0x19),
                surface_card: rgb(0x19, 0x25, 0x20),
                surface_elevated: rgb(0x20, 0x2F, 0x29),
                surface_input: rgb(0x12, 0x1A, 0x17),
                border_subtle: rgb(0x27, 0x39, 0x31),
                border_strong: rgb(0x38, 0x50, 0x45),
                text: rgb(0xE8, 0xF2, 0xEC),
                text_muted: rgb(0x8E, 0xA6, 0x9A),
                digit_accent: rgb(0x7D, 0xC4, 0xFF),
                symbol_accent: rgb(0xF2, 0xA3, 0x65),
                success: rgb(0x6B, 0xC4, 0x9B),
                success_bg: rgba(0x34, 0xD3, 0x99, 0.16),
                warning: rgb(0xF5, 0xBE, 0x4F),
                danger: rgb(0xF4, 0x7A, 0x7A),
                danger_bg: rgba(0xEF, 0x44, 0x44, 0.16),
                hover_bg: rgba(255, 255, 255, 0.05),
            },

            // ===== 5. WARM SAND (Notion / Claude warm paper & espresso) =====
            (M3Seed::Terracotta, false) => Self {
                primary: rgb(0xA8, 0x5D, 0x38),
                on_primary: Color::WHITE,
                primary_container: rgb(0xF6, 0xEB, 0xE3),
                on_primary_container: rgb(0x6C, 0x37, 0x1D),
                secondary_container: rgb(0xF0, 0xE3, 0xD8),
                on_secondary_container: rgb(0x5E, 0x2F, 0x18),
                surface_base: rgb(0xFC, 0xFB, 0xF9),
                surface_rail: rgb(0xF5, 0xF2, 0xED),
                surface_card: Color::WHITE,
                surface_elevated: rgb(0xF8, 0xF5, 0xF0),
                surface_input: Color::WHITE,
                border_subtle: rgb(0xE8, 0xE1, 0xD8),
                border_strong: rgb(0xD4, 0xC9, 0xBC),
                text: rgb(0x1C, 0x18, 0x15),
                text_muted: rgb(0x57, 0x4E, 0x47),
                digit_accent: rgb(0x25, 0x63, 0xEB),
                symbol_accent: rgb(0xB4, 0x53, 0x09),
                success: rgb(0x26, 0x7A, 0x4F),
                success_bg: rgb(0xE1, 0xF6, 0xE9),
                warning: rgb(0xB4, 0x69, 0x0E),
                danger: rgb(0xC8, 0x32, 0x32),
                danger_bg: rgb(0xFD, 0xE8, 0xE8),
                hover_bg: rgb(0xF2, 0xED, 0xE6),
            },
            (M3Seed::Terracotta, true) => Self {
                primary: rgb(0xDF, 0xA0, 0x7A),
                on_primary: rgb(0x26, 0x14, 0x0A),
                primary_container: rgb(0x34, 0x28, 0x21),
                on_primary_container: rgb(0xF7, 0xE7, 0xDC),
                secondary_container: rgb(0x3C, 0x2E, 0x26),
                on_secondary_container: rgb(0xFA, 0xEE, 0xE5),
                surface_base: rgb(0x16, 0x13, 0x11),
                surface_rail: rgb(0x1C, 0x19, 0x16),
                surface_card: rgb(0x23, 0x1F, 0x1C),
                surface_elevated: rgb(0x2B, 0x26, 0x22),
                surface_input: rgb(0x19, 0x16, 0x13),
                border_subtle: rgb(0x36, 0x2F, 0x2A),
                border_strong: rgb(0x4D, 0x43, 0x3C),
                text: rgb(0xF2, 0xEC, 0xE6),
                text_muted: rgb(0xA6, 0x9B, 0x91),
                digit_accent: rgb(0x88, 0xB8, 0xFF),
                symbol_accent: rgb(0xED, 0xA6, 0x6C),
                success: rgb(0x6B, 0xC4, 0x9B),
                success_bg: rgba(0x34, 0xD3, 0x99, 0.16),
                warning: rgb(0xF5, 0xBE, 0x4F),
                danger: rgb(0xF4, 0x7A, 0x7A),
                danger_bg: rgba(0xEF, 0x44, 0x44, 0.16),
                hover_bg: rgba(255, 255, 255, 0.05),
            },
        }
    }

    pub fn iced_theme(self) -> Theme {
        Theme::custom(
            "AegisVaultV2".to_string(),
            iced::theme::Palette {
                background: self.surface_base,
                text: self.text,
                primary: self.primary,
                success: self.success,
                danger: self.danger,
            },
        )
    }
}

pub fn brand_badge(title: &str, url: &str, category: &str) -> (Color, String) {
    if category == "card" {
        return (rgb(0xC8, 0x10, 0x2E), "C".into());
    }
    if category == "note" {
        return (rgb(0x0D, 0x94, 0x88), "N".into());
    }
    let h = format!("{} {}", title, url).to_lowercase();
    if h.contains("github") {
        return (rgb(0x24, 0x29, 0x2F), "G".into());
    }
    if h.contains("google") || h.contains("gmail") {
        return (rgb(0x1A, 0x73, 0xE8), "G".into());
    }
    if h.contains("cloudflare") {
        return (rgb(0xF6, 0x82, 0x1F), "C".into());
    }
    if h.contains("apple") || h.contains("icloud") {
        return (rgb(0x1D, 0x1D, 0x1F), "A".into());
    }
    if h.contains("microsoft") || h.contains("outlook") {
        return (rgb(0x00, 0x78, 0xD4), "M".into());
    }
    if h.contains("steam") {
        return (rgb(0x1B, 0x28, 0x38), "S".into());
    }
    if h.contains("discord") {
        return (rgb(0x58, 0x65, 0xF2), "D".into());
    }
    if h.contains("wechat") || h.contains("微信") {
        return (rgb(0x07, 0xC1, 0x60), "W".into());
    }
    if h.contains("alipay") || h.contains("支付宝") {
        return (rgb(0x16, 0x77, 0xFF), "A".into());
    }
    if h.contains("bilibili") || h.contains("b站") {
        return (rgb(0xFB, 0x72, 0x99), "B".into());
    }

    let colors = [
        rgb(0x4F, 0x46, 0xE5),
        rgb(0x02, 0x84, 0xC7),
        rgb(0x05, 0x96, 0x69),
        rgb(0xD9, 0x77, 0x06),
        rgb(0xDB, 0x27, 0x77),
        rgb(0x7C, 0x3A, 0xED),
    ];
    let hash = title.bytes().fold(0usize, |acc, b| {
        acc.wrapping_mul(31).wrapping_add(b as usize)
    });
    let glyph = title
        .trim()
        .chars()
        .next()
        .map(|c| c.to_uppercase().to_string())
        .unwrap_or_else(|| "?".into());
    (colors[hash % colors.len()], glyph)
}

// ===== Crisp Flat Styles (zero blurry corner artifacts) =====

pub fn panel_bg(bg: Color) -> impl Fn(&Theme) -> container::Style {
    move |_| container::Style {
        background: Some(Background::Color(bg)),
        ..Default::default()
    }
}

pub fn sidebar_border_style(p: Palette) -> impl Fn(&Theme) -> container::Style {
    move |_| container::Style {
        background: Some(Background::Color(p.surface_rail)),
        border: Border {
            color: p.border_subtle,
            width: 1.0,
            radius: 0.0.into(),
        },
        ..Default::default()
    }
}

pub fn card_style(p: Palette, radius: f32) -> impl Fn(&Theme) -> container::Style {
    move |_| container::Style {
        background: Some(Background::Color(p.surface_card)),
        border: Border {
            color: p.border_subtle,
            width: 1.0,
            radius: radius.into(),
        },
        shadow: Shadow::default(),
        ..Default::default()
    }
}

pub fn elevated_card_style(p: Palette, radius: f32) -> impl Fn(&Theme) -> container::Style {
    move |_| container::Style {
        background: Some(Background::Color(p.surface_card)),
        border: Border {
            color: p.border_strong,
            width: 1.0,
            radius: radius.into(),
        },
        shadow: Shadow::default(),
        ..Default::default()
    }
}

pub fn badge_box_style(bg: Color, radius: f32) -> impl Fn(&Theme) -> container::Style {
    move |_| container::Style {
        background: Some(Background::Color(bg)),
        border: Border {
            color: Color::TRANSPARENT,
            width: 0.0,
            radius: radius.into(),
        },
        ..Default::default()
    }
}

pub fn swatch_dot_style(bg: Color, border_col: Color) -> impl Fn(&Theme) -> container::Style {
    move |_| container::Style {
        background: Some(Background::Color(bg)),
        border: Border {
            color: border_col,
            width: 1.0,
            radius: 99.0.into(),
        },
        ..Default::default()
    }
}

pub fn pill_primary_btn(p: Palette) -> impl Fn(&Theme, button::Status) -> button::Style {
    move |_, status| {
        let bg = match status {
            button::Status::Hovered => Color {
                a: 0.88,
                ..p.primary
            },
            button::Status::Pressed => Color {
                a: 0.76,
                ..p.primary
            },
            button::Status::Disabled => p.border_subtle,
            _ => p.primary,
        };
        button::Style {
            background: Some(Background::Color(bg)),
            text_color: p.on_primary,
            border: Border {
                radius: 10.0.into(),
                ..Default::default()
            },
            ..Default::default()
        }
    }
}

pub fn pill_tonal_btn(p: Palette) -> impl Fn(&Theme, button::Status) -> button::Style {
    move |_, status| {
        let bg = match status {
            button::Status::Hovered => p.secondary_container,
            _ => p.primary_container,
        };
        button::Style {
            background: Some(Background::Color(bg)),
            text_color: p.on_primary_container,
            border: Border {
                color: p.border_subtle,
                width: 1.0,
                radius: 10.0.into(),
            },
            ..Default::default()
        }
    }
}

pub fn pill_danger_btn(p: Palette) -> impl Fn(&Theme, button::Status) -> button::Style {
    move |_, status| {
        let hovered = matches!(status, button::Status::Hovered);
        button::Style {
            background: Some(Background::Color(if hovered {
                p.danger
            } else {
                p.danger_bg
            })),
            text_color: if hovered { Color::WHITE } else { p.danger },
            border: Border {
                radius: 10.0.into(),
                ..Default::default()
            },
            ..Default::default()
        }
    }
}

pub fn pill_ghost_btn(
    p: Palette,
    active: bool,
) -> impl Fn(&Theme, button::Status) -> button::Style {
    move |_, status| {
        let bg = if active {
            p.secondary_container
        } else {
            match status {
                button::Status::Hovered => p.hover_bg,
                button::Status::Pressed => p.secondary_container,
                _ => Color::TRANSPARENT,
            }
        };
        button::Style {
            background: Some(Background::Color(bg)),
            text_color: if active {
                p.on_secondary_container
            } else {
                p.text_muted
            },
            border: Border {
                color: if active {
                    Color::TRANSPARENT
                } else {
                    p.border_subtle
                },
                width: if active { 0.0 } else { 1.0 },
                radius: 10.0.into(),
            },
            ..Default::default()
        }
    }
}

pub fn sidebar_item_btn(
    p: Palette,
    active: bool,
) -> impl Fn(&Theme, button::Status) -> button::Style {
    move |_, status| {
        let bg = if active {
            p.secondary_container
        } else {
            match status {
                button::Status::Hovered => p.hover_bg,
                _ => Color::TRANSPARENT,
            }
        };
        button::Style {
            background: Some(Background::Color(bg)),
            text_color: if active {
                p.on_secondary_container
            } else {
                p.text_muted
            },
            border: Border {
                radius: 10.0.into(),
                ..Default::default()
            },
            ..Default::default()
        }
    }
}

pub fn list_tile_btn(
    p: Palette,
    selected: bool,
) -> impl Fn(&Theme, button::Status) -> button::Style {
    move |_, status| {
        let bg = if selected {
            p.secondary_container
        } else {
            match status {
                button::Status::Hovered => p.hover_bg,
                _ => Color::TRANSPARENT,
            }
        };
        button::Style {
            background: Some(Background::Color(bg)),
            text_color: p.text,
            border: Border {
                color: if selected {
                    p.border_strong
                } else {
                    Color::TRANSPARENT
                },
                width: if selected { 1.0 } else { 0.0 },
                radius: 12.0.into(),
            },
            ..Default::default()
        }
    }
}

pub fn field_row_btn(p: Palette) -> impl Fn(&Theme, button::Status) -> button::Style {
    move |_, status| {
        let bg = match status {
            button::Status::Hovered => p.hover_bg,
            _ => p.surface_card,
        };
        button::Style {
            background: Some(Background::Color(bg)),
            text_color: p.text,
            border: Border {
                color: p.border_subtle,
                width: 1.0,
                radius: 12.0.into(),
            },
            ..Default::default()
        }
    }
}

pub fn input_style(
    p: Palette,
    error_flash: bool,
) -> impl Fn(&Theme, text_input::Status) -> text_input::Style {
    move |_, status| {
        let border_color = if error_flash {
            p.danger
        } else {
            match status {
                text_input::Status::Focused => p.primary,
                text_input::Status::Hovered => p.border_strong,
                _ => p.border_subtle,
            }
        };
        text_input::Style {
            background: Background::Color(p.surface_input),
            border: Border {
                color: border_color,
                width: if error_flash || matches!(status, text_input::Status::Focused) {
                    1.5
                } else {
                    1.0
                },
                radius: 10.0.into(),
            },
            icon: p.text_muted,
            placeholder: p.text_muted,
            value: p.text,
            selection: p.primary_container,
        }
    }
}

pub fn text_editor_style(p: Palette) -> impl Fn(&Theme, text_editor::Status) -> text_editor::Style {
    move |_, status| {
        let border_color = match status {
            text_editor::Status::Focused => p.primary,
            text_editor::Status::Hovered => p.border_strong,
            _ => p.border_subtle,
        };
        text_editor::Style {
            background: Background::Color(p.surface_input),
            border: Border {
                color: border_color,
                width: if matches!(status, text_editor::Status::Focused) {
                    1.5
                } else {
                    1.0
                },
                radius: 10.0.into(),
            },
            icon: p.text_muted,
            placeholder: p.text_muted,
            value: p.text,
            selection: p.primary_container,
        }
    }
}

pub fn window_frame_style(p: Palette, maximized: bool) -> impl Fn(&Theme) -> container::Style {
    move |_| container::Style {
        background: Some(Background::Color(p.surface_base)),
        border: Border {
            color: if maximized {
                Color::TRANSPARENT
            } else {
                p.border_strong
            },
            width: if maximized { 0.0 } else { 1.0 },
            radius: 0.0.into(),
        },
        ..Default::default()
    }
}

pub fn titlebar_style(p: Palette) -> impl Fn(&Theme) -> container::Style {
    move |_| container::Style {
        background: Some(Background::Color(p.surface_rail)),
        border: Border {
            color: p.border_subtle,
            width: 0.0,
            radius: 0.0.into(),
        },
        ..Default::default()
    }
}

pub fn titlebar_win_btn(p: Palette) -> impl Fn(&Theme, button::Status) -> button::Style {
    move |_, status| {
        let bg = match status {
            button::Status::Hovered => p.hover_bg,
            button::Status::Pressed => p.secondary_container,
            _ => Color::TRANSPARENT,
        };
        button::Style {
            background: Some(Background::Color(bg)),
            text_color: p.text,
            border: Border {
                radius: 0.0.into(),
                ..Default::default()
            },
            ..Default::default()
        }
    }
}

pub fn titlebar_close_btn(p: Palette) -> impl Fn(&Theme, button::Status) -> button::Style {
    move |_, status| {
        let (bg, fg) = match status {
            button::Status::Hovered => (p.danger_bg, p.danger),
            button::Status::Pressed => (rgba(0xDC, 0x26, 0x26, 0.28), p.danger),
            _ => (Color::TRANSPARENT, p.text),
        };
        button::Style {
            background: Some(Background::Color(bg)),
            text_color: fg,
            border: Border {
                radius: 0.0.into(),
                ..Default::default()
            },
            ..Default::default()
        }
    }
}
