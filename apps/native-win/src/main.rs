#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

mod crypto;
mod i18n;
mod models;
mod net_sync;
mod password_tools;
mod shamir;
mod storage;
mod ui;
mod vault;
mod win_security;

use iced::font::{Family, Weight};
use iced::{Font, Pixels};
use std::borrow::Cow;
use std::path::{Path, PathBuf};
use ui::AegisApp;
use win_security::platform;

const UI_FONT_FAMILY: &str = "Microsoft YaHei UI";

fn windows_fonts_dir() -> PathBuf {
    std::env::var_os("WINDIR")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(r"C:\Windows"))
        .join("Fonts")
}

/// Choose an exact weight that exists in `Microsoft YaHei UI` (`msyhbd.ttc` = 700 Bold,
/// `msyh.ttc` = 400 Normal). Requesting `Weight::Semibold` (600) causes `cosmic-text` 0.12
/// (`FontFallbackIter::default_font_match_key` requires `font_weight_diff == 0`) to miss
/// Microsoft YaHei UI and fall back to Latin-only `Segoe UI Semibold` (600), rendering
/// every CJK glyph in `Shaping::Basic` as a tofu box.
fn resolve_ui_font(fonts_dir: &Path) -> Font {
    let weight = if fonts_dir.join("msyhbd.ttc").exists() {
        Weight::Bold
    } else {
        Weight::Normal
    };
    Font {
        family: Family::Name(UI_FONT_FAMILY),
        weight,
        ..Font::DEFAULT
    }
}

fn load_font_if_exists(path: &Path) -> Option<Cow<'static, [u8]>> {
    std::fs::read(path).ok().map(Cow::Owned)
}

fn main() -> iced::Result {
    // 1. Apply Win32 process hardening before creating any window
    let (dll_ok, hooks_ok, dacl_ok) = platform::apply_process_hardening();

    // 2. Pin Windows GPU backend to native DX12 + Fifo VSync (eliminates Intel Arc / Win11 Vulkan WSI flicker)
    //    Pass `--cpu` or `ICED_BACKEND=tiny-skia` to force software rendering if needed.
    if std::env::args().any(|a| a == "--cpu") {
        std::env::set_var("ICED_BACKEND", "tiny-skia");
    }
    if std::env::var_os("WGPU_BACKEND").is_none() {
        std::env::set_var("WGPU_BACKEND", "dx12");
    }
    if std::env::var_os("ICED_PRESENT_MODE").is_none() {
        std::env::set_var("ICED_PRESENT_MODE", "fifo");
    }

    // 3. Launch Pure-Rust Zero-WebView Iced Daemon (DX12 GPU acceleration, crisp high-contrast CJK typography)
    let fonts_dir = windows_fonts_dir();
    let ui_font = resolve_ui_font(&fonts_dir);

    let mut app = iced::daemon(AegisApp::title, AegisApp::update, AegisApp::view)
        .subscription(AegisApp::subscription)
        .theme(AegisApp::theme)
        .settings(iced::Settings {
            default_font: ui_font,
            default_text_size: Pixels(14.5),
            ..iced::Settings::default()
        });

    for file_name in [
        "msyhbd.ttc",
        "msyh.ttc",
        "consolab.ttf",
        "consola.ttf",
        "segoeuib.ttf",
        "segoeui.ttf",
    ] {
        let font_path = fonts_dir.join(file_name);
        if let Some(bytes) = load_font_if_exists(&font_path) {
            app = app.font(bytes);
        }
    }

    app.run_with(move || AegisApp::boot(dll_ok, hooks_ok, dacl_ok))
}

#[cfg(all(test, target_os = "windows"))]
mod font_tests {
    use super::*;
    use iced::advanced::graphics::text as gfx_text;
    use iced::advanced::text::{LineHeight, Paragraph as _, Shaping, Text, Wrapping};
    use iced::alignment::{Horizontal, Vertical};
    use iced::Size;

    #[test]
    fn ui_font_shapes_cjk_and_latin_without_tofu_in_basic_shaping() {
        let fonts_dir = windows_fonts_dir();
        let ui_font = resolve_ui_font(&fonts_dir);

        {
            let mut fs = gfx_text::font_system().write().expect("font_system lock");
            for file_name in ["msyhbd.ttc", "msyh.ttc", "consolab.ttf", "consola.ttf"] {
                if let Some(bytes) = load_font_if_exists(&fonts_dir.join(file_name)) {
                    fs.load_font(bytes);
                }
            }
        }

        let sample = "密码库主密码备用服务器同步设置·AegisVault 2026!@#";
        let paragraph = gfx_text::Paragraph::with_text(Text {
            content: sample,
            bounds: Size::new(2000.0, 200.0),
            size: Pixels(14.5),
            line_height: LineHeight::default(),
            font: ui_font,
            horizontal_alignment: Horizontal::Left,
            vertical_alignment: Vertical::Top,
            shaping: Shaping::Basic,
            wrapping: Wrapping::None,
        });

        let mut glyph_count = 0usize;
        let mut tofu_chars = Vec::new();
        let mut used_font_ids = Vec::new();
        for run in paragraph.buffer().layout_runs() {
            for glyph in run.glyphs {
                glyph_count += 1;
                if !used_font_ids.contains(&glyph.font_id) {
                    used_font_ids.push(glyph.font_id);
                }
                if glyph.glyph_id == 0 {
                    tofu_chars.push(
                        sample
                            .get(glyph.start..glyph.end)
                            .unwrap_or("?")
                            .to_string(),
                    );
                }
            }
        }

        assert!(glyph_count >= sample.chars().count());
        assert!(
            tofu_chars.is_empty(),
            "Found missing/tofu glyphs in Basic shaping with {:?}: {:?}",
            ui_font,
            tofu_chars
        );

        let mut fs = gfx_text::font_system().write().expect("font_system lock");
        let expected_weight = if fonts_dir.join("msyhbd.ttc").exists() {
            700
        } else {
            400
        };
        for font_id in used_font_ids {
            let face = fs.raw().db().face(font_id).expect("resolved face in db");
            assert!(
                face.families.iter().any(|(name, _)| name == UI_FONT_FAMILY),
                "Expected {}, got {:?}",
                UI_FONT_FAMILY,
                face.families
            );
            assert_eq!(
                face.weight.0, expected_weight,
                "Expected weight {}, got {}",
                expected_weight, face.weight.0
            );
        }
    }

    #[test]
    fn monospace_bold_font_shapes_ascii_passwords_without_tofu() {
        let mono_bold = Font {
            weight: Weight::Bold,
            ..Font::MONOSPACE
        };
        let sample = "A3-3RAPXA-Z8CRDV-90!@#$%^&*()_+-=[]{}";
        let paragraph = gfx_text::Paragraph::with_text(Text {
            content: sample,
            bounds: Size::new(2000.0, 200.0),
            size: Pixels(14.0),
            line_height: LineHeight::default(),
            font: mono_bold,
            horizontal_alignment: Horizontal::Left,
            vertical_alignment: Vertical::Top,
            shaping: Shaping::Basic,
            wrapping: Wrapping::None,
        });

        let mut tofu_count = 0usize;
        for run in paragraph.buffer().layout_runs() {
            for glyph in run.glyphs {
                if glyph.glyph_id == 0 {
                    tofu_count += 1;
                }
            }
        }
        assert_eq!(tofu_count, 0, "Monospace bold font produced tofu glyphs");
    }
}
