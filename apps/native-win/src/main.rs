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
use ui::AegisApp;
use win_security::platform;

fn load_font_if_exists(path: &str) -> Option<Cow<'static, [u8]>> {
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
    let ui_font = Font {
        family: Family::Name("Microsoft YaHei UI"),
        weight: Weight::Semibold,
        ..Font::DEFAULT
    };

    let mut app = iced::daemon(AegisApp::title, AegisApp::update, AegisApp::view)
        .subscription(AegisApp::subscription)
        .theme(AegisApp::theme)
        .settings(iced::Settings {
            default_font: ui_font,
            default_text_size: Pixels(14.5),
            ..iced::Settings::default()
        });

    for font_path in [
        r"C:\Windows\Fonts\msyhbd.ttc",
        r"C:\Windows\Fonts\msyh.ttc",
        r"C:\Windows\Fonts\consolab.ttf",
        r"C:\Windows\Fonts\consola.ttf",
        r"C:\Windows\Fonts\segoeuib.ttf",
        r"C:\Windows\Fonts\segoeui.ttf",
    ] {
        if let Some(bytes) = load_font_if_exists(font_path) {
            app = app.font(bytes);
        }
    }

    app.run_with(move || AegisApp::boot(dll_ok, hooks_ok, dacl_ok))
}
