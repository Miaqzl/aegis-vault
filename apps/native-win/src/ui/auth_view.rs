use crate::i18n::{t, tf};
use crate::ui::components::{icon_svg, status_pill, Icon};
use crate::ui::spring::error_shake_offset;
use crate::ui::theme::{
    badge_box_style, card_style, input_style, panel_bg, pill_ghost_btn, pill_primary_btn,
    pill_tonal_btn, sidebar_border_style, swatch_dot_style, M3Seed, Palette,
};
use crate::ui::{AegisApp, AuthMode, Message};
use iced::widget::{
    button, checkbox, column, container, row, scrollable, text, text_input, Column, Row, Space,
};
use iced::{Alignment, Element, Length};

pub fn view_auth<'a>(app: &'a AegisApp, p: Palette) -> Element<'a, Message> {
    let lang = app.lang;
    let shake_x = app
        .error_shake_at
        .map(|t0| error_shake_offset(t0.elapsed().as_secs_f32()))
        .unwrap_or(0.0);
    let err_flash = app
        .error_shake_at
        .map(|t0| t0.elapsed().as_secs_f32() < 0.45)
        .unwrap_or(false);

    // ===== LEFT FULL-HEIGHT HERO PANEL (44%) =====
    let mut seed_row = Row::new().spacing(6).align_y(Alignment::Center);
    for seed in M3Seed::ALL {
        let active = app.seed == seed;
        seed_row = seed_row.push(
            button(
                row![
                    container(Space::with_width(11).height(11))
                        .style(swatch_dot_style(seed.swatch(), p.border_strong)),
                    text(seed.label(lang)).size(12),
                ]
                .spacing(5)
                .align_y(Alignment::Center),
            )
            .padding([5, 9])
            .style(pill_ghost_btn(p, active))
            .on_press(Message::SetSeed(seed)),
        );
    }

    let feature_item = |icon: Icon, title_key: &'static str, desc_key: &'static str| {
        row![
            container(icon_svg(icon, 16.0, p.on_primary_container))
                .width(34)
                .height(34)
                .align_x(Alignment::Center)
                .align_y(Alignment::Center)
                .style(badge_box_style(p.primary_container, 10.0)),
            column![
                text(t(lang, title_key)).size(13).color(p.text),
                text(t(lang, desc_key)).size(12).color(p.text_muted),
            ]
            .spacing(2),
        ]
        .spacing(12)
        .align_y(Alignment::Center)
    };

    let left_panel = container(
        column![
            row![
                container(icon_svg(Icon::Shield, 24.0, p.on_primary))
                    .width(46)
                    .height(46)
                    .align_x(Alignment::Center)
                    .align_y(Alignment::Center)
                    .style(badge_box_style(p.primary, 12.0)),
                column![
                    text(t(lang, "app.name")).size(20).color(p.text),
                    status_pill(
                        t(lang, "app.badge"),
                        p.on_primary_container,
                        p.primary_container
                    ),
                ]
                .spacing(4),
            ]
            .spacing(12)
            .align_y(Alignment::Center),
            Space::with_height(22),
            text(t(lang, "auth.hero_title")).size(24).color(p.text),
            text(t(lang, "auth.hero_desc")).size(13).color(p.text_muted),
            Space::with_height(18),
            container(
                column![
                    feature_item(Icon::Key, "auth.feat1_title", "auth.feat1_desc"),
                    feature_item(Icon::Shield, "auth.feat2_title", "auth.feat2_desc"),
                    feature_item(Icon::Lock, "auth.feat3_title", "auth.feat3_desc"),
                    feature_item(Icon::Zap, "auth.feat4_title", "auth.feat4_desc"),
                ]
                .spacing(14),
            )
            .width(Length::Fill)
            .padding(16)
            .style(card_style(p, 14.0)),
            Space::with_height(Length::Fill),
            column![
                text(t(lang, "theme.palette_label"))
                    .size(12)
                    .color(p.text_muted),
                seed_row,
            ]
            .spacing(8),
        ]
        .spacing(6)
        .padding([28, 30]),
    )
    .width(Length::FillPortion(44))
    .height(Length::Fill)
    .style(sidebar_border_style(p));

    // ===== RIGHT FULL-HEIGHT FORM PANEL (56%) =====
    let top_bar = row![
        Space::with_width(Length::Fill),
        button(text(t(lang, "lang.switch")).size(12).color(p.text))
            .padding([6, 12])
            .style(pill_ghost_btn(p, false))
            .on_press(Message::ToggleLang),
        button(
            row![
                icon_svg(
                    if app.dark_mode { Icon::Sun } else { Icon::Moon },
                    14.0,
                    p.text
                ),
                text(t(
                    lang,
                    if app.dark_mode {
                        "theme.to_light"
                    } else {
                        "theme.to_dark"
                    }
                ))
                .size(12)
                .color(p.text),
            ]
            .spacing(6)
            .align_y(Alignment::Center),
        )
        .padding([6, 12])
        .style(pill_ghost_btn(p, false))
        .on_press(Message::ToggleDarkMode),
    ]
    .spacing(8)
    .align_y(Alignment::Center);

    let form_body: Element<'a, Message> = if let Some(ref meta) = app.meta {
        let mut col = Column::new().spacing(14).width(Length::Fill);
        col = col.push(
            column![
                text(t(lang, "auth.welcome_back")).size(24).color(p.text),
                row![
                    icon_svg(Icon::Lock, 14.0, p.primary),
                    text(tf(lang, "auth.bound_account", &[&meta.email]))
                        .size(13)
                        .color(p.text_muted),
                    Space::with_width(Length::Fill),
                    button(text(t(lang, "auth.switch_account")).size(12))
                        .style(pill_ghost_btn(p, false))
                        .padding([5, 10])
                        .on_press(Message::SignOutLocal),
                ]
                .spacing(6)
                .align_y(Alignment::Center),
            ]
            .spacing(6),
        );

        if app.has_dpapi_pin_ring {
            col = col.push(
                button(
                    row![
                        icon_svg(Icon::Fingerprint, 17.0, p.on_primary),
                        text(t(
                            lang,
                            if app.pin_busy {
                                "auth.pin_unlock_busy"
                            } else {
                                "auth.pin_unlock_btn"
                            }
                        ))
                        .size(13),
                    ]
                    .spacing(8)
                    .align_y(Alignment::Center),
                )
                .width(Length::Fill)
                .padding([11, 16])
                .style(pill_primary_btn(p))
                .on_press_maybe(if app.busy || app.pin_busy {
                    None
                } else {
                    Some(Message::RequestPinUnlock)
                }),
            );
        }

        if app.has_dpapi_auth_bundle && !meta.local_only && !meta.server_url.trim().is_empty() {
            col = col.push(
                button(
                    row![
                        icon_svg(Icon::Smartphone, 16.0, p.on_primary_container),
                        text(t(
                            lang,
                            if app.remote_login_pending {
                                "auth.phone_login_waiting"
                            } else {
                                "auth.phone_login_btn"
                            }
                        ))
                        .size(13),
                    ]
                    .spacing(8)
                    .align_y(Alignment::Center),
                )
                .width(Length::Fill)
                .padding([11, 16])
                .style(pill_tonal_btn(p))
                .on_press_maybe(if app.busy || app.remote_login_pending {
                    None
                } else {
                    Some(Message::StartRemotePhoneLogin)
                }),
            );
        }

        if !app.has_dpapi_sk {
            col = col.push(
                column![
                    text(t(lang, "auth.secret_key_label"))
                        .size(12)
                        .color(p.text_muted),
                    text_input(
                        t(lang, "auth.secret_key_placeholder"),
                        &app.secret_key_input
                    )
                    .secure(true)
                    .padding([10, 14])
                    .style(input_style(p, err_flash))
                    .on_input(Message::SecretKeyChanged),
                ]
                .spacing(5),
            );
        }

        // Strict OPSEC: zero hint about duress passcode on lock screen!
        col = col.push(
            column![
                text(t(lang, "auth.master_pw_label"))
                    .size(12)
                    .color(p.text_muted),
                text_input(
                    t(lang, "auth.master_pw_unlock_placeholder"),
                    &app.master_pw_input
                )
                .secure(true)
                .padding([10, 14])
                .style(input_style(p, err_flash))
                .on_input(Message::MasterPwChanged)
                .on_submit(Message::SubmitUnlock),
            ]
            .spacing(5),
        );

        if app.show_vkb {
            col = col.push(view_virtual_keypad(app, p));
        }

        let cd_rem = app.cooldown_remaining_secs();
        let unlock_lbl = if cd_rem > 0 {
            tf(lang, "auth.unlock_cooldown", &[&cd_rem.to_string()])
        } else if app.busy {
            t(lang, "auth.unlock_busy").to_string()
        } else {
            t(lang, "auth.unlock_btn").to_string()
        };

        col = col.push(
            row![
                button(text(unlock_lbl).size(14))
                    .width(Length::Fill)
                    .padding([11, 18])
                    .style(pill_primary_btn(p))
                    .on_press_maybe(if app.busy || cd_rem > 0 {
                        None
                    } else {
                        Some(Message::SubmitUnlock)
                    }),
                button(
                    text(t(
                        lang,
                        if app.show_vkb {
                            "auth.vkb_hide"
                        } else {
                            "auth.vkb_show"
                        }
                    ))
                    .size(12)
                )
                .padding([11, 14])
                .style(pill_ghost_btn(p, app.show_vkb))
                .on_press(Message::ToggleVkb),
            ]
            .spacing(8),
        );

        col.into()
    } else {
        let tabs = container(
            row![
                button(text(t(lang, "auth.tab_create")).size(13))
                    .width(Length::Fill)
                    .padding([8, 12])
                    .style(pill_ghost_btn(p, app.auth_mode == AuthMode::Create))
                    .on_press(Message::SetAuthMode(AuthMode::Create)),
                button(text(t(lang, "auth.tab_restore")).size(13))
                    .width(Length::Fill)
                    .padding([8, 12])
                    .style(pill_ghost_btn(p, app.auth_mode == AuthMode::Restore))
                    .on_press(Message::SetAuthMode(AuthMode::Restore)),
            ]
            .spacing(6),
        )
        .padding(4)
        .style(badge_box_style(p.surface_rail, 12.0));

        let mut col = Column::new().spacing(12).width(Length::Fill);
        col = col.push(
            column![
                text(t(
                    lang,
                    if app.auth_mode == AuthMode::Create {
                        "auth.setup_create_title"
                    } else {
                        "auth.setup_restore_title"
                    }
                ))
                .size(22)
                .color(p.text),
                text(t(
                    lang,
                    if app.auth_mode == AuthMode::Create {
                        "auth.setup_create_desc"
                    } else {
                        "auth.setup_restore_desc"
                    }
                ))
                .size(12)
                .color(p.text_muted),
            ]
            .spacing(4),
        );
        col = col.push(tabs);

        col = col.push(
            column![
                text(t(lang, "auth.email_label"))
                    .size(12)
                    .color(p.text_muted),
                text_input(t(lang, "auth.email_placeholder"), &app.email_input)
                    .padding([10, 14])
                    .style(input_style(p, false))
                    .on_input(Message::EmailChanged),
            ]
            .spacing(4),
        );

        if app.auth_mode == AuthMode::Create {
            col = col.push(
                column![
                    text(t(lang, "auth.secret_key_backup_label"))
                        .size(12)
                        .color(p.text_muted),
                    row![
                        text_input(
                            t(lang, "auth.secret_key_placeholder"),
                            &app.secret_key_input
                        )
                        .padding([10, 14])
                        .style(input_style(p, false))
                        .on_input(Message::SecretKeyChanged),
                        button(icon_svg(Icon::Refresh, 15.0, p.on_primary_container))
                            .padding([10, 12])
                            .style(pill_tonal_btn(p))
                            .on_press(Message::RegenerateSecretKey),
                    ]
                    .spacing(8),
                ]
                .spacing(4),
            );
        } else {
            col = col.push(
                column![
                    text(t(lang, "auth.secret_key_label"))
                        .size(12)
                        .color(p.text_muted),
                    text_input(
                        t(lang, "auth.secret_key_placeholder"),
                        &app.secret_key_input
                    )
                    .secure(true)
                    .padding([10, 14])
                    .style(input_style(p, err_flash))
                    .on_input(Message::SecretKeyChanged),
                ]
                .spacing(4),
            );
        }

        col = col.push(
            column![
                text(t(lang, "auth.master_pw_setup_label"))
                    .size(12)
                    .color(p.text_muted),
                text_input(
                    t(lang, "auth.master_pw_setup_placeholder"),
                    &app.master_pw_input
                )
                .secure(true)
                .padding([10, 14])
                .style(input_style(p, err_flash))
                .on_input(Message::MasterPwChanged)
                .on_submit(Message::SubmitAuthSetup),
            ]
            .spacing(4),
        );

        if app.auth_mode == AuthMode::Create {
            col = col.push(
                checkbox(t(lang, "auth.local_only_opt"), app.local_only_opt)
                    .size(16)
                    .text_size(12)
                    .on_toggle(Message::ToggleLocalOnlyOpt),
            );
        }

        if !app.local_only_opt || app.auth_mode == AuthMode::Restore {
            col = col.push(
                column![
                    text(t(lang, "auth.server_label"))
                        .size(12)
                        .color(p.text_muted),
                    text_input(t(lang, "auth.server_placeholder"), &app.server_url_input)
                        .padding([10, 14])
                        .style(input_style(p, false))
                        .on_input(Message::ServerUrlChanged),
                    checkbox(
                        t(lang, "settings.allow_insecure_local"),
                        app.allow_insecure_local_opt
                    )
                    .size(15)
                    .text_size(12)
                    .on_toggle(Message::ToggleAllowInsecureOpt),
                ]
                .spacing(6),
            );
        }

        col = col.push(
            checkbox(t(lang, "auth.dpapi_opt"), app.save_dpapi_opt)
                .size(16)
                .text_size(12)
                .on_toggle(Message::ToggleSaveDpapi),
        );

        let submit_key = if app.busy {
            "auth.setup_busy"
        } else if app.auth_mode == AuthMode::Create {
            "auth.create_submit"
        } else {
            "auth.restore_submit"
        };
        col = col.push(
            button(text(t(lang, submit_key)).size(14))
                .width(Length::Fill)
                .padding([11, 18])
                .style(pill_primary_btn(p))
                .on_press_maybe(if app.busy {
                    None
                } else {
                    Some(Message::SubmitAuthSetup)
                }),
        );
        col.into()
    };

    let mut form_stack = Column::new().spacing(14).max_width(480).push(form_body);
    if let Some(ref err) = app.auth_error {
        form_stack = form_stack.push(
            container(
                row![
                    icon_svg(Icon::AlertTriangle, 15.0, p.danger),
                    text(err).size(12).color(p.danger),
                ]
                .spacing(8)
                .align_y(Alignment::Center),
            )
            .width(Length::Fill)
            .padding([10, 14])
            .style(badge_box_style(p.danger_bg, 10.0)),
        );
    }

    let left_pad = (shake_x.max(0.0) * 2.0).round();
    let right_pad = ((-shake_x).max(0.0) * 2.0).round();
    let shaken_form = row![
        Space::with_width(left_pad),
        form_stack,
        Space::with_width(right_pad)
    ]
    .align_y(Alignment::Center);

    let right_panel = container(
        column![
            top_bar,
            scrollable(
                container(shaken_form)
                    .width(Length::Fill)
                    .padding([12, 36])
                    .align_x(Alignment::Center),
            )
            .height(Length::Fill),
        ]
        .spacing(8)
        .padding([16, 20]),
    )
    .width(Length::FillPortion(56))
    .height(Length::Fill)
    .style(panel_bg(p.surface_base));

    row![left_panel, right_panel]
        .width(Length::Fill)
        .height(Length::Fill)
        .into()
}

fn view_virtual_keypad<'a>(app: &'a AegisApp, p: Palette) -> Element<'a, Message> {
    let lang = app.lang;
    let mut rows = Column::new().spacing(5);
    for chunk in app.vkb_keys.chunks(10) {
        let mut r = Row::new().spacing(4);
        for &ch in chunk {
            r = r.push(
                button(text(ch.to_string()).size(12))
                    .width(Length::Fill)
                    .padding([6, 4])
                    .style(pill_ghost_btn(p, false))
                    .on_press(Message::VkbChar(ch)),
            );
        }
        rows = rows.push(r);
    }
    rows = rows.push(row![
        button(text(t(lang, "auth.vkb_shuffle")).size(12))
            .padding([6, 10])
            .style(pill_tonal_btn(p))
            .on_press(Message::VkbShuffle),
        Space::with_width(Length::Fill),
        button(text(t(lang, "auth.vkb_backspace")).size(12))
            .padding([6, 12])
            .style(pill_ghost_btn(p, false))
            .on_press(Message::VkbBackspace),
    ]);
    container(rows)
        .padding(8)
        .style(badge_box_style(p.surface_rail, 10.0))
        .into()
}
