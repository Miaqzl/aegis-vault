use crate::i18n::{t, tf};
use crate::ui::components::{
    color_coded_password, icon_svg, kv_status_row, progress_bar, status_pill, Icon,
};
use crate::ui::theme::{
    badge_box_style, card_style, input_style, panel_bg, pill_danger_btn, pill_ghost_btn,
    pill_primary_btn, pill_tonal_btn, swatch_dot_style, M3Seed, Palette,
};
use crate::ui::{AegisApp, Message};
use iced::widget::{
    button, checkbox, column, container, row, scrollable, slider, text, text_input, Column, Row,
    Space,
};
use iced::{Alignment, Color, Element, Length};

pub fn view_audit<'a>(app: &'a AegisApp, p: Palette) -> Element<'a, Message> {
    let lang = app.lang;
    let active: Vec<_> = app
        .summaries
        .iter()
        .filter(|s| s.trashed_at.is_none())
        .collect();
    let total_accounts: usize = active.iter().map(|s| s.accounts.len()).sum();
    let weak_items: Vec<_> = active
        .iter()
        .filter(|s| {
            s.accounts
                .iter()
                .any(|a| a.has_password && a.strength_score <= 1)
        })
        .collect();
    let no_totp = active
        .iter()
        .filter(|s| s.category == "login" && s.accounts.iter().all(|a| !a.has_totp))
        .count();

    let mut col = Column::new().spacing(14).padding(22);
    let mut header_row = row![
        column![
            text(t(lang, "audit.title")).size(22).color(p.text),
            text(t(lang, "audit.subtitle")).size(12).color(p.text_muted),
        ]
        .spacing(4)
        .width(Length::Fill),
        button(
            row![
                icon_svg(Icon::Shield, 15.0, p.on_primary),
                text(t(
                    lang,
                    if app.breach_scanning {
                        "audit.running"
                    } else {
                        "audit.run_btn"
                    }
                ))
                .size(13),
            ]
            .spacing(6)
            .align_y(Alignment::Center),
        )
        .padding([9, 16])
        .style(pill_primary_btn(p))
        .on_press_maybe(if app.breach_scanning {
            None
        } else {
            Some(Message::RunBreachAudit)
        }),
    ]
    .spacing(8)
    .align_y(Alignment::Center);
    if app.breach_scanning {
        header_row = header_row.push(
            button(text(t(lang, "audit.cancel_btn")).size(13))
                .padding([9, 14])
                .style(pill_danger_btn(p))
                .on_press(Message::CancelBreachAudit),
        );
    }
    col = col.push(header_row);

    let stat_card = |label_key: &'static str, val: String, accent: Color| {
        container(
            column![
                text(val).size(26).color(accent),
                text(t(lang, label_key)).size(12).color(p.text_muted)
            ]
            .spacing(4),
        )
        .width(Length::Fill)
        .padding(16)
        .style(card_style(p, 14.0))
    };

    let (breach_label, breach_val, breach_col) = if !app.breach_scanned {
        ("audit.stat_breach_unscanned", "—".to_string(), p.text_muted)
    } else if app.breach_hits.is_empty() {
        ("audit.stat_breach", "0".to_string(), p.success)
    } else {
        (
            "audit.stat_breach",
            app.breach_hits.len().to_string(),
            p.danger,
        )
    };

    col = col.push(
        row![
            stat_card("audit.stat_total", total_accounts.to_string(), p.primary),
            stat_card(
                "audit.stat_weak",
                weak_items.len().to_string(),
                if weak_items.is_empty() {
                    p.success
                } else {
                    p.danger
                }
            ),
            stat_card("audit.stat_no2fa", no_totp.to_string(), p.warning),
            stat_card(breach_label, breach_val, breach_col),
        ]
        .spacing(12),
    );

    if !app.breach_hits.is_empty() {
        let mut hit_col = Column::new().spacing(8).push(
            text(t(lang, "audit.breach_header"))
                .size(14)
                .color(p.danger),
        );
        for h in &app.breach_hits {
            hit_col = hit_col.push(
                row![
                    text(format!(
                        "{} · {} ({})",
                        h.service_title, h.account_label, h.username
                    ))
                    .size(13)
                    .color(p.text)
                    .width(Length::Fill),
                    status_pill(
                        tf(lang, "audit.breach_count", &[&h.pwn_count.to_string()]),
                        p.danger,
                        p.danger_bg
                    ),
                    button(text(t(lang, "audit.locate_fix")).size(12))
                        .padding([5, 12])
                        .style(pill_tonal_btn(p))
                        .on_press(Message::JumpToService(h.service_id.clone())),
                ]
                .spacing(8)
                .align_y(Alignment::Center),
            );
        }
        col = col.push(
            container(hit_col)
                .width(Length::Fill)
                .padding(16)
                .style(card_style(p, 14.0)),
        );
    }

    if !weak_items.is_empty() {
        let mut weak_col = Column::new()
            .spacing(8)
            .push(text(t(lang, "audit.weak_header")).size(14).color(p.text));
        for svc in weak_items {
            weak_col = weak_col.push(
                row![
                    text(&svc.title).size(13).color(p.text).width(Length::Fill),
                    button(text(t(lang, "audit.locate_fix")).size(12))
                        .padding([5, 12])
                        .style(pill_tonal_btn(p))
                        .on_press(Message::JumpToService(svc.id.clone())),
                ]
                .align_y(Alignment::Center),
            );
        }
        col = col.push(
            container(weak_col)
                .width(Length::Fill)
                .padding(16)
                .style(card_style(p, 14.0)),
        );
    }

    container(scrollable(col))
        .width(Length::Fill)
        .height(Length::Fill)
        .style(panel_bg(p.surface_base))
        .into()
}

pub fn view_generator<'a>(app: &'a AegisApp, p: Palette) -> Element<'a, Message> {
    let lang = app.lang;
    let (score, bits, crack) = app.gen_strength;
    let (strength_col, score_key) = match score {
        0..=1 => (p.danger, "vault.strength_weak"),
        2 => (p.warning, "vault.strength_fair"),
        3 => (p.success, "vault.strength_strong"),
        _ => (p.success, "vault.strength_very_strong"),
    };

    let preview_card = container(
        column![
            row![
                text(t(
                    lang,
                    if app.gen_passphrase_mode {
                        "gen.preview_phrase"
                    } else {
                        "gen.preview_pw"
                    }
                ))
                .size(12)
                .color(p.text_muted),
                Space::with_width(Length::Fill),
                status_pill(
                    tf(
                        lang,
                        "gen.strength_meta",
                        &[t(lang, score_key), &bits.to_string(), crack]
                    ),
                    strength_col,
                    p.surface_rail,
                ),
            ]
            .align_y(Alignment::Center),
            container(color_coded_password(&app.gen_preview, p, 20.0))
                .width(Length::Fill)
                .padding([14, 14])
                .style(badge_box_style(p.surface_rail, 10.0)),
            progress_bar(
                app.strength_spring.value,
                strength_col,
                p.border_subtle,
                6.0
            ),
            row![
                button(
                    row![
                        icon_svg(Icon::Refresh, 15.0, p.on_primary_container),
                        text(t(lang, "gen.refresh")).size(13)
                    ]
                    .spacing(6)
                )
                .padding([9, 16])
                .style(pill_tonal_btn(p))
                .on_press(Message::GenRefresh),
                button(
                    row![
                        icon_svg(Icon::Copy, 15.0, p.on_primary),
                        text(t(lang, "gen.copy")).size(13)
                    ]
                    .spacing(6)
                )
                .padding([9, 18])
                .style(pill_primary_btn(p))
                .on_press(Message::GenCopy),
            ]
            .spacing(10),
        ]
        .spacing(14),
    )
    .width(Length::Fill)
    .padding(20)
    .style(card_style(p, 16.0));

    let mode_switch = row![
        button(text(t(lang, "gen.mode_password")).size(13))
            .width(Length::Fill)
            .padding([9, 14])
            .style(pill_ghost_btn(p, !app.gen_passphrase_mode))
            .on_press(Message::GenSetPassphraseMode(false)),
        button(text(t(lang, "gen.mode_passphrase")).size(13))
            .width(Length::Fill)
            .padding([9, 14])
            .style(pill_ghost_btn(p, app.gen_passphrase_mode))
            .on_press(Message::GenSetPassphraseMode(true)),
    ]
    .spacing(8);

    let controls: Element<'a, Message> = if app.gen_passphrase_mode {
        let approx_bits = ((app.gen_words as f32) * 12.92).round() as u32;
        column![
            text(tf(
                lang,
                "gen.words_label",
                &[&app.gen_words.to_string(), &approx_bits.to_string()]
            ))
            .size(13)
            .color(p.text),
            slider(4..=10, app.gen_words as u32, |v| Message::GenWordsChanged(
                v as usize
            )),
            checkbox(t(lang, "gen.opt_cap"), app.gen_capitalize)
                .size(16)
                .on_toggle(Message::GenCapitalizeToggled),
        ]
        .spacing(12)
        .into()
    } else {
        column![
            text(tf(lang, "gen.length_label", &[&app.gen_len.to_string()]))
                .size(13)
                .color(p.text),
            slider(10..=64, app.gen_len as u32, |v| Message::GenLenChanged(
                v as usize
            )),
            row![
                checkbox(t(lang, "gen.opt_upper"), app.gen_upper)
                    .size(16)
                    .on_toggle(Message::GenUpperToggled),
                checkbox(t(lang, "gen.opt_lower"), app.gen_lower)
                    .size(16)
                    .on_toggle(Message::GenLowerToggled),
                checkbox(t(lang, "gen.opt_nums"), app.gen_nums)
                    .size(16)
                    .on_toggle(Message::GenNumsToggled),
                checkbox(t(lang, "gen.opt_syms"), app.gen_syms)
                    .size(16)
                    .on_toggle(Message::GenSymsToggled),
            ]
            .spacing(18),
        ]
        .spacing(12)
        .into()
    };

    let body = column![
        text(t(lang, "gen.title")).size(22).color(p.text),
        mode_switch,
        preview_card,
        container(controls)
            .width(Length::Fill)
            .padding(18)
            .style(card_style(p, 14.0)),
    ]
    .spacing(16)
    .padding(22)
    .max_width(720);

    container(scrollable(body))
        .width(Length::Fill)
        .height(Length::Fill)
        .style(panel_bg(p.surface_base))
        .into()
}

pub fn view_settings<'a>(app: &'a AegisApp, p: Palette) -> Element<'a, Message> {
    let lang = app.lang;
    let mut swatches = Row::new().spacing(8).align_y(Alignment::Center);
    for seed in M3Seed::ALL {
        swatches = swatches.push(
            button(
                row![
                    container(Space::with_width(12).height(12))
                        .style(swatch_dot_style(seed.swatch(), p.border_strong)),
                    text(seed.label(lang)).size(12),
                ]
                .spacing(6)
                .align_y(Alignment::Center),
            )
            .padding([6, 12])
            .style(pill_ghost_btn(p, app.seed == seed))
            .on_press(Message::SetSeed(seed)),
        );
    }

    let appearance_card = container(
        column![
            text(t(lang, "settings.appearance")).size(15).color(p.text),
            swatches,
            row![
                checkbox(t(lang, "settings.dark_mode"), app.dark_mode)
                    .size(16)
                    .on_toggle(|_| Message::ToggleDarkMode),
                Space::with_width(16),
                button(text(t(lang, "lang.switch")).size(12))
                    .padding([7, 14])
                    .style(pill_tonal_btn(p))
                    .on_press(Message::ToggleLang),
            ]
            .align_y(Alignment::Center),
        ]
        .spacing(12),
    )
    .width(Length::Fill)
    .padding(18)
    .style(card_style(p, 14.0));

    let pin_card = container(
        column![
            row![
                icon_svg(Icon::Fingerprint, 17.0, p.primary),
                text(t(lang, "settings.pin_title")).size(15).color(p.text),
                Space::with_width(Length::Fill),
                status_pill(
                    t(
                        lang,
                        if app.has_dpapi_pin_ring {
                            "settings.pin_status_on"
                        } else {
                            "settings.pin_status_off"
                        }
                    ),
                    if app.has_dpapi_pin_ring {
                        p.success
                    } else {
                        p.text_muted
                    },
                    if app.has_dpapi_pin_ring {
                        p.success_bg
                    } else {
                        p.surface_rail
                    },
                ),
            ]
            .spacing(8)
            .align_y(Alignment::Center),
            text(t(lang, "settings.pin_desc"))
                .size(12)
                .color(p.text_muted),
            row![if app.has_dpapi_pin_ring {
                button(text(t(lang, "settings.pin_disable_btn")).size(12))
                    .padding([9, 16])
                    .style(pill_danger_btn(p))
                    .on_press(Message::DisablePinUnlock)
            } else {
                button(
                    text(t(
                        lang,
                        if app.pin_busy {
                            "auth.pin_unlock_busy"
                        } else {
                            "settings.pin_enable_btn"
                        },
                    ))
                    .size(12),
                )
                .padding([9, 16])
                .style(pill_primary_btn(p))
                .on_press_maybe(if app.pin_busy || app.decoy_mode {
                    None
                } else {
                    Some(Message::EnablePinUnlock)
                })
            },],
        ]
        .spacing(10),
    )
    .width(Length::Fill)
    .padding(18)
    .style(card_style(p, 14.0));

    let self_destruct_on = app.lockout.self_destruct_enabled;
    let self_destruct_card = container(
        column![
            row![
                icon_svg(
                    Icon::AlertTriangle,
                    17.0,
                    if self_destruct_on {
                        p.danger
                    } else {
                        p.text_muted
                    }
                ),
                text(t(lang, "settings.self_destruct_title"))
                    .size(15)
                    .color(p.text),
                Space::with_width(Length::Fill),
                status_pill(
                    t(
                        lang,
                        if self_destruct_on {
                            "settings.self_destruct_status_on"
                        } else {
                            "settings.self_destruct_status_off"
                        }
                    ),
                    if self_destruct_on {
                        p.danger
                    } else {
                        p.text_muted
                    },
                    if self_destruct_on {
                        p.danger_bg
                    } else {
                        p.surface_rail
                    },
                ),
            ]
            .spacing(8)
            .align_y(Alignment::Center),
            text(t(lang, "settings.self_destruct_desc"))
                .size(12)
                .color(p.text_muted),
            row![if self_destruct_on {
                button(text(t(lang, "settings.self_destruct_disable_btn")).size(12))
                    .padding([9, 16])
                    .style(pill_tonal_btn(p))
                    .on_press_maybe(if app.decoy_mode {
                        None
                    } else {
                        Some(Message::ToggleSelfDestruct(false))
                    })
            } else {
                button(text(t(lang, "settings.self_destruct_enable_btn")).size(12))
                    .padding([9, 16])
                    .style(pill_danger_btn(p))
                    .on_press_maybe(if app.decoy_mode {
                        None
                    } else {
                        Some(Message::ToggleSelfDestruct(true))
                    })
            }],
        ]
        .spacing(10),
    )
    .width(Length::Fill)
    .padding(18)
    .style(card_style(p, 14.0));

    let sync_card = container(
        column![
            text(t(lang, "settings.sync_title")).size(15).color(p.text),
            text(t(lang, "settings.sync_desc"))
                .size(12)
                .color(p.text_muted),
            checkbox(t(lang, "auth.local_only_opt"), app.settings_local_only)
                .size(16)
                .text_size(12)
                .on_toggle(Message::SettingsLocalOnlyToggled),
            text(t(lang, "settings.sync_primary_label"))
                .size(12)
                .color(p.text_muted),
            text_input(t(lang, "auth.server_placeholder"), &app.settings_server_url)
                .padding([9, 12])
                .style(input_style(p, false))
                .on_input(Message::SettingsServerUrlChanged),
            text(t(lang, "settings.sync_backup_label"))
                .size(12)
                .color(p.text_muted),
            row![
                text_input(
                    t(lang, "auth.backup_server_placeholder"),
                    &app.settings_backup_server_url
                )
                .padding([9, 12])
                .style(input_style(p, false))
                .on_input(Message::SettingsBackupServerUrlChanged),
                button(text(t(lang, "settings.sync_save")).size(12))
                    .padding([9, 16])
                    .style(pill_primary_btn(p))
                    .on_press(Message::SaveServerSettings),
            ]
            .spacing(8),
            checkbox(
                t(lang, "settings.allow_insecure_local"),
                app.settings_allow_insecure
            )
            .size(15)
            .text_size(12)
            .on_toggle(Message::SettingsAllowInsecureToggled),
        ]
        .spacing(10),
    )
    .width(Length::Fill)
    .padding(18)
    .style(card_style(p, 14.0));

    let shield = &app.shield;
    let ok = t(lang, "settings.ok");
    let warn = t(lang, "settings.warn");
    let mut shield_col = Column::new()
        .spacing(8)
        .push(
            text(t(lang, "settings.shield_title"))
                .size(15)
                .color(p.text),
        )
        .push(
            text(t(lang, "settings.shield_summary"))
                .size(12)
                .color(p.text_muted),
        )
        .push(kv_status_row(
            t(lang, "settings.shield_capture"),
            shield.anti_screen_capture,
            ok,
            warn,
            p,
        ))
        .push(kv_status_row(
            t(lang, "settings.shield_mitigation"),
            shield.anti_dll_injection && shield.anti_extension_hooks,
            ok,
            warn,
            p,
        ))
        .push(kv_status_row(
            t(lang, "settings.shield_dacl"),
            shield.anti_memory_read_dacl,
            ok,
            warn,
            p,
        ))
        .push(kv_status_row(
            t(lang, "settings.shield_ram"),
            shield.crypt_protect_memory,
            ok,
            warn,
            p,
        ))
        .push(kv_status_row(
            t(lang, "settings.shield_auth"),
            true,
            t(lang, "settings.auth_desc"),
            "",
            p,
        ))
        .push(kv_status_row(
            t(lang, "settings.shield_cipher"),
            true,
            t(lang, "settings.cipher_desc"),
            "",
            p,
        ))
        .push(
            row![button(
                text(t(
                    lang,
                    if app.show_security_details {
                        "settings.sec_details_toggle_hide"
                    } else {
                        "settings.sec_details_toggle_show"
                    }
                ))
                .size(12)
            )
            .padding([6, 12])
            .style(pill_ghost_btn(p, app.show_security_details))
            .on_press(Message::ToggleSecurityDetails)]
            .padding([4, 0]),
        );

    if app.show_security_details {
        let details_box = container(
            column![
                text(t(lang, "settings.sec_details_title"))
                    .size(13)
                    .color(p.text),
                kv_status_row(
                    t(lang, "settings.sec_details_kdf_label"),
                    true,
                    t(lang, "settings.sec_details_kdf_val"),
                    "",
                    p,
                ),
                kv_status_row(
                    t(lang, "settings.sec_details_cipher_label"),
                    true,
                    t(lang, "settings.sec_details_cipher_val"),
                    "",
                    p,
                ),
                kv_status_row(
                    t(lang, "settings.sec_details_auth_label"),
                    true,
                    t(lang, "settings.sec_details_auth_val"),
                    "",
                    p,
                ),
                kv_status_row(
                    t(lang, "settings.sec_details_capture_label"),
                    shield.anti_screen_capture,
                    t(lang, "settings.sec_details_capture_val"),
                    warn,
                    p,
                ),
                kv_status_row(
                    t(lang, "settings.sec_details_hardening_label"),
                    shield.anti_dll_injection && shield.anti_memory_read_dacl,
                    t(lang, "settings.sec_details_hardening_val"),
                    warn,
                    p,
                ),
                kv_status_row(
                    t(lang, "settings.sec_details_ram_label"),
                    shield.crypt_protect_memory,
                    t(lang, "settings.sec_details_ram_val"),
                    warn,
                    p,
                ),
                kv_status_row(
                    t(lang, "settings.sec_details_recovery_label"),
                    true,
                    t(lang, "settings.sec_details_recovery_val"),
                    "",
                    p,
                ),
            ]
            .spacing(6),
        )
        .width(Length::Fill)
        .padding(12)
        .style(badge_box_style(p.surface_rail, 10.0));
        shield_col = shield_col.push(details_box);
    }

    let shield_card = container(shield_col)
        .width(Length::Fill)
        .padding(18)
        .style(card_style(p, 14.0));

    let rekey_card = container(
        column![
            text(t(lang, "settings.rekey_title")).size(15).color(p.text),
            text(t(lang, "settings.rekey_desc"))
                .size(12)
                .color(p.text_muted),
            row![
                text_input(t(lang, "settings.rekey_placeholder"), &app.rekey_new_pw)
                    .secure(true)
                    .padding([9, 12])
                    .style(input_style(p, false))
                    .on_input(Message::RekeyNewPwChanged),
                button(text(t(lang, "settings.rekey_btn")).size(12))
                    .padding([9, 16])
                    .style(pill_primary_btn(p))
                    .on_press_maybe(if app.busy {
                        None
                    } else {
                        Some(Message::SubmitInstantRekey)
                    }),
            ]
            .spacing(8),
            text(t(lang, "settings.duress_desc"))
                .size(12)
                .color(p.text_muted),
            row![
                text_input(t(lang, "settings.duress_placeholder"), &app.duress_pw_input)
                    .secure(true)
                    .padding([9, 12])
                    .style(input_style(p, false))
                    .on_input(Message::DuressPwChanged),
                button(text(t(lang, "settings.duress_btn")).size(12))
                    .padding([9, 16])
                    .style(pill_danger_btn(p))
                    .on_press(Message::SubmitDuressPassword),
            ]
            .spacing(8),
        ]
        .spacing(10),
    )
    .width(Length::Fill)
    .padding(18)
    .style(card_style(p, 14.0));

    let mut shamir_col = Column::new().spacing(10).push(
        text(t(lang, "settings.backup_title"))
            .size(15)
            .color(p.text),
    );
    shamir_col = shamir_col.push(
        row![
            button(text(t(lang, "settings.shamir_btn")).size(12))
                .padding([8, 14])
                .style(pill_tonal_btn(p))
                .on_press(Message::GenerateShamir),
            button(text(t(lang, "settings.shamir_recover_toggle")).size(12))
                .padding([8, 14])
                .style(pill_ghost_btn(p, app.show_shamir_recovery))
                .on_press(Message::ToggleShamirRecovery),
            button(
                text(t(
                    lang,
                    if app.backup_inflight {
                        "settings.export_busy"
                    } else {
                        "settings.export_btn"
                    }
                ))
                .size(12)
            )
            .padding([8, 14])
            .style(pill_ghost_btn(p, false))
            .on_press_maybe(if app.backup_inflight {
                None
            } else {
                Some(Message::ExportColdBackup)
            }),
            button(text(t(lang, "settings.import_btn")).size(12))
                .padding([8, 14])
                .style(pill_ghost_btn(p, app.pending_backup_import.is_some()))
                .on_press(Message::PickSettingsImportBackup),
            button(text(t(lang, "settings.purge_btn")).size(12))
                .padding([8, 14])
                .style(pill_ghost_btn(p, false))
                .on_press_maybe(if app.busy {
                    None
                } else {
                    Some(Message::PurgeCloudTombstones)
                }),
        ]
        .spacing(8),
    );
    for (i, s) in app.shamir_shares.iter().enumerate() {
        shamir_col = shamir_col.push(
            row![
                text(tf(lang, "settings.shard_label", &[&(i + 1).to_string(), s]))
                    .size(12)
                    .color(p.primary)
                    .width(Length::Fill),
                button(text(t(lang, "vault.copy")).size(12))
                    .padding([4, 10])
                    .style(pill_ghost_btn(p, false))
                    .on_press(Message::CopyRawSecret(
                        tf(lang, "settings.shard_copy_label", &[&(i + 1).to_string()]),
                        s.clone()
                    )),
            ]
            .spacing(8)
            .align_y(Alignment::Center),
        );
    }

    if app.show_shamir_recovery {
        let mut rec_col = Column::new()
            .spacing(8)
            .push(
                text_input(
                    t(lang, "auth.shamir_shard1_placeholder"),
                    &app.shamir_shard1_input,
                )
                .padding([8, 12])
                .style(input_style(p, false))
                .on_input(Message::ShamirShard1Changed),
            )
            .push(
                text_input(
                    t(lang, "auth.shamir_shard2_placeholder"),
                    &app.shamir_shard2_input,
                )
                .padding([8, 12])
                .style(input_style(p, false))
                .on_input(Message::ShamirShard2Changed)
                .on_submit(Message::SubmitShamirRecovery),
            )
            .push(
                button(text(t(lang, "auth.shamir_recover_btn")).size(12))
                    .padding([8, 14])
                    .style(pill_primary_btn(p))
                    .on_press(Message::SubmitShamirRecovery),
            );
        if let Some(ref err) = app.shamir_recovery_error {
            rec_col = rec_col.push(
                container(text(err).size(12).color(p.danger))
                    .width(Length::Fill)
                    .padding([8, 10])
                    .style(badge_box_style(p.danger_bg, 8.0)),
            );
        }
        if let Some(ref sk) = app.shamir_recovered_sk {
            rec_col = rec_col.push(
                container(
                    column![
                        text(t(lang, "settings.shamir_recovered_label"))
                            .size(11)
                            .color(p.text_muted),
                        row![
                            text(sk).size(13).color(p.success).width(Length::Fill),
                            button(text(t(lang, "vault.copy")).size(12))
                                .padding([5, 10])
                                .style(pill_tonal_btn(p))
                                .on_press(Message::CopyRawSecret("Secret Key".into(), sk.clone())),
                            button(text(t(lang, "settings.shamir_wipe_btn")).size(12))
                                .padding([5, 10])
                                .style(pill_danger_btn(p))
                                .on_press(Message::WipeRecoveredSecretKey),
                        ]
                        .spacing(8)
                        .align_y(Alignment::Center),
                    ]
                    .spacing(6),
                )
                .width(Length::Fill)
                .padding(10)
                .style(badge_box_style(p.success_bg, 10.0)),
            );
        }
        shamir_col = shamir_col.push(
            container(rec_col)
                .width(Length::Fill)
                .padding(12)
                .style(badge_box_style(p.surface_rail, 10.0)),
        );
    }

    if let Some(ref pending) = app.pending_backup_import {
        let mut imp_col = Column::new()
            .spacing(8)
            .push(
                text(t(lang, "settings.import_confirm_title"))
                    .size(13)
                    .color(p.text),
            )
            .push(
                text(tf(
                    lang,
                    "settings.import_confirm_info",
                    &[
                        &pending.file_name,
                        &pending.bundle.meta.email,
                        &pending.bundle.records.len().to_string(),
                    ],
                ))
                .size(12)
                .color(p.text_muted),
            );
        if !pending.same_vault_key {
            imp_col = imp_col
                .push(
                    text(t(lang, "settings.import_need_creds"))
                        .size(12)
                        .color(p.warning),
                )
                .push(
                    text_input(
                        t(lang, "auth.secret_key_placeholder"),
                        &pending.secret_key_input,
                    )
                    .secure(true)
                    .padding([8, 12])
                    .style(input_style(p, false))
                    .on_input(Message::ImportBackupSkChanged),
                )
                .push(
                    text_input(
                        t(lang, "auth.master_pw_unlock_placeholder"),
                        &pending.master_pw_input,
                    )
                    .secure(true)
                    .padding([8, 12])
                    .style(input_style(p, false))
                    .on_input(Message::ImportBackupPwChanged),
                );
        }
        if let Some(ref err) = pending.error {
            imp_col = imp_col.push(
                container(text(err).size(12).color(p.danger))
                    .width(Length::Fill)
                    .padding([8, 10])
                    .style(badge_box_style(p.danger_bg, 8.0)),
            );
        }
        imp_col = imp_col.push(
            row![
                button(text(t(lang, "settings.import_merge_btn")).size(12))
                    .padding([8, 14])
                    .style(pill_primary_btn(p))
                    .on_press(Message::ConfirmImportColdBackupMerge),
                button(text(t(lang, "settings.import_replace_btn")).size(12))
                    .padding([8, 14])
                    .style(pill_danger_btn(p))
                    .on_press(Message::ConfirmImportColdBackupReplace),
                button(text(t(lang, "settings.import_cancel_btn")).size(12))
                    .padding([8, 14])
                    .style(pill_ghost_btn(p, false))
                    .on_press(Message::CancelImportColdBackup),
            ]
            .spacing(8),
        );
        shamir_col = shamir_col.push(
            container(imp_col)
                .width(Length::Fill)
                .padding(12)
                .style(badge_box_style(p.surface_rail, 10.0)),
        );
    }

    let body = column![
        text(t(lang, "settings.title")).size(22).color(p.text),
        appearance_card,
        pin_card,
        self_destruct_card,
        sync_card,
        shield_card,
        rekey_card,
        container(shamir_col)
            .width(Length::Fill)
            .padding(18)
            .style(card_style(p, 14.0)),
    ]
    .spacing(14)
    .padding(22)
    .max_width(820);

    container(scrollable(body))
        .width(Length::Fill)
        .height(Length::Fill)
        .style(panel_bg(p.surface_base))
        .into()
}
