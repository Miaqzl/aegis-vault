use crate::i18n::{t, tf};
use crate::password_tools;
use crate::ui::components::{
    brand_squircle, color_coded_password, icon_svg, large_type_grid, progress_bar, status_pill,
    totp_ring_widget, Icon,
};
use crate::ui::theme::{
    badge_box_style, brand_badge, card_style, elevated_card_style, field_row_btn, input_style,
    list_tile_btn, panel_bg, pill_danger_btn, pill_ghost_btn, pill_primary_btn, pill_tonal_btn,
    sidebar_border_style, sidebar_item_btn, Palette,
};
use crate::ui::{view_storage_error_banner, AegisApp, Message, RailTab, TypeFilter};
use iced::widget::{
    button, checkbox, column, container, row, scrollable, text, text_input, Column, Row, Space,
};
use iced::{Alignment, Color, Element, Font, Length};

/// Strictly aligned 208px Navigation Sidebar (left-aligned [Icon + Label] rows, zero awkward giant "+" button).
pub fn view_sidebar<'a>(app: &'a AegisApp, p: Palette) -> Element<'a, Message> {
    let lang = app.lang;

    let nav_row = |tab: RailTab, icon: Icon, label_key: &'static str| {
        let active = app.tab == tab;
        let fg = if active {
            p.on_secondary_container
        } else {
            p.text_muted
        };
        button(
            row![
                icon_svg(icon, 16.0, fg),
                text(t(lang, label_key)).size(13).color(fg)
            ]
            .spacing(10)
            .align_y(Alignment::Center),
        )
        .width(Length::Fill)
        .padding([9, 12])
        .style(sidebar_item_btn(p, active))
        .on_press(Message::SelectTab(tab))
    };

    let footer_row = |icon: Icon, label: &'a str, tint: Color, msg: Message| {
        button(
            row![icon_svg(icon, 15.0, tint), text(label).size(12).color(tint)]
                .spacing(10)
                .align_y(Alignment::Center),
        )
        .width(Length::Fill)
        .padding([8, 12])
        .style(sidebar_item_btn(p, false))
        .on_press(msg)
    };

    let header = row![
        container(icon_svg(Icon::Shield, 16.0, p.on_primary))
            .width(30)
            .height(30)
            .align_x(Alignment::Center)
            .align_y(Alignment::Center)
            .style(badge_box_style(p.primary, 8.0)),
        text(t(lang, "app.name")).size(14).color(p.text),
    ]
    .spacing(10)
    .align_y(Alignment::Center);

    let sidebar = column![
        container(header).padding([4, 6]),
        Space::with_height(10),
        nav_row(RailTab::All, Icon::Key, "nav.all"),
        nav_row(RailTab::Favorites, Icon::Star, "nav.favorites"),
        nav_row(RailTab::Audit, Icon::Shield, "nav.audit"),
        nav_row(RailTab::Generator, Icon::Sparkles, "nav.generator"),
        nav_row(RailTab::Trash, Icon::Trash, "nav.trash"),
        nav_row(RailTab::Settings, Icon::Settings, "nav.settings"),
        Space::with_height(Length::Fill),
        footer_row(
            Icon::Zap,
            t(lang, "nav.quick_access"),
            p.primary,
            Message::ToggleQuickAccess
        ),
        footer_row(
            if app.dark_mode { Icon::Sun } else { Icon::Moon },
            t(
                lang,
                if app.dark_mode {
                    "theme.to_light"
                } else {
                    "theme.to_dark"
                }
            ),
            p.text_muted,
            Message::ToggleDarkMode,
        ),
        footer_row(
            Icon::Lock,
            t(lang, "nav.lock"),
            p.danger,
            Message::LockVault
        ),
    ]
    .spacing(4)
    .padding([16, 12]);

    container(sidebar)
        .width(208)
        .height(Length::Fill)
        .style(sidebar_border_style(p))
        .into()
}

pub fn view_vault_split<'a>(app: &'a AegisApp, p: Palette) -> Element<'a, Message> {
    let lang = app.lang;
    let filtered = app.filtered_summaries();

    // Compact "+ New" button naturally placed right next to the Search bar!
    let mut search_bar = row![
        text_input(t(lang, "vault.search_placeholder"), &app.search_query)
            .id(app.main_search_input_id.clone())
            .padding([8, 12])
            .style(input_style(p, false))
            .on_input(Message::SearchChanged),
        button(
            row![
                icon_svg(Icon::Plus, 14.0, p.on_primary),
                text(t(lang, "vault.new_btn")).size(12)
            ]
            .spacing(4)
            .align_y(Alignment::Center),
        )
        .padding([8, 12])
        .style(pill_primary_btn(p))
        .on_press(Message::OpenNewServiceModal),
        button(icon_svg(Icon::Refresh, 14.0, p.on_primary_container))
            .padding([8, 10])
            .style(pill_tonal_btn(p))
            .on_press_maybe(if app.sync_inflight {
                None
            } else {
                Some(Message::TriggerSync)
            }),
    ]
    .spacing(6)
    .align_y(Alignment::Center);
    if app.sync_inflight {
        search_bar = search_bar.push(
            button(text(t(lang, "vault.cancel")).size(12))
                .padding([8, 10])
                .style(pill_danger_btn(p))
                .on_press(Message::CancelSync),
        );
    }

    let filter_chip = |f: TypeFilter, key: &'static str| {
        button(text(t(lang, key)).size(12))
            .padding([5, 10])
            .style(pill_ghost_btn(p, app.type_filter == f))
            .on_press(Message::SetTypeFilter(f))
    };

    let filters = row![
        filter_chip(TypeFilter::All, "vault.filter_all"),
        filter_chip(TypeFilter::Login, "vault.filter_login"),
        filter_chip(TypeFilter::Card, "vault.filter_card"),
        filter_chip(TypeFilter::Note, "vault.filter_note"),
    ]
    .spacing(6);

    let mut list_col = Column::new().spacing(4).padding([0, 2]);
    if filtered.is_empty() {
        list_col = list_col.push(
            container(
                column![
                    icon_svg(Icon::Key, 26.0, p.text_muted),
                    text(t(lang, "vault.empty_list"))
                        .size(13)
                        .color(p.text_muted),
                ]
                .align_x(Alignment::Center)
                .spacing(8),
            )
            .width(Length::Fill)
            .padding(32)
            .align_x(Alignment::Center),
        );
    } else {
        for svc in &filtered {
            let selected = app.selected_service_id.as_deref() == Some(svc.id.as_str());
            let (badge_col, glyph) = brand_badge(&svc.title, &svc.url, &svc.category);
            let sub = svc
                .accounts
                .first()
                .map(|a| a.username.as_str())
                .filter(|u| !u.is_empty())
                .unwrap_or(t(lang, "vault.no_username"));
            let weak = svc
                .accounts
                .iter()
                .any(|a| a.has_password && a.strength_score <= 1);

            let mut tile_row = row![
                brand_squircle(badge_col, &glyph, 34.0),
                column![
                    text(&svc.title).size(13).color(p.text),
                    text(sub).size(12).color(p.text_muted),
                ]
                .spacing(2)
                .width(Length::Fill),
            ]
            .spacing(10)
            .align_y(Alignment::Center);

            if svc.favorite {
                tile_row = tile_row.push(icon_svg(Icon::Star, 13.0, p.warning));
            }
            if svc.accounts.len() > 1 {
                tile_row = tile_row.push(status_pill(
                    tf(
                        lang,
                        "vault.multi_account",
                        &[&svc.accounts.len().to_string()],
                    ),
                    p.on_primary_container,
                    p.primary_container,
                ));
            }
            if weak {
                tile_row = tile_row.push(
                    container(Space::with_width(7).height(7))
                        .style(badge_box_style(p.danger, 99.0)),
                );
            }

            list_col = list_col.push(
                button(tile_row)
                    .width(Length::Fill)
                    .padding([8, 10])
                    .style(list_tile_btn(p, selected))
                    .on_press(Message::SelectService(svc.id.clone())),
            );
        }
    }

    let list_pane = container(
        column![
            search_bar,
            filters,
            row![
                text(tf(
                    lang,
                    "vault.count_items",
                    &[&filtered.len().to_string()]
                ))
                .size(12)
                .color(p.text_muted),
                Space::with_width(Length::Fill),
                text(&app.sync_status).size(12).color(p.text_muted),
            ],
            scrollable(list_col).height(Length::Fill),
        ]
        .spacing(10)
        .padding(14),
    )
    .width(340)
    .height(Length::Fill)
    .style(panel_bg(p.surface_base));

    let detail_pane = view_detail_inspector(app, p);
    row![list_pane, detail_pane]
        .width(Length::Fill)
        .height(Length::Fill)
        .into()
}

fn view_detail_inspector<'a>(app: &'a AegisApp, p: Palette) -> Element<'a, Message> {
    let lang = app.lang;
    let Some(sel_id) = app.selected_service_id.as_deref() else {
        return container(
            column![
                icon_svg(Icon::Shield, 38.0, p.border_strong),
                text(t(lang, "vault.empty_detail_title"))
                    .size(15)
                    .color(p.text_muted),
                text(t(lang, "vault.empty_detail_sub"))
                    .size(12)
                    .color(p.text_muted),
            ]
            .align_x(Alignment::Center)
            .spacing(10),
        )
        .width(Length::Fill)
        .height(Length::Fill)
        .align_x(Alignment::Center)
        .align_y(Alignment::Center)
        .style(panel_bg(p.surface_base))
        .into();
    };

    let Some(svc) = app.summaries.iter().find(|s| s.id == sel_id) else {
        return Space::new(Length::Fill, Length::Fill).into();
    };

    let (badge_col, glyph) = brand_badge(&svc.title, &svc.url, &svc.category);
    let acc_idx = app
        .selected_account_idx
        .min(svc.accounts.len().saturating_sub(1));
    let acc = svc.accounts.get(acc_idx);

    let hero = container(
        row![
            brand_squircle(badge_col, &glyph, 46.0),
            column![
                text(&svc.title).size(18).color(p.text),
                text(if svc.url.is_empty() {
                    t(lang, "vault.local_item")
                } else {
                    &svc.url
                })
                .size(12)
                .color(p.text_muted),
            ]
            .spacing(3)
            .width(Length::Fill),
            button(icon_svg(
                Icon::Star,
                15.0,
                if svc.favorite {
                    p.warning
                } else {
                    p.text_muted
                }
            ))
            .padding([7, 10])
            .style(pill_ghost_btn(p, svc.favorite))
            .on_press(Message::ToggleFavorite(svc.id.clone())),
            button(
                row![
                    icon_svg(Icon::Edit, 14.0, p.on_primary_container),
                    text(t(lang, "vault.edit")).size(12)
                ]
                .spacing(6)
                .align_y(Alignment::Center),
            )
            .padding([7, 13])
            .style(pill_tonal_btn(p))
            .on_press(Message::OpenEditServiceModal(svc.id.clone(), acc_idx)),
            if svc.trashed_at.is_some() {
                button(text(t(lang, "vault.restore")).size(12))
                    .padding([7, 12])
                    .style(pill_primary_btn(p))
                    .on_press(Message::RestoreFromTrash(svc.id.clone()))
            } else {
                button(icon_svg(Icon::Trash, 15.0, p.danger))
                    .padding([7, 10])
                    .style(pill_danger_btn(p))
                    .on_press(Message::MoveToTrash(svc.id.clone()))
            },
        ]
        .spacing(10)
        .align_y(Alignment::Center),
    )
    .padding(16)
    .style(card_style(p, 14.0));

    let mut content = Column::new().spacing(12).push(hero);

    if svc.trashed_at.is_some() {
        content = content.push(
            container(
                row![
                    icon_svg(Icon::AlertTriangle, 15.0, p.danger),
                    text(t(lang, "vault.trash_banner")).size(12).color(p.danger),
                    Space::with_width(Length::Fill),
                    button(text(t(lang, "vault.shred")).size(12))
                        .padding([6, 12])
                        .style(pill_danger_btn(p))
                        .on_press(Message::ShredService(svc.id.clone())),
                ]
                .spacing(8)
                .align_y(Alignment::Center),
            )
            .padding([10, 14])
            .style(badge_box_style(p.danger_bg, 10.0)),
        );
    }

    if !svc.accounts.is_empty() {
        let mut chip_row = Row::new().spacing(8).align_y(Alignment::Center);
        for (idx, a) in svc.accounts.iter().enumerate() {
            chip_row = chip_row.push(
                button(text(&a.label).size(12))
                    .padding([6, 12])
                    .style(pill_ghost_btn(p, idx == acc_idx))
                    .on_press(Message::SelectAccount(idx)),
            );
        }
        chip_row = chip_row.push(
            button(
                row![
                    icon_svg(Icon::Plus, 13.0, p.primary),
                    text(t(lang, "vault.add_subaccount")).size(12)
                ]
                .spacing(4),
            )
            .padding([6, 12])
            .style(pill_ghost_btn(p, false))
            .on_press(Message::OpenAppendAccountModal(svc.id.clone())),
        );
        content = content.push(chip_row);
    }

    if let Some(a) = acc {
        let revealed = app.jit_reveal.as_ref().filter(|j| j.account_id == a.id);

        let user_card = button(
            row![
                column![
                    text(t(lang, "vault.field_username"))
                        .size(12)
                        .color(p.text_muted),
                    text(if a.username.is_empty() {
                        t(lang, "vault.field_unset")
                    } else {
                        &a.username
                    })
                    .size(14)
                    .color(p.text),
                ]
                .spacing(3)
                .width(Length::Fill),
                icon_svg(Icon::Copy, 15.0, p.text_muted),
            ]
            .align_y(Alignment::Center),
        )
        .width(Length::Fill)
        .padding([12, 16])
        .style(field_row_btn(p))
        .on_press(Message::CopyField {
            service_id: svc.id.clone(),
            account_id: a.id.clone(),
            field: "username".into(),
        });

        let pw_display: Element<'a, Message> = if let Some(jit) = revealed {
            color_coded_password(&jit.password, p, 15.0)
        } else {
            text("••••••••••••••••")
                .font(Font::MONOSPACE)
                .size(15)
                .color(p.text)
                .into()
        };

        let (score_col, score_key) = match a.strength_score {
            0..=1 => (p.danger, "vault.strength_weak"),
            2 => (p.warning, "vault.strength_fair"),
            3 => (p.success, "vault.strength_strong"),
            _ => (p.success, "vault.strength_very_strong"),
        };

        let pw_card = container(
            column![
                row![
                    text(t(lang, "vault.field_password"))
                        .size(12)
                        .color(p.text_muted),
                    Space::with_width(Length::Fill),
                    status_pill(t(lang, score_key), score_col, p.surface_rail),
                ]
                .align_y(Alignment::Center),
                row![
                    container(pw_display).width(Length::Fill),
                    button(icon_svg(
                        if revealed.is_some() {
                            Icon::EyeOff
                        } else {
                            Icon::Eye
                        },
                        15.0,
                        p.text
                    ))
                    .padding([7, 9])
                    .style(pill_ghost_btn(p, revealed.is_some()))
                    .on_press(Message::ToggleRevealAccount(svc.id.clone(), a.id.clone())),
                    button(icon_svg(Icon::Maximize, 14.0, p.text))
                        .padding([7, 9])
                        .style(pill_ghost_btn(p, app.large_type_pw.is_some()))
                        .on_press(Message::ShowLargeType(svc.id.clone(), a.id.clone())),
                    button(
                        row![
                            icon_svg(Icon::Copy, 14.0, p.on_primary),
                            text(t(lang, "vault.copy")).size(12)
                        ]
                        .spacing(5)
                        .align_y(Alignment::Center),
                    )
                    .padding([7, 13])
                    .style(pill_primary_btn(p))
                    .on_press(Message::CopyField {
                        service_id: svc.id.clone(),
                        account_id: a.id.clone(),
                        field: "password".into(),
                    }),
                ]
                .spacing(8)
                .align_y(Alignment::Center),
            ]
            .spacing(8),
        )
        .width(Length::Fill)
        .padding([12, 16])
        .style(card_style(p, 12.0));

        content = content.push(user_card).push(pw_card);

        if a.has_totp {
            let totp_elem: Element<'a, Message> = if let Some(jit) = revealed {
                let (code, rem_secs, frac) = password_tools::generate_totp_smooth(&jit.totp_secret);
                let spaced = if code.len() == 6 {
                    format!("{} {}", &code[0..3], &code[3..6])
                } else {
                    code
                };
                row![
                    totp_ring_widget(frac, rem_secs, p),
                    column![
                        text(t(lang, "vault.totp_title"))
                            .size(12)
                            .color(p.text_muted),
                        text(spaced).font(Font::MONOSPACE).size(22).color(p.primary),
                    ]
                    .spacing(2)
                    .width(Length::Fill),
                    button(
                        row![
                            icon_svg(Icon::Copy, 14.0, p.on_primary_container),
                            text(t(lang, "vault.copy")).size(12)
                        ]
                        .spacing(5)
                    )
                    .padding([8, 14])
                    .style(pill_tonal_btn(p))
                    .on_press(Message::CopyField {
                        service_id: svc.id.clone(),
                        account_id: a.id.clone(),
                        field: "totp".into(),
                    }),
                ]
                .spacing(12)
                .align_y(Alignment::Center)
                .into()
            } else {
                row![
                    icon_svg(Icon::Shield, 18.0, p.primary),
                    text(t(lang, "vault.totp_hidden_hint"))
                        .size(12)
                        .color(p.text_muted)
                        .width(Length::Fill),
                    button(text(t(lang, "vault.totp_copy")).size(12))
                        .padding([7, 13])
                        .style(pill_tonal_btn(p))
                        .on_press(Message::CopyField {
                            service_id: svc.id.clone(),
                            account_id: a.id.clone(),
                            field: "totp".into(),
                        }),
                ]
                .spacing(10)
                .align_y(Alignment::Center)
                .into()
            };
            content = content.push(
                container(totp_elem)
                    .width(Length::Fill)
                    .padding([12, 16])
                    .style(card_style(p, 12.0)),
            );
        }

        if let Some(jit) = revealed {
            if !jit.notes.trim().is_empty() {
                content = content.push(
                    container(
                        column![
                            text(t(lang, "vault.notes_title"))
                                .size(12)
                                .color(p.text_muted),
                            text(&jit.notes).size(13).color(p.text),
                        ]
                        .spacing(6),
                    )
                    .width(Length::Fill)
                    .padding([12, 16])
                    .style(card_style(p, 12.0)),
                );
            }
            if !jit.password_history.is_empty() {
                let mut hist = Column::new().spacing(6);
                hist = hist.push(
                    text(tf(
                        lang,
                        "vault.history_title",
                        &[&jit.password_history.len().to_string()],
                    ))
                    .size(12)
                    .color(p.text_muted),
                );
                for h in jit.password_history.iter().rev().take(5) {
                    hist = hist.push(color_coded_password(&h.password, p, 13.0));
                }
                content = content.push(
                    container(hist)
                        .width(Length::Fill)
                        .padding([12, 16])
                        .style(card_style(p, 12.0)),
                );
            }
        }
    }

    if let Some(ref lt_pw) = app.large_type_pw {
        content = content.push(
            container(
                column![
                    row![
                        text(t(lang, "vault.large_type_title"))
                            .size(13)
                            .color(p.primary),
                        Space::with_width(Length::Fill),
                        button(text(t(lang, "vault.close")).size(12))
                            .padding([4, 10])
                            .style(pill_ghost_btn(p, false))
                            .on_press(Message::CloseLargeType),
                    ]
                    .align_y(Alignment::Center),
                    large_type_grid(lt_pw, p),
                ]
                .spacing(10),
            )
            .width(Length::Fill)
            .padding(16)
            .style(elevated_card_style(p, 14.0)),
        );
    }

    if let Some((ref lbl, rem_frac, rem_secs)) = app.clipboard_banner() {
        content = content.push(
            container(
                column![
                    row![
                        icon_svg(Icon::Check, 15.0, p.success),
                        text(tf(
                            lang,
                            "vault.clipboard_banner",
                            &[lbl, &rem_secs.to_string()]
                        ))
                        .size(12)
                        .color(p.success),
                        Space::with_width(Length::Fill),
                        button(text(t(lang, "vault.clipboard_clear_now")).size(12))
                            .padding([4, 10])
                            .style(pill_ghost_btn(p, false))
                            .on_press(Message::ClearClipboardNow),
                    ]
                    .spacing(8)
                    .align_y(Alignment::Center),
                    progress_bar(rem_frac, p.success, p.border_subtle, 4.0),
                ]
                .spacing(8),
            )
            .width(Length::Fill)
            .padding([10, 14])
            .style(badge_box_style(p.success_bg, 10.0)),
        );
    }

    container(scrollable(content.padding(16)))
        .width(Length::Fill)
        .height(Length::Fill)
        .style(panel_bg(p.surface_base))
        .into()
}

pub fn view_editor_modal<'a>(app: &'a AegisApp, p: Palette) -> Element<'a, Message> {
    let lang = app.lang;
    let Some(ref form) = app.editor else {
        return Space::new(0, 0).into();
    };
    let cat_btn = |c: &'static str, key: &'static str| {
        button(text(t(lang, key)).size(12))
            .padding([6, 12])
            .style(pill_ghost_btn(p, form.category == c))
            .on_press(Message::EditCategoryChanged(c.into()))
    };
    let mut form_col = Column::new().spacing(12).padding(22).push(
        row![
            text(t(
                lang,
                if form.service_id.is_some() {
                    "editor.title_edit"
                } else {
                    "editor.title_new"
                }
            ))
            .size(18)
            .color(p.text),
            Space::with_width(Length::Fill),
            button(text(t(lang, "editor.cancel")).size(12))
                .padding([6, 12])
                .style(pill_ghost_btn(p, false))
                .on_press(Message::CloseEditor),
        ]
        .align_y(Alignment::Center),
    );
    if let Some(err_banner) = view_storage_error_banner(app, p) {
        form_col = form_col.push(err_banner);
    }
    form_col = form_col
        .push(
            row![
                cat_btn("login", "editor.cat_login"),
                cat_btn("card", "editor.cat_card"),
                cat_btn("note", "editor.cat_note"),
            ]
            .spacing(8),
        )
        .push(
            text_input(t(lang, "editor.field_title"), &form.title)
                .padding([10, 12])
                .style(input_style(p, false))
                .on_input(Message::EditTitleChanged),
        )
        .push(
            text_input(t(lang, "editor.field_url"), &form.url)
                .padding([10, 12])
                .style(input_style(p, false))
                .on_input(Message::EditUrlChanged),
        )
        .push(
            row![
                text_input(t(lang, "editor.field_label"), &form.label)
                    .padding([10, 12])
                    .style(input_style(p, false))
                    .on_input(Message::EditLabelChanged),
                text_input(t(lang, "editor.field_username"), &form.username)
                    .padding([10, 12])
                    .style(input_style(p, false))
                    .on_input(Message::EditUsernameChanged),
            ]
            .spacing(8),
        )
        .push(
            row![
                text_input(t(lang, "editor.field_password"), &form.password)
                    .padding([10, 12])
                    .style(input_style(p, false))
                    .on_input(Message::EditPasswordChanged),
                button(
                    row![
                        icon_svg(Icon::Sparkles, 14.0, p.on_primary_container),
                        text(t(lang, "editor.btn_gen_pw")).size(12)
                    ]
                    .spacing(5)
                )
                .padding([10, 12])
                .style(pill_tonal_btn(p))
                .on_press(Message::EditGeneratePassword),
            ]
            .spacing(8),
        )
        .push(
            text_input(t(lang, "editor.field_totp"), &form.totp_secret)
                .padding([10, 12])
                .style(input_style(p, false))
                .on_input(Message::EditTotpChanged),
        )
        .push(
            text_input(t(lang, "editor.field_notes"), &form.notes)
                .padding([10, 12])
                .style(input_style(p, false))
                .on_input(Message::EditNotesChanged),
        )
        .push(
            checkbox(t(lang, "editor.honeypot"), form.is_honeypot)
                .size(16)
                .text_size(12)
                .on_toggle(Message::EditHoneypotToggled),
        )
        .push(
            row![
                Space::with_width(Length::Fill),
                button(text(t(lang, "editor.cancel")).size(13))
                    .padding([9, 16])
                    .style(pill_ghost_btn(p, false))
                    .on_press(Message::CloseEditor),
                button(text(t(lang, "editor.save")).size(13))
                    .padding([9, 20])
                    .style(pill_primary_btn(p))
                    .on_press(Message::SaveEditor),
            ]
            .spacing(8),
        );
    let modal = container(scrollable(form_col))
        .width(560)
        .max_height(640)
        .style(elevated_card_style(p, 16.0));

    container(modal)
        .width(Length::Fill)
        .height(Length::Fill)
        .align_x(Alignment::Center)
        .align_y(Alignment::Center)
        .style(panel_bg(Color::from_rgba(0.0, 0.0, 0.0, 0.45)))
        .into()
}
