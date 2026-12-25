use crate::i18n::{t, tf};
use crate::ui::components::{brand_squircle, icon_svg, status_pill, Icon};
use crate::ui::theme::{
    brand_badge, elevated_card_style, input_style, list_tile_btn, pill_ghost_btn, pill_primary_btn,
    pill_tonal_btn, Palette,
};
use crate::ui::{AegisApp, Message};
use iced::widget::{button, column, container, row, scrollable, text, text_input, Column, Space};
use iced::{Alignment, Element, Length};

pub fn view_quick_access<'a>(app: &'a AegisApp, p: Palette) -> Element<'a, Message> {
    let lang = app.lang;
    if app.session.is_none() {
        let Some(ref meta) = app.meta else {
            return container(
                column![
                    icon_svg(Icon::Lock, 26.0, p.primary),
                    text(t(lang, "quick.locked_title")).size(16).color(p.text),
                    text(t(lang, "quick.locked_sub"))
                        .size(12)
                        .color(p.text_muted),
                    button(text(t(lang, "quick.close_esc")).size(12))
                        .padding([8, 16])
                        .style(pill_primary_btn(p))
                        .on_press(Message::CloseQuickAccess),
                ]
                .align_x(Alignment::Center)
                .spacing(10),
            )
            .width(Length::Fill)
            .height(Length::Fill)
            .align_x(Alignment::Center)
            .align_y(Alignment::Center)
            .style(elevated_card_style(p, 14.0))
            .into();
        };

        let cd_rem = app.cooldown_remaining_secs();
        let unlock_lbl = if cd_rem > 0 {
            tf(lang, "auth.unlock_cooldown", &[&cd_rem.to_string()])
        } else if app.busy {
            t(lang, "auth.unlock_busy").to_string()
        } else {
            t(lang, "auth.unlock_btn").to_string()
        };
        let has_err = app.auth_error.is_some();

        let mut form = Column::new()
            .spacing(10)
            .max_width(420)
            .width(Length::Fill)
            .align_x(Alignment::Center)
            .push(icon_svg(Icon::Lock, 24.0, p.primary))
            .push(text(t(lang, "quick.locked_title")).size(16).color(p.text))
            .push(
                text(tf(lang, "auth.bound_account", &[&meta.email]))
                    .size(12)
                    .color(p.text_muted),
            )
            .push(
                text(t(lang, "quick.unlock_sub"))
                    .size(12)
                    .color(p.text_muted),
            );

        if !app.has_dpapi_sk {
            form = form.push(
                text_input(
                    t(lang, "auth.secret_key_placeholder"),
                    &app.secret_key_input,
                )
                .secure(true)
                .padding([9, 12])
                .style(input_style(p, has_err))
                .on_input(Message::SecretKeyChanged),
            );
        }

        form = form.push(
            text_input(
                t(lang, "auth.master_pw_unlock_placeholder"),
                &app.master_pw_input,
            )
            .id(app.quick_unlock_input_id.clone())
            .secure(true)
            .padding([9, 12])
            .style(input_style(p, has_err))
            .on_input(Message::MasterPwChanged)
            .on_submit(Message::SubmitUnlock),
        );

        if let Some(ref err) = app.auth_error {
            form = form.push(text(err).size(12).color(p.danger));
        }

        let mut actions = row![
            button(text(unlock_lbl).size(13))
                .width(Length::Fill)
                .padding([9, 14])
                .style(pill_primary_btn(p))
                .on_press_maybe(if app.busy || cd_rem > 0 {
                    None
                } else {
                    Some(Message::SubmitUnlock)
                }),
            button(text(t(lang, "quick.close_esc")).size(12))
                .padding([9, 12])
                .style(pill_ghost_btn(p, false))
                .on_press(Message::CloseQuickAccess),
        ]
        .spacing(8)
        .align_y(Alignment::Center);

        if app.has_dpapi_pin_ring {
            actions = row![
                button(
                    row![
                        icon_svg(Icon::Fingerprint, 15.0, p.on_primary_container),
                        text(t(
                            lang,
                            if app.pin_busy {
                                "auth.pin_unlock_busy"
                            } else {
                                "auth.pin_unlock_btn"
                            }
                        ))
                        .size(12),
                    ]
                    .spacing(6)
                    .align_y(Alignment::Center),
                )
                .padding([9, 12])
                .style(pill_tonal_btn(p))
                .on_press_maybe(if app.busy || app.pin_busy {
                    None
                } else {
                    Some(Message::RequestPinUnlock)
                }),
                actions,
            ]
            .spacing(8)
            .align_y(Alignment::Center);
        }

        form = form.push(actions);

        return container(form)
            .width(Length::Fill)
            .height(Length::Fill)
            .padding(20)
            .align_x(Alignment::Center)
            .align_y(Alignment::Center)
            .style(elevated_card_style(p, 14.0))
            .into();
    }

    let matches = app.quick_access_matches();
    let sel_idx = app.quick_selected_idx.min(matches.len().saturating_sub(1));

    let search = row![
        icon_svg(Icon::Search, 16.0, p.primary),
        text_input(t(lang, "quick.search_placeholder"), &app.quick_query)
            .id(app.quick_input_id.clone())
            .padding([9, 10])
            .style(input_style(p, false))
            .on_input(Message::QuickQueryChanged)
            .on_submit(Message::QuickCopySelectedPassword),
        status_pill("Ctrl+\\", p.text_muted, p.surface_rail),
    ]
    .spacing(10)
    .align_y(Alignment::Center);

    let mut list = Column::new().spacing(4);
    for (idx, (svc, acc)) in matches.iter().enumerate() {
        let active = idx == sel_idx;
        let (badge_col, glyph) = brand_badge(&svc.title, &svc.url, &svc.category);
        let subtitle = match (acc.label.trim().is_empty(), acc.username.trim().is_empty()) {
            (false, false) => format!("{} · {}", acc.label.trim(), acc.username.trim()),
            (true, false) => acc.username.trim().to_string(),
            (false, true) => acc.label.trim().to_string(),
            (true, true) => t(lang, "vault.no_username").to_string(),
        };

        let mut row_content = row![
            brand_squircle(badge_col, &glyph, 34.0),
            column![
                text(&svc.title).size(13).color(p.text),
                text(subtitle).size(12).color(p.text_muted),
            ]
            .spacing(2)
            .width(Length::Fill),
            button(text(t(lang, "quick.copy_user")).size(11))
                .padding([5, 8])
                .style(pill_ghost_btn(p, false))
                .on_press(Message::QuickCopyAndClose {
                    service_id: svc.id.clone(),
                    account_id: acc.id.clone(),
                    field: "username".into(),
                }),
            button(text(t(lang, "quick.copy_pw")).size(11))
                .padding([5, 9])
                .style(pill_primary_btn(p))
                .on_press(Message::QuickCopyAndClose {
                    service_id: svc.id.clone(),
                    account_id: acc.id.clone(),
                    field: "password".into(),
                }),
        ]
        .spacing(6)
        .align_y(Alignment::Center);

        if acc.has_totp {
            row_content = row_content.push(
                button(text(t(lang, "quick.copy_totp")).size(11))
                    .padding([5, 8])
                    .style(pill_tonal_btn(p))
                    .on_press(Message::QuickCopyAndClose {
                        service_id: svc.id.clone(),
                        account_id: acc.id.clone(),
                        field: "totp".into(),
                    }),
            );
        }

        row_content = row_content.push(
            button(text(t(lang, "quick.autotype")).size(11))
                .padding([5, 9])
                .style(pill_tonal_btn(p))
                .on_press(Message::QuickAutoType {
                    service_id: svc.id.clone(),
                    account_id: acc.id.clone(),
                }),
        );

        list = list.push(
            button(row_content)
                .width(Length::Fill)
                .padding([7, 10])
                .style(list_tile_btn(p, active))
                .on_press(Message::QuickSelectIndex(idx)),
        );
    }

    if matches.is_empty() {
        list = list.push(
            container(text(t(lang, "quick.empty")).size(13).color(p.text_muted))
                .width(Length::Fill)
                .padding(24)
                .align_x(Alignment::Center),
        );
    }

    let footer = row![
        text(t(lang, "quick.footer")).size(12).color(p.text_muted),
        Space::with_width(Length::Fill),
        button(text(t(lang, "quick.close_esc")).size(12))
            .padding([4, 10])
            .style(pill_ghost_btn(p, false))
            .on_press(Message::CloseQuickAccess),
    ]
    .align_y(Alignment::Center);

    container(
        column![
            search,
            scrollable(list)
                .id(app.quick_scroll_id.clone())
                .height(Length::Fill),
            footer
        ]
        .spacing(10)
        .padding(16),
    )
    .width(Length::Fill)
    .height(Length::Fill)
    .style(elevated_card_style(p, 14.0))
    .into()
}
