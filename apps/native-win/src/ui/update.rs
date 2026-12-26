use crate::crypto;
use crate::i18n::{t, tf};
use crate::models::{
    now_ms, AccountSecret, AccountSummary, ColdBackupBundle, CustomField, PasswordHistoryEntry,
    StoredEncryptedRecord, VaultMeta, VaultServiceSecret, VaultServiceSummary,
};
use crate::password_tools;
use crate::shamir;
use crate::ui::{
    extract_hwnd_task, set_session_unlocked, shuffled_keypad, touch_activity, AegisApp, AuthMode,
    AuthSetupOutcome, BoxedSession, ColdBackupOutcome, EditForm, JitReveal, Message,
    PendingBackupImport, PendingConfirm, RailTab, RemotePollOutcome, RestoreSource,
    StorageErrorBanner, StorageRetryAction, SyncStatus, ToastNotice, UnlockOutcome,
};
use crate::vault::{self, RemoteLoginPollResult, VaultError, VaultSession};
use crate::win_security::{platform, SecurityError};
use iced::keyboard;
use iced::widget::{scrollable, text_editor, text_input};
use iced::{window, Size, Task};
use std::path::PathBuf;
use std::time::{Duration, Instant};
use uuid::Uuid;
use zeroize::Zeroize;

impl AegisApp {
    fn set_toast(&mut self, msg: impl Into<String>) {
        self.toast = Some(ToastNotice {
            message: msg.into(),
            expires_at: Instant::now() + Duration::from_secs(3),
            action: None,
        });
    }

    fn set_toast_with_action(
        &mut self,
        msg: impl Into<String>,
        action_label: impl Into<String>,
        action_msg: Message,
        secs: u64,
    ) {
        self.toast = Some(ToastNotice {
            message: msg.into(),
            expires_at: Instant::now() + Duration::from_secs(secs),
            action: Some((action_label.into(), action_msg)),
        });
    }

    fn set_storage_error(&mut self, err: &str, retry: StorageRetryAction) {
        self.toast = None;
        self.storage_error = Some(StorageErrorBanner {
            message: tf(self.lang, "storage.err_banner", &[err]),
            retry,
        });
    }

    fn set_vault_storage_error(&mut self, err: &VaultError, retry: StorageRetryAction) {
        let msg = err.localized(self.lang);
        self.set_storage_error(&msg, retry);
    }

    fn abort_all_tasks(&mut self) {
        for handle in [
            self.auth_abort.take(),
            self.sync_abort.take(),
            self.breach_abort.take(),
            self.remote_login_abort.take(),
            self.rekey_abort.take(),
            self.purge_abort.take(),
            self.backup_abort.take(),
        ]
        .into_iter()
        .flatten()
        {
            handle.abort();
        }
        self.busy = false;
        self.sync_inflight = false;
        self.breach_scanning = false;
        self.pin_busy = false;
        self.backup_inflight = false;
        self.remote_login_pending = false;
        self.remote_login_poll_inflight = false;
        self.remote_login_handle = None;
        if let Some(mut priv_k) = self.remote_login_priv.take() {
            priv_k.zeroize();
        }
        self.remote_login_bundle = None;
    }

    fn copy_tracked(&mut self, label: &str, value: &str) {
        if password_tools::copy_with_auto_clear(value, 20).is_ok() {
            self.clipboard_label = Some(label.to_string());
            self.clipboard_until = Some(Instant::now() + Duration::from_secs(20));
            self.set_toast(tf(self.lang, "toast.copied", &[label]));
        }
    }

    fn lock_now(&mut self, reason: Option<String>) {
        self.session_epoch = self.session_epoch.wrapping_add(1);
        self.abort_all_tasks();
        set_session_unlocked(false);
        self.session = None;
        self.cached_token = None;
        self.cached_backup_token = None;
        self.backup_needs_seed = false;
        self.summaries.clear();
        self.records.clear();
        self.jit_reveal = None;
        self.large_type_pw = None;
        self.editor = None;
        self.confirm_delete_subaccount = None;
        self.pending_confirm = None;
        self.decoy_mode = false;
        self.master_pw_input.zeroize();
        self.master_pw_confirm_input.zeroize();
        self.secret_key_input.zeroize();
        self.show_master_pw = false;
        self.show_master_pw_confirm = false;
        self.shamir_shard1_input.zeroize();
        self.shamir_shard2_input.zeroize();
        self.shamir_recovery_error = None;
        if let Some(mut sk) = self.shamir_recovered_sk.take() {
            sk.zeroize();
        }
        self.show_shamir_recovery = false;
        self.pending_backup_import = None;
        self.restore_backup_bundle = None;
        self.restore_backup_name = None;
        self.rekey_new_pw.zeroize();
        self.duress_pw_input.zeroize();
        platform::clear_clipboard();
        self.clipboard_label = None;
        self.clipboard_until = None;
        self.toast = None;
        self.breach_scanned = false;
        self.breach_hits.clear();
        self.storage_error = None;
        self.auth_error = reason;
    }

    fn refresh_gen_preview(&mut self) {
        self.gen_preview = if self.gen_passphrase_mode {
            password_tools::generate_passphrase(self.gen_words, self.gen_capitalize)
        } else {
            password_tools::generate_password(
                self.gen_len,
                self.gen_upper,
                self.gen_lower,
                self.gen_nums,
                self.gen_syms,
            )
        };
        self.gen_strength = password_tools::evaluate_strength(&self.gen_preview, self.lang);
        self.strength_spring
            .set_target((self.gen_strength.0 as f32 + 1.0) / 5.0);
    }

    fn decrypt_account(
        &mut self,
        service_id: &str,
        account_id: &str,
    ) -> Option<(VaultServiceSecret, AccountSecret)> {
        if self.decoy_mode {
            let svc = vault::build_decoy_services()
                .into_iter()
                .find(|s| s.id == service_id)?;
            let acc = svc.accounts.iter().find(|a| a.id == account_id)?.clone();
            return Some((svc, acc));
        }
        let rec = self
            .records
            .iter()
            .find(|r| r.item_id == service_id)?
            .clone();
        let sess = self.session.as_mut()?;
        let svc = sess.decrypt_record_jit(&rec.item_id, &rec.envelope).ok()?;
        if svc.is_honeypot {
            // Strict OPSEC: silently log remote security alert and lock cleanly with ZERO on-screen tipoff!
            if let (Some(meta), Ok(bundle)) = (self.meta.clone(), sess.auth_bundle()) {
                vault::report_security_event_bg(
                    meta,
                    bundle,
                    self.cached_token.clone(),
                    "honey_tripwire".into(),
                    format!("Honeypot item accessed: {}", svc.title),
                );
            }
            self.lock_now(None);
            return None;
        }
        let acc = svc.accounts.iter().find(|a| a.id == account_id)?.clone();
        Some((svc, acc))
    }

    fn set_trashed(&mut self, id: &str, trashed_at: Option<i64>) -> bool {
        if self.decoy_mode {
            return false;
        }
        let Some(rec) = self.records.iter().find(|r| r.item_id == id).cloned() else {
            return false;
        };
        let Some(sess) = self.session.as_mut() else {
            return false;
        };
        if let Ok(mut svc) = sess.decrypt_record_jit(&rec.item_id, &rec.envelope) {
            svc.trashed_at = trashed_at;
            svc.updated_at = now_ms();
            if let Ok(env) = sess.encrypt_service(&svc) {
                let mut next_records = self.records.clone();
                if let Some(slot) = next_records.iter_mut().find(|r| r.item_id == id) {
                    slot.envelope = env;
                    slot.updated_at = svc.updated_at;
                    slot.dirty = true;
                }
                match vault::save_records(&next_records) {
                    Ok(()) => {
                        self.records = next_records;
                        self.summaries = sess.build_summaries(&self.records);
                        self.storage_error = None;
                        return true;
                    }
                    Err(e) => {
                        self.set_vault_storage_error(
                            &e,
                            StorageRetryAction::SetTrashed {
                                id: id.to_string(),
                                trashed_at,
                            },
                        );
                    }
                }
            }
        }
        false
    }

    pub fn update(&mut self, message: Message) -> Task<Message> {
        match message {
            Message::WindowHandleReady(_id, hwnd, is_quick) => {
                if hwnd != 0 {
                    if !is_quick {
                        self.main_hwnd = hwnd;
                    }
                    let cap = platform::protect_window_from_capture(hwnd);
                    let _ = platform::apply_win11_visuals(hwnd, self.dark_mode, false);
                    self.shield.anti_screen_capture = cap;
                }
                Task::none()
            }
            Message::WindowClosed(id) => {
                if self.quick_window_id == Some(id) {
                    self.quick_window_id = None;
                    Task::none()
                } else if id == self.main_window_id {
                    self.lock_now(None);
                    iced::exit()
                } else {
                    Task::none()
                }
            }
            Message::WindowResized(id, _size) => {
                if id == self.main_window_id {
                    window::get_maximized(id).map(Message::WindowMaximizedState)
                } else {
                    Task::none()
                }
            }
            Message::WindowMaximizedState(maximized) => {
                self.is_maximized = maximized;
                Task::none()
            }
            Message::TitlebarDrag => {
                let now = Instant::now();
                let is_double = self
                    .last_titlebar_click
                    .map(|prev| now.duration_since(prev) <= Duration::from_millis(350))
                    .unwrap_or(false);
                if is_double {
                    self.last_titlebar_click = None;
                    let id = self.main_window_id;
                    Task::batch([
                        window::toggle_maximize(id),
                        window::get_maximized(id).map(Message::WindowMaximizedState),
                    ])
                } else {
                    self.last_titlebar_click = Some(now);
                    window::drag(self.main_window_id)
                }
            }
            Message::TitlebarContextMenu => window::show_system_menu(self.main_window_id),
            Message::WindowMinimize => window::minimize(self.main_window_id, true),
            Message::WindowToggleMaximize => {
                let id = self.main_window_id;
                Task::batch([
                    window::toggle_maximize(id),
                    window::get_maximized(id).map(Message::WindowMaximizedState),
                ])
            }
            Message::WindowClose => window::close(self.main_window_id),
            Message::Tick(now) => {
                self.strength_spring.step(0.033);
                if let Some(until) = self.clipboard_until {
                    if now >= until {
                        self.clipboard_until = None;
                        self.clipboard_label = None;
                    }
                }
                if let Some(ref jit) = self.jit_reveal {
                    if now >= jit.expires_at {
                        self.jit_reveal = None;
                    }
                }
                if let Some(ref toast) = self.toast {
                    if now >= toast.expires_at {
                        self.toast = None;
                    }
                }
                Task::none()
            }
            Message::CountdownTick => {
                let now = Instant::now();
                if let Some(until) = self.clipboard_until {
                    if now >= until {
                        self.clipboard_until = None;
                        self.clipboard_label = None;
                    }
                }
                if let Some(ref jit) = self.jit_reveal {
                    if now >= jit.expires_at {
                        self.jit_reveal = None;
                    }
                }
                if let Some(ref toast) = self.toast {
                    if now >= toast.expires_at {
                        self.toast = None;
                    }
                }
                Task::none()
            }
            Message::SecurityLockTriggered(reason_key) => {
                if self.session.is_some() {
                    if reason_key == "toast.lock_debugger" {
                        self.shield.debugger_detected = true;
                    }
                    self.lock_now(Some(t(self.lang, reason_key).to_string()));
                }
                Task::none()
            }
            Message::KeyEvent(keyboard::Event::KeyPressed { key, modifiers, .. }) => {
                self.last_activity = Instant::now();
                touch_activity();
                if self.pending_confirm.is_some() {
                    if matches!(key, keyboard::Key::Named(keyboard::key::Named::Escape)) {
                        self.pending_confirm = None;
                    }
                    return Task::none();
                }
                if self.quick_window_id.is_some() {
                    match key {
                        keyboard::Key::Named(keyboard::key::Named::Escape) => {
                            return self.update(Message::CloseQuickAccess);
                        }
                        keyboard::Key::Named(keyboard::key::Named::ArrowDown)
                            if self.session.is_some() =>
                        {
                            let len = self.quick_access_matches().len();
                            if len > 0 {
                                let cur = self.quick_selected_idx.min(len - 1);
                                self.quick_selected_idx = (cur + 1) % len;
                                if len > 1 {
                                    let y = (self.quick_selected_idx as f32 / (len - 1) as f32)
                                        .clamp(0.0, 1.0);
                                    return scrollable::snap_to(
                                        self.quick_scroll_id.clone(),
                                        scrollable::RelativeOffset { x: 0.0, y },
                                    );
                                }
                            } else {
                                self.quick_selected_idx = 0;
                            }
                        }
                        keyboard::Key::Named(keyboard::key::Named::ArrowUp)
                            if self.session.is_some() =>
                        {
                            let len = self.quick_access_matches().len();
                            if len > 0 {
                                let cur = self.quick_selected_idx.min(len - 1);
                                self.quick_selected_idx = (cur + len - 1) % len;
                                if len > 1 {
                                    let y = (self.quick_selected_idx as f32 / (len - 1) as f32)
                                        .clamp(0.0, 1.0);
                                    return scrollable::snap_to(
                                        self.quick_scroll_id.clone(),
                                        scrollable::RelativeOffset { x: 0.0, y },
                                    );
                                }
                            } else {
                                self.quick_selected_idx = 0;
                            }
                        }
                        _ => {}
                    }
                    return Task::none();
                }

                // Suppress all main-window shortcuts while vault is locked.
                if self.session.is_none() {
                    return Task::none();
                }

                if matches!(key, keyboard::Key::Named(keyboard::key::Named::Escape))
                    && !modifiers.control()
                    && !modifiers.alt()
                    && !modifiers.logo()
                {
                    if self.editor.is_some() {
                        return self.update(Message::CloseEditor);
                    }
                    if self.large_type_pw.is_some() {
                        return self.update(Message::CloseLargeType);
                    }
                    if self.confirm_delete_subaccount.is_some() {
                        self.confirm_delete_subaccount = None;
                        return Task::none();
                    }
                    if !self.search_query.is_empty() {
                        self.search_query.clear();
                    }
                    return Task::none();
                }

                if modifiers.control() && !modifiers.alt() && !modifiers.logo() {
                    if let keyboard::Key::Character(ref ch) = key {
                        match (ch.as_str().to_ascii_lowercase().as_str(), modifiers.shift()) {
                            ("k" | "f", false) if self.editor.is_none() => {
                                if matches!(
                                    self.tab,
                                    RailTab::Audit | RailTab::Generator | RailTab::Settings
                                ) {
                                    self.tab = RailTab::All;
                                }
                                return text_input::focus(self.main_search_input_id.clone());
                            }
                            ("n", false) if self.editor.is_none() => {
                                return self.update(Message::OpenNewServiceModal);
                            }
                            ("l", false) => {
                                return self.update(Message::LockVault);
                            }
                            ("u", true) if self.editor.is_none() => {
                                if let Some((service_id, account_id, _)) =
                                    self.selected_account_ids()
                                {
                                    return self.update(Message::CopyField {
                                        service_id,
                                        account_id,
                                        field: "username".into(),
                                    });
                                }
                            }
                            ("p", true) if self.editor.is_none() => {
                                if let Some((service_id, account_id, _)) =
                                    self.selected_account_ids()
                                {
                                    return self.update(Message::CopyField {
                                        service_id,
                                        account_id,
                                        field: "password".into(),
                                    });
                                }
                            }
                            ("t", true) if self.editor.is_none() => {
                                if let Some((service_id, account_id, true)) =
                                    self.selected_account_ids()
                                {
                                    return self.update(Message::CopyField {
                                        service_id,
                                        account_id,
                                        field: "totp".into(),
                                    });
                                }
                            }
                            _ => {}
                        }
                    }
                }
                Task::none()
            }
            Message::KeyEvent(_) => Task::none(),

            // ===== Auth =====
            Message::SetAuthMode(m) => {
                self.auth_mode = m;
                self.auth_error = None;
                self.master_pw_confirm_input.zeroize();
                self.show_master_pw = false;
                self.show_master_pw_confirm = false;
                self.shamir_shard1_input.zeroize();
                self.shamir_shard2_input.zeroize();
                self.shamir_recovery_error = None;
                self.show_shamir_recovery = false;
                if m == AuthMode::Create && self.secret_key_input.is_empty() {
                    self.secret_key_input = password_tools::generate_secret_key();
                } else if m == AuthMode::Restore {
                    self.secret_key_input.zeroize();
                    self.local_only_opt = false;
                }
                Task::none()
            }
            Message::SetRestoreSource(src) => {
                self.restore_source = src;
                self.auth_error = None;
                Task::none()
            }
            Message::PickRestoreBackupFile => {
                if let Some(path) = rfd::FileDialog::new()
                    .add_filter("Aegis Cold Backup", &["json"])
                    .pick_file()
                {
                    match std::fs::read_to_string(&path)
                        .map_err(|e| e.to_string())
                        .and_then(|raw| vault::parse_cold_backup_bundle(&raw))
                    {
                        Ok(bundle) => {
                            let fname = path
                                .file_name()
                                .and_then(|n| n.to_str())
                                .unwrap_or("aegis-vault-v2-backup.json")
                                .to_string();
                            self.email_input = bundle.meta.email.clone();
                            self.restore_backup_name = Some(fname);
                            self.restore_backup_bundle = Some(bundle);
                            self.auth_error = None;
                        }
                        Err(e) => {
                            self.restore_backup_name = None;
                            self.restore_backup_bundle = None;
                            self.auth_error = Some(e);
                            self.error_shake_at = Some(Instant::now());
                        }
                    }
                }
                Task::none()
            }
            Message::EmailChanged(s) => {
                self.email_input = s;
                Task::none()
            }
            Message::SecretKeyChanged(s) => {
                self.secret_key_input = s;
                Task::none()
            }
            Message::MasterPwChanged(s) => {
                self.master_pw_input = s;
                Task::none()
            }
            Message::MasterPwConfirmChanged(s) => {
                self.master_pw_confirm_input = s;
                Task::none()
            }
            Message::ToggleShowMasterPw => {
                self.show_master_pw = !self.show_master_pw;
                Task::none()
            }
            Message::ToggleShowMasterPwConfirm => {
                self.show_master_pw_confirm = !self.show_master_pw_confirm;
                Task::none()
            }
            Message::CopyAuthSecretKey => {
                if !self.secret_key_input.trim().is_empty() {
                    let sk = self.secret_key_input.clone();
                    self.copy_tracked("Secret Key", &sk);
                }
                Task::none()
            }
            Message::DownloadEmergencyKit => {
                if self.secret_key_input.trim().is_empty() {
                    return Task::none();
                }
                if let Some(path) = rfd::FileDialog::new()
                    .set_file_name("aegis-vault-emergency-kit.txt")
                    .add_filter("Text", &["txt"])
                    .save_file()
                {
                    let mut kit = vault::format_emergency_kit(
                        &self.email_input,
                        &self.secret_key_input,
                        &self.server_url_input,
                        self.local_only_opt,
                    );
                    let write_res = std::fs::write(&path, &kit);
                    kit.zeroize();
                    match write_res {
                        Ok(()) => self.set_toast(t(self.lang, "toast.emergency_kit_ok")),
                        Err(e) => self.auth_error = Some(e.to_string()),
                    }
                }
                Task::none()
            }
            Message::ToggleShamirRecovery => {
                self.show_shamir_recovery = !self.show_shamir_recovery;
                self.shamir_recovery_error = None;
                if !self.show_shamir_recovery {
                    self.shamir_shard1_input.zeroize();
                    self.shamir_shard2_input.zeroize();
                    if let Some(mut sk) = self.shamir_recovered_sk.take() {
                        sk.zeroize();
                    }
                }
                Task::none()
            }
            Message::ShamirShard1Changed(s) => {
                self.shamir_shard1_input = s;
                self.shamir_recovery_error = None;
                Task::none()
            }
            Message::ShamirShard2Changed(s) => {
                self.shamir_shard2_input = s;
                self.shamir_recovery_error = None;
                Task::none()
            }
            Message::SubmitShamirRecovery => {
                match shamir::combine_shares(&self.shamir_shard1_input, &self.shamir_shard2_input) {
                    Ok(recovered) => {
                        self.shamir_shard1_input.zeroize();
                        self.shamir_shard2_input.zeroize();
                        self.shamir_recovery_error = None;
                        if self.session.is_none() {
                            self.secret_key_input.zeroize();
                            self.secret_key_input = recovered;
                            self.show_shamir_recovery = false;
                            self.auth_error = None;
                        } else {
                            if let Some(mut old) = self.shamir_recovered_sk.take() {
                                old.zeroize();
                            }
                            self.shamir_recovered_sk = Some(recovered);
                        }
                        self.set_toast(t(self.lang, "toast.shamir_recovered"));
                    }
                    Err(err) => {
                        self.shamir_recovery_error = Some(t(self.lang, err.i18n_key()).to_string());
                        self.error_shake_at = Some(Instant::now());
                    }
                }
                Task::none()
            }
            Message::WipeRecoveredSecretKey => {
                if let Some(mut sk) = self.shamir_recovered_sk.take() {
                    sk.zeroize();
                }
                self.shamir_shard1_input.zeroize();
                self.shamir_shard2_input.zeroize();
                self.set_toast(t(self.lang, "toast.shamir_wiped"));
                Task::none()
            }
            Message::ServerUrlChanged(s) => {
                self.server_url_input = s;
                Task::none()
            }
            Message::BackupServerUrlChanged(s) => {
                self.backup_server_url_input = s;
                Task::none()
            }
            Message::ToggleLocalOnlyOpt(v) => {
                self.local_only_opt = v;
                Task::none()
            }
            Message::ToggleAllowInsecureOpt(v) => {
                self.allow_insecure_local_opt = v;
                Task::none()
            }
            Message::ToggleSaveDpapi(v) => {
                self.save_dpapi_opt = v;
                Task::none()
            }
            Message::RegenerateSecretKey => {
                self.secret_key_input = password_tools::generate_secret_key();
                Task::none()
            }
            Message::ToggleVkb => {
                self.show_vkb = !self.show_vkb;
                self.vkb_keys = shuffled_keypad();
                Task::none()
            }
            Message::VkbChar(c) => {
                self.master_pw_input.push(c);
                Task::none()
            }
            Message::VkbBackspace => {
                self.master_pw_input.pop();
                Task::none()
            }
            Message::VkbShuffle => {
                self.vkb_keys = shuffled_keypad();
                Task::none()
            }
            Message::SignOutLocal => {
                self.pending_confirm = Some(PendingConfirm::SignOutLocal);
                Task::none()
            }
            Message::CancelPendingAction => {
                self.pending_confirm = None;
                Task::none()
            }
            Message::ConfirmPendingAction => {
                let Some(action) = self.pending_confirm.take() else {
                    return Task::none();
                };
                match action {
                    PendingConfirm::SignOutLocal => {
                        vault::clear_local_account();
                        self.meta = None;
                        self.has_dpapi_sk = false;
                        self.has_dpapi_auth_bundle = false;
                        self.has_dpapi_pin_ring = false;
                        self.lock_now(None);
                        self.secret_key_input = password_tools::generate_secret_key();
                        self.set_toast(t(self.lang, "toast.signout_ok"));
                    }
                    PendingConfirm::ShredService { service_id, .. } => {
                        self.execute_shred_service(service_id);
                    }
                    PendingConfirm::EnableSelfDestruct => {
                        if !self.decoy_mode {
                            self.lockout.self_destruct_enabled = true;
                            vault::save_lockout_state(&self.lockout);
                            self.set_toast(t(self.lang, "toast.self_destruct_enabled"));
                        }
                    }
                }
                Task::none()
            }
            Message::ToggleSelfDestruct(enable) => {
                if self.decoy_mode {
                    return Task::none();
                }
                if enable {
                    self.pending_confirm = Some(PendingConfirm::EnableSelfDestruct);
                } else {
                    self.lockout.self_destruct_enabled = false;
                    vault::save_lockout_state(&self.lockout);
                    self.set_toast(t(self.lang, "toast.self_destruct_disabled"));
                }
                Task::none()
            }
            Message::SubmitAuthSetup => self.handle_auth_setup(),
            Message::AuthSetupFinished {
                epoch,
                mode,
                result,
            } => {
                if epoch != self.session_epoch {
                    return Task::none();
                }
                self.busy = false;
                self.auth_abort = None;
                match result {
                    Ok(out) => {
                        let Some(sess) = out.session.take() else {
                            return Task::none();
                        };
                        self.master_pw_input.zeroize();
                        self.master_pw_confirm_input.zeroize();
                        self.secret_key_input.zeroize();
                        self.show_master_pw = false;
                        self.show_master_pw_confirm = false;
                        self.has_dpapi_sk = platform::dpapi_has_secret_key();
                        self.has_dpapi_auth_bundle = platform::dpapi_has_auth_bundle();
                        self.settings_server_url = out.meta.server_url.clone();
                        self.settings_backup_server_url = out.meta.backup_server_url.clone();
                        self.settings_local_only = out.meta.local_only;
                        self.settings_allow_insecure = out.meta.allow_insecure_local;
                        self.selected_service_id = out.summaries.first().map(|s| s.id.clone());
                        self.sync_status = if out.meta.local_only {
                            SyncStatus::LocalOnly
                        } else if out.registered_online || mode == AuthMode::Restore {
                            SyncStatus::Synced
                        } else {
                            SyncStatus::Offline
                        };
                        self.meta = Some(out.meta);
                        self.session = Some(sess);
                        set_session_unlocked(true);
                        self.records = out.records;
                        self.summaries = out.summaries;
                        self.auth_error = None;
                        self.storage_error = None;
                        self.last_activity = Instant::now();
                        self.set_toast(t(
                            self.lang,
                            if mode == AuthMode::Create {
                                "toast.created"
                            } else {
                                "toast.restored"
                            },
                        ));
                    }
                    Err(e) => {
                        self.auth_error = Some(e.localized(self.lang));
                        self.error_shake_at = Some(Instant::now());
                    }
                }
                Task::none()
            }
            Message::SubmitUnlock => self.handle_unlock(),
            Message::UnlockFinished { epoch, outcome } => {
                if epoch != self.session_epoch {
                    return Task::none();
                }
                self.busy = false;
                self.auth_abort = None;
                match outcome {
                    UnlockOutcome::Duress { session, summaries } => {
                        self.has_dpapi_pin_ring = false;
                        self.master_pw_input.zeroize();
                        self.secret_key_input.zeroize();
                        self.decoy_mode = true;
                        self.summaries = summaries;
                        self.selected_service_id = self.summaries.first().map(|s| s.id.clone());
                        self.session = session.and_then(|s| s.take());
                        self.auth_error = None;
                        self.storage_error = None;
                        if self.quick_window_id.is_some() {
                            return text_input::focus(self.quick_input_id.clone());
                        }
                    }
                    UnlockOutcome::Unlocked {
                        session,
                        records,
                        summaries,
                    } => {
                        let Some(sess) = session.take() else {
                            return Task::none();
                        };
                        vault::reset_lockout_state(&mut self.lockout);
                        self.has_dpapi_auth_bundle = platform::dpapi_has_auth_bundle();
                        self.selected_service_id = summaries.first().map(|s| s.id.clone());
                        self.records = records;
                        self.summaries = summaries;
                        self.session = Some(sess);
                        set_session_unlocked(true);
                        self.master_pw_input.zeroize();
                        self.secret_key_input.zeroize();
                        self.auth_error = None;
                        self.storage_error = None;
                        self.last_activity = Instant::now();
                        self.set_toast(t(self.lang, "toast.unlocked"));
                        if self.quick_window_id.is_some() {
                            return text_input::focus(self.quick_input_id.clone());
                        }
                    }
                    UnlockOutcome::WrongPassword => {
                        let (fails, _, destroyed) = vault::record_unlock_failure(&mut self.lockout);
                        self.error_shake_at = Some(Instant::now());
                        if destroyed {
                            self.meta = None;
                            self.has_dpapi_sk = false;
                            self.has_dpapi_auth_bundle = false;
                            self.has_dpapi_pin_ring = false;
                        }
                        self.auth_error = Some(vault::format_unlock_error(
                            self.lang,
                            fails,
                            self.lockout.self_destruct_enabled,
                            destroyed,
                        ));
                    }
                }
                Task::none()
            }
            Message::RequestPinUnlock => {
                if self.pin_busy || self.busy || !self.has_dpapi_pin_ring || self.meta.is_none() {
                    return Task::none();
                }
                self.pin_busy = true;
                self.auth_error = None;
                let epoch = self.session_epoch;
                let hwnd = self.main_hwnd;
                let prompt = t(self.lang, "auth.pin_prompt_unlock").to_string();
                let (task, handle) = Task::perform(
                    async move {
                        tokio::task::spawn_blocking(move || {
                            platform::verify_windows_hello_pin(hwnd, &prompt)
                        })
                        .await
                        .unwrap_or_else(|_| Err(SecurityError::PinFailed("task aborted".into())))
                    },
                    move |result| Message::PinUnlockFinished { epoch, result },
                )
                .abortable();
                self.auth_abort = Some(handle);
                task
            }
            Message::PinUnlockFinished { epoch, result: res } => {
                if epoch != self.session_epoch {
                    return Task::none();
                }
                self.pin_busy = false;
                self.auth_abort = None;
                match res {
                    Ok(()) => {
                        let Some(meta) = self.meta.clone() else {
                            return Task::none();
                        };
                        let mut unlocked = None;
                        if let Ok(mut sess) = VaultSession::from_dpapi_pin_ring() {
                            if sess.verify_canary(&meta.canary_envelope) {
                                unlocked = Some(sess);
                            }
                        }
                        if let Some(mut sess) = unlocked {
                            vault::reset_lockout_state(&mut self.lockout);
                            let recs = vault::load_records();
                            let sums = sess.build_summaries(&recs);
                            self.selected_service_id = sums.first().map(|s| s.id.clone());
                            self.records = recs;
                            self.summaries = sums;
                            self.session = Some(sess);
                            set_session_unlocked(true);
                            self.master_pw_input.zeroize();
                            self.secret_key_input.zeroize();
                            self.auth_error = None;
                            self.storage_error = None;
                            self.last_activity = Instant::now();
                            self.set_toast(t(self.lang, "toast.pin_unlocked"));
                            if self.quick_window_id.is_some() {
                                return text_input::focus(self.quick_input_id.clone());
                            }
                        } else {
                            let _ = platform::dpapi_clear_pin_ring();
                            self.has_dpapi_pin_ring = false;
                            self.auth_error = Some(tf(
                                self.lang,
                                "auth.err_pin_failed",
                                &[t(self.lang, "auth.err_pin_key_mismatch")],
                            ));
                            self.error_shake_at = Some(Instant::now());
                        }
                    }
                    Err(SecurityError::PinCanceled) => {
                        self.auth_error = Some(t(self.lang, "auth.err_pin_canceled").to_string());
                    }
                    Err(SecurityError::PinUnavailable) => {
                        self.auth_error =
                            Some(t(self.lang, "auth.err_pin_unavailable").to_string());
                    }
                    Err(e) => {
                        let msg = e.localized(self.lang);
                        self.auth_error = Some(tf(self.lang, "auth.err_pin_failed", &[&msg]));
                        self.error_shake_at = Some(Instant::now());
                    }
                }
                Task::none()
            }
            Message::EnablePinUnlock => {
                if self.pin_busy || self.session.is_none() || self.decoy_mode {
                    return Task::none();
                }
                self.pin_busy = true;
                let epoch = self.session_epoch;
                let hwnd = self.main_hwnd;
                let prompt = t(self.lang, "auth.pin_prompt_enable").to_string();
                let (task, handle) = Task::perform(
                    async move {
                        tokio::task::spawn_blocking(move || {
                            platform::verify_windows_hello_pin(hwnd, &prompt)
                        })
                        .await
                        .unwrap_or_else(|_| Err(SecurityError::PinFailed("task aborted".into())))
                    },
                    move |result| Message::EnablePinFinished { epoch, result },
                )
                .abortable();
                self.auth_abort = Some(handle);
                task
            }
            Message::EnablePinFinished { epoch, result: res } => {
                if epoch != self.session_epoch {
                    return Task::none();
                }
                self.pin_busy = false;
                self.auth_abort = None;
                match res {
                    Ok(()) => {
                        if let Some(sess) = self.session.as_mut() {
                            match sess.save_dpapi_pin_ring() {
                                Ok(()) => {
                                    self.has_dpapi_pin_ring = platform::dpapi_has_pin_ring();
                                    self.set_toast(t(self.lang, "toast.pin_enabled"));
                                }
                                Err(e) => {
                                    let msg = e.localized(self.lang);
                                    self.set_toast(tf(self.lang, "auth.err_pin_failed", &[&msg]));
                                }
                            }
                        }
                    }
                    Err(SecurityError::PinCanceled) => {
                        self.set_toast(t(self.lang, "auth.err_pin_canceled"))
                    }
                    Err(SecurityError::PinUnavailable) => {
                        self.set_toast(t(self.lang, "auth.err_pin_unavailable"))
                    }
                    Err(e) => {
                        let msg = e.localized(self.lang);
                        self.set_toast(tf(self.lang, "auth.err_pin_failed", &[&msg]));
                    }
                }
                Task::none()
            }
            Message::DisablePinUnlock => {
                let _ = platform::dpapi_clear_pin_ring();
                self.has_dpapi_pin_ring = false;
                self.set_toast(t(self.lang, "toast.pin_disabled"));
                Task::none()
            }
            Message::StartRemotePhoneLogin => {
                if self.busy || self.remote_login_pending {
                    return Task::none();
                }
                let Some(meta) = self.meta.clone() else {
                    return Task::none();
                };
                match platform::dpapi_load_auth_bundle() {
                    Ok(bundle) => {
                        self.remote_login_pending = true;
                        self.remote_login_poll_inflight = false;
                        self.remote_login_bundle = Some(bundle.clone());
                        self.auth_error = None;
                        let epoch = self.session_epoch;
                        let (task, handle) = Task::perform(
                            vault::create_remote_login_request_async(meta, bundle),
                            move |result| Message::RemoteLoginCreated { epoch, result },
                        )
                        .abortable();
                        self.remote_login_abort = Some(handle);
                        task
                    }
                    Err(e) => {
                        self.auth_error = Some(e.localized(self.lang));
                        self.error_shake_at = Some(Instant::now());
                        Task::none()
                    }
                }
            }
            Message::RemoteLoginCreated { epoch, result } => {
                if epoch != self.session_epoch {
                    if let Ok((_, mut priv_k)) = result {
                        priv_k.zeroize();
                    }
                    return Task::none();
                }
                self.remote_login_abort = None;
                match result {
                    Ok((handle, win_priv)) => {
                        self.remote_login_handle = Some(handle);
                        self.remote_login_priv = Some(win_priv);
                        self.remote_login_pending = true;
                        self.auth_error = None;
                    }
                    Err(e) => {
                        self.remote_login_pending = false;
                        self.remote_login_handle = None;
                        self.remote_login_bundle = None;
                        let msg = e.localized(self.lang);
                        self.auth_error = Some(tf(self.lang, "auth.err_remote_failed", &[&msg]));
                        self.error_shake_at = Some(Instant::now());
                    }
                }
                Task::none()
            }
            Message::RemoteLoginPollTick => {
                if !self.remote_login_pending || self.remote_login_poll_inflight {
                    return Task::none();
                }
                let (Some(meta), Some(handle), Some(priv_k), Some(bundle)) = (
                    self.meta.clone(),
                    self.remote_login_handle.clone(),
                    self.remote_login_priv,
                    self.remote_login_bundle.clone(),
                ) else {
                    return Task::none();
                };
                self.remote_login_poll_inflight = true;
                let epoch = self.session_epoch;
                let (task, abort_handle) = Task::perform(
                    async move {
                        match vault::poll_remote_login_status_async(meta, bundle, priv_k, handle)
                            .await?
                        {
                            RemoteLoginPollResult::Pending => Ok(RemotePollOutcome::Pending),
                            RemoteLoginPollResult::Denied => Ok(RemotePollOutcome::Denied),
                            RemoteLoginPollResult::Expired => Ok(RemotePollOutcome::Expired),
                            RemoteLoginPollResult::Unlocked(mut sess) => {
                                tokio::task::spawn_blocking(move || {
                                    let records = vault::load_records();
                                    let summaries = sess.build_summaries(&records);
                                    RemotePollOutcome::Unlocked {
                                        session: BoxedSession::new(sess),
                                        records,
                                        summaries,
                                    }
                                })
                                .await
                                .map_err(|e| VaultError::Crypto(e.to_string()))
                            }
                        }
                    },
                    move |result| Message::RemoteLoginPollFinished { epoch, result },
                )
                .abortable();
                self.remote_login_abort = Some(abort_handle);
                task
            }
            Message::RemoteLoginPollFinished { epoch, result } => {
                if epoch != self.session_epoch {
                    return Task::none();
                }
                self.remote_login_poll_inflight = false;
                self.remote_login_abort = None;
                match result {
                    Ok(RemotePollOutcome::Pending) => {}
                    Ok(RemotePollOutcome::Unlocked {
                        session,
                        records,
                        summaries,
                    }) => {
                        let Some(sess) = session.take() else {
                            return Task::none();
                        };
                        self.selected_service_id = summaries.first().map(|s| s.id.clone());
                        self.records = records;
                        self.summaries = summaries;
                        self.session = Some(sess);
                        set_session_unlocked(true);
                        self.remote_login_pending = false;
                        self.remote_login_handle = None;
                        if let Some(mut priv_k) = self.remote_login_priv.take() {
                            priv_k.zeroize();
                        }
                        self.remote_login_bundle = None;
                        self.auth_error = None;
                        self.storage_error = None;
                        self.last_activity = Instant::now();
                        self.set_toast(t(self.lang, "toast.remote_ok"));
                        if self.quick_window_id.is_some() {
                            return text_input::focus(self.quick_input_id.clone());
                        }
                    }
                    Ok(RemotePollOutcome::Denied) => {
                        self.remote_login_pending = false;
                        self.remote_login_handle = None;
                        if let Some(mut priv_k) = self.remote_login_priv.take() {
                            priv_k.zeroize();
                        }
                        self.remote_login_bundle = None;
                        self.auth_error = Some(t(self.lang, "auth.err_remote_denied").to_string());
                    }
                    Ok(RemotePollOutcome::Expired) => {
                        self.remote_login_pending = false;
                        self.remote_login_handle = None;
                        if let Some(mut priv_k) = self.remote_login_priv.take() {
                            priv_k.zeroize();
                        }
                        self.remote_login_bundle = None;
                        self.auth_error = Some(t(self.lang, "auth.err_remote_expired").to_string());
                    }
                    Err(e) => {
                        self.remote_login_pending = false;
                        self.remote_login_handle = None;
                        if let Some(mut priv_k) = self.remote_login_priv.take() {
                            priv_k.zeroize();
                        }
                        self.remote_login_bundle = None;
                        self.auth_error = Some(e.localized(self.lang));
                    }
                }
                Task::none()
            }
            Message::LockVault => {
                self.lock_now(None);
                Task::none()
            }

            // ===== Navigation & Vault Actions =====
            Message::SelectTab(t) => {
                self.tab = t;
                self.last_activity = Instant::now();
                touch_activity();
                Task::none()
            }
            Message::SetTypeFilter(f) => {
                self.type_filter = f;
                touch_activity();
                Task::none()
            }
            Message::SearchChanged(q) => {
                self.search_query = q;
                touch_activity();
                Task::none()
            }
            Message::SelectService(id) => {
                self.selected_service_id = Some(id);
                self.selected_account_idx = 0;
                self.jit_reveal = None;
                self.large_type_pw = None;
                self.confirm_delete_subaccount = None;
                self.last_activity = Instant::now();
                touch_activity();
                Task::none()
            }
            Message::SelectAccount(idx) => {
                self.selected_account_idx = idx;
                self.jit_reveal = None;
                self.large_type_pw = None;
                self.confirm_delete_subaccount = None;
                Task::none()
            }
            Message::JumpToService(id) => {
                self.tab = RailTab::All;
                self.selected_service_id = Some(id);
                self.selected_account_idx = 0;
                Task::none()
            }
            Message::ToggleFavorite(id) => {
                if self.decoy_mode {
                    return Task::none();
                }
                if let Some(rec) = self.records.iter().find(|r| r.item_id == id).cloned() {
                    if let Some(sess) = self.session.as_mut() {
                        if let Ok(mut svc) = sess.decrypt_record_jit(&rec.item_id, &rec.envelope) {
                            svc.favorite = !svc.favorite;
                            svc.updated_at = now_ms();
                            if let Ok(env) = sess.encrypt_service(&svc) {
                                let mut next_records = self.records.clone();
                                if let Some(slot) =
                                    next_records.iter_mut().find(|r| r.item_id == id)
                                {
                                    slot.envelope = env;
                                    slot.updated_at = svc.updated_at;
                                    slot.dirty = true;
                                }
                                match vault::save_records(&next_records) {
                                    Ok(()) => {
                                        self.records = next_records;
                                        self.summaries = sess.build_summaries(&self.records);
                                        self.storage_error = None;
                                    }
                                    Err(e) => {
                                        self.set_vault_storage_error(
                                            &e,
                                            StorageRetryAction::ToggleFavorite(id),
                                        );
                                    }
                                }
                            }
                        }
                    }
                }
                Task::none()
            }
            Message::ToggleRevealAccount(sid, aid) => {
                if self
                    .jit_reveal
                    .as_ref()
                    .map(|j| j.account_id == aid)
                    .unwrap_or(false)
                {
                    self.jit_reveal = None;
                    return Task::none();
                }
                if let Some((_, acc)) = self.decrypt_account(&sid, &aid) {
                    self.jit_reveal = Some(JitReveal {
                        account_id: acc.id.clone(),
                        password: acc.password.clone(),
                        totp_secret: acc.totp_secret.clone(),
                        notes: acc.notes.clone(),
                        custom_fields: acc.custom_fields.clone(),
                        password_history: acc.password_history.clone(),
                        expires_at: Instant::now() + Duration::from_secs(45),
                    });
                }
                Task::none()
            }
            Message::ShowLargeType(sid, aid) => {
                if self.large_type_pw.is_some() {
                    self.large_type_pw = None;
                    return Task::none();
                }
                if let Some((_, acc)) = self.decrypt_account(&sid, &aid) {
                    self.large_type_pw = Some(acc.password.clone());
                }
                Task::none()
            }
            Message::CloseLargeType => {
                if let Some(mut pw) = self.large_type_pw.take() {
                    pw.zeroize();
                }
                Task::none()
            }
            Message::CopyField {
                service_id,
                account_id,
                field,
            } => {
                if let Some((_, acc)) = self.decrypt_account(&service_id, &account_id) {
                    match field.as_str() {
                        "username" => {
                            self.copy_tracked(t(self.lang, "vault.field_username"), &acc.username)
                        }
                        "password" => {
                            self.copy_tracked(t(self.lang, "vault.field_password"), &acc.password)
                        }
                        "totp" => {
                            if let Some((code, _, _)) =
                                password_tools::try_generate_totp_smooth(&acc.totp_secret)
                            {
                                self.copy_tracked("TOTP", &code);
                            } else {
                                self.set_toast(t(self.lang, "vault.totp_invalid"));
                            }
                        }
                        _ => {}
                    }
                }
                Task::none()
            }
            Message::CopyRawSecret(lbl, val) => {
                self.copy_tracked(&lbl, &val);
                Task::none()
            }
            Message::ClearClipboardNow => {
                platform::clear_clipboard();
                self.clipboard_label = None;
                self.clipboard_until = None;
                self.set_toast(t(self.lang, "toast.clipboard_cleared"));
                Task::none()
            }
            Message::MoveToTrash(id) => {
                if !self.decoy_mode {
                    let title = self
                        .summaries
                        .iter()
                        .find(|s| s.id == id)
                        .map(|s| s.title.clone())
                        .unwrap_or_default();
                    if self.set_trashed(&id, Some(now_ms())) {
                        self.set_toast_with_action(
                            tf(self.lang, "toast.trashed", &[&title]),
                            t(self.lang, "toast.undo"),
                            Message::RestoreFromTrash(id),
                            5,
                        );
                    }
                }
                Task::none()
            }
            Message::RestoreFromTrash(id) => {
                if !self.decoy_mode && self.set_trashed(&id, None) {
                    self.set_toast(t(self.lang, "toast.restored_trash"));
                }
                Task::none()
            }
            Message::ShredService(id) => {
                if !self.decoy_mode {
                    let service_title = self
                        .summaries
                        .iter()
                        .find(|s| s.id == id)
                        .map(|s| s.title.clone())
                        .unwrap_or_else(|| id.clone());
                    self.pending_confirm = Some(PendingConfirm::ShredService {
                        service_id: id,
                        service_title,
                    });
                }
                Task::none()
            }
            Message::RequestDeleteSubAccount(sid, aid) => {
                self.confirm_delete_subaccount = Some((sid, aid));
                Task::none()
            }
            Message::CancelDeleteSubAccount => {
                self.confirm_delete_subaccount = None;
                Task::none()
            }
            Message::ConfirmDeleteSubAccount(sid, aid) => {
                self.confirm_delete_subaccount = None;
                if self.decoy_mode {
                    return Task::none();
                }
                if let Some(rec) = self.records.iter().find(|r| r.item_id == sid).cloned() {
                    if let Some(sess) = self.session.as_mut() {
                        if let Ok(mut svc) = sess.decrypt_record_jit(&rec.item_id, &rec.envelope) {
                            if svc.accounts.len() > 1 {
                                let before = svc.accounts.len();
                                svc.accounts.retain(|a| a.id != aid);
                                if svc.accounts.len() < before && !svc.accounts.is_empty() {
                                    svc.updated_at = now_ms();
                                    if let Ok(env) = sess.encrypt_service(&svc) {
                                        if let Some(slot) =
                                            self.records.iter_mut().find(|r| r.item_id == sid)
                                        {
                                            slot.envelope = env;
                                            slot.updated_at = svc.updated_at;
                                            slot.dirty = true;
                                        }
                                        let _ = vault::save_records(&self.records);
                                        self.summaries = sess.build_summaries(&self.records);
                                        self.selected_account_idx = self
                                            .selected_account_idx
                                            .min(svc.accounts.len().saturating_sub(1));
                                        self.jit_reveal = None;
                                        self.large_type_pw = None;
                                        self.set_toast(t(self.lang, "toast.subaccount_deleted"));
                                    }
                                }
                            }
                        }
                    }
                }
                Task::none()
            }

            // ===== Editor (strictly empty label & password on new item!) =====
            Message::OpenNewServiceModal => {
                self.editor = Some(EditForm {
                    service_id: None,
                    account_id: Uuid::new_v4().to_string(),
                    category: "login".into(),
                    title: String::new(),
                    url: String::new(),
                    label: String::new(),
                    username: String::new(),
                    password: String::new(),
                    original_password: String::new(),
                    totp_secret: String::new(),
                    notes_content: text_editor::Content::new(),
                    is_honeypot: false,
                    favorite: false,
                    password_history: Vec::new(),
                    custom_fields: Vec::new(),
                });
                Task::none()
            }
            Message::OpenAppendAccountModal(sid) => {
                if let Some(svc) = self.summaries.iter().find(|s| s.id == sid) {
                    self.editor = Some(EditForm {
                        service_id: Some(svc.id.clone()),
                        account_id: Uuid::new_v4().to_string(),
                        category: svc.category.clone(),
                        title: svc.title.clone(),
                        url: svc.url.clone(),
                        label: String::new(),
                        username: String::new(),
                        password: String::new(),
                        original_password: String::new(),
                        totp_secret: String::new(),
                        notes_content: text_editor::Content::new(),
                        is_honeypot: svc.is_honeypot,
                        favorite: svc.favorite,
                        password_history: Vec::new(),
                        custom_fields: Vec::new(),
                    });
                }
                Task::none()
            }
            Message::OpenEditServiceModal(sid, acc_idx) => {
                if let Some(rec) = self.records.iter().find(|r| r.item_id == sid).cloned() {
                    if let Some(sess) = self.session.as_mut() {
                        if let Ok(svc) = sess.decrypt_record_jit(&rec.item_id, &rec.envelope) {
                            if let Some(acc) =
                                svc.accounts.get(acc_idx).or_else(|| svc.accounts.first())
                            {
                                self.editor = Some(EditForm {
                                    service_id: Some(svc.id.clone()),
                                    account_id: acc.id.clone(),
                                    category: svc.category.clone(),
                                    title: svc.title.clone(),
                                    url: svc.url.clone(),
                                    label: acc.label.clone(),
                                    username: acc.username.clone(),
                                    password: acc.password.clone(),
                                    original_password: acc.password.clone(),
                                    totp_secret: acc.totp_secret.clone(),
                                    notes_content: text_editor::Content::with_text(&acc.notes),
                                    is_honeypot: svc.is_honeypot,
                                    favorite: svc.favorite,
                                    password_history: acc.password_history.clone(),
                                    custom_fields: acc.custom_fields.clone(),
                                });
                            }
                        }
                    }
                }
                Task::none()
            }
            Message::CloseEditor => {
                self.editor = None;
                Task::none()
            }
            Message::EditCategoryChanged(v) => {
                if let Some(f) = &mut self.editor {
                    f.category = v;
                }
                Task::none()
            }
            Message::EditTitleChanged(v) => {
                if let Some(f) = &mut self.editor {
                    f.title = v;
                }
                Task::none()
            }
            Message::EditUrlChanged(v) => {
                if let Some(f) = &mut self.editor {
                    f.url = v;
                }
                Task::none()
            }
            Message::EditLabelChanged(v) => {
                if let Some(f) = &mut self.editor {
                    f.label = v;
                }
                Task::none()
            }
            Message::EditUsernameChanged(v) => {
                if let Some(f) = &mut self.editor {
                    f.username = v;
                }
                Task::none()
            }
            Message::EditPasswordChanged(v) => {
                if let Some(f) = &mut self.editor {
                    f.password = v;
                }
                Task::none()
            }
            Message::EditGeneratePassword => {
                if let Some(f) = &mut self.editor {
                    f.password = password_tools::generate_password(20, true, true, true, true);
                }
                Task::none()
            }
            Message::EditTotpChanged(v) => {
                if let Some(f) = &mut self.editor {
                    if v.trim().to_ascii_lowercase().starts_with("otpauth://") {
                        if let Ok(secret) = password_tools::parse_totp_input(&v) {
                            f.totp_secret = secret;
                        } else {
                            f.totp_secret = v;
                        }
                    } else {
                        f.totp_secret = v;
                    }
                }
                Task::none()
            }
            Message::EditNotesAction(action) => {
                if let Some(f) = &mut self.editor {
                    f.notes_content.perform(action);
                }
                Task::none()
            }
            Message::EditAddCustomField => {
                if let Some(f) = &mut self.editor {
                    f.custom_fields.push(CustomField {
                        key: String::new(),
                        value: String::new(),
                    });
                }
                Task::none()
            }
            Message::EditCustomFieldKeyChanged(idx, v) => {
                if let Some(f) = &mut self.editor {
                    if let Some(cf) = f.custom_fields.get_mut(idx) {
                        cf.key = v;
                    }
                }
                Task::none()
            }
            Message::EditCustomFieldValueChanged(idx, v) => {
                if let Some(f) = &mut self.editor {
                    if let Some(cf) = f.custom_fields.get_mut(idx) {
                        cf.value = v;
                    }
                }
                Task::none()
            }
            Message::EditRemoveCustomField(idx) => {
                if let Some(f) = &mut self.editor {
                    if idx < f.custom_fields.len() {
                        f.custom_fields.remove(idx);
                    }
                }
                Task::none()
            }
            Message::EditHoneypotToggled(v) => {
                if let Some(f) = &mut self.editor {
                    f.is_honeypot = v;
                }
                Task::none()
            }
            Message::SaveEditor => self.handle_save_editor(),

            // ===== Sync & Audit =====
            Message::TriggerSync => self.handle_sync(true),
            Message::AutoSyncTick => self.handle_sync(false),
            Message::SyncFinished {
                epoch,
                manual,
                result,
            } => {
                if epoch != self.session_epoch || !self.sync_inflight {
                    return Task::none();
                }
                self.sync_inflight = false;
                self.sync_abort = None;
                match result {
                    Ok(res) => {
                        let (Some(mut next_meta), Some(sess)) =
                            (self.meta.clone(), self.session.as_mut())
                        else {
                            return Task::none();
                        };
                        if let Some(tok) = res.token {
                            self.cached_token = Some(tok);
                        }
                        if res.backup_token.is_some() {
                            self.cached_backup_token = res.backup_token;
                            self.backup_needs_seed = false;
                        }
                        let mut next_records = self.records.clone();
                        for (id, rev, ts) in res.accepted {
                            if let Some(r) = next_records.iter_mut().find(|x| x.item_id == id) {
                                r.revision = rev;
                                r.updated_at = ts;
                                r.dirty = false;
                            }
                        }
                        let merge =
                            sess.merge_cloud_records_in_memory(&mut next_records, res.remote);
                        if let Err(e) = vault::save_records(&next_records) {
                            self.sync_status = SyncStatus::Offline;
                            self.set_vault_storage_error(&e, StorageRetryAction::TriggerSync);
                            return Task::none();
                        }
                        self.records = next_records;
                        self.summaries = sess.build_summaries(&self.records);
                        if !res.used_backup
                            && merge.max_accepted_updated_at > next_meta.last_pull_since
                        {
                            next_meta.last_pull_since = merge.max_accepted_updated_at;
                            if let Err(e) = vault::save_meta(&next_meta) {
                                self.sync_status = SyncStatus::Offline;
                                self.set_vault_storage_error(&e, StorageRetryAction::TriggerSync);
                                return Task::none();
                            }
                            self.meta = Some(next_meta);
                        }
                        self.storage_error = None;
                        self.sync_status = if res.used_backup {
                            SyncStatus::SyncedBackup
                        } else {
                            SyncStatus::Synced
                        };
                        if manual {
                            self.set_toast(t(
                                self.lang,
                                if res.used_backup {
                                    "toast.sync_ok_backup"
                                } else {
                                    "toast.sync_ok"
                                },
                            ));
                        }
                    }
                    Err(e) if e.is_revoked() => {
                        self.lock_now(Some(t(self.lang, "toast.lock_revoked").to_string()));
                    }
                    Err(e) => {
                        self.sync_status = SyncStatus::Offline;
                        if manual {
                            let msg = e.localized(self.lang);
                            self.set_toast(tf(self.lang, "toast.sync_err", &[&msg]));
                        }
                    }
                }
                Task::none()
            }
            Message::CancelSync => {
                if let Some(h) = self.sync_abort.take() {
                    h.abort();
                }
                if self.sync_inflight {
                    self.sync_inflight = false;
                    self.sync_status = SyncStatus::Canceled;
                }
                Task::none()
            }
            Message::RunBreachAudit => {
                if self.breach_scanning || self.decoy_mode {
                    return Task::none();
                }
                let Some(sess) = self.session.as_mut() else {
                    return Task::none();
                };
                let candidates = sess.collect_breach_candidates(&self.records);
                self.breach_scanning = true;
                let epoch = self.session_epoch;
                let (task, handle) =
                    Task::perform(vault::run_breach_audit_async(candidates), move |result| {
                        Message::BreachAuditFinished { epoch, result }
                    })
                    .abortable();
                self.breach_abort = Some(handle);
                task
            }
            Message::BreachAuditFinished { epoch, result } => {
                if epoch != self.session_epoch || !self.breach_scanning {
                    return Task::none();
                }
                self.breach_scanning = false;
                self.breach_abort = None;
                match result {
                    Ok(hits) => {
                        let n = hits.len();
                        self.breach_scanned = true;
                        self.breach_hits = hits;
                        self.set_toast(if n == 0 {
                            t(self.lang, "toast.breach_clean").to_string()
                        } else {
                            tf(self.lang, "toast.breach_found", &[&n.to_string()])
                        });
                    }
                    Err(e) => self.set_toast(e.localized(self.lang)),
                }
                Task::none()
            }
            Message::CancelBreachAudit => {
                if let Some(h) = self.breach_abort.take() {
                    h.abort();
                }
                self.breach_scanning = false;
                Task::none()
            }
            Message::PurgeCloudTombstones => {
                if self.busy || self.decoy_mode {
                    return Task::none();
                }
                let (Some(meta), Some(sess)) = (self.meta.clone(), self.session.as_mut()) else {
                    return Task::none();
                };
                if !vault::has_configured_sync_server(&meta) {
                    let mut next_records = self.records.clone();
                    let before = next_records.len();
                    next_records.retain(|r| !r.deleted);
                    let purged = (before - next_records.len()) as u64;
                    match vault::save_records(&next_records) {
                        Ok(()) => {
                            self.records = next_records;
                            self.storage_error = None;
                            self.set_toast(tf(self.lang, "toast.purge_ok", &[&purged.to_string()]));
                        }
                        Err(e) => {
                            self.set_vault_storage_error(&e, StorageRetryAction::PurgeTombstones);
                        }
                    }
                    return Task::none();
                }
                let Ok(bundle) = sess.auth_bundle() else {
                    return Task::none();
                };
                self.busy = true;
                let epoch = self.session_epoch;
                let (task, handle) = Task::perform(
                    async move {
                        vault::purge_server_tombstones_async(meta, bundle)
                            .await
                            .map(Some)
                    },
                    move |result| Message::PurgeTombstonesFinished { epoch, result },
                )
                .abortable();
                self.purge_abort = Some(handle);
                task
            }
            Message::PurgeTombstonesFinished { epoch, result } => {
                if epoch != self.session_epoch {
                    return Task::none();
                }
                self.busy = false;
                self.purge_abort = None;
                match result {
                    Ok(remote_purged) => {
                        let mut next_records = self.records.clone();
                        let before = next_records.len();
                        next_records.retain(|r| !r.deleted);
                        let count =
                            remote_purged.unwrap_or_else(|| (before - next_records.len()) as u64);
                        match vault::save_records(&next_records) {
                            Ok(()) => {
                                self.records = next_records;
                                self.storage_error = None;
                                self.set_toast(tf(
                                    self.lang,
                                    "toast.purge_ok",
                                    &[&count.to_string()],
                                ));
                            }
                            Err(e) => {
                                self.set_vault_storage_error(
                                    &e,
                                    StorageRetryAction::PurgeTombstones,
                                );
                            }
                        }
                    }
                    Err(e) => self.set_toast(e.localized(self.lang)),
                }
                Task::none()
            }

            // ===== Generator =====
            Message::GenSetPassphraseMode(v) => {
                self.gen_passphrase_mode = v;
                self.refresh_gen_preview();
                Task::none()
            }
            Message::GenLenChanged(v) => {
                self.gen_len = v;
                self.refresh_gen_preview();
                Task::none()
            }
            Message::GenUpperToggled(v) => {
                self.gen_upper = v;
                self.refresh_gen_preview();
                Task::none()
            }
            Message::GenLowerToggled(v) => {
                self.gen_lower = v;
                self.refresh_gen_preview();
                Task::none()
            }
            Message::GenNumsToggled(v) => {
                self.gen_nums = v;
                self.refresh_gen_preview();
                Task::none()
            }
            Message::GenSymsToggled(v) => {
                self.gen_syms = v;
                self.refresh_gen_preview();
                Task::none()
            }
            Message::GenWordsChanged(v) => {
                self.gen_words = v;
                self.refresh_gen_preview();
                Task::none()
            }
            Message::GenCapitalizeToggled(v) => {
                self.gen_capitalize = v;
                self.refresh_gen_preview();
                Task::none()
            }
            Message::GenRefresh => {
                self.refresh_gen_preview();
                Task::none()
            }
            Message::GenCopy => {
                let v = self.gen_preview.clone();
                self.copy_tracked(t(self.lang, "vault.field_password"), &v);
                Task::none()
            }

            // ===== Settings =====
            Message::SetSeed(s) => {
                self.seed = s;
                vault::save_ui_prefs(self.seed.key(), self.dark_mode, self.lang.key());
                Task::none()
            }
            Message::ToggleDarkMode => {
                self.dark_mode = !self.dark_mode;
                vault::save_ui_prefs(self.seed.key(), self.dark_mode, self.lang.key());
                extract_hwnd_task(self.main_window_id, false)
            }
            Message::ToggleLang => {
                self.lang = self.lang.toggle();
                self.gen_strength = password_tools::evaluate_strength(&self.gen_preview, self.lang);
                vault::save_ui_prefs(self.seed.key(), self.dark_mode, self.lang.key());
                Task::none()
            }
            Message::SettingsServerUrlChanged(s) => {
                self.settings_server_url = s;
                Task::none()
            }
            Message::SettingsBackupServerUrlChanged(s) => {
                self.settings_backup_server_url = s;
                Task::none()
            }
            Message::SettingsLocalOnlyToggled(v) => {
                self.settings_local_only = v;
                Task::none()
            }
            Message::SettingsAllowInsecureToggled(v) => {
                self.settings_allow_insecure = v;
                Task::none()
            }
            Message::SaveServerSettings => {
                if let (Some(meta), Some(sess)) = (self.meta.as_ref(), self.session.as_mut()) {
                    let prev_url = meta.server_url.trim().trim_end_matches('/').to_string();
                    let next_url = self
                        .settings_server_url
                        .trim()
                        .trim_end_matches('/')
                        .to_string();
                    let prev_backup = meta
                        .backup_server_url
                        .trim()
                        .trim_end_matches('/')
                        .to_string();
                    let next_backup = self
                        .settings_backup_server_url
                        .trim()
                        .trim_end_matches('/')
                        .to_string();
                    let mut next_meta = meta.clone();
                    next_meta.server_url = next_url.clone();
                    next_meta.backup_server_url = next_backup.clone();
                    next_meta.local_only =
                        self.settings_local_only || (next_url.is_empty() && next_backup.is_empty());
                    next_meta.allow_insecure_local = self.settings_allow_insecure;
                    if prev_url != next_url {
                        next_meta.last_pull_since = 0;
                    }
                    next_meta.meta_policy_mac = sess.sign_meta_policy(&next_meta);
                    match vault::save_meta(&next_meta) {
                        Ok(()) => {
                            if prev_url != next_url {
                                self.cached_token = None;
                            }
                            if prev_backup != next_backup {
                                self.cached_backup_token = None;
                                self.backup_needs_seed =
                                    !next_backup.is_empty() && next_backup != next_url;
                            }
                            let is_local = next_meta.local_only;
                            self.meta = Some(next_meta);
                            self.storage_error = None;
                            self.sync_status = if is_local {
                                SyncStatus::LocalOnly
                            } else {
                                SyncStatus::Ready
                            };
                            self.set_toast(t(self.lang, "toast.server_saved"));
                        }
                        Err(e) => {
                            self.set_vault_storage_error(
                                &e,
                                StorageRetryAction::SaveServerSettings,
                            );
                        }
                    }
                }
                Task::none()
            }
            Message::ToggleSecurityDetails => {
                self.show_security_details = !self.show_security_details;
                Task::none()
            }
            Message::RekeyNewPwChanged(s) => {
                self.rekey_new_pw = s;
                Task::none()
            }
            Message::SubmitInstantRekey => {
                if self.busy || self.decoy_mode {
                    return Task::none();
                }
                if self.rekey_new_pw.len() < 8 {
                    self.set_toast(t(self.lang, "auth.err_incomplete"));
                    return Task::none();
                }
                let Ok(sk) = platform::dpapi_load_secret_key() else {
                    self.set_toast(t(self.lang, "toast.secret_key_required"));
                    return Task::none();
                };
                let (Some(meta), Some(sess)) = (self.meta.clone(), self.session.as_mut()) else {
                    let mut sk = sk;
                    sk.zeroize();
                    return Task::none();
                };
                let Ok(existing_vk) = sess.vault_key_copy() else {
                    let mut sk = sk;
                    sk.zeroize();
                    return Task::none();
                };
                let Ok(old_bundle) = sess.auth_bundle() else {
                    let mut sk = sk;
                    sk.zeroize();
                    let mut vk = existing_vk;
                    vk.zeroize();
                    return Task::none();
                };
                let new_pw = self.rekey_new_pw.clone();
                self.busy = true;
                let epoch = self.session_epoch;
                let (task, handle) = Task::perform(
                    async move {
                        let (next_meta, next_sess, synced) =
                            vault::rekey_and_sync_async(meta, existing_vk, old_bundle, new_pw, sk)
                                .await?;
                        Ok((next_meta, BoxedSession::new(next_sess), synced))
                    },
                    move |result| Message::RekeyFinished { epoch, result },
                )
                .abortable();
                self.rekey_abort = Some(handle);
                task
            }
            Message::RekeyFinished { epoch, result } => {
                if epoch != self.session_epoch {
                    return Task::none();
                }
                self.busy = false;
                self.rekey_abort = None;
                match result {
                    Ok((next_meta, next_sess, synced)) => {
                        if let Some(sess) = next_sess.take() {
                            self.meta = Some(next_meta);
                            self.session = Some(sess);
                            self.cached_token = None;
                            self.cached_backup_token = None;
                            self.rekey_new_pw.zeroize();
                            self.storage_error = None;
                            self.set_toast(t(
                                self.lang,
                                if synced {
                                    "toast.rekey_ok"
                                } else {
                                    "toast.rekey_local"
                                },
                            ));
                        }
                    }
                    Err(e) => self.set_toast(e.localized(self.lang)),
                }
                Task::none()
            }
            Message::DuressPwChanged(s) => {
                self.duress_pw_input = s;
                Task::none()
            }
            Message::SubmitDuressPassword => {
                if self.duress_pw_input.len() < 6 {
                    return Task::none();
                }
                if let Some(meta) = self.meta.as_ref() {
                    if let Ok(h) =
                        crypto::compute_duress_hash(&self.duress_pw_input, &meta.salt_b64)
                    {
                        let mut next_meta = meta.clone();
                        next_meta.duress_hash = h;
                        match vault::save_meta(&next_meta) {
                            Ok(()) => {
                                self.meta = Some(next_meta);
                                self.duress_pw_input.zeroize();
                                self.storage_error = None;
                                self.set_toast(t(self.lang, "toast.duress_saved"));
                            }
                            Err(e) => {
                                self.set_vault_storage_error(
                                    &e,
                                    StorageRetryAction::SubmitDuressPassword,
                                );
                            }
                        }
                    }
                }
                Task::none()
            }
            Message::GenerateShamir => {
                if let Ok(mut sk) = platform::dpapi_load_secret_key() {
                    self.shamir_shares = shamir::split_secret_2of3(&sk);
                    sk.zeroize();
                    self.set_toast(t(self.lang, "toast.shamir_ok"));
                }
                Task::none()
            }
            Message::ExportColdBackup => {
                if self.backup_inflight || self.decoy_mode {
                    return Task::none();
                }
                let Some(meta) = self.meta.clone() else {
                    return Task::none();
                };
                let bundle = ColdBackupBundle {
                    format: vault::COLD_BACKUP_FORMAT_V2.into(),
                    exported_at: now_ms(),
                    meta,
                    records: self.records.clone(),
                };
                self.backup_inflight = true;
                let epoch = self.session_epoch;
                let (task, handle) = Task::perform(
                    async move {
                        let picked = rfd::AsyncFileDialog::new()
                            .set_file_name("aegis-vault-v2-backup.json")
                            .save_file()
                            .await;
                        let Some(file_handle) = picked else {
                            return ColdBackupOutcome::Canceled;
                        };
                        let path = file_handle.path().to_path_buf();
                        let write_path = path.clone();
                        let write_res = tokio::task::spawn_blocking(move || {
                            let json =
                                serde_json::to_string_pretty(&bundle).map_err(|e| e.to_string())?;
                            std::fs::write(&write_path, json).map_err(|e| e.to_string())
                        })
                        .await
                        .unwrap_or_else(|e| Err(e.to_string()));
                        match write_res {
                            Ok(()) => ColdBackupOutcome::Saved,
                            Err(error) => ColdBackupOutcome::Failed { path, error },
                        }
                    },
                    move |outcome| Message::ColdBackupFinished { epoch, outcome },
                )
                .abortable();
                self.backup_abort = Some(handle);
                task
            }
            Message::ColdBackupFinished { epoch, outcome } => {
                if epoch != self.session_epoch {
                    return Task::none();
                }
                self.backup_inflight = false;
                self.backup_abort = None;
                match outcome {
                    ColdBackupOutcome::Saved => {
                        self.storage_error = None;
                        self.set_toast(t(self.lang, "toast.backup_ok"));
                    }
                    ColdBackupOutcome::Canceled => {}
                    ColdBackupOutcome::Failed { path, error } => {
                        self.set_storage_error(&error, StorageRetryAction::WriteColdBackup(path));
                    }
                }
                Task::none()
            }
            Message::PickSettingsImportBackup => {
                if self.decoy_mode {
                    return Task::none();
                }
                if let Some(path) = rfd::FileDialog::new()
                    .add_filter("Aegis Cold Backup", &["json"])
                    .pick_file()
                {
                    match std::fs::read_to_string(&path)
                        .map_err(|e| e.to_string())
                        .and_then(|raw| vault::parse_cold_backup_bundle(&raw))
                    {
                        Ok(bundle) => {
                            let fname = path
                                .file_name()
                                .and_then(|n| n.to_str())
                                .unwrap_or("aegis-vault-v2-backup.json")
                                .to_string();
                            let same_vk = self
                                .session
                                .as_mut()
                                .map(|s| s.verify_canary(&bundle.meta.canary_envelope))
                                .unwrap_or(false);
                            self.pending_backup_import = Some(PendingBackupImport {
                                file_name: fname,
                                bundle,
                                same_vault_key: same_vk,
                                master_pw_input: String::new(),
                                secret_key_input: String::new(),
                                error: None,
                            });
                        }
                        Err(e) => self.set_toast(e),
                    }
                }
                Task::none()
            }
            Message::ImportBackupPwChanged(s) => {
                if let Some(p) = &mut self.pending_backup_import {
                    p.master_pw_input = s;
                    p.error = None;
                }
                Task::none()
            }
            Message::ImportBackupSkChanged(s) => {
                if let Some(p) = &mut self.pending_backup_import {
                    p.secret_key_input = s;
                    p.error = None;
                }
                Task::none()
            }
            Message::CancelImportColdBackup => {
                self.pending_backup_import = None;
                Task::none()
            }
            Message::ConfirmImportColdBackupMerge => self.handle_settings_import_backup(false),
            Message::ConfirmImportColdBackupReplace => self.handle_settings_import_backup(true),
            Message::DismissStorageError => {
                self.storage_error = None;
                Task::none()
            }
            Message::RetryStorageError => {
                let Some(err) = self.storage_error.take() else {
                    return Task::none();
                };
                match err.retry {
                    StorageRetryAction::SetTrashed { id, trashed_at } => {
                        if trashed_at.is_some() {
                            self.update(Message::MoveToTrash(id))
                        } else {
                            self.update(Message::RestoreFromTrash(id))
                        }
                    }
                    StorageRetryAction::ToggleFavorite(id) => {
                        self.update(Message::ToggleFavorite(id))
                    }
                    StorageRetryAction::ShredService(id) => {
                        self.execute_shred_service(id);
                        Task::none()
                    }
                    StorageRetryAction::SaveEditor => self.handle_save_editor(),
                    StorageRetryAction::WriteColdBackup(path) => {
                        self.start_cold_backup_write_to_path(path)
                    }
                    StorageRetryAction::SaveServerSettings => {
                        self.update(Message::SaveServerSettings)
                    }
                    StorageRetryAction::SubmitDuressPassword => {
                        self.update(Message::SubmitDuressPassword)
                    }
                    StorageRetryAction::TriggerSync => self.handle_sync(true),
                    StorageRetryAction::PurgeTombstones => {
                        self.update(Message::PurgeCloudTombstones)
                    }
                }
            }

            // ===== Quick Access (`Ctrl+\`) =====
            Message::ToggleQuickAccess => {
                if let Some(qid) = self.quick_window_id.take() {
                    return window::close(qid);
                }
                self.quick_query.clear();
                self.quick_selected_idx = 0;
                let (qid, open_task) = window::open(window::Settings {
                    size: Size::new(620.0, 440.0),
                    position: window::Position::Centered,
                    decorations: false,
                    resizable: false,
                    level: window::Level::AlwaysOnTop,
                    ..Default::default()
                });
                self.quick_window_id = Some(qid);
                let focus_id = if self.session.is_none() && self.meta.is_some() {
                    self.quick_unlock_input_id.clone()
                } else {
                    self.quick_input_id.clone()
                };
                Task::batch([
                    open_task.then(move |id| extract_hwnd_task(id, true)),
                    text_input::focus(focus_id),
                ])
            }
            Message::CloseQuickAccess => {
                if let Some(qid) = self.quick_window_id.take() {
                    window::close(qid)
                } else {
                    Task::none()
                }
            }
            Message::QuickQueryChanged(q) => {
                self.quick_query = q;
                self.quick_selected_idx = 0;
                Task::none()
            }
            Message::QuickSelectIndex(idx) => {
                let len = self.quick_access_matches().len();
                self.quick_selected_idx = if len > 0 { idx.min(len - 1) } else { 0 };
                Task::none()
            }
            Message::QuickCopySelectedPassword => {
                let matches = self.quick_access_matches();
                if let Some((svc, acc)) = matches
                    .get(self.quick_selected_idx)
                    .or_else(|| matches.first())
                    .copied()
                {
                    let sid = svc.id.clone();
                    let aid = acc.id.clone();
                    return self.update(Message::QuickCopyAndClose {
                        service_id: sid,
                        account_id: aid,
                        field: "password".into(),
                    });
                }
                Task::none()
            }
            Message::QuickCopyAndClose {
                service_id,
                account_id,
                field,
            } => {
                let _ = self.update(Message::CopyField {
                    service_id,
                    account_id,
                    field,
                });
                self.update(Message::CloseQuickAccess)
            }
            Message::QuickAutoType {
                service_id,
                account_id,
            } => {
                if let Some((_, mut acc)) = self.decrypt_account(&service_id, &account_id) {
                    let close_task = self.update(Message::CloseQuickAccess);
                    let username = acc.username.clone();
                    let pw = acc.password.clone();
                    acc.zeroize();
                    std::thread::spawn(move || {
                        std::thread::sleep(Duration::from_millis(160));
                        let mut user_secret = username;
                        let mut pw_secret = pw;
                        platform::auto_type_credentials(&user_secret, &pw_secret);
                        user_secret.zeroize();
                        pw_secret.zeroize();
                    });
                    return close_task;
                }
                Task::none()
            }
        }
    }

    fn handle_settings_import_backup(&mut self, replace_all: bool) -> Task<Message> {
        if self.decoy_mode {
            self.pending_backup_import = None;
            return Task::none();
        }
        let Some(mut pending) = self.pending_backup_import.take() else {
            return Task::none();
        };

        if pending.same_vault_key && !replace_all {
            if let Some(sess) = self.session.as_mut() {
                let before = self.records.len();
                let res = sess.merge_cloud_records_with_cursor(
                    &mut self.records,
                    pending.bundle.records.clone(),
                );
                let _ = vault::save_records(&self.records);
                self.summaries = sess.build_summaries(&self.records);
                let count = if res.changed {
                    self.records.len().saturating_sub(before).max(1)
                } else {
                    0
                };
                self.set_toast(tf(self.lang, "toast.backup_merged", &[&count.to_string()]));
            }
            return Task::none();
        }

        if pending.same_vault_key && replace_all {
            if let Some(sess) = self.session.as_mut() {
                let mut next_recs = Vec::new();
                sess.merge_cloud_records_with_cursor(
                    &mut next_recs,
                    pending.bundle.records.clone(),
                );
                let _ = vault::save_records(&next_recs);
                self.summaries = sess.build_summaries(&next_recs);
                self.selected_service_id = self.summaries.first().map(|s| s.id.clone());
                self.records = next_recs;
                self.set_toast(tf(
                    self.lang,
                    "toast.backup_restored",
                    &[&self.records.len().to_string()],
                ));
            }
            return Task::none();
        }

        // Cross-vault / rekeyed backup: verify backup master password + secret key & canary
        match vault::restore_cold_backup_session(
            &pending.bundle,
            &pending.master_pw_input,
            &pending.secret_key_input,
        ) {
            Ok((meta, mut backup_sess, backup_recs)) => {
                if replace_all {
                    let persist = vault::persist_restored_cold_backup(
                        &meta,
                        &mut backup_sess,
                        &backup_recs,
                        &pending.secret_key_input,
                        self.has_dpapi_sk,
                    );
                    if let Err(e) = persist {
                        pending.error = Some(e);
                        self.pending_backup_import = Some(pending);
                        return Task::none();
                    }
                    let sums = backup_sess.build_summaries(&backup_recs);
                    self.selected_service_id = sums.first().map(|s| s.id.clone());
                    self.settings_server_url = meta.server_url.clone();
                    self.settings_backup_server_url = meta.backup_server_url.clone();
                    self.settings_local_only = meta.local_only;
                    self.settings_allow_insecure = meta.allow_insecure_local;
                    self.meta = Some(meta);
                    self.session = Some(backup_sess);
                    self.cached_token = None;
                    self.cached_backup_token = None;
                    self.records = backup_recs;
                    self.summaries = sums;
                    self.has_dpapi_sk = platform::dpapi_has_secret_key();
                    self.has_dpapi_auth_bundle = platform::dpapi_has_auth_bundle();
                    self.set_toast(tf(
                        self.lang,
                        "toast.backup_restored",
                        &[&self.records.len().to_string()],
                    ));
                } else if let Some(target_sess) = self.session.as_mut() {
                    match vault::merge_cold_backup_into_session(
                        target_sess,
                        &mut self.records,
                        &mut backup_sess,
                        &backup_recs,
                    ) {
                        Ok(count) => {
                            self.summaries = target_sess.build_summaries(&self.records);
                            self.set_toast(tf(
                                self.lang,
                                "toast.backup_merged",
                                &[&count.to_string()],
                            ));
                        }
                        Err(e) => {
                            pending.error = Some(e);
                            self.pending_backup_import = Some(pending);
                        }
                    }
                }
            }
            Err(e) => {
                pending.error = Some(e);
                self.pending_backup_import = Some(pending);
            }
        }
        Task::none()
    }

    fn start_cold_backup_write_to_path(&mut self, path: PathBuf) -> Task<Message> {
        if self.backup_inflight || self.decoy_mode {
            return Task::none();
        }
        let Some(meta) = self.meta.clone() else {
            return Task::none();
        };
        let bundle = ColdBackupBundle {
            format: vault::COLD_BACKUP_FORMAT_V2.into(),
            exported_at: now_ms(),
            meta,
            records: self.records.clone(),
        };
        self.backup_inflight = true;
        let epoch = self.session_epoch;
        let (task, handle) = Task::perform(
            async move {
                let write_path = path.clone();
                let write_res = tokio::task::spawn_blocking(move || {
                    let json = serde_json::to_string_pretty(&bundle).map_err(|e| e.to_string())?;
                    std::fs::write(&write_path, json).map_err(|e| e.to_string())
                })
                .await
                .unwrap_or_else(|e| Err(e.to_string()));
                match write_res {
                    Ok(()) => ColdBackupOutcome::Saved,
                    Err(error) => ColdBackupOutcome::Failed { path, error },
                }
            },
            move |outcome| Message::ColdBackupFinished { epoch, outcome },
        )
        .abortable();
        self.backup_abort = Some(handle);
        task
    }

    fn handle_auth_setup(&mut self) -> Task<Message> {
        if self.busy {
            return Task::none();
        }
        if self.auth_mode == AuthMode::Restore && self.restore_source == RestoreSource::LocalBackup
        {
            let Some(bundle) = self.restore_backup_bundle.clone() else {
                self.auth_error = Some(t(self.lang, "auth.backup_err_missing").to_string());
                self.error_shake_at = Some(Instant::now());
                return Task::none();
            };
            if self.secret_key_input.trim().is_empty() || self.master_pw_input.is_empty() {
                self.auth_error = Some(t(self.lang, "auth.err_incomplete").to_string());
                self.error_shake_at = Some(Instant::now());
                return Task::none();
            }
            self.auth_error = None;
            match vault::restore_cold_backup_session(
                &bundle,
                &self.master_pw_input,
                &self.secret_key_input,
            ) {
                Ok((meta, mut sess, recs)) => {
                    if let Err(e) = vault::persist_restored_cold_backup(
                        &meta,
                        &mut sess,
                        &recs,
                        &self.secret_key_input,
                        self.save_dpapi_opt,
                    ) {
                        self.auth_error = Some(e);
                        self.error_shake_at = Some(Instant::now());
                        return Task::none();
                    }
                    let sums = sess.build_summaries(&recs);
                    self.master_pw_input.zeroize();
                    self.master_pw_confirm_input.zeroize();
                    self.secret_key_input.zeroize();
                    self.restore_backup_bundle = None;
                    self.restore_backup_name = None;
                    self.show_master_pw = false;
                    self.show_master_pw_confirm = false;
                    self.has_dpapi_sk = platform::dpapi_has_secret_key();
                    self.has_dpapi_auth_bundle = platform::dpapi_has_auth_bundle();
                    self.settings_server_url = meta.server_url.clone();
                    self.settings_backup_server_url = meta.backup_server_url.clone();
                    self.settings_local_only = meta.local_only;
                    self.settings_allow_insecure = meta.allow_insecure_local;
                    self.selected_service_id = sums.first().map(|s| s.id.clone());
                    self.sync_status = if meta.local_only {
                        SyncStatus::LocalOnly
                    } else {
                        SyncStatus::Ready
                    };
                    let count = recs.len();
                    self.meta = Some(meta);
                    self.session = Some(sess);
                    set_session_unlocked(true);
                    self.records = recs;
                    self.summaries = sums;
                    self.set_toast(tf(
                        self.lang,
                        "toast.backup_restored",
                        &[&count.to_string()],
                    ));
                }
                Err(e) => {
                    self.auth_error = Some(e);
                    self.error_shake_at = Some(Instant::now());
                }
            }
            return Task::none();
        }
        if self.email_input.trim().is_empty()
            || self.secret_key_input.trim().is_empty()
            || self.master_pw_input.len() < 8
        {
            self.auth_error = Some(t(self.lang, "auth.err_incomplete").to_string());
            self.error_shake_at = Some(Instant::now());
            return Task::none();
        }
        if self.auth_mode == AuthMode::Create
            && self.master_pw_input != self.master_pw_confirm_input
        {
            self.auth_error = Some(t(self.lang, "auth.err_pw_mismatch").to_string());
            self.error_shake_at = Some(Instant::now());
            return Task::none();
        }
        self.auth_error = None;
        self.busy = true;
        let epoch = self.session_epoch;
        let mode = self.auth_mode;

        if mode == AuthMode::Create {
            let email = self.email_input.trim().to_lowercase();
            let mut master_pw = self.master_pw_input.clone();
            let mut secret_key = self.secret_key_input.clone();
            let server_url = self.server_url_input.trim().to_string();
            let backup_server_url = self.backup_server_url_input.trim().to_string();
            let local_only =
                self.local_only_opt || (server_url.is_empty() && backup_server_url.is_empty());
            let allow_insecure_local = self.allow_insecure_local_opt;
            let save_dpapi = self.save_dpapi_opt;

            let (task, handle) = Task::perform(
                async move {
                    let (sess, meta, pubkey) = tokio::task::spawn_blocking(move || {
                        let salt_b64 = password_tools::generate_salt_b64();
                        let created =
                            VaultSession::create_new(&email, &master_pw, &secret_key, &salt_b64);
                        master_pw.zeroize();
                        let (mut sess, wrapped_vk) = match created {
                            Ok(v) => v,
                            Err(e) => {
                                secret_key.zeroize();
                                return Err(e);
                            }
                        };
                        if save_dpapi {
                            let _ = platform::dpapi_save_secret_key(&secret_key);
                        }
                        secret_key.zeroize();
                        let canary = sess.create_canary()?;
                        sess.save_dpapi_auth_bundle();
                        let pubkey = sess.auth_pubkey_b64()?;
                        let mut meta = VaultMeta {
                            email,
                            salt_b64,
                            server_url,
                            backup_server_url,
                            local_only,
                            allow_insecure_local,
                            wrapped_vault_key: wrapped_vk,
                            auto_sync: !local_only,
                            require_phone_approval: false,
                            meta_policy_mac: String::new(),
                            duress_hash: String::new(),
                            last_pull_since: 0,
                            canary_envelope: canary,
                        };
                        meta.meta_policy_mac = sess.sign_meta_policy(&meta);
                        Ok::<_, VaultError>((sess, meta, pubkey))
                    })
                    .await
                    .map_err(|e| VaultError::Crypto(e.to_string()))??;

                    let registered_online = if !meta.local_only {
                        match vault::register_on_server_async(&meta, &pubkey).await {
                            Ok(()) => true,
                            Err(e) if e.is_account_exists() => return Err(e),
                            Err(_) => false,
                        }
                    } else {
                        false
                    };

                    let meta_to_save = meta.clone();
                    tokio::task::spawn_blocking(move || vault::save_meta(&meta_to_save))
                        .await
                        .map_err(|e| VaultError::Crypto(e.to_string()))??;

                    Ok(AuthSetupOutcome {
                        meta,
                        session: BoxedSession::new(sess),
                        records: Vec::new(),
                        summaries: Vec::new(),
                        registered_online,
                    })
                },
                move |result| Message::AuthSetupFinished {
                    epoch,
                    mode,
                    result,
                },
            )
            .abortable();
            self.auth_abort = Some(handle);
            task
        } else {
            let email = self.email_input.clone();
            let server_url = self.server_url_input.clone();
            let backup_server_url = self.backup_server_url_input.clone();
            let allow_insecure_local = self.allow_insecure_local_opt;
            let master_pw = self.master_pw_input.clone();
            let secret_key = self.secret_key_input.clone();
            let save_dpapi = self.save_dpapi_opt;

            let (task, handle) = Task::perform(
                async move {
                    let (meta, sess, records, summaries) = vault::restore_from_server_async(
                        email,
                        server_url,
                        backup_server_url,
                        allow_insecure_local,
                        master_pw,
                        secret_key,
                        save_dpapi,
                    )
                    .await?;
                    Ok(AuthSetupOutcome {
                        meta,
                        session: BoxedSession::new(sess),
                        records,
                        summaries,
                        registered_online: true,
                    })
                },
                move |result| Message::AuthSetupFinished {
                    epoch,
                    mode,
                    result,
                },
            )
            .abortable();
            self.auth_abort = Some(handle);
            task
        }
    }

    fn handle_unlock(&mut self) -> Task<Message> {
        if self.busy {
            return Task::none();
        }
        if self.cooldown_remaining_secs() > 0 {
            self.error_shake_at = Some(Instant::now());
            return Task::none();
        }
        let Some(meta) = self.meta.clone() else {
            return Task::none();
        };

        let mut sk = if self.has_dpapi_sk {
            match platform::dpapi_load_secret_key() {
                Ok(s) => s,
                Err(e) => {
                    self.auth_error = Some(e.localized(self.lang));
                    self.error_shake_at = Some(Instant::now());
                    return Task::none();
                }
            }
        } else {
            self.secret_key_input.clone()
        };

        let mut master_pw = self.master_pw_input.clone();
        self.busy = true;
        self.auth_error = None;
        let epoch = self.session_epoch;

        let (task, handle) = Task::perform(
            async move {
                tokio::task::spawn_blocking(move || {
                    // Silent duress check (zero UI hints on lock screen)
                    if !meta.duress_hash.is_empty()
                        && crypto::verify_duress_password(
                            &master_pw,
                            &meta.salt_b64,
                            &meta.duress_hash,
                        )
                    {
                        master_pw.zeroize();
                        sk.zeroize();
                        if let Ok(bundle) = platform::dpapi_load_auth_bundle() {
                            vault::report_security_event_bg(
                                meta.clone(),
                                bundle,
                                None,
                                "duress_triggered".into(),
                                "Emergency passcode triggered".into(),
                            );
                        }
                        let _ = platform::dpapi_clear_auth_bundle();
                        let _ = platform::dpapi_clear_secret_key();
                        let _ = platform::dpapi_clear_pin_ring();
                        let summaries: Vec<VaultServiceSummary> = vault::build_decoy_services()
                            .iter()
                            .map(|s| VaultServiceSummary {
                                id: s.id.clone(),
                                category: s.category.clone(),
                                title: s.title.clone(),
                                url: s.url.clone(),
                                favorite: s.favorite,
                                is_honeypot: false,
                                trashed_at: None,
                                accounts: s
                                    .accounts
                                    .iter()
                                    .map(|a| AccountSummary {
                                        id: a.id.clone(),
                                        label: a.label.clone(),
                                        username: a.username.clone(),
                                        has_password: true,
                                        strength_score: 3,
                                        has_totp: false,
                                        has_notes: !a.notes.is_empty(),
                                        has_custom_fields: !a.custom_fields.is_empty(),
                                        history_count: 0,
                                    })
                                    .collect(),
                                updated_at: s.updated_at,
                            })
                            .collect();
                        let salt = password_tools::generate_salt_b64();
                        let mut decoy_sk = password_tools::generate_secret_key();
                        let session = VaultSession::create_new(
                            "decoy@local",
                            "DecoySession#2026",
                            &decoy_sk,
                            &salt,
                        )
                        .ok()
                        .map(|(s, _)| BoxedSession::new(s));
                        decoy_sk.zeroize();
                        return UnlockOutcome::Duress { session, summaries };
                    }

                    let unlocked = VaultSession::unlock_from_wrapped(
                        &meta.email,
                        &master_pw,
                        &sk,
                        &meta.salt_b64,
                        &meta.wrapped_vault_key,
                    );
                    master_pw.zeroize();
                    sk.zeroize();

                    if let Ok(mut sess) = unlocked {
                        if sess.verify_canary(&meta.canary_envelope) {
                            sess.save_dpapi_auth_bundle();
                            let records = vault::load_records();
                            let summaries = sess.build_summaries(&records);
                            return UnlockOutcome::Unlocked {
                                session: BoxedSession::new(sess),
                                records,
                                summaries,
                            };
                        }
                    }
                    UnlockOutcome::WrongPassword
                })
                .await
                .unwrap_or(UnlockOutcome::WrongPassword)
            },
            move |outcome| Message::UnlockFinished { epoch, outcome },
        )
        .abortable();
        self.auth_abort = Some(handle);
        task
    }

    fn execute_shred_service(&mut self, id: String) {
        if let Some(sess) = self.session.as_mut() {
            if let Ok(shred_env) = sess.shred_envelope(&id) {
                let mut next_records = self.records.clone();
                if let Some(rec) = next_records.iter_mut().find(|r| r.item_id == id) {
                    rec.envelope = shred_env;
                    rec.deleted = true;
                    rec.dirty = true;
                    rec.updated_at = now_ms();
                }
                match vault::save_records(&next_records) {
                    Ok(()) => {
                        self.records = next_records;
                        self.summaries = sess.build_summaries(&self.records);
                        self.selected_service_id = self.summaries.first().map(|s| s.id.clone());
                        self.storage_error = None;
                        self.set_toast(t(self.lang, "toast.shred_ok"));
                    }
                    Err(e) => {
                        self.set_vault_storage_error(&e, StorageRetryAction::ShredService(id));
                    }
                }
            }
        }
    }

    fn handle_save_editor(&mut self) -> Task<Message> {
        if self.decoy_mode {
            self.editor = None;
            return Task::none();
        }
        let Some(form) = self.editor.take() else {
            return Task::none();
        };
        if form.title.trim().is_empty() {
            self.set_toast(t(self.lang, "toast.title_empty"));
            self.editor = Some(form);
            return Task::none();
        }
        let normalized_totp = if form.totp_secret.trim().is_empty() {
            String::new()
        } else {
            match password_tools::parse_totp_input(&form.totp_secret) {
                Ok(sec) => sec,
                Err(_) => {
                    self.set_toast(t(self.lang, "toast.totp_invalid"));
                    self.editor = Some(form);
                    return Task::none();
                }
            }
        };
        let now = now_ms();
        let mut history = form.password_history.clone();
        if !form.original_password.is_empty() && form.original_password != form.password {
            history.push(PasswordHistoryEntry {
                password: form.original_password.clone(),
                changed_at: now,
            });
        }
        let custom_fields: Vec<CustomField> = form
            .custom_fields
            .iter()
            .filter(|c| !c.key.trim().is_empty() || !c.value.is_empty())
            .map(|c| CustomField {
                key: c.key.trim().to_string(),
                value: c.value.clone(),
            })
            .collect();
        let notes_text = form.notes_content.text();
        let new_acc = AccountSecret {
            id: form.account_id.clone(),
            label: form.label.trim().to_string(),
            username: form.username.trim().to_string(),
            password: form.password.clone(),
            totp_secret: normalized_totp,
            notes: notes_text,
            custom_fields,
            password_history: history,
            updated_at: now,
        };

        let Some(sess) = self.session.as_mut() else {
            self.editor = Some(form);
            return Task::none();
        };

        let svc = if let Some(ref sid) = form.service_id {
            let existing = self
                .records
                .iter()
                .find(|r| r.item_id == *sid)
                .and_then(|r| sess.decrypt_record_jit(&r.item_id, &r.envelope).ok());
            let mut s = existing.unwrap_or_else(|| VaultServiceSecret {
                id: sid.clone(),
                category: form.category.clone(),
                title: form.title.trim().into(),
                url: form.url.trim().into(),
                favorite: form.favorite,
                is_honeypot: form.is_honeypot,
                trashed_at: None,
                accounts: Vec::new(),
                updated_at: now,
            });
            s.category = form.category.clone();
            s.title = form.title.trim().into();
            s.url = form.url.trim().into();
            s.is_honeypot = form.is_honeypot;
            s.updated_at = now;
            if let Some(pos) = s.accounts.iter().position(|a| a.id == new_acc.id) {
                s.accounts[pos] = new_acc;
            } else {
                s.accounts.push(new_acc);
            }
            s
        } else {
            VaultServiceSecret {
                id: Uuid::new_v4().to_string(),
                category: form.category.clone(),
                title: form.title.trim().into(),
                url: form.url.trim().into(),
                favorite: false,
                is_honeypot: form.is_honeypot,
                trashed_at: None,
                accounts: vec![new_acc],
                updated_at: now,
            }
        };

        match sess.encrypt_service(&svc) {
            Ok(env) => {
                let mut next_records = self.records.clone();
                if let Some(slot) = next_records.iter_mut().find(|r| r.item_id == svc.id) {
                    slot.envelope = env;
                    slot.updated_at = now;
                    slot.dirty = true;
                    slot.deleted = false;
                } else {
                    next_records.push(StoredEncryptedRecord {
                        item_id: svc.id.clone(),
                        envelope: env,
                        revision: 0,
                        deleted: false,
                        updated_at: now,
                        dirty: true,
                    });
                }
                match vault::save_records(&next_records) {
                    Ok(()) => {
                        self.records = next_records;
                        self.summaries = sess.build_summaries(&self.records);
                        self.selected_service_id = Some(svc.id.clone());
                        self.storage_error = None;
                        self.set_toast(t(self.lang, "toast.saved"));
                    }
                    Err(e) => {
                        self.editor = Some(form);
                        self.set_vault_storage_error(&e, StorageRetryAction::SaveEditor);
                    }
                }
            }
            Err(e) => {
                self.editor = Some(form);
                self.set_vault_storage_error(&e, StorageRetryAction::SaveEditor);
            }
        }
        Task::none()
    }

    fn handle_sync(&mut self, manual: bool) -> Task<Message> {
        if self.sync_inflight || self.decoy_mode {
            return Task::none();
        }
        let (Some(meta), Some(sess)) = (self.meta.clone(), self.session.as_mut()) else {
            return Task::none();
        };
        if !vault::has_configured_sync_server(&meta) {
            if manual {
                self.set_toast(t(self.lang, "toast.sync_local_skip"));
            }
            return Task::none();
        }
        if !manual && !meta.auto_sync {
            return Task::none();
        }
        let Ok(bundle) = sess.auth_bundle() else {
            return Task::none();
        };
        let dirty: Vec<_> = self
            .records
            .iter()
            .filter(|r| r.dirty || r.revision == 0)
            .cloned()
            .collect();
        let backup_mirror =
            if self.backup_needs_seed && vault::normalized_backup_url(&meta).is_some() {
                self.records.clone()
            } else {
                Vec::new()
            };
        let cached_token = self.cached_token.clone();
        let cached_backup_token = self.cached_backup_token.clone();
        self.sync_inflight = true;
        self.sync_status = SyncStatus::Running;
        let epoch = self.session_epoch;
        let (task, handle) = Task::perform(
            vault::run_bg_sync_job_async(
                meta,
                bundle,
                cached_token,
                cached_backup_token,
                dirty,
                backup_mirror,
            ),
            move |result| Message::SyncFinished {
                epoch,
                manual,
                result,
            },
        )
        .abortable();
        self.sync_abort = Some(handle);
        task
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::models::{AccountSecret, BreachHit, VaultMeta, VaultServiceSecret};
    use crate::ui::{ColdBackupOutcome, StorageRetryAction};
    use crate::vault::BgSyncResult;
    use std::path::PathBuf;
    use std::sync::Mutex;

    static ENV_LOCK: Mutex<()> = Mutex::new(());

    struct EnvGuard {
        prev_local: Option<String>,
        prev_app: Option<String>,
    }

    impl EnvGuard {
        fn set_local_appdata(path: &std::path::Path) -> Self {
            let prev_local = std::env::var("LOCALAPPDATA").ok();
            let prev_app = std::env::var("APPDATA").ok();
            std::env::set_var("LOCALAPPDATA", path);
            std::env::set_var("APPDATA", path);
            Self {
                prev_local,
                prev_app,
            }
        }
    }

    impl Drop for EnvGuard {
        fn drop(&mut self) {
            match &self.prev_local {
                Some(v) => std::env::set_var("LOCALAPPDATA", v),
                None => std::env::remove_var("LOCALAPPDATA"),
            }
            match &self.prev_app {
                Some(v) => std::env::set_var("APPDATA", v),
                None => std::env::remove_var("APPDATA"),
            }
        }
    }

    fn make_temp_paths(label: &str) -> (PathBuf, PathBuf) {
        let base = std::env::temp_dir().join(format!("aegis_ui_test_{}_{}", label, Uuid::new_v4()));
        std::fs::create_dir_all(&base).unwrap();
        let unwritable_file = base.join("not_a_directory");
        std::fs::write(&unwritable_file, b"blocker").unwrap();
        let writable_dir = base.join("writable");
        std::fs::create_dir_all(&writable_dir).unwrap();
        (unwritable_file, writable_dir)
    }

    fn make_unlocked_test_app() -> (AegisApp, String) {
        let (mut app, _) = AegisApp::boot(false, false, false);
        let salt = password_tools::generate_salt_b64();
        let sk = password_tools::generate_secret_key();
        let (mut sess, wrapped) =
            VaultSession::create_new("tester@aegis.local", "CorrectHorse#2026!", &sk, &salt)
                .expect("create session");
        let canary = sess.create_canary().expect("canary");
        let meta = VaultMeta {
            email: "tester@aegis.local".into(),
            salt_b64: salt,
            server_url: "https://sync.example.com".into(),
            backup_server_url: String::new(),
            local_only: false,
            allow_insecure_local: false,
            wrapped_vault_key: wrapped,
            auto_sync: true,
            require_phone_approval: false,
            meta_policy_mac: String::new(),
            duress_hash: String::new(),
            last_pull_since: 0,
            canary_envelope: canary,
        };

        let svc_id = "svc-initial-1".to_string();
        let svc = VaultServiceSecret {
            id: svc_id.clone(),
            category: "login".into(),
            title: "GitHub".into(),
            url: "https://github.com".into(),
            favorite: false,
            is_honeypot: false,
            trashed_at: None,
            accounts: vec![AccountSecret {
                id: "acc-1".into(),
                label: "Work".into(),
                username: "octocat".into(),
                password: "SuperSecretPassword!99".into(),
                totp_secret: String::new(),
                notes: String::new(),
                custom_fields: Vec::new(),
                password_history: Vec::new(),
                updated_at: 1000,
            }],
            updated_at: 1000,
        };
        let env = sess.encrypt_service(&svc).expect("encrypt svc");
        let records = vec![StoredEncryptedRecord {
            item_id: svc_id.clone(),
            envelope: env,
            revision: 1,
            deleted: false,
            updated_at: 1000,
            dirty: false,
        }];
        let summaries = sess.build_summaries(&records);

        app.meta = Some(meta);
        app.local_only_opt = false;
        app.server_url_input = "https://sync.example.com".into();
        app.session = Some(sess);
        app.records = records;
        app.summaries = summaries;
        app.selected_service_id = Some(svc_id.clone());
        app.toast = None;
        app.storage_error = None;
        (app, svc_id)
    }

    #[test]
    fn stale_epoch_messages_are_discarded_after_lock() {
        let (mut app, _) = make_unlocked_test_app();
        let stale_epoch = app.session_epoch;

        // Trigger lock -> increments session_epoch and clears session
        let _ = app.update(Message::LockVault);
        assert!(app.session.is_none());
        assert!(app.session_epoch > stale_epoch);

        // Stale SyncFinished must be ignored
        let _ = app.update(Message::SyncFinished {
            epoch: stale_epoch,
            manual: true,
            result: Ok(BgSyncResult {
                token: Some("stale-tok".into()),
                backup_token: None,
                accepted: Vec::new(),
                remote: Vec::new(),
                used_backup: false,
            }),
        });
        assert!(app.cached_token.is_none());
        assert!(app.toast.is_none());
        assert!(app.storage_error.is_none());

        // Stale BreachAuditFinished must be ignored
        let _ = app.update(Message::BreachAuditFinished {
            epoch: stale_epoch,
            result: Ok(vec![BreachHit {
                service_id: "svc-initial-1".into(),
                service_title: "GitHub".into(),
                account_id: "acc-1".into(),
                account_label: "Work".into(),
                username: "octocat".into(),
                pwn_count: 42,
            }]),
        });
        assert!(app.breach_hits.is_empty());
        assert!(!app.breach_scanning);

        // Stale ColdBackupFinished must be ignored
        let _ = app.update(Message::ColdBackupFinished {
            epoch: stale_epoch,
            outcome: ColdBackupOutcome::Failed {
                path: PathBuf::from("/tmp/backup.json"),
                error: "disk full".into(),
            },
        });
        assert!(app.storage_error.is_none());
        assert!(app.toast.is_none());
    }

    #[test]
    fn loading_flags_and_cancel_controls_reset_cleanly() {
        let (mut app, _) = make_unlocked_test_app();

        // Sync start & cancel
        let _ = app.update(Message::TriggerSync);
        assert!(app.sync_inflight);
        assert!(app.sync_abort.is_some());

        let _ = app.update(Message::CancelSync);
        assert!(!app.sync_inflight);
        assert!(app.sync_abort.is_none());

        // Breach audit start & cancel
        let _ = app.update(Message::RunBreachAudit);
        assert!(app.breach_scanning);
        assert!(app.breach_abort.is_some());

        let _ = app.update(Message::CancelBreachAudit);
        assert!(!app.breach_scanning);
        assert!(app.breach_abort.is_none());

        // Locking while both are active aborts them and resets flags
        let _ = app.update(Message::TriggerSync);
        let _ = app.update(Message::RunBreachAudit);
        assert!(app.sync_inflight && app.breach_scanning);

        let _ = app.update(Message::LockVault);
        assert!(!app.sync_inflight);
        assert!(!app.breach_scanning);
        assert!(!app.busy);
        assert!(app.sync_abort.is_none());
        assert!(app.breach_abort.is_none());
    }

    #[test]
    fn save_editor_disk_error_preserves_editor_and_retries_cleanly() {
        let _lock = ENV_LOCK.lock().unwrap();
        let (unwritable, writable) = make_temp_paths("save_editor");
        let (mut app, _) = make_unlocked_test_app();

        let _ = app.update(Message::OpenNewServiceModal);
        let _ = app.update(Message::EditTitleChanged("New Bank".into()));
        let _ = app.update(Message::EditUsernameChanged("alice@bank.example".into()));
        let _ = app.update(Message::EditPasswordChanged("BankSecret#2026".into()));
        let initial_len = app.records.len();

        {
            let _env = EnvGuard::set_local_appdata(&unwritable);
            let _ = app.update(Message::SaveEditor);
        }

        // Editor must remain open with unsaved input intact; records/summaries must not diverge; no success toast
        let ed = app.editor.as_ref().expect("editor preserved on failure");
        assert_eq!(ed.title, "New Bank");
        assert_eq!(ed.username, "alice@bank.example");
        assert_eq!(ed.password, "BankSecret#2026");
        assert_eq!(app.records.len(), initial_len);
        assert_eq!(app.summaries.len(), initial_len);
        assert!(app.toast.is_none());
        assert!(matches!(
            app.storage_error.as_ref().map(|e| &e.retry),
            Some(StorageRetryAction::SaveEditor)
        ));

        // Retry with writable storage succeeds
        {
            let _env = EnvGuard::set_local_appdata(&writable);
            let _ = app.update(Message::RetryStorageError);
        }

        assert!(app.storage_error.is_none());
        assert!(app.editor.is_none());
        assert_eq!(app.records.len(), initial_len + 1);
        assert_eq!(app.summaries.len(), initial_len + 1);
        assert!(app.toast.is_some());

        let _ = std::fs::remove_dir_all(unwritable.parent().unwrap());
    }

    #[test]
    fn toggle_favorite_and_trash_disk_error_prevent_divergence_and_retry() {
        let _lock = ENV_LOCK.lock().unwrap();
        let (unwritable, writable) = make_temp_paths("fav_trash");
        let (mut app, svc_id) = make_unlocked_test_app();

        // ToggleFavorite fails on unwritable disk without mutating in-memory summaries
        {
            let _env = EnvGuard::set_local_appdata(&unwritable);
            let _ = app.update(Message::ToggleFavorite(svc_id.clone()));
        }
        assert!(!app.summaries[0].favorite);
        assert!(app.toast.is_none());
        assert!(app.storage_error.is_some());

        // Retry succeeds
        {
            let _env = EnvGuard::set_local_appdata(&writable);
            let _ = app.update(Message::RetryStorageError);
        }
        assert!(app.summaries[0].favorite);
        assert!(app.storage_error.is_none());

        // MoveToTrash fails on unwritable disk without mutating in-memory summaries
        app.toast = None;
        {
            let _env = EnvGuard::set_local_appdata(&unwritable);
            let _ = app.update(Message::MoveToTrash(svc_id.clone()));
        }
        assert!(app.summaries[0].trashed_at.is_none());
        assert!(app.toast.is_none());
        assert!(app.storage_error.is_some());

        // Retry succeeds
        {
            let _env = EnvGuard::set_local_appdata(&writable);
            let _ = app.update(Message::RetryStorageError);
        }
        assert!(app.summaries[0].trashed_at.is_some());
        assert!(app.storage_error.is_none());

        let _ = std::fs::remove_dir_all(unwritable.parent().unwrap());
    }

    #[test]
    fn server_settings_and_duress_disk_error_prevent_mutation_and_toast() {
        let _lock = ENV_LOCK.lock().unwrap();
        let (unwritable, writable) = make_temp_paths("meta_writes");
        let (mut app, _) = make_unlocked_test_app();

        let original_url = app.meta.as_ref().unwrap().server_url.clone();
        app.settings_local_only = false;
        app.settings_server_url = "https://new-sync.example.com".into();

        {
            let _env = EnvGuard::set_local_appdata(&unwritable);
            let _ = app.update(Message::SaveServerSettings);
        }
        assert_eq!(app.meta.as_ref().unwrap().server_url, original_url);
        assert!(app.toast.is_none());
        assert!(matches!(
            app.storage_error.as_ref().map(|e| &e.retry),
            Some(StorageRetryAction::SaveServerSettings)
        ));

        {
            let _env = EnvGuard::set_local_appdata(&writable);
            let _ = app.update(Message::RetryStorageError);
        }
        assert_eq!(
            app.meta.as_ref().unwrap().server_url,
            "https://new-sync.example.com"
        );
        assert!(app.storage_error.is_none());
        assert!(app.toast.is_some());

        // Duress password write failure
        app.toast = None;
        app.duress_pw_input = "PanicPassword#99".into();
        {
            let _env = EnvGuard::set_local_appdata(&unwritable);
            let _ = app.update(Message::SubmitDuressPassword);
        }
        assert!(app.meta.as_ref().unwrap().duress_hash.is_empty());
        assert!(app.toast.is_none());
        assert!(matches!(
            app.storage_error.as_ref().map(|e| &e.retry),
            Some(StorageRetryAction::SubmitDuressPassword)
        ));

        let _ = std::fs::remove_dir_all(unwritable.parent().unwrap());
    }

    #[test]
    fn cold_backup_and_sync_disk_error_suppress_toast_and_show_banner() {
        let _lock = ENV_LOCK.lock().unwrap();
        let (unwritable, _writable) = make_temp_paths("backup_sync");
        let (mut app, _) = make_unlocked_test_app();
        let epoch = app.session_epoch;

        // ColdBackup failure suppresses success toast and sets WriteColdBackup retry
        app.backup_inflight = true;
        let _ = app.update(Message::ColdBackupFinished {
            epoch,
            outcome: ColdBackupOutcome::Failed {
                path: PathBuf::from("/readonly/backup.json"),
                error: "Permission denied".into(),
            },
        });
        assert!(!app.backup_inflight);
        assert!(app.toast.is_none());
        assert!(matches!(
            app.storage_error.as_ref().map(|e| &e.retry),
            Some(StorageRetryAction::WriteColdBackup(_))
        ));

        // SyncFinished with disk write failure suppresses toast and prevents records divergence
        app.storage_error = None;
        app.sync_inflight = true;
        let initial_len = app.records.len();
        let mut pulled = app.records[0].clone();
        pulled.item_id = "svc-remote-2".into();
        pulled.revision = 2;
        pulled.updated_at = 2000;

        {
            let _env = EnvGuard::set_local_appdata(&unwritable);
            let _ = app.update(Message::SyncFinished {
                epoch,
                manual: true,
                result: Ok(BgSyncResult {
                    token: Some("tok-1".into()),
                    backup_token: None,
                    accepted: Vec::new(),
                    remote: vec![pulled],
                    used_backup: false,
                }),
            });
        }
        assert!(!app.sync_inflight);
        assert_eq!(app.records.len(), initial_len);
        assert!(app.toast.is_none());
        assert!(matches!(
            app.storage_error.as_ref().map(|e| &e.retry),
            Some(StorageRetryAction::TriggerSync)
        ));

        let _ = std::fs::remove_dir_all(unwritable.parent().unwrap());
    }
}

#[cfg(test)]
mod confirmation_tests {
    use super::*;
    use crate::i18n::Lang;
    use crate::models::{LockoutState, VaultServiceSecret};

    fn test_app_with_service() -> (AegisApp, String) {
        let (mut app, _) = AegisApp::boot(false, false, false);
        let salt = password_tools::generate_salt_b64();
        let sk = password_tools::generate_secret_key();
        let (mut sess, wrapped) =
            VaultSession::create_new("user@example.com", "MasterPass!2026", &sk, &salt).unwrap();
        let canary = sess.create_canary().unwrap();
        let svc = VaultServiceSecret {
            id: "svc-confirm-test".into(),
            category: "login".into(),
            title: "GitHub".into(),
            url: "https://github.com".into(),
            favorite: false,
            is_honeypot: false,
            trashed_at: None,
            accounts: Vec::new(),
            updated_at: 1000,
        };
        let env = sess.encrypt_service(&svc).unwrap();
        let records = vec![StoredEncryptedRecord {
            item_id: svc.id.clone(),
            envelope: env,
            revision: 1,
            deleted: false,
            updated_at: 1000,
            dirty: false,
        }];
        let summaries = sess.build_summaries(&records);
        let meta = VaultMeta {
            email: "user@example.com".into(),
            salt_b64: salt,
            server_url: String::new(),
            backup_server_url: String::new(),
            local_only: true,
            allow_insecure_local: false,
            wrapped_vault_key: wrapped,
            auto_sync: false,
            require_phone_approval: false,
            meta_policy_mac: String::new(),
            duress_hash: String::new(),
            last_pull_since: 0,
            canary_envelope: canary,
        };

        app.lang = Lang::EnUs;
        app.meta = Some(meta);
        app.session = Some(sess);
        app.records = records;
        app.summaries = summaries;
        app.decoy_mode = false;
        app.lockout = LockoutState::default();
        app.selected_service_id = Some("svc-confirm-test".into());
        app.toast = None;
        app.pending_confirm = None;
        app.storage_error = None;
        (app, "svc-confirm-test".into())
    }

    #[test]
    fn destructive_actions_require_confirmation_and_escape_dismisses() {
        let (mut app, svc_id) = test_app_with_service();

        // SignOutLocal opens confirmation without clearing meta
        let _ = app.update(Message::SignOutLocal);
        assert_eq!(app.pending_confirm, Some(PendingConfirm::SignOutLocal));
        assert!(app.meta.is_some());

        // Escape dismisses confirmation cleanly
        let _ = app.update(Message::KeyEvent(keyboard::Event::KeyPressed {
            key: keyboard::Key::Named(keyboard::key::Named::Escape),
            modified_key: keyboard::Key::Named(keyboard::key::Named::Escape),
            physical_key: keyboard::key::Physical::Unidentified(
                keyboard::key::NativeCode::Unidentified,
            ),
            location: keyboard::Location::Standard,
            modifiers: keyboard::Modifiers::empty(),
            text: None,
        }));
        assert!(app.pending_confirm.is_none());
        assert!(app.meta.is_some());

        // ShredService opens confirmation with service title without overwriting record
        let _ = app.update(Message::ShredService(svc_id.clone()));
        assert_eq!(
            app.pending_confirm,
            Some(PendingConfirm::ShredService {
                service_id: svc_id.clone(),
                service_title: "GitHub".into(),
            })
        );
        assert!(!app.records[0].deleted);

        // Cancel leaves record intact
        let _ = app.update(Message::CancelPendingAction);
        assert!(app.pending_confirm.is_none());
        assert!(!app.records[0].deleted);

        // ToggleSelfDestruct(true) requires confirmation; stays false until confirmed
        assert!(!app.lockout.self_destruct_enabled);
        let _ = app.update(Message::ToggleSelfDestruct(true));
        assert_eq!(
            app.pending_confirm,
            Some(PendingConfirm::EnableSelfDestruct)
        );
        assert!(!app.lockout.self_destruct_enabled);
    }

    #[test]
    fn move_to_trash_shows_undo_toast_and_restores_in_one_click() {
        let (mut app, svc_id) = test_app_with_service();

        let _ = app.update(Message::MoveToTrash(svc_id.clone()));
        assert!(app.summaries[0].trashed_at.is_some());

        let toast = app.toast.as_ref().expect("undo toast should be present");
        let (action_label, action_msg) = toast.action.as_ref().expect("undo action expected");
        assert_eq!(action_label, "Undo");
        assert!(matches!(action_msg, Message::RestoreFromTrash(id) if id == &svc_id));

        // Clicking Undo restores immediately
        let undo_msg = action_msg.clone();
        let _ = app.update(undo_msg);
        assert!(app.summaries[0].trashed_at.is_none());
        assert!(app.toast.as_ref().and_then(|t| t.action.as_ref()).is_none());
    }
}

#[cfg(test)]
mod interaction_tests {
    use super::*;
    use crate::models::{AccountSummary, VaultServiceSummary};

    fn make_test_app() -> AegisApp {
        let (mut app, _) = AegisApp::boot(false, false, false);
        app.quick_window_id = Some(window::Id::unique());
        app.lang = crate::i18n::Lang::EnUs;
        app.meta = None;
        app.session = None;
        app.records.clear();
        app.summaries.clear();
        app.decoy_mode = false;
        app.breach_scanned = false;
        app.breach_hits.clear();
        app.toast = None;
        app.storage_error = None;
        app
    }

    fn make_service(id: &str, title: &str, accounts: &[(&str, &str, &str)]) -> VaultServiceSummary {
        VaultServiceSummary {
            id: id.into(),
            category: "login".into(),
            title: title.into(),
            url: format!("https://{title}.example"),
            favorite: false,
            is_honeypot: false,
            trashed_at: None,
            accounts: accounts
                .iter()
                .map(|(aid, label, user)| AccountSummary {
                    id: (*aid).into(),
                    label: (*label).into(),
                    username: (*user).into(),
                    has_password: true,
                    strength_score: 3,
                    has_totp: false,
                    has_notes: false,
                    has_custom_fields: false,
                    history_count: 0,
                })
                .collect(),
            updated_at: 1,
        }
    }

    #[test]
    fn quick_access_flattens_multi_account_services_and_navigates_past_12() {
        let mut app = make_test_app();
        let salt = password_tools::generate_salt_b64();
        let sk = password_tools::generate_secret_key();
        let (sess, _) =
            VaultSession::create_new("qa@example.com", "QuickPass#2026!", &sk, &salt).unwrap();
        app.session = Some(sess);
        app.summaries.push(make_service(
            "svc-gh",
            "GitHub",
            &[
                ("acc-work", "Work", "work@corp.com"),
                ("acc-personal", "Personal", "me@home.io"),
            ],
        ));
        for i in 0..13 {
            app.summaries.push(make_service(
                &format!("svc-{i}"),
                &format!("Service {i}"),
                &[(&format!("acc-{i}"), "Main", &format!("user{i}@test.com"))],
            ));
        }

        let matches = app.quick_access_matches();
        assert_eq!(matches.len(), 15);
        assert_eq!(matches[0].1.id, "acc-work");
        assert_eq!(matches[1].1.id, "acc-personal");

        // Filtering by secondary account label narrows to that exact account
        app.quick_query = "personal".into();
        let filtered = app.quick_access_matches();
        assert_eq!(filtered.len(), 1);
        assert_eq!(filtered[0].0.id, "svc-gh");
        assert_eq!(filtered[0].1.id, "acc-personal");

        // Clearing filter restores all 15 rows; ArrowDown advances past row 12
        app.quick_query.clear();
        app.quick_selected_idx = 11;
        let _ = app.update(Message::KeyEvent(keyboard::Event::KeyPressed {
            key: keyboard::Key::Named(keyboard::key::Named::ArrowDown),
            modified_key: keyboard::Key::Named(keyboard::key::Named::ArrowDown),
            physical_key: keyboard::key::Physical::Unidentified(
                keyboard::key::NativeCode::Unidentified,
            ),
            location: keyboard::Location::Standard,
            modifiers: keyboard::Modifiers::empty(),
            text: None,
        }));
        assert_eq!(app.quick_selected_idx, 12);

        // ArrowDown wraps from last row back to 0
        app.quick_selected_idx = 14;
        let _ = app.update(Message::KeyEvent(keyboard::Event::KeyPressed {
            key: keyboard::Key::Named(keyboard::key::Named::ArrowDown),
            modified_key: keyboard::Key::Named(keyboard::key::Named::ArrowDown),
            physical_key: keyboard::key::Physical::Unidentified(
                keyboard::key::NativeCode::Unidentified,
            ),
            location: keyboard::Location::Standard,
            modifiers: keyboard::Modifiers::empty(),
            text: None,
        }));
        assert_eq!(app.quick_selected_idx, 0);
    }

    #[test]
    fn should_auto_sync_checks_unlocked_cloud_and_inflight_guards() {
        let mut app = make_test_app();
        let salt = password_tools::generate_salt_b64();
        let sk = password_tools::generate_secret_key();
        let (mut sess, wrapped) =
            VaultSession::create_new("u@test.com", "StrongPass#2026", &sk, &salt).unwrap();
        let canary = sess.create_canary().unwrap();
        let meta = VaultMeta {
            email: "u@test.com".into(),
            salt_b64: salt,
            server_url: "https://sync.example.com".into(),
            backup_server_url: String::new(),
            local_only: false,
            allow_insecure_local: false,
            wrapped_vault_key: wrapped,
            auto_sync: true,
            require_phone_approval: false,
            meta_policy_mac: String::new(),
            duress_hash: String::new(),
            last_pull_since: 0,
            canary_envelope: canary,
        };

        // Locked -> false
        app.meta = Some(meta.clone());
        assert!(!app.should_auto_sync());

        // Unlocked cloud vault with auto_sync=true -> true
        app.session = Some(sess);
        assert!(app.should_auto_sync());

        // Sync already in flight -> false
        app.sync_inflight = true;
        assert!(!app.should_auto_sync());
        app.sync_inflight = false;

        // local_only=true -> false
        app.meta.as_mut().unwrap().local_only = true;
        assert!(!app.should_auto_sync());
        app.meta.as_mut().unwrap().local_only = false;

        // auto_sync=false -> false
        app.meta.as_mut().unwrap().auto_sync = false;
        assert!(!app.should_auto_sync());
    }

    #[test]
    fn watchtower_starts_unscanned_and_jump_to_service_selects_breached_service() {
        let mut app = make_test_app();
        assert!(!app.breach_scanned);
        assert!(app.breach_hits.is_empty());

        app.tab = RailTab::Audit;
        let _ = app.update(Message::JumpToService("svc-breached".into()));
        assert_eq!(app.tab, RailTab::All);
        assert_eq!(app.selected_service_id.as_deref(), Some("svc-breached"));
    }
}
