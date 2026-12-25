use crate::crypto;
use crate::i18n::{t, tf};
use crate::models::{
    now_ms, AccountSecret, AccountSummary, ColdBackupBundle, PasswordHistoryEntry,
    StoredEncryptedRecord, VaultMeta, VaultServiceSecret, VaultServiceSummary,
};
use crate::password_tools;
use crate::shamir;
use crate::ui::{
    extract_hwnd_task, set_session_unlocked, shuffled_keypad, touch_activity, AegisApp, AuthMode,
    EditForm, JitReveal, Message, PendingBackupImport, RailTab, RestoreSource,
};
use crate::vault::{self, RemoteLoginPollResult, VaultSession};
use crate::win_security::platform;
use iced::keyboard;
use iced::widget::text_input;
use iced::{window, Size, Task};
use std::time::{Duration, Instant};
use uuid::Uuid;
use zeroize::Zeroize;

impl AegisApp {
    fn set_toast(&mut self, msg: impl Into<String>) {
        self.toast = Some((msg.into(), Instant::now() + Duration::from_secs(3)));
    }

    fn copy_tracked(&mut self, label: &str, value: &str) {
        if password_tools::copy_with_auto_clear(value, 20).is_ok() {
            self.clipboard_label = Some(label.to_string());
            self.clipboard_until = Some(Instant::now() + Duration::from_secs(20));
            self.set_toast(tf(self.lang, "toast.copied", &[label]));
        }
    }

    fn lock_now(&mut self, reason: Option<String>) {
        set_session_unlocked(false);
        self.session = None;
        self.cached_token = None;
        self.summaries.clear();
        self.records.clear();
        self.jit_reveal = None;
        self.large_type_pw = None;
        self.editor = None;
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
        platform::clear_clipboard();
        self.clipboard_label = None;
        self.clipboard_until = None;
        self.toast = None;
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

    fn set_trashed(&mut self, id: &str, trashed_at: Option<i64>) {
        if self.decoy_mode {
            return;
        }
        if let Some(rec) = self.records.iter().find(|r| r.item_id == id).cloned() {
            if let Some(sess) = self.session.as_mut() {
                if let Ok(mut svc) = sess.decrypt_record_jit(&rec.item_id, &rec.envelope) {
                    svc.trashed_at = trashed_at;
                    svc.updated_at = now_ms();
                    if let Ok(env) = sess.encrypt_service(&svc) {
                        if let Some(slot) = self.records.iter_mut().find(|r| r.item_id == id) {
                            slot.envelope = env;
                            slot.updated_at = svc.updated_at;
                            slot.dirty = true;
                        }
                        let _ = vault::save_records(&self.records);
                        self.summaries = sess.build_summaries(&self.records);
                    }
                }
            }
        }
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
                if let Some((_, exp)) = &self.toast {
                    if now >= *exp {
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
                if let Some((_, exp)) = &self.toast {
                    if now >= *exp {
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
            Message::KeyEvent(keyboard::Event::KeyPressed { key, .. }) => {
                self.last_activity = Instant::now();
                touch_activity();
                if self.quick_window_id.is_some() {
                    match key {
                        keyboard::Key::Named(keyboard::key::Named::Escape) => {
                            return self.update(Message::CloseQuickAccess)
                        }
                        keyboard::Key::Named(keyboard::key::Named::ArrowDown) => {
                            let len = self.quick_access_matches().len();
                            if len > 0 {
                                self.quick_selected_idx = (self.quick_selected_idx + 1) % len;
                            }
                        }
                        keyboard::Key::Named(keyboard::key::Named::ArrowUp) => {
                            let len = self.quick_access_matches().len();
                            if len > 0 {
                                self.quick_selected_idx = (self.quick_selected_idx + len - 1) % len;
                            }
                        }
                        _ => {}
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
                vault::clear_local_account();
                self.meta = None;
                self.has_dpapi_sk = false;
                self.has_dpapi_auth_bundle = false;
                self.has_dpapi_pin_ring = false;
                self.lock_now(None);
                self.secret_key_input = password_tools::generate_secret_key();
                Task::none()
            }
            Message::SubmitAuthSetup => self.handle_auth_setup(),
            Message::SubmitUnlock => self.handle_unlock(),
            Message::RequestPinUnlock => {
                if self.pin_busy || !self.has_dpapi_pin_ring || self.meta.is_none() {
                    return Task::none();
                }
                self.pin_busy = true;
                self.auth_error = None;
                let hwnd = self.main_hwnd;
                let prompt = t(self.lang, "auth.pin_prompt_unlock").to_string();
                Task::perform(
                    async move {
                        tokio::task::spawn_blocking(move || {
                            platform::verify_windows_hello_pin(hwnd, &prompt)
                        })
                        .await
                        .unwrap_or_else(|_| Err("failed".into()))
                    },
                    Message::PinUnlockFinished,
                )
            }
            Message::PinUnlockFinished(res) => {
                self.pin_busy = false;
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
                            self.last_activity = Instant::now();
                            self.set_toast(t(self.lang, "toast.pin_unlocked"));
                        } else {
                            let _ = platform::dpapi_clear_pin_ring();
                            self.has_dpapi_pin_ring = false;
                            self.auth_error = Some(tf(
                                self.lang,
                                "auth.err_pin_failed",
                                &["DPAPI key mismatch"],
                            ));
                            self.error_shake_at = Some(Instant::now());
                        }
                    }
                    Err(e) if e == "canceled" => {
                        self.auth_error = Some(t(self.lang, "auth.err_pin_canceled").to_string());
                    }
                    Err(e) if e == "unavailable" => {
                        self.auth_error =
                            Some(t(self.lang, "auth.err_pin_unavailable").to_string());
                    }
                    Err(e) => {
                        self.auth_error = Some(tf(self.lang, "auth.err_pin_failed", &[&e]));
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
                let hwnd = self.main_hwnd;
                let prompt = t(self.lang, "auth.pin_prompt_enable").to_string();
                Task::perform(
                    async move {
                        tokio::task::spawn_blocking(move || {
                            platform::verify_windows_hello_pin(hwnd, &prompt)
                        })
                        .await
                        .unwrap_or_else(|_| Err("failed".into()))
                    },
                    Message::EnablePinFinished,
                )
            }
            Message::EnablePinFinished(res) => {
                self.pin_busy = false;
                match res {
                    Ok(()) => {
                        if let Some(sess) = self.session.as_mut() {
                            match sess.save_dpapi_pin_ring() {
                                Ok(()) => {
                                    self.has_dpapi_pin_ring = platform::dpapi_has_pin_ring();
                                    self.set_toast(t(self.lang, "toast.pin_enabled"));
                                }
                                Err(e) => {
                                    self.set_toast(tf(self.lang, "auth.err_pin_failed", &[&e]))
                                }
                            }
                        }
                    }
                    Err(e) if e == "canceled" => {
                        self.set_toast(t(self.lang, "auth.err_pin_canceled"))
                    }
                    Err(e) if e == "unavailable" => {
                        self.set_toast(t(self.lang, "auth.err_pin_unavailable"))
                    }
                    Err(e) => self.set_toast(tf(self.lang, "auth.err_pin_failed", &[&e])),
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
                let Some(meta) = self.meta.clone() else {
                    return Task::none();
                };
                match platform::dpapi_load_auth_bundle() {
                    Ok(bundle) => match vault::create_remote_login_request(&meta, &bundle) {
                        Ok((handle, win_priv)) => {
                            self.remote_login_handle = Some(handle);
                            self.remote_login_priv = Some(win_priv);
                            self.remote_login_bundle = Some(bundle);
                            self.remote_login_pending = true;
                            self.auth_error = None;
                        }
                        Err(e) => {
                            self.auth_error = Some(tf(self.lang, "auth.err_remote_failed", &[&e]));
                            self.error_shake_at = Some(Instant::now());
                        }
                    },
                    Err(e) => {
                        self.auth_error = Some(e);
                        self.error_shake_at = Some(Instant::now());
                    }
                }
                Task::none()
            }
            Message::RemoteLoginPollTick => {
                if let (Some(meta), Some(handle), Some(priv_k), Some(bundle)) = (
                    self.meta.as_ref(),
                    self.remote_login_handle.as_ref(),
                    self.remote_login_priv.as_ref(),
                    self.remote_login_bundle.as_ref(),
                ) {
                    match vault::poll_remote_login_status(meta, bundle, priv_k, handle) {
                        Ok(RemoteLoginPollResult::Pending) => {}
                        Ok(RemoteLoginPollResult::Unlocked(mut sess)) => {
                            let recs = vault::load_records();
                            let sums = sess.build_summaries(&recs);
                            self.selected_service_id = sums.first().map(|s| s.id.clone());
                            self.records = recs;
                            self.summaries = sums;
                            self.session = Some(sess);
                            set_session_unlocked(true);
                            self.remote_login_pending = false;
                            self.remote_login_handle = None;
                            self.remote_login_priv = None;
                            self.remote_login_bundle = None;
                            self.set_toast(t(self.lang, "toast.remote_ok"));
                        }
                        Ok(RemoteLoginPollResult::Denied) => {
                            self.remote_login_pending = false;
                            self.auth_error =
                                Some(t(self.lang, "auth.err_remote_denied").to_string());
                        }
                        Ok(RemoteLoginPollResult::Expired) => {
                            self.remote_login_pending = false;
                            self.auth_error =
                                Some(t(self.lang, "auth.err_remote_expired").to_string());
                        }
                        Err(e) => {
                            self.remote_login_pending = false;
                            self.auth_error = Some(e);
                        }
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
                self.last_activity = Instant::now();
                touch_activity();
                Task::none()
            }
            Message::SelectAccount(idx) => {
                self.selected_account_idx = idx;
                self.jit_reveal = None;
                self.large_type_pw = None;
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
                                if let Some(slot) =
                                    self.records.iter_mut().find(|r| r.item_id == id)
                                {
                                    slot.envelope = env;
                                    slot.updated_at = svc.updated_at;
                                    slot.dirty = true;
                                }
                                let _ = vault::save_records(&self.records);
                                self.summaries = sess.build_summaries(&self.records);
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
                            let (code, _, _) =
                                password_tools::generate_totp_smooth(&acc.totp_secret);
                            self.copy_tracked("TOTP", &code);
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
                self.set_trashed(&id, Some(now_ms()));
                Task::none()
            }
            Message::RestoreFromTrash(id) => {
                self.set_trashed(&id, None);
                Task::none()
            }
            Message::ShredService(id) => {
                if let Some(sess) = self.session.as_mut() {
                    if let Ok(shred_env) = sess.shred_envelope(&id) {
                        if let Some(rec) = self.records.iter_mut().find(|r| r.item_id == id) {
                            rec.envelope = shred_env;
                            rec.deleted = true;
                            rec.dirty = true;
                            rec.updated_at = now_ms();
                        }
                        let _ = vault::save_records(&self.records);
                        self.summaries = sess.build_summaries(&self.records);
                        self.selected_service_id = self.summaries.first().map(|s| s.id.clone());
                        self.set_toast(t(self.lang, "toast.shred_ok"));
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
                    notes: String::new(),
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
                        notes: String::new(),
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
                                    notes: acc.notes.clone(),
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
                    f.totp_secret = v;
                }
                Task::none()
            }
            Message::EditNotesChanged(v) => {
                if let Some(f) = &mut self.editor {
                    f.notes = v;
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
            Message::TriggerSync => self.handle_sync(),
            Message::RunBreachAudit => {
                if let Some(sess) = self.session.as_mut() {
                    match sess.run_breach_audit(&self.records) {
                        Ok(hits) => {
                            let n = hits.len();
                            self.breach_hits = hits;
                            self.set_toast(if n == 0 {
                                t(self.lang, "toast.breach_clean").to_string()
                            } else {
                                tf(self.lang, "toast.breach_found", &[&n.to_string()])
                            });
                        }
                        Err(e) => self.set_toast(e),
                    }
                }
                Task::none()
            }
            Message::PurgeCloudTombstones => {
                if let (Some(meta), Some(sess)) = (self.meta.as_ref(), self.session.as_mut()) {
                    match sess.purge_server_tombstones(meta, &mut self.records) {
                        Ok(n) => self.set_toast(tf(self.lang, "toast.purge_ok", &[&n.to_string()])),
                        Err(e) => self.set_toast(e),
                    }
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
                self.copy_tracked("Password", &v);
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
            Message::SettingsLocalOnlyToggled(v) => {
                self.settings_local_only = v;
                Task::none()
            }
            Message::SettingsAllowInsecureToggled(v) => {
                self.settings_allow_insecure = v;
                Task::none()
            }
            Message::SaveServerSettings => {
                if let (Some(meta), Some(sess)) = (self.meta.as_mut(), self.session.as_mut()) {
                    let prev_url = meta.server_url.trim().trim_end_matches('/').to_string();
                    let next_url = self
                        .settings_server_url
                        .trim()
                        .trim_end_matches('/')
                        .to_string();
                    meta.server_url = next_url.clone();
                    meta.local_only = self.settings_local_only || next_url.is_empty();
                    meta.allow_insecure_local = self.settings_allow_insecure;
                    if prev_url != next_url {
                        meta.last_pull_since = 0;
                        self.cached_token = None;
                    }
                    meta.meta_policy_mac = sess.sign_meta_policy(meta);
                    let _ = vault::save_meta(meta);
                    self.sync_status = t(
                        self.lang,
                        if meta.local_only {
                            "vault.sync_local_only"
                        } else {
                            "vault.sync_ready"
                        },
                    )
                    .to_string();
                    self.set_toast(t(self.lang, "toast.server_saved"));
                }
                Task::none()
            }
            Message::RekeyNewPwChanged(s) => {
                self.rekey_new_pw = s;
                Task::none()
            }
            Message::SubmitInstantRekey => {
                if self.rekey_new_pw.len() < 8 {
                    self.set_toast(t(self.lang, "auth.err_incomplete"));
                    return Task::none();
                }
                let Ok(mut sk) = platform::dpapi_load_secret_key() else {
                    self.set_toast("DPAPI Secret Key required");
                    return Task::none();
                };
                if let (Some(meta), Some(sess)) = (self.meta.as_mut(), self.session.as_mut()) {
                    match sess.rekey_and_sync(meta, &self.rekey_new_pw, &sk) {
                        Ok(synced) => {
                            self.rekey_new_pw.zeroize();
                            self.set_toast(t(
                                self.lang,
                                if synced {
                                    "toast.rekey_ok"
                                } else {
                                    "toast.rekey_local"
                                },
                            ));
                        }
                        Err(e) => self.set_toast(e),
                    }
                }
                sk.zeroize();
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
                if let Some(meta) = self.meta.as_mut() {
                    if let Ok(h) =
                        crypto::compute_duress_hash(&self.duress_pw_input, &meta.salt_b64)
                    {
                        meta.duress_hash = h;
                        let _ = vault::save_meta(meta);
                        self.duress_pw_input.zeroize();
                        self.set_toast(t(self.lang, "toast.duress_saved"));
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
                if let Some(meta) = self.meta.clone() {
                    let bundle = ColdBackupBundle {
                        format: vault::COLD_BACKUP_FORMAT_V2.into(),
                        exported_at: now_ms(),
                        meta,
                        records: self.records.clone(),
                    };
                    if let Some(path) = rfd::FileDialog::new()
                        .set_file_name("aegis-vault-v2-backup.json")
                        .save_file()
                    {
                        if let Ok(json) = serde_json::to_string_pretty(&bundle) {
                            let _ = std::fs::write(path, json);
                            self.set_toast(t(self.lang, "toast.backup_ok"));
                        }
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
                let focus_id = self.quick_input_id.clone();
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
                self.quick_selected_idx = idx;
                Task::none()
            }
            Message::QuickCopySelectedPassword => {
                let matches = self.quick_access_matches();
                if let Some(svc) = matches
                    .get(self.quick_selected_idx)
                    .or_else(|| matches.first())
                {
                    if let Some(acc) = svc.accounts.first() {
                        let sid = svc.id.clone();
                        let aid = acc.id.clone();
                        return self.update(Message::QuickCopyAndClose {
                            service_id: sid,
                            account_id: aid,
                            field: "password".into(),
                        });
                    }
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
                    let pw = acc.password.clone();
                    acc.zeroize();
                    std::thread::spawn(move || {
                        std::thread::sleep(Duration::from_millis(160));
                        let mut secret = pw;
                        platform::auto_type_text(&secret);
                        secret.zeroize();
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
                    self.settings_local_only = meta.local_only;
                    self.settings_allow_insecure = meta.allow_insecure_local;
                    self.meta = Some(meta);
                    self.session = Some(backup_sess);
                    self.cached_token = None;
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

    fn handle_auth_setup(&mut self) -> Task<Message> {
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
                    self.settings_local_only = meta.local_only;
                    self.settings_allow_insecure = meta.allow_insecure_local;
                    self.selected_service_id = sums.first().map(|s| s.id.clone());
                    self.sync_status = t(
                        self.lang,
                        if meta.local_only {
                            "vault.sync_local_only"
                        } else {
                            "vault.sync_ready"
                        },
                    )
                    .to_string();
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
        if self.auth_mode == AuthMode::Create {
            let email = self.email_input.trim().to_lowercase();
            let salt_b64 = password_tools::generate_salt_b64();
            match VaultSession::create_new(
                &email,
                &self.master_pw_input,
                &self.secret_key_input,
                &salt_b64,
            ) {
                Ok((mut sess, wrapped_vk)) => {
                    let Ok(canary) = sess.create_canary() else {
                        return Task::none();
                    };
                    if self.save_dpapi_opt {
                        let _ = platform::dpapi_save_secret_key(&self.secret_key_input);
                    }
                    sess.save_dpapi_auth_bundle();
                    let url_clean = self.server_url_input.trim().to_string();
                    let local_only = self.local_only_opt || url_clean.is_empty();
                    let mut meta = VaultMeta {
                        email,
                        salt_b64,
                        server_url: url_clean.clone(),
                        local_only,
                        allow_insecure_local: self.allow_insecure_local_opt,
                        wrapped_vault_key: wrapped_vk,
                        auto_sync: !local_only,
                        require_phone_approval: false,
                        meta_policy_mac: String::new(),
                        duress_hash: String::new(),
                        last_pull_since: 0,
                        canary_envelope: canary,
                    };
                    meta.meta_policy_mac = sess.sign_meta_policy(&meta);
                    if !local_only {
                        match sess.register_on_server(&meta) {
                            Ok(()) => {
                                self.sync_status = t(self.lang, "vault.sync_done").to_string()
                            }
                            Err(e) if e.contains("exists") => {
                                self.auth_error = Some(e);
                                self.error_shake_at = Some(Instant::now());
                                return Task::none();
                            }
                            Err(_) => {
                                self.sync_status = t(self.lang, "vault.sync_offline").to_string()
                            }
                        }
                    } else {
                        self.sync_status = t(self.lang, "vault.sync_local_only").to_string();
                    }
                    let _ = vault::save_meta(&meta);
                    self.master_pw_input.zeroize();
                    self.master_pw_confirm_input.zeroize();
                    self.secret_key_input.zeroize();
                    self.show_master_pw = false;
                    self.show_master_pw_confirm = false;
                    self.has_dpapi_sk = platform::dpapi_has_secret_key();
                    self.has_dpapi_auth_bundle = platform::dpapi_has_auth_bundle();
                    self.settings_server_url = url_clean;
                    self.settings_local_only = local_only;
                    self.settings_allow_insecure = meta.allow_insecure_local;
                    self.meta = Some(meta);
                    self.session = Some(sess);
                    set_session_unlocked(true);
                    self.records.clear();
                    self.summaries.clear();
                    self.set_toast(t(self.lang, "toast.created"));
                }
                Err(e) => {
                    self.auth_error = Some(e);
                    self.error_shake_at = Some(Instant::now());
                }
            }
        } else {
            match vault::restore_from_server(
                &self.email_input,
                &self.server_url_input,
                self.allow_insecure_local_opt,
                &self.master_pw_input,
                &self.secret_key_input,
                self.save_dpapi_opt,
            ) {
                Ok((meta, mut sess, recs)) => {
                    let sums = sess.build_summaries(&recs);
                    self.master_pw_input.zeroize();
                    self.secret_key_input.zeroize();
                    self.has_dpapi_sk = platform::dpapi_has_secret_key();
                    self.has_dpapi_auth_bundle = platform::dpapi_has_auth_bundle();
                    self.settings_server_url = meta.server_url.clone();
                    self.settings_local_only = meta.local_only;
                    self.settings_allow_insecure = meta.allow_insecure_local;
                    self.selected_service_id = sums.first().map(|s| s.id.clone());
                    self.meta = Some(meta);
                    self.session = Some(sess);
                    set_session_unlocked(true);
                    self.records = recs;
                    self.summaries = sums;
                    self.sync_status = t(self.lang, "vault.sync_done").to_string();
                    self.set_toast(t(self.lang, "toast.restored"));
                }
                Err(e) => {
                    self.auth_error = Some(e);
                    self.error_shake_at = Some(Instant::now());
                }
            }
        }
        Task::none()
    }

    fn handle_unlock(&mut self) -> Task<Message> {
        if self.cooldown_remaining_secs() > 0 {
            self.error_shake_at = Some(Instant::now());
            return Task::none();
        }
        let Some(meta) = self.meta.clone() else {
            return Task::none();
        };

        // Silent duress check (zero UI hints on lock screen)
        if !meta.duress_hash.is_empty()
            && crypto::verify_duress_password(
                &self.master_pw_input,
                &meta.salt_b64,
                &meta.duress_hash,
            )
        {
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
            self.has_dpapi_pin_ring = false;
            self.master_pw_input.zeroize();
            self.decoy_mode = true;
            self.summaries = vault::build_decoy_services()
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
                            history_count: 0,
                        })
                        .collect(),
                    updated_at: s.updated_at,
                })
                .collect();
            self.selected_service_id = self.summaries.first().map(|s| s.id.clone());
            let salt = password_tools::generate_salt_b64();
            let sk = password_tools::generate_secret_key();
            self.session = VaultSession::create_new("decoy@local", "DecoySession#2026", &sk, &salt)
                .ok()
                .map(|(s, _)| s);
            return Task::none();
        }

        let sk = if self.has_dpapi_sk {
            match platform::dpapi_load_secret_key() {
                Ok(s) => s,
                Err(e) => {
                    self.auth_error = Some(e);
                    self.error_shake_at = Some(Instant::now());
                    return Task::none();
                }
            }
        } else {
            self.secret_key_input.clone()
        };

        let mut unlocked = None;
        if let Ok(mut sess) = VaultSession::unlock_from_wrapped(
            &meta.email,
            &self.master_pw_input,
            &sk,
            &meta.salt_b64,
            &meta.wrapped_vault_key,
        ) {
            if sess.verify_canary(&meta.canary_envelope) {
                unlocked = Some(sess);
            }
        }

        if let Some(mut sess) = unlocked {
            vault::reset_lockout_state(&mut self.lockout);
            sess.save_dpapi_auth_bundle();
            self.has_dpapi_auth_bundle = platform::dpapi_has_auth_bundle();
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
            self.last_activity = Instant::now();
            self.set_toast(t(self.lang, "toast.unlocked"));
        } else {
            let (fails, _, destroyed) = vault::record_unlock_failure(&mut self.lockout);
            self.error_shake_at = Some(Instant::now());
            if destroyed {
                self.meta = None;
                self.has_dpapi_sk = false;
                self.has_dpapi_auth_bundle = false;
                self.has_dpapi_pin_ring = false;
                self.auth_error = Some(t(self.lang, "auth.err_self_destruct").to_string());
            } else {
                self.auth_error = Some(tf(self.lang, "auth.err_wrong_pw", &[&fails.to_string()]));
            }
        }
        Task::none()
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
        let now = now_ms();
        let mut history = form.password_history.clone();
        if !form.original_password.is_empty() && form.original_password != form.password {
            history.push(PasswordHistoryEntry {
                password: form.original_password.clone(),
                changed_at: now,
            });
        }
        let new_acc = AccountSecret {
            id: form.account_id.clone(),
            label: form.label.trim().to_string(),
            username: form.username.trim().to_string(),
            password: form.password.clone(),
            totp_secret: form.totp_secret.trim().to_string(),
            notes: form.notes.clone(),
            custom_fields: form.custom_fields.clone(),
            password_history: history,
            updated_at: now,
        };

        if let Some(sess) = self.session.as_mut() {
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

            if let Ok(env) = sess.encrypt_service(&svc) {
                if let Some(slot) = self.records.iter_mut().find(|r| r.item_id == svc.id) {
                    slot.envelope = env;
                    slot.updated_at = now;
                    slot.dirty = true;
                    slot.deleted = false;
                } else {
                    self.records.push(StoredEncryptedRecord {
                        item_id: svc.id.clone(),
                        envelope: env,
                        revision: 0,
                        deleted: false,
                        updated_at: now,
                        dirty: true,
                    });
                }
                let _ = vault::save_records(&self.records);
                self.summaries = sess.build_summaries(&self.records);
                self.selected_service_id = Some(svc.id.clone());
                self.set_toast(t(self.lang, "toast.saved"));
            }
        }
        Task::none()
    }

    fn handle_sync(&mut self) -> Task<Message> {
        if self.decoy_mode {
            return Task::none();
        }
        let (Some(mut meta), Some(sess)) = (self.meta.clone(), self.session.as_mut()) else {
            return Task::none();
        };
        if meta.local_only || meta.server_url.trim().is_empty() {
            self.set_toast(t(self.lang, "toast.sync_local_skip"));
            return Task::none();
        }
        if let Ok(bundle) = sess.auth_bundle() {
            let dirty: Vec<_> = self
                .records
                .iter()
                .filter(|r| r.dirty || r.revision == 0)
                .cloned()
                .collect();
            match vault::run_bg_sync_job(meta.clone(), bundle, self.cached_token.clone(), dirty) {
                Ok(res) => {
                    self.cached_token = Some(res.token);
                    for (id, rev, ts) in res.accepted {
                        if let Some(r) = self.records.iter_mut().find(|x| x.item_id == id) {
                            r.revision = rev;
                            r.updated_at = ts;
                            r.dirty = false;
                        }
                    }
                    let merge = sess.merge_cloud_records_with_cursor(&mut self.records, res.remote);
                    if merge.max_accepted_updated_at > meta.last_pull_since {
                        meta.last_pull_since = merge.max_accepted_updated_at;
                        let _ = vault::save_meta(&meta);
                        self.meta = Some(meta);
                    }
                    let _ = vault::save_records(&self.records);
                    self.summaries = sess.build_summaries(&self.records);
                    self.sync_status = t(self.lang, "vault.sync_done").to_string();
                    self.set_toast(t(self.lang, "toast.sync_ok"));
                }
                Err(e) if e.contains("revoked") || e.contains("kill-switch") => {
                    self.lock_now(Some(t(self.lang, "toast.lock_revoked").to_string()));
                }
                Err(e) => {
                    self.sync_status = t(self.lang, "vault.sync_offline").to_string();
                    self.set_toast(tf(self.lang, "toast.sync_err", &[&e]));
                }
            }
        }
        Task::none()
    }
}
