#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

mod crypto;
mod m3_ui;
mod net_sync;
mod shamir;
mod vault;
mod win_security;

use eframe::egui::{
    self, Color32, FontData, FontDefinitions, FontFamily, Frame, Margin, RichText, Rounding, Sense,
    Stroke, Vec2,
};
use m3_ui::{self as m3, IconKind, M3Palette, M3Seed};
use rand::RngCore;
use raw_window_handle::{HasWindowHandle, RawWindowHandle};
use std::time::{Duration, Instant};
use uuid::Uuid;
use vault::{
    AccountSecret, BreachHit, ColdBackupBundle, CustomField, PasswordHistoryEntry,
    StoredEncryptedRecord, VaultMeta, VaultServiceSecret, VaultServiceSummary, VaultSession,
    DEFAULT_CF_URL,
};
use win_security::{platform, SecurityShieldStatus};
use zeroize::Zeroize;

#[derive(PartialEq, Eq, Clone, Copy)]
enum SetupMode {
    Create,
    Restore,
}

#[derive(PartialEq, Eq, Clone, Copy)]
enum RailTab {
    All,
    Favorites,
    Audit,
    Generator,
    Settings,
    Trash,
}

#[derive(PartialEq, Eq, Clone, Copy)]
enum TypeFilter {
    All,
    Login,
    Card,
    Note,
}

struct JitRevealState {
    account_id: String,
    password: String,
    totp_secret: String,
    notes: String,
    custom_fields: Vec<CustomField>,
    password_history: Vec<PasswordHistoryEntry>,
    expires_at: Instant,
}

impl Drop for JitRevealState {
    fn drop(&mut self) {
        self.password.zeroize();
        self.totp_secret.zeroize();
        self.notes.zeroize();
        for f in &mut self.custom_fields {
            f.value.zeroize();
        }
        for h in &mut self.password_history {
            h.password.zeroize();
        }
    }
}

struct EditForm {
    service_id: Option<String>,
    category: String,
    title: String,
    url: String,
    favorite: bool,
    is_honeypot: bool,
    account_id: String,
    label: String,
    username: String,
    password: String,
    original_password: String,
    totp_secret: String,
    notes: String,
    custom_fields: Vec<CustomField>,
    password_history: Vec<PasswordHistoryEntry>,
}

impl EditForm {
    fn new(service: Option<&VaultServiceSummary>) -> Self {
        Self {
            service_id: service.map(|s| s.id.clone()),
            category: service.map(|s| s.category.clone()).unwrap_or_else(|| "login".into()),
            title: service.map(|s| s.title.clone()).unwrap_or_default(),
            url: service.map(|s| s.url.clone()).unwrap_or_default(),
            favorite: service.map(|s| s.favorite).unwrap_or(false),
            is_honeypot: service.map(|s| s.is_honeypot).unwrap_or(false),
            account_id: Uuid::new_v4().to_string(),
            label: if let Some(s) = service {
                format!("账户 {}", s.accounts.len() + 1)
            } else {
                "主力号".into()
            },
            username: String::new(),
            password: String::new(),
            original_password: String::new(),
            totp_secret: String::new(),
            notes: String::new(),
            custom_fields: Vec::new(),
            password_history: Vec::new(),
        }
    }

    fn zeroize_secrets(&mut self) {
        self.password.zeroize();
        self.original_password.zeroize();
        self.totp_secret.zeroize();
        self.notes.zeroize();
        for f in &mut self.custom_fields {
            f.value.zeroize();
        }
        for h in &mut self.password_history {
            h.password.zeroize();
        }
    }
}

impl Drop for EditForm {
    fn drop(&mut self) {
        self.zeroize_secrets();
    }
}

#[derive(zeroize::Zeroize, zeroize::ZeroizeOnDrop)]
struct RemoteLoginSecrets {
    auth_key: [u8; 32],
    win_priv: [u8; 32],
}

enum PendingApprovalAction {
    UnlockVault {
        session: VaultSession,
        meta: VaultMeta,
        records: Vec<StoredEncryptedRecord>,
        summaries: Vec<VaultServiceSummary>,
    },
    RemotePhoneLogin {
        meta: VaultMeta,
        secrets: RemoteLoginSecrets,
    },
    ExportColdBackup,
    ExportEmergencyKit,
    GenerateShamirShards {
        manual_sk: String,
    },
    RekeyMasterPassword {
        new_pw: String,
        manual_sk: String,
    },
    DisablePhoneApproval,
}

enum RemoteLoginPollExpanded {
    Pending,
    Unlocked {
        upgraded_meta: Option<VaultMeta>,
        session: VaultSession,
        records: Vec<StoredEncryptedRecord>,
        summaries: Vec<VaultServiceSummary>,
        has_dpapi: bool,
        has_dpapi_auth_key: bool,
    },
    Denied,
    Expired,
}

enum ApprovalPollEvent {
    Standard(Result<vault::ApprovalPollResult, String>),
    Remote(Result<RemoteLoginPollExpanded, String>),
}

struct PendingPhoneApproval {
    title: String,
    detail: String,
    handle: vault::ApprovalRequestHandle,
    action: PendingApprovalAction,
    last_poll: Instant,
    created_at: Instant,
    poll_rx: Option<std::sync::mpsc::Receiver<ApprovalPollEvent>>,
}

enum VaultWorkerCmd {
    RestoreFromCloud {
        gen: u64,
        email: String,
        server_url: String,
        master_pw: String,
        secret_key: String,
        save_dpapi: bool,
    },
    CreateVault {
        gen: u64,
        email: String,
        server_url: String,
        master_pw: String,
        secret_key: String,
        save_dpapi: bool,
    },
    UnlockVault {
        gen: u64,
        meta: VaultMeta,
        master_pw: String,
        secret_key: String,
        using_dpapi: bool,
        save_dpapi: bool,
    },
    RemotePhoneLogin {
        gen: u64,
        meta: VaultMeta,
    },
    BgSync {
        gen: u64,
        base_version: u64,
        meta: VaultMeta,
        session: VaultSession,
        cached_token: Option<String>,
        local_records: Vec<StoredEncryptedRecord>,
    },
    BreachAudit {
        gen: u64,
        session: VaultSession,
        records: Vec<StoredEncryptedRecord>,
    },
    CreatePhoneApproval {
        gen: u64,
        meta: VaultMeta,
        session: VaultSession,
        title: String,
        detail: String,
        modal_title: String,
        modal_detail: String,
        action: PendingApprovalAction,
    },
    RekeyAndSync {
        gen: u64,
        meta: VaultMeta,
        session: VaultSession,
        records: Vec<StoredEncryptedRecord>,
        new_master_pw: String,
        manual_sk: String,
        has_dpapi: bool,
        from_phone_approval: bool,
    },
    PurgeCloudTombstones {
        gen: u64,
        meta: VaultMeta,
        session: VaultSession,
        records: Vec<StoredEncryptedRecord>,
    },
    SetDuressPassword {
        gen: u64,
        salt_b64: String,
        duress_pw: String,
    },
}

impl Drop for VaultWorkerCmd {
    fn drop(&mut self) {
        match self {
            VaultWorkerCmd::RestoreFromCloud { master_pw, secret_key, .. }
            | VaultWorkerCmd::CreateVault { master_pw, secret_key, .. }
            | VaultWorkerCmd::UnlockVault { master_pw, secret_key, .. } => {
                master_pw.zeroize();
                secret_key.zeroize();
            }
            VaultWorkerCmd::RekeyAndSync { new_master_pw, manual_sk, .. } => {
                new_master_pw.zeroize();
                manual_sk.zeroize();
            }
            VaultWorkerCmd::SetDuressPassword { duress_pw, .. } => {
                duress_pw.zeroize();
            }
            _ => {}
        }
    }
}

enum UnlockOutcome {
    Unlocked {
        meta: VaultMeta,
        session: VaultSession,
        records: Vec<StoredEncryptedRecord>,
        summaries: Vec<VaultServiceSummary>,
        has_dpapi: bool,
        has_dpapi_auth_key: bool,
    },
    NeedsPhoneApproval {
        handle: vault::ApprovalRequestHandle,
        session: VaultSession,
        meta: VaultMeta,
        records: Vec<StoredEncryptedRecord>,
        summaries: Vec<VaultServiceSummary>,
        has_dpapi_auth_key: bool,
    },
    DuressTriggered(VaultMeta),
    CanaryFailed,
    Error(String),
}

struct BgSyncDone {
    token: String,
    records: Vec<StoredEncryptedRecord>,
    summaries: Option<Vec<VaultServiceSummary>>,
    remote_changed: bool,
    max_accepted_updated_at: i64,
}

enum VaultWorkerResult {
    RestoreFromCloud {
        gen: u64,
        result: Result<
            (
                VaultMeta,
                VaultSession,
                Vec<StoredEncryptedRecord>,
                Vec<VaultServiceSummary>,
                bool,
                bool,
            ),
            String,
        >,
    },
    CreateVault {
        gen: u64,
        result: Result<(VaultMeta, VaultSession, String, String, bool, bool), String>,
    },
    UnlockVault {
        gen: u64,
        outcome: UnlockOutcome,
    },
    RemotePhoneLogin {
        gen: u64,
        result: Result<(VaultMeta, vault::ApprovalRequestHandle, RemoteLoginSecrets), String>,
    },
    BgSync {
        gen: u64,
        base_version: u64,
        result: Result<BgSyncDone, String>,
    },
    BreachAudit {
        gen: u64,
        result: Result<Vec<BreachHit>, String>,
    },
    CreatePhoneApproval {
        gen: u64,
        modal_title: String,
        modal_detail: String,
        action: PendingApprovalAction,
        result: Result<vault::ApprovalRequestHandle, String>,
    },
    RekeyAndSync {
        gen: u64,
        from_phone_approval: bool,
        result: Result<
            (
                VaultMeta,
                VaultSession,
                Vec<StoredEncryptedRecord>,
                Vec<VaultServiceSummary>,
                bool,
            ),
            String,
        >,
    },
    PurgeCloudTombstones {
        gen: u64,
        result: Result<(u64, Vec<StoredEncryptedRecord>), String>,
    },
    SetDuressPassword {
        gen: u64,
        result: Result<String, String>,
    },
}

impl VaultWorkerResult {
    fn gen(&self) -> u64 {
        match self {
            VaultWorkerResult::RestoreFromCloud { gen, .. }
            | VaultWorkerResult::CreateVault { gen, .. }
            | VaultWorkerResult::UnlockVault { gen, .. }
            | VaultWorkerResult::RemotePhoneLogin { gen, .. }
            | VaultWorkerResult::BgSync { gen, .. }
            | VaultWorkerResult::BreachAudit { gen, .. }
            | VaultWorkerResult::CreatePhoneApproval { gen, .. }
            | VaultWorkerResult::RekeyAndSync { gen, .. }
            | VaultWorkerResult::PurgeCloudTombstones { gen, .. }
            | VaultWorkerResult::SetDuressPassword { gen, .. } => *gen,
        }
    }
}

enum SentinelEvent {
    CaptureThreats(Vec<String>),
    RuntimeAudit {
        debugger_detected: bool,
        suspicious_dlls: Vec<String>,
    },
    ExeSha256(Option<String>),
}

fn execute_vault_worker_cmd(mut cmd: VaultWorkerCmd) -> VaultWorkerResult {
    match &mut cmd {
        VaultWorkerCmd::RestoreFromCloud {
            gen,
            email,
            server_url,
            master_pw,
            secret_key,
            save_dpapi,
        } => {
            let gen = *gen;
            let res = vault::restore_from_cloudflare(
                email,
                server_url,
                master_pw,
                secret_key,
                *save_dpapi,
            )
            .map(|(meta, mut sess, recs)| {
                let sums = sess.build_summaries(&recs);
                let has_dpapi = platform::dpapi_has_secret_key();
                let has_dpapi_auth_key = platform::dpapi_has_auth_key();
                (meta, sess, recs, sums, has_dpapi, has_dpapi_auth_key)
            });
            master_pw.zeroize();
            secret_key.zeroize();
            VaultWorkerResult::RestoreFromCloud { gen, result: res }
        }
        VaultWorkerCmd::CreateVault {
            gen,
            email,
            server_url,
            master_pw,
            secret_key,
            save_dpapi,
        } => {
            let gen = *gen;
            let res = (|| -> Result<(VaultMeta, VaultSession, String, String, bool, bool), String> {
                let salt_b64 = vault::generate_salt_b64();
                let mut sess = VaultSession::derive_and_seal(master_pw, secret_key, &salt_b64)?;
                let canary = sess.create_canary()?;
                if *save_dpapi {
                    let _ = platform::dpapi_save_secret_key(secret_key);
                }
                let mut meta = VaultMeta {
                    email: email.trim().to_lowercase(),
                    salt_b64,
                    server_url: server_url.trim().to_string(),
                    auto_sync: true,
                    require_phone_approval: false,
                    meta_policy_mac: String::new(),
                    duress_hash: String::new(),
                    last_pull_since: 0,
                    canary_envelope: canary,
                };
                meta.meta_policy_mac = sess.sign_meta_policy(&meta);
                let (sync_status, toast_msg) = match sess.register_on_cloudflare(&meta) {
                    Ok(()) => (
                        "云端零知识账号已注册".to_string(),
                        "已注册云端零知识账号并创建保险库（手机端现可直接登录）".to_string(),
                    ),
                    Err(e) if e.contains("已在云端注册") => return Err(e),
                    Err(_) => (
                        "离线模式（联网点同步自动注册）".to_string(),
                        "本地保险库已创建（离线状态，联网点云同步后自动注册云端）".to_string(),
                    ),
                };
                let _ = vault::save_meta(&meta);
                sess.save_dpapi_auth_key();
                let has_dpapi = platform::dpapi_has_secret_key();
                let has_dpapi_auth_key = platform::dpapi_has_auth_key();
                Ok((meta, sess, sync_status, toast_msg, has_dpapi, has_dpapi_auth_key))
            })();
            master_pw.zeroize();
            secret_key.zeroize();
            VaultWorkerResult::CreateVault { gen, result: res }
        }
        VaultWorkerCmd::UnlockVault {
            gen,
            meta,
            master_pw,
            secret_key,
            using_dpapi,
            save_dpapi,
        } => {
            let gen = *gen;
            let meta_owned = meta.clone();
            let outcome = if !meta_owned.duress_hash.is_empty()
                && crypto::verify_duress_password(master_pw, &meta_owned.salt_b64, &meta_owned.duress_hash)
            {
                UnlockOutcome::DuressTriggered(meta_owned)
            } else {
                let sk_res = if *using_dpapi {
                    platform::dpapi_load_secret_key()
                } else {
                    Ok(secret_key.clone())
                };
                match sk_res {
                    Err(e) => UnlockOutcome::Error(e),
                    Ok(mut sk) => {
                        let derived = VaultSession::derive_and_seal(master_pw, &sk, &meta_owned.salt_b64);
                        if !*using_dpapi && *save_dpapi && derived.is_ok() {
                            let _ = platform::dpapi_save_secret_key(&sk);
                        }
                        sk.zeroize();
                        match derived {
                            Err(e) => UnlockOutcome::Error(e),
                            Ok(mut sess) => {
                                if !sess.verify_canary(&meta_owned.canary_envelope) {
                                    UnlockOutcome::CanaryFailed
                                } else {
                                    sess.save_dpapi_auth_key();
                                    let has_dpapi_auth_key = platform::dpapi_has_auth_key();
                                    let recs = vault::load_records();
                                    let policy_valid = sess.verify_meta_policy(&meta_owned);
                                    let must_phone_approve = meta_owned.require_phone_approval || !policy_valid;
                                    if must_phone_approve {
                                        let req_detail = if !policy_valid {
                                            "安全告警：检测到本地策略或同步地址被篡改，已强制要求手机端扫脸授权解锁"
                                        } else {
                                            "同账号 Windows 电脑请求解锁 AegisVault 零知识保险库"
                                        };
                                        match sess.create_phone_approval(&meta_owned, "解锁 Windows 密码库", req_detail) {
                                            Ok(handle) => {
                                                let summaries = sess.build_summaries(&recs);
                                                UnlockOutcome::NeedsPhoneApproval {
                                                    handle,
                                                    session: sess,
                                                    meta: meta_owned,
                                                    records: recs,
                                                    summaries,
                                                    has_dpapi_auth_key,
                                                }
                                            }
                                            Err(e) => UnlockOutcome::Error(format!("发起手机端批准请求失败: {}", e)),
                                        }
                                    } else {
                                        let mut upgraded_meta = meta_owned;
                                        let expected_v2_mac = sess.sign_meta_policy(&upgraded_meta);
                                        if upgraded_meta.meta_policy_mac != expected_v2_mac {
                                            upgraded_meta.meta_policy_mac = expected_v2_mac;
                                            let _ = vault::save_meta(&upgraded_meta);
                                        }
                                        let summaries = sess.build_summaries(&recs);
                                        let has_dpapi = platform::dpapi_has_secret_key();
                                        UnlockOutcome::Unlocked {
                                            meta: upgraded_meta,
                                            session: sess,
                                            records: recs,
                                            summaries,
                                            has_dpapi,
                                            has_dpapi_auth_key,
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            };
            master_pw.zeroize();
            secret_key.zeroize();
            VaultWorkerResult::UnlockVault { gen, outcome }
        }
        VaultWorkerCmd::RemotePhoneLogin { gen, meta } => {
            let gen = *gen;
            let meta_owned = meta.clone();
            let res = match platform::dpapi_load_auth_key() {
                Err(e) => Err(e),
                Ok(mut auth_key) => match vault::create_remote_login_request(&meta_owned, &auth_key) {
                    Ok((handle, win_priv)) => Ok((meta_owned, handle, RemoteLoginSecrets { auth_key, win_priv })),
                    Err(e) => {
                        auth_key.zeroize();
                        Err(format!("发起手机一键授权失败: {}", e))
                    }
                },
            };
            VaultWorkerResult::RemotePhoneLogin { gen, result: res }
        }
        VaultWorkerCmd::BgSync {
            gen,
            base_version,
            meta,
            session,
            cached_token,
            local_records,
        } => {
            let gen = *gen;
            let base_version = *base_version;
            let res = (|| -> Result<BgSyncDone, String> {
                let auth_key = session.with_ring(|r| Ok(r.auth_key))?;
                let dirty_records: Vec<StoredEncryptedRecord> = local_records
                    .iter()
                    .filter(|r| r.dirty || r.revision == 0)
                    .cloned()
                    .collect();
                let sync_res = vault::run_bg_sync_job(
                    meta.clone(),
                    auth_key,
                    cached_token.take(),
                    dirty_records,
                )?;

                let mut merged_records = std::mem::take(local_records);
                let mut local_updated = false;
                for (id, rev, ts) in sync_res.accepted {
                    if let Some(rec) = merged_records.iter_mut().find(|r| r.item_id == id) {
                        rec.revision = rev;
                        rec.updated_at = ts;
                        rec.dirty = false;
                        local_updated = true;
                    }
                }
                let merge_res = session.merge_cloud_records_with_cursor(&mut merged_records, sync_res.remote);
                let remote_changed = merge_res.changed;
                if local_updated && !remote_changed {
                    let _ = vault::save_records(&merged_records);
                }
                let summaries = if remote_changed {
                    Some(session.build_summaries(&merged_records))
                } else {
                    None
                };
                Ok(BgSyncDone {
                    token: sync_res.token,
                    records: merged_records,
                    summaries,
                    remote_changed,
                    max_accepted_updated_at: merge_res.max_accepted_updated_at,
                })
            })();
            VaultWorkerResult::BgSync {
                gen,
                base_version,
                result: res,
            }
        }
        VaultWorkerCmd::BreachAudit { gen, session, records } => {
            let gen = *gen;
            let res = session.run_breach_audit(records);
            VaultWorkerResult::BreachAudit { gen, result: res }
        }
        VaultWorkerCmd::CreatePhoneApproval {
            gen,
            meta,
            session,
            title,
            detail,
            modal_title,
            modal_detail,
            action,
        } => {
            let gen = *gen;
            let res = session.create_phone_approval(meta, title, detail);
            let taken_action = std::mem::replace(action, PendingApprovalAction::DisablePhoneApproval);
            VaultWorkerResult::CreatePhoneApproval {
                gen,
                modal_title: std::mem::take(modal_title),
                modal_detail: std::mem::take(modal_detail),
                action: taken_action,
                result: res,
            }
        }
        VaultWorkerCmd::RekeyAndSync {
            gen,
            meta,
            session,
            records,
            new_master_pw,
            manual_sk,
            has_dpapi,
            from_phone_approval,
        } => {
            let gen = *gen;
            let from_phone_approval = *from_phone_approval;
            let res = (|| -> Result<(VaultMeta, VaultSession, Vec<StoredEncryptedRecord>, Vec<VaultServiceSummary>, bool), String> {
                let mut sk_val = if *has_dpapi {
                    platform::dpapi_load_secret_key()?
                } else {
                    manual_sk.clone()
                };
                let mut next_meta = meta.clone();
                let mut next_records = std::mem::take(records);
                let synced_res = session.rekey_and_sync(&mut next_meta, &mut next_records, new_master_pw, &sk_val);
                sk_val.zeroize();
                let synced = synced_res?;
                let summaries = session.build_summaries(&next_records);
                let new_sess = session.clone_sealed()?;
                Ok((next_meta, new_sess, next_records, summaries, synced))
            })();
            new_master_pw.zeroize();
            manual_sk.zeroize();
            VaultWorkerResult::RekeyAndSync {
                gen,
                from_phone_approval,
                result: res,
            }
        }
        VaultWorkerCmd::PurgeCloudTombstones {
            gen,
            meta,
            session,
            records,
        } => {
            let gen = *gen;
            let mut recs = std::mem::take(records);
            let res = session.purge_cloud_tombstones(meta, &mut recs).map(|n| (n, recs));
            VaultWorkerResult::PurgeCloudTombstones { gen, result: res }
        }
        VaultWorkerCmd::SetDuressPassword {
            gen,
            salt_b64,
            duress_pw,
        } => {
            let gen = *gen;
            let res = crypto::compute_duress_hash(duress_pw, salt_b64);
            duress_pw.zeroize();
            VaultWorkerResult::SetDuressPassword { gen, result: res }
        }
    }
}

fn spawn_vault_worker(
    egui_ctx: Option<egui::Context>,
) -> (
    std::sync::mpsc::Sender<VaultWorkerCmd>,
    std::sync::mpsc::Receiver<VaultWorkerResult>,
) {
    let (cmd_tx, cmd_rx) = std::sync::mpsc::channel::<VaultWorkerCmd>();
    let (res_tx, res_rx) = std::sync::mpsc::channel::<VaultWorkerResult>();
    std::thread::Builder::new()
        .name("aegis-vault-worker".into())
        .spawn(move || {
            while let Ok(cmd) = cmd_rx.recv() {
                let res = execute_vault_worker_cmd(cmd);
                if res_tx.send(res).is_err() {
                    break;
                }
                if let Some(ref ctx) = egui_ctx {
                    ctx.request_repaint();
                }
            }
        })
        .expect("spawn aegis-vault-worker");
    (cmd_tx, res_rx)
}

fn spawn_security_sentinel(
    egui_ctx: Option<egui::Context>,
) -> (
    std::sync::mpsc::Receiver<SentinelEvent>,
    std::sync::mpsc::Sender<()>,
) {
    let (ev_tx, ev_rx) = std::sync::mpsc::channel::<SentinelEvent>();
    let (stop_tx, stop_rx) = std::sync::mpsc::channel::<()>();
    std::thread::Builder::new()
        .name("aegis-security-sentinel".into())
        .spawn(move || {
            let send_event = |ev: SentinelEvent| -> bool {
                if ev_tx.send(ev).is_err() {
                    return false;
                }
                if let Some(ref ctx) = egui_ctx {
                    ctx.request_repaint();
                }
                true
            };

            // Initial startup baseline scans (off the UI thread)
            if !send_event(SentinelEvent::CaptureThreats(platform::detect_capture_threats())) {
                return;
            }
            if !send_event(SentinelEvent::RuntimeAudit {
                debugger_detected: platform::is_debugger_attached(),
                suspicious_dlls: platform::audit_loaded_dlls(),
            }) {
                return;
            }
            if !send_event(SentinelEvent::ExeSha256(platform::compute_current_exe_sha256())) {
                return;
            }

            let mut last_capture = Instant::now();
            let mut last_runtime = Instant::now();
            let mut last_exe_hash = Instant::now();

            loop {
                match stop_rx.recv_timeout(Duration::from_millis(500)) {
                    Ok(()) | Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => break,
                    Err(std::sync::mpsc::RecvTimeoutError::Timeout) => {}
                }

                if last_runtime.elapsed() >= Duration::from_secs(3) {
                    last_runtime = Instant::now();
                    if !send_event(SentinelEvent::RuntimeAudit {
                        debugger_detected: platform::is_debugger_attached(),
                        suspicious_dlls: platform::audit_loaded_dlls(),
                    }) {
                        break;
                    }
                }

                if last_capture.elapsed() >= Duration::from_secs(4) {
                    last_capture = Instant::now();
                    if !send_event(SentinelEvent::CaptureThreats(platform::detect_capture_threats())) {
                        break;
                    }
                }

                if last_exe_hash.elapsed() >= Duration::from_secs(15) {
                    last_exe_hash = Instant::now();
                    if !send_event(SentinelEvent::ExeSha256(platform::compute_current_exe_sha256())) {
                        break;
                    }
                }
            }
        })
        .expect("spawn aegis-security-sentinel");
    (ev_rx, stop_tx)
}

struct AegisNativeApp {
    seed: M3Seed,
    dark_mode: bool,
    raw_hwnd: isize,
    app_icon_tex: Option<egui::TextureHandle>,
    shield: SecurityShieldStatus,
    capture_threats: Vec<String>,
    meta: Option<VaultMeta>,
    session: Option<VaultSession>,
    session_gen: u64,
    local_records_version: u64,
    records: Vec<StoredEncryptedRecord>,
    summaries: Vec<VaultServiceSummary>,
    pending_approval: Option<PendingPhoneApproval>,
    cf_token: Option<(String, Instant)>,
    last_bg_sync: Instant,
    last_sync_success: Option<Instant>,
    sync_online: bool,
    sync_in_flight: bool,
    sync_pending_rerun: bool,
    sync_manual_toast: bool,
    sync_status_text: String,
    clipboard_until: Option<Instant>,
    clipboard_seq: Option<u32>,

    // Dedicated background worker & security sentinel channels
    worker_tx: std::sync::mpsc::Sender<VaultWorkerCmd>,
    worker_rx: std::sync::mpsc::Receiver<VaultWorkerResult>,
    sentinel_rx: std::sync::mpsc::Receiver<SentinelEvent>,
    _sentinel_stop_tx: std::sync::mpsc::Sender<()>,

    // Active Defense Suite (v1.1)
    lockout: vault::LockoutState,
    duress_mode: bool,
    decoy_services: Vec<VaultServiceSecret>,
    duress_pw_input: String,
    exe_sha256_baseline: Option<String>,
    baseline_dlls: Vec<String>,
    baseline_dlls_initialized: bool,
    runtime_integrity_ok: bool,

    // In-flight background job flags (prevent duplicate submissions)
    auth_in_flight: bool,
    auth_busy_label: String,
    breach_audit_in_flight: bool,
    approval_create_in_flight: bool,
    rekey_in_flight: bool,
    purge_in_flight: bool,
    duress_save_in_flight: bool,

    // Auth / setup
    setup_mode: SetupMode,
    email: String,
    server_url: String,
    master_password: String,
    secret_key: String,
    save_dpapi: bool,
    has_dpapi: bool,
    has_dpapi_auth_key: bool,
    manual_sk_override: bool,
    show_vkb_auth: bool,
    vkb_upper: bool,
    vkb_keys: Vec<char>,
    restore_shard_a: String,
    restore_shard_b: String,
    auth_error: String,

    // Main UI
    rail_tab: RailTab,
    type_filter: TypeFilter,
    search_query: String,
    focus_search_next: bool,
    selected_service_id: Option<String>,
    selected_account_id: Option<String>,
    jit_revealed: Option<JitRevealState>,
    editing: bool,
    form: EditForm,
    show_vkb_edit: bool,
    show_edit_pw: bool,

    // Generator Pro (Random + Passphrase)
    gen_passphrase_mode: bool,
    gen_len: usize,
    gen_upper: bool,
    gen_lower: bool,
    gen_num: bool,
    gen_sym: bool,
    gen_word_count: usize,
    gen_capitalize: bool,
    gen_preview: String,

    // Watchtower & Security tools
    breach_hits: Option<Vec<BreachHit>>,
    shamir_shares: Vec<String>,
    shamir_manual_sk: String,
    rekey_new_pw: String,
    rekey_manual_sk: String,

    // Activity & Toast
    last_activity: Instant,
    toast: Option<(String, Instant)>,
}

fn shuffled_keypad(upper: bool) -> Vec<char> {
    let mut keys: Vec<char> = if upper {
        "1234567890QWERTYUIOPASDFGHJKLZXCVBNM%^&*".chars().collect()
    } else {
        "1234567890qwertyuiopasdfghjklzxcvbnm!@#$".chars().collect()
    };
    let mut rng = rand::thread_rng();
    for i in (1..keys.len()).rev() {
        let mut r = [0u8; 2];
        rng.fill_bytes(&mut r);
        let j = (((r[0] as usize) << 8) | (r[1] as usize)) % (i + 1);
        keys.swap(i, j);
    }
    keys
}

fn normalize_open_url(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.contains(' ') {
        return None;
    }
    let lower = trimmed.to_lowercase();
    if lower.starts_with("https://") || lower.starts_with("http://") {
        Some(trimmed.to_string())
    } else if !trimmed.contains("://") && trimmed.contains('.') {
        Some(format!("https://{}", trimmed))
    } else {
        None
    }
}

fn format_card_number(raw: &str) -> String {
    let compact: String = raw.chars().filter(|c| !c.is_whitespace() && *c != '-').collect();
    if compact.len() >= 8 && compact.chars().all(|c| c.is_ascii_digit()) {
        compact
            .as_bytes()
            .chunks(4)
            .map(|c| std::str::from_utf8(c).unwrap_or(""))
            .collect::<Vec<_>>()
            .join(" ")
    } else {
        raw.to_string()
    }
}

fn relative_sync_label(ts: Option<Instant>) -> String {
    match ts {
        None => "尚未同步".into(),
        Some(t) => {
            let secs = t.elapsed().as_secs();
            if secs < 5 {
                "刚刚".into()
            } else if secs < 60 {
                format!("{} 秒前", secs)
            } else if secs < 3600 {
                format!("{} 分钟前", secs / 60)
            } else {
                format!("{} 小时前", secs / 3600)
            }
        }
    }
}

fn brand_color(title: &str, url: &str, category: &str) -> (Color32, String) {
    if category == "card" {
        return (Color32::from_rgb(0xC8, 0x10, 0x2E), "卡".into());
    }
    if category == "note" {
        return (Color32::from_rgb(0x0D, 0x94, 0x88), "记".into());
    }
    let h = format!("{} {}", title, url).to_lowercase();
    let rules: &[(&[&str], Color32, &str)] = &[
        (&["github"], Color32::from_rgb(0x24, 0x29, 0x2F), "G"),
        (&["google", "gmail", "youtube"], Color32::from_rgb(0x1A, 0x73, 0xE8), "G"),
        (&["apple", "icloud"], Color32::from_rgb(0x3A, 0x3A, 0x3C), "A"),
        (&["cloudflare"], Color32::from_rgb(0xF6, 0x82, 0x1F), "C"),
        (&["steam"], Color32::from_rgb(0x1B, 0x28, 0x38), "S"),
        (&["discord"], Color32::from_rgb(0x58, 0x65, 0xF2), "D"),
        (&["figma"], Color32::from_rgb(0xA2, 0x59, 0xFF), "F"),
        (&["notion"], Color32::from_rgb(0x19, 0x19, 0x19), "N"),
        (&["bilibili", "b站"], Color32::from_rgb(0xFB, 0x72, 0x99), "B"),
        (&["wechat", "微信"], Color32::from_rgb(0x07, 0xC1, 0x60), "微"),
        (&["alipay", "支付宝"], Color32::from_rgb(0x16, 0x77, 0xFF), "支"),
        (&["openai", "chatgpt"], Color32::from_rgb(0x10, 0xA3, 0x7F), "AI"),
        (&["microsoft", "outlook"], Color32::from_rgb(0x00, 0x78, 0xD4), "M"),
        (&["招商", "招行", "cmb"], Color32::from_rgb(0xC8, 0x10, 0x2E), "招"),
        (&["建设", "建行", "ccb"], Color32::from_rgb(0x00, 0x66, 0xB3), "建"),
    ];
    for (pats, col, glyph) in rules {
        if pats.iter().any(|p| h.contains(p)) {
            return (*col, (*glyph).to_string());
        }
    }
    let palette = [
        Color32::from_rgb(0x4F, 0x46, 0xE5),
        Color32::from_rgb(0x0E, 0xA5, 0xE9),
        Color32::from_rgb(0x10, 0xB9, 0x81),
        Color32::from_rgb(0xF5, 0x9E, 0x0B),
        Color32::from_rgb(0xEC, 0x48, 0x99),
    ];
    let mut hash: usize = 0;
    for b in title.bytes() {
        hash = hash.wrapping_mul(31).wrapping_add(b as usize);
    }
    let ch = title.trim().chars().next().unwrap_or('?').to_uppercase().to_string();
    (palette[hash % palette.len()], ch)
}

impl AegisNativeApp {
    fn new(cc: &eframe::CreationContext<'_>, dll_ok: bool, hooks_ok: bool, dacl_ok: bool) -> Self {
        let mut fonts = FontDefinitions::default();
        // Load clean geometric CJK font (DengXian / YaHei Light) first to avoid msyh.ttc dark hinting halo!
        let mut cjk_loaded = false;
        for font_path in [
            "C:\\Windows\\Fonts\\Deng.ttf",
            "C:\\Windows\\Fonts\\msyhl.ttc",
            "C:\\Windows\\Fonts\\msyh.ttc",
            "C:\\Windows\\Fonts\\simhei.ttf",
        ] {
            if let Ok(bytes) = std::fs::read(font_path) {
                fonts.font_data.insert("cjk".into(), FontData::from_owned(bytes));
                fonts.families.entry(FontFamily::Proportional).or_default().insert(0, "cjk".into());
                fonts.families.entry(FontFamily::Monospace).or_default().push("cjk".into());
                cjk_loaded = true;
                break;
            }
        }
        if let Ok(bytes) = std::fs::read("C:\\Windows\\Fonts\\segoeui.ttf") {
            fonts.font_data.insert("segoe".into(), FontData::from_owned(bytes));
            fonts.families.entry(FontFamily::Proportional).or_default().insert(0, "segoe".into());
        }
        let _ = cjk_loaded;
        cc.egui_ctx.set_fonts(fonts);

        let ui_prefs = vault::load_ui_prefs();
        let initial_seed = M3Seed::from_key(&ui_prefs.seed);
        let initial_dark = ui_prefs.dark_mode;

        let mut capture_ok = false;
        let mut raw_hwnd: isize = 0;
        if let Ok(handle) = cc.window_handle() {
            if let RawWindowHandle::Win32(win32) = handle.as_raw() {
                raw_hwnd = win32.hwnd.get();
                capture_ok = platform::protect_window_from_capture(raw_hwnd);
                platform::set_titlebar_dark_mode(raw_hwnd, initial_dark);
            }
        }

        let shield = platform::build_status_initial(dll_ok, hooks_ok, dacl_ok, capture_ok);
        let (worker_tx, worker_rx) = spawn_vault_worker(Some(cc.egui_ctx.clone()));
        let (sentinel_rx, sentinel_stop_tx) = spawn_security_sentinel(Some(cc.egui_ctx.clone()));
        let lockout = vault::load_lockout_state();

        let app_icon_tex = image::load_from_memory(include_bytes!("../../tauri-app/src-tauri/icons/icon.png"))
            .ok()
            .map(|img| {
                let rgba = img.into_rgba8();
                let size = [rgba.width() as usize, rgba.height() as usize];
                let color_img = egui::ColorImage::from_rgba_unmultiplied(size, rgba.as_raw());
                cc.egui_ctx.load_texture("aegis_logo", color_img, egui::TextureOptions::LINEAR)
            });

        let meta = vault::load_meta();
        let has_dpapi = platform::dpapi_has_secret_key();
        let has_dpapi_auth_key = platform::dpapi_has_auth_key();
        let email = meta.as_ref().map(|m| m.email.clone()).unwrap_or_default();
        let server_url = meta
            .as_ref()
            .map(|m| m.server_url.clone())
            .unwrap_or_else(|| DEFAULT_CF_URL.to_string());
        let secret_key = if meta.is_none() {
            vault::generate_secret_key()
        } else {
            String::new()
        };

        Self {
            seed: initial_seed,
            dark_mode: initial_dark,
            raw_hwnd,
            app_icon_tex,
            shield,
            capture_threats: Vec::new(),
            meta,
            session: None,
            session_gen: 1,
            local_records_version: 0,
            records: Vec::new(),
            summaries: Vec::new(),
            pending_approval: None,
            cf_token: None,
            last_bg_sync: Instant::now(),
            last_sync_success: None,
            sync_online: false,
            sync_in_flight: false,
            sync_pending_rerun: false,
            sync_manual_toast: false,
            sync_status_text: "零知识端到端加密就绪".into(),
            clipboard_until: None,
            clipboard_seq: None,
            worker_tx,
            worker_rx,
            sentinel_rx,
            _sentinel_stop_tx: sentinel_stop_tx,
            lockout,
            duress_mode: false,
            decoy_services: Vec::new(),
            duress_pw_input: String::new(),
            exe_sha256_baseline: None,
            baseline_dlls: Vec::new(),
            baseline_dlls_initialized: false,
            runtime_integrity_ok: true,
            auth_in_flight: false,
            auth_busy_label: String::new(),
            breach_audit_in_flight: false,
            approval_create_in_flight: false,
            rekey_in_flight: false,
            purge_in_flight: false,
            duress_save_in_flight: false,
            setup_mode: SetupMode::Create,
            email,
            server_url,
            master_password: String::new(),
            secret_key,
            save_dpapi: true,
            has_dpapi,
            has_dpapi_auth_key,
            manual_sk_override: false,
            show_vkb_auth: false,
            vkb_upper: false,
            vkb_keys: shuffled_keypad(false),
            restore_shard_a: String::new(),
            restore_shard_b: String::new(),
            auth_error: String::new(),
            rail_tab: RailTab::All,
            type_filter: TypeFilter::All,
            search_query: String::new(),
            focus_search_next: false,
            selected_service_id: None,
            selected_account_id: None,
            jit_revealed: None,
            editing: false,
            form: EditForm::new(None),
            show_vkb_edit: false,
            show_edit_pw: false,
            gen_passphrase_mode: false,
            gen_len: 18,
            gen_upper: true,
            gen_lower: true,
            gen_num: true,
            gen_sym: true,
            gen_word_count: 4,
            gen_capitalize: true,
            gen_preview: vault::generate_password(18, true, true, true, true),
            breach_hits: None,
            shamir_shares: Vec::new(),
            shamir_manual_sk: String::new(),
            rekey_new_pw: String::new(),
            rekey_manual_sk: String::new(),
            last_activity: Instant::now(),
            toast: None,
        }
    }

    fn palette(&self) -> M3Palette {
        M3Palette::get(self.seed, self.dark_mode)
    }

    fn set_toast(&mut self, msg: impl Into<String>) {
        self.toast = Some((msg.into(), Instant::now() + Duration::from_secs(3)));
    }

    fn copy_secret_tracked(&mut self, value: &str, label: &str) {
        if let Ok(seq) = vault::copy_with_auto_clear(value, 20) {
            self.clipboard_seq = Some(seq);
        }
        self.clipboard_until = Some(Instant::now() + Duration::from_secs(20));
        self.set_toast(format!("已复制 {}（20 秒后自动噪声覆盖清空剪贴板）", label));
    }

    fn bump_session_gen(&mut self) {
        self.session_gen = self.session_gen.wrapping_add(1);
    }

    fn bump_local_records_version(&mut self) {
        self.local_records_version = self.local_records_version.wrapping_add(1);
    }

    fn clear_inflight_flags(&mut self) {
        self.auth_in_flight = false;
        self.auth_busy_label.clear();
        self.sync_in_flight = false;
        self.sync_pending_rerun = false;
        self.breach_audit_in_flight = false;
        self.approval_create_in_flight = false;
        self.rekey_in_flight = false;
        self.purge_in_flight = false;
        self.duress_save_in_flight = false;
    }

    fn trigger_honeypot(&mut self, svc_title: &str) {
        self.bump_session_gen();
        let detail = format!(
            "蜜罐诱饵条目「{}」在电脑端被尝试查看或复制，系统已立即擦除内存并自动锁屏！",
            svc_title
        );
        if let (Some(meta), Some(sess)) = (self.meta.clone(), self.session.as_mut()) {
            if let Ok(ak) = sess.with_ring(|r| Ok(r.auth_key)) {
                let tok = self.cf_token.as_ref().map(|(t, _)| t.clone());
                vault::report_security_event_bg(meta, ak, tok, "honey_tripwire".into(), detail.clone());
            }
        }
        self.lock_vault();
        self.auth_error = detail;
    }

    fn trip_runtime_tamper(&mut self, reason: &str) {
        self.bump_session_gen();
        self.runtime_integrity_ok = false;
        if let (Some(meta), Some(sess)) = (self.meta.clone(), self.session.as_mut()) {
            if let Ok(ak) = sess.with_ring(|r| Ok(r.auth_key)) {
                let tok = self.cf_token.as_ref().map(|(t, _)| t.clone());
                vault::report_security_event_bg(meta, ak, tok, "runtime_tamper".into(), reason.to_string());
            }
        }
        self.lock_vault();
        self.auth_error = reason.to_string();
    }

    fn enter_duress_mode(&mut self, meta: VaultMeta) {
        self.bump_session_gen();
        self.clear_inflight_flags();
        // Silently report duress event to Cloudflare (which bumps session_version & alerts Android)
        // before shredding local DPAPI keys so real secrets are completely unreachable.
        if let Ok(ak) = platform::dpapi_load_auth_key() {
            vault::report_security_event_bg(
                meta,
                ak,
                None,
                "duress_triggered".into(),
                "电脑端检测到胁迫密码输入：已展示伪装诱饵密码库并粉碎本机快捷密钥，全网会话已强制吊销".into(),
            );
        }
        let _ = platform::dpapi_clear_secret_key();
        let _ = platform::dpapi_clear_auth_key();
        self.has_dpapi = false;
        self.has_dpapi_auth_key = false;

        let decoys = vault::build_decoy_services();
        let sums: Vec<VaultServiceSummary> = decoys
            .iter()
            .map(|svc| VaultServiceSummary {
                id: svc.id.clone(),
                category: svc.category.clone(),
                title: svc.title.clone(),
                url: svc.url.clone(),
                favorite: svc.favorite,
                is_honeypot: false,
                trashed_at: None,
                accounts: svc
                    .accounts
                    .iter()
                    .map(|a| vault::AccountSummary {
                        id: a.id.clone(),
                        label: a.label.clone(),
                        username: a.username.clone(),
                        has_password: !a.password.is_empty(),
                        strength_score: vault::evaluate_strength(&a.password).0,
                        has_totp: !a.totp_secret.is_empty(),
                        has_notes: !a.notes.is_empty(),
                        history_count: 0,
                    })
                    .collect(),
                updated_at: svc.updated_at,
            })
            .collect();
        self.selected_service_id = sums.first().map(|s| s.id.clone());
        self.selected_account_id = sums.first().and_then(|s| s.accounts.first()).map(|a| a.id.clone());
        self.decoy_services = decoys;
        self.summaries = sums;
        self.records.clear();
        self.session = None;
        self.duress_mode = true;
        self.master_password.zeroize();
        self.secret_key.zeroize();
        self.sync_status_text = "双端已零知识实时同步".into();
        self.set_toast("本地解锁成功（0 WebView / 物理内存加密保护中）");
    }

    fn toggle_theme(&mut self) {
        self.dark_mode = !self.dark_mode;
        vault::save_ui_prefs(self.seed.key(), self.dark_mode);
        if self.raw_hwnd != 0 {
            platform::set_titlebar_dark_mode(self.raw_hwnd, self.dark_mode);
        }
    }

    fn regenerate_preview(&mut self) {
        self.gen_preview = if self.gen_passphrase_mode {
            vault::generate_passphrase(self.gen_word_count, self.gen_capitalize)
        } else {
            vault::generate_password(self.gen_len, self.gen_upper, self.gen_lower, self.gen_num, self.gen_sym)
        };
    }

    fn compute_health_metrics(&self) -> (u32, usize, usize, usize, usize) {
        let mut total_logins = 0usize;
        let mut weak_count = 0usize;
        let mut no2fa_count = 0usize;
        let mut score_sum = 0u32;
        for svc in self.summaries.iter().filter(|s| s.trashed_at.is_none() && s.category == "login") {
            for acc in &svc.accounts {
                if acc.has_password {
                    total_logins += 1;
                    let pct = match acc.strength_score {
                        0 => 28,
                        1 => 52,
                        2 => 74,
                        3 => 90,
                        _ => 98,
                    };
                    score_sum += pct;
                    if acc.strength_score <= 1 {
                        weak_count += 1;
                    }
                    if !acc.has_totp {
                        no2fa_count += 1;
                    }
                }
            }
        }
        let breached_count = self.breach_hits.as_ref().map(|h| h.len()).unwrap_or(0);
        let avg = if total_logins > 0 { score_sum / total_logins as u32 } else { 100 };
        let penalty = (weak_count as u32 * 8) + (breached_count as u32 * 14) + (no2fa_count as u32 * 2);
        let health = avg.saturating_sub(penalty).min(100);
        (health, weak_count, no2fa_count, breached_count, total_logins)
    }

    fn lock_vault(&mut self) {
        self.bump_session_gen();
        self.clear_inflight_flags();
        self.session = None;
        self.duress_mode = false;
        self.decoy_services.clear();
        self.pending_approval = None;
        self.cf_token = None;
        self.jit_revealed = None;
        self.form.zeroize_secrets();
        self.master_password.zeroize();
        self.duress_pw_input.zeroize();
        self.summaries.clear();
        self.selected_service_id = None;
        self.selected_account_id = None;
        self.editing = false;
        self.clipboard_until = None;
        self.clipboard_seq = None;
        platform::clear_clipboard();
        self.set_toast("已擦除物理内存密钥并锁定密码库");
    }

    fn sign_out_account(&mut self) {
        self.bump_session_gen();
        self.clear_inflight_flags();
        self.session = None;
        self.duress_mode = false;
        self.decoy_services.clear();
        self.pending_approval = None;
        self.cf_token = None;
        self.jit_revealed = None;
        self.form.zeroize_secrets();
        self.master_password.zeroize();
        self.secret_key.zeroize();
        self.duress_pw_input.zeroize();
        self.records.clear();
        self.bump_local_records_version();
        self.summaries.clear();
        self.selected_service_id = None;
        self.selected_account_id = None;
        self.editing = false;
        self.meta = None;
        self.has_dpapi = false;
        self.has_dpapi_auth_key = false;
        self.manual_sk_override = false;
        self.auth_error.clear();
        self.setup_mode = SetupMode::Restore;
        self.clipboard_until = None;
        self.clipboard_seq = None;
        vault::clear_local_account();
        platform::clear_clipboard();
        self.set_toast("已安全退出当前账号并擦除本机密钥（云端密文已保留）");
    }

    fn do_auto_sync(&mut self) {
        let should = self.meta.as_ref().map(|m| m.auto_sync).unwrap_or(false);
        if !should {
            return;
        }
        self.spawn_bg_sync(false);
    }

    /// Launches a 100% non-blocking background push+pull+merge sync job on the persistent vault worker (< 1ms on UI thread).
    fn spawn_bg_sync(&mut self, show_toast_on_done: bool) {
        if self.sync_in_flight {
            // Another sync is already in-flight; queue an immediate follow-up so dirty edits are never missed!
            self.sync_pending_rerun = true;
            if show_toast_on_done {
                self.sync_manual_toast = true;
            }
            return;
        }
        if self.rekey_in_flight || self.purge_in_flight {
            return;
        }
        let (Some(meta), Some(sess)) = (self.meta.clone(), self.session.as_mut()) else {
            return;
        };
        let Ok(worker_sess) = sess.clone_sealed() else {
            return;
        };
        let cached_token = self
            .cf_token
            .as_ref()
            .and_then(|(t, exp)| if Instant::now() < *exp { Some(t.clone()) } else { None });
        let local_records = self.records.clone();
        let has_dirty = local_records.iter().any(|r| r.dirty || r.revision == 0);

        if show_toast_on_done {
            self.sync_manual_toast = true;
            self.sync_status_text = "正在后台加密同步...".into();
        } else if has_dirty {
            self.sync_status_text = "正在静默同步变更...".into();
        }

        let cmd = VaultWorkerCmd::BgSync {
            gen: self.session_gen,
            base_version: self.local_records_version,
            meta,
            session: worker_sess,
            cached_token,
            local_records,
        };
        if self.worker_tx.send(cmd).is_ok() {
            self.sync_in_flight = true;
            self.last_bg_sync = Instant::now();
        }
    }

    /// Non-blocking 5-second background sync scheduler (zero record decryptions & zero disk writes on render thread).
    fn poll_background_sync(&mut self) {
        let auto_on = self.meta.as_ref().map(|m| m.auto_sync).unwrap_or(false);
        if !auto_on
            || self.session.is_none()
            || self.sync_in_flight
            || self.rekey_in_flight
            || self.purge_in_flight
            || self.last_bg_sync.elapsed() < Duration::from_secs(5)
        {
            return;
        }
        self.spawn_bg_sync(false);
    }

    /// Drains all pending events from the dedicated security sentinel thread without blocking the render thread.
    fn poll_sentinel_events(&mut self) {
        while let Ok(ev) = self.sentinel_rx.try_recv() {
            self.handle_sentinel_event(ev);
        }
    }

    fn handle_sentinel_event(&mut self, ev: SentinelEvent) {
        match ev {
            SentinelEvent::CaptureThreats(threats) => {
                self.capture_threats = threats;
                if !self.capture_threats.is_empty() {
                    self.jit_revealed = None;
                }
            }
            SentinelEvent::RuntimeAudit {
                debugger_detected,
                suspicious_dlls,
            } => {
                self.shield.debugger_detected = debugger_detected;
                if !self.baseline_dlls_initialized {
                    self.baseline_dlls = suspicious_dlls.clone();
                    self.shield.suspicious_dlls = suspicious_dlls.clone();
                    self.baseline_dlls_initialized = true;
                }
                if self.session.is_some() && !self.duress_mode {
                    if debugger_detected {
                        self.trip_runtime_tamper(
                            "主动防御拦截：检测到外部调试器附加到本进程，已立即擦除内存密钥并锁屏！",
                        );
                        return;
                    }
                    let new_injected: Vec<String> = suspicious_dlls
                        .iter()
                        .filter(|d| !self.baseline_dlls.contains(*d))
                        .cloned()
                        .collect();
                    if !new_injected.is_empty() {
                        self.shield.suspicious_dlls = suspicious_dlls;
                        self.trip_runtime_tamper(&format!(
                            "主动防御拦截：检测到运行期新注入的非受信 DLL（{}），已立即擦除内存并锁屏！",
                            new_injected[0]
                        ));
                        return;
                    }
                }
            }
            SentinelEvent::ExeSha256(Some(hash)) => {
                if let Some(ref base) = self.exe_sha256_baseline {
                    if base != &hash && self.session.is_some() && !self.duress_mode {
                        self.trip_runtime_tamper(
                            "主动防御拦截：检测到程序可执行文件在磁盘上被篡改，已擦除内存并锁屏！",
                        );
                    }
                } else {
                    self.exe_sha256_baseline = Some(hash);
                }
            }
            SentinelEvent::ExeSha256(None) => {}
        }
    }

    /// Drains all completed results from the persistent vault worker thread and discards stale generations.
    fn poll_worker_results(&mut self) {
        while let Ok(res) = self.worker_rx.try_recv() {
            self.handle_worker_result(res);
        }
    }

    fn handle_worker_result(&mut self, res: VaultWorkerResult) {
        if res.gen() != self.session_gen {
            // Stale response from a previous locked/signed-out/tripped session: drop & zeroize immediately!
            return;
        }
        match res {
            VaultWorkerResult::RestoreFromCloud { result, .. } => {
                self.auth_in_flight = false;
                self.auth_busy_label.clear();
                match result {
                    Ok((meta, sess, recs, sums, has_dpapi, has_dpapi_auth_key)) => {
                        self.selected_service_id = sums.first().map(|s| s.id.clone());
                        self.selected_account_id = sums
                            .first()
                            .and_then(|s| s.accounts.first())
                            .map(|a| a.id.clone());
                        self.meta = Some(meta);
                        self.records = recs;
                        self.bump_local_records_version();
                        self.summaries = sums;
                        self.session = Some(sess);
                        self.has_dpapi = has_dpapi;
                        self.has_dpapi_auth_key = has_dpapi_auth_key;
                        self.master_password.zeroize();
                        self.secret_key.zeroize();
                        self.last_sync_success = Some(Instant::now());
                        self.sync_online = true;
                        self.sync_status_text = "双端已零知识加密同步".into();
                        self.set_toast(format!("已从 Cloudflare 恢复 {} 个加密服务", self.summaries.len()));
                    }
                    Err(e) => self.auth_error = e,
                }
            }
            VaultWorkerResult::CreateVault { result, .. } => {
                self.auth_in_flight = false;
                self.auth_busy_label.clear();
                match result {
                    Ok((meta, sess, sync_status, toast_msg, has_dpapi, has_dpapi_auth_key)) => {
                        self.sync_status_text = sync_status;
                        self.meta = Some(meta);
                        self.records = Vec::new();
                        self.bump_local_records_version();
                        self.summaries = Vec::new();
                        self.session = Some(sess);
                        self.has_dpapi = has_dpapi;
                        self.has_dpapi_auth_key = has_dpapi_auth_key;
                        self.master_password.zeroize();
                        self.secret_key.zeroize();
                        self.set_toast(toast_msg);
                    }
                    Err(e) => self.auth_error = e,
                }
            }
            VaultWorkerResult::UnlockVault { outcome, .. } => {
                self.auth_in_flight = false;
                self.auth_busy_label.clear();
                match outcome {
                    UnlockOutcome::DuressTriggered(meta) => {
                        self.enter_duress_mode(meta);
                    }
                    UnlockOutcome::CanaryFailed => {
                        let (fails, cd_until, destroyed) = vault::record_unlock_failure(&mut self.lockout);
                        if destroyed {
                            self.sign_out_account();
                            self.auth_error =
                                "已触发防暴力破解自毁保护：连续输错 10 次密码，本机密钥与离线缓存已彻底粉碎（云端密文安全无损）！"
                                    .into();
                        } else if cd_until > vault::now_ms() {
                            let rem_s = ((cd_until - vault::now_ms() + 999) / 1000).max(1);
                            let left = 10u32.saturating_sub(fails);
                            self.auth_error = if self.lockout.self_destruct_enabled {
                                format!(
                                    "主密码或密钥错误（第 {} 次）：已触发 {} 秒指数冷却，再错 {} 次将自动粉碎本机缓存",
                                    fails, rem_s, left
                                )
                            } else {
                                format!("主密码或密钥错误（第 {} 次）：已触发 {} 秒安全冷却", fails, rem_s)
                            };
                        } else {
                            self.auth_error = format!("主密码或 Secret Key 不正确，本地认证失败（第 {} 次）", fails);
                        }
                    }
                    UnlockOutcome::NeedsPhoneApproval {
                        handle,
                        session,
                        meta,
                        records,
                        summaries,
                        has_dpapi_auth_key,
                    } => {
                        vault::reset_lockout_state(&mut self.lockout);
                        self.has_dpapi_auth_key = has_dpapi_auth_key;
                        self.master_password.zeroize();
                        self.secret_key.zeroize();
                        self.pending_approval = Some(PendingPhoneApproval {
                            title: "等待 Android 手机端扫脸 / 锁屏批准".into(),
                            detail: "请打开手机端 AegisVault →「批准」页并验证扫脸/锁屏密码放行本次解锁".into(),
                            handle,
                            action: PendingApprovalAction::UnlockVault {
                                session,
                                meta,
                                records,
                                summaries,
                            },
                            last_poll: Instant::now(),
                            created_at: Instant::now(),
                            poll_rx: None,
                        });
                    }
                    UnlockOutcome::Unlocked {
                        meta,
                        session,
                        records,
                        summaries,
                        has_dpapi,
                        has_dpapi_auth_key,
                    } => {
                        vault::reset_lockout_state(&mut self.lockout);
                        self.meta = Some(meta);
                        self.selected_service_id = summaries
                            .iter()
                            .find(|s| s.trashed_at.is_none())
                            .map(|s| s.id.clone());
                        self.selected_account_id = summaries
                            .iter()
                            .find(|s| s.trashed_at.is_none())
                            .and_then(|s| s.accounts.first())
                            .map(|a| a.id.clone());
                        self.records = records;
                        self.bump_local_records_version();
                        self.summaries = summaries;
                        self.session = Some(session);
                        self.has_dpapi = has_dpapi;
                        self.has_dpapi_auth_key = has_dpapi_auth_key;
                        self.master_password.zeroize();
                        self.secret_key.zeroize();
                        self.set_toast("本地解锁成功（0 WebView / 物理内存加密保护中）");
                        self.do_auto_sync();
                    }
                    UnlockOutcome::Error(e) => self.auth_error = e,
                }
            }
            VaultWorkerResult::RemotePhoneLogin { result, .. } => {
                self.auth_in_flight = false;
                self.auth_busy_label.clear();
                match result {
                    Ok((meta, handle, secrets)) => {
                        self.master_password.zeroize();
                        self.secret_key.zeroize();
                        self.pending_approval = Some(PendingPhoneApproval {
                            title: "等待手机扫脸授权登录".into(),
                            detail: "请打开同账号手机端 AegisVault →「批准」页，扫脸或输入锁屏密码即可一键免密解锁电脑端"
                                .into(),
                            handle,
                            action: PendingApprovalAction::RemotePhoneLogin { meta, secrets },
                            last_poll: Instant::now(),
                            created_at: Instant::now(),
                            poll_rx: None,
                        });
                    }
                    Err(e) => self.auth_error = e,
                }
            }
            VaultWorkerResult::BgSync {
                base_version,
                result,
                ..
            } => {
                self.sync_in_flight = false;
                let want_toast = std::mem::take(&mut self.sync_manual_toast);
                match result {
                    Ok(done) => {
                        self.cf_token = Some((done.token, Instant::now() + Duration::from_secs(60 * 60 * 10)));
                        self.last_sync_success = Some(Instant::now());
                        self.sync_online = true;

                        if base_version != self.local_records_version {
                            // Preserve concurrent local edits made while the background sync was in flight!
                            self.sync_pending_rerun = false;
                            self.sync_status_text = "检测到本地新变更，正在重新同步...".into();
                            self.spawn_bg_sync(want_toast);
                            return;
                        }

                        if let Some(m) = self.meta.as_mut() {
                            if done.max_accepted_updated_at > m.last_pull_since {
                                m.last_pull_since = done.max_accepted_updated_at;
                                let _ = vault::save_meta(m);
                            }
                        }

                        self.records = done.records;
                        if done.remote_changed {
                            if let Some(sums) = done.summaries {
                                self.summaries = sums;
                                if self.selected_service_id.is_none() {
                                    self.selected_service_id = self
                                        .summaries
                                        .iter()
                                        .find(|s| s.trashed_at.is_none())
                                        .map(|s| s.id.clone());
                                    self.selected_account_id = self
                                        .summaries
                                        .iter()
                                        .find(|s| s.trashed_at.is_none())
                                        .and_then(|s| s.accounts.first())
                                        .map(|a| a.id.clone());
                                }
                            }
                            self.sync_status_text = "刚刚从云端同步最新数据".into();
                            if !want_toast {
                                self.set_toast("已自动同步手机端/云端最新账密");
                            }
                        } else {
                            self.sync_status_text = "双端已零知识实时同步".into();
                        }

                        if want_toast {
                            let active_n = self.records.iter().filter(|r| !r.deleted).count();
                            self.set_toast(format!("已同步 {} 条三层密文记录", active_n));
                        }

                        if std::mem::take(&mut self.sync_pending_rerun) {
                            self.spawn_bg_sync(false);
                        }
                    }
                    Err(e) => {
                        self.sync_online = false;
                        if e.contains("revoked") || e.contains("kill-switch") {
                            let _ = platform::dpapi_clear_auth_key();
                            self.has_dpapi_auth_key = false;
                            self.lock_vault();
                            self.auth_error =
                                "已收到手机端远程一键熔断指令：本机物理内存已立即擦除，快捷登录凭证已销毁！请使用主密码重新验证。"
                                    .into();
                            return;
                        }
                        if e.contains("401") || e.contains("Unauthorized") || e.contains("expired") {
                            self.cf_token = None;
                            self.last_bg_sync = Instant::now() - Duration::from_secs(5);
                        }
                        self.sync_status_text = "离线缓存模式（联网自动重连）".into();
                        if want_toast {
                            self.set_toast(format!("同步失败: {}", e));
                        }
                    }
                }
            }
            VaultWorkerResult::BreachAudit { result, .. } => {
                self.breach_audit_in_flight = false;
                match result {
                    Ok(hits) => {
                        let n = hits.len();
                        self.breach_hits = Some(hits);
                        self.set_toast(if n == 0 {
                            "全部密码安全，未命中任何已知历史拖库！".into()
                        } else {
                            format!("发现 {} 个密码曾出现在历史拖库中，建议尽快升级", n)
                        });
                    }
                    Err(e) => self.set_toast(e),
                }
            }
            VaultWorkerResult::CreatePhoneApproval {
                modal_title,
                modal_detail,
                action,
                result,
                ..
            } => {
                self.approval_create_in_flight = false;
                match result {
                    Ok(handle) => {
                        self.pending_approval = Some(PendingPhoneApproval {
                            title: modal_title,
                            detail: modal_detail,
                            handle,
                            action,
                            last_poll: Instant::now(),
                            created_at: Instant::now(),
                            poll_rx: None,
                        });
                    }
                    Err(e) => {
                        if matches!(action, PendingApprovalAction::DisablePhoneApproval) {
                            self.set_toast(format!("无法发起关闭审批（已保持保护开启）: {}", e));
                        } else {
                            self.set_toast(format!("发起手机审批失败: {}", e));
                        }
                    }
                }
            }
            VaultWorkerResult::RekeyAndSync {
                from_phone_approval,
                result,
                ..
            } => {
                self.rekey_in_flight = false;
                match result {
                    Ok((next_meta, new_sess, next_records, sums, synced)) => {
                        self.meta = Some(next_meta);
                        self.session = Some(new_sess);
                        self.records = next_records;
                        self.bump_local_records_version();
                        self.summaries = sums;
                        self.cf_token = None;
                        self.rekey_new_pw.zeroize();
                        self.rekey_manual_sk.zeroize();
                        self.set_toast(match (from_phone_approval, synced) {
                            (true, true) => "手机端批准通过，主密码已修改并原子同步到 Cloudflare！",
                            (true, false) => "手机端批准通过，本地主密码已修改并完成全库重加密",
                            (false, true) => "主密码已修改并原子同步到 Cloudflare！",
                            (false, false) => "本地主密码已修改并完成全库重加密",
                        });
                    }
                    Err(e) => self.set_toast(format!("改密失败: {}", e)),
                }
            }
            VaultWorkerResult::PurgeCloudTombstones { result, .. } => {
                self.purge_in_flight = false;
                match result {
                    Ok((n, purged_records)) => {
                        self.records = purged_records;
                        self.bump_local_records_version();
                        self.set_toast(format!("已从 Cloudflare D1 物理清理 {} 条墓碑", n));
                    }
                    Err(e) => self.set_toast(format!("清理失败: {}", e)),
                }
            }
            VaultWorkerResult::SetDuressPassword { result, .. } => {
                self.duress_save_in_flight = false;
                match result {
                    Ok(h) => {
                        if let Some(meta) = self.meta.as_mut() {
                            meta.duress_hash = h;
                            let _ = vault::save_meta(meta);
                            self.duress_pw_input.zeroize();
                            self.set_toast("胁迫密码已通过 Argon2id 哈希保存（不会明文落盘）");
                        }
                    }
                    Err(e) => self.set_toast(format!("设置失败: {}", e)),
                }
            }
        }
    }

    fn dispatch_phone_approval(
        &mut self,
        title: &str,
        detail: &str,
        modal_title: &str,
        modal_detail: &str,
        action: PendingApprovalAction,
    ) {
        if self.approval_create_in_flight || self.pending_approval.is_some() {
            return;
        }
        let (Some(meta), Some(sess)) = (self.meta.clone(), self.session.as_mut()) else {
            return;
        };
        let Ok(worker_sess) = sess.clone_sealed() else {
            return;
        };
        let cmd = VaultWorkerCmd::CreatePhoneApproval {
            gen: self.session_gen,
            meta,
            session: worker_sess,
            title: title.to_string(),
            detail: detail.to_string(),
            modal_title: modal_title.to_string(),
            modal_detail: modal_detail.to_string(),
            action,
        };
        if self.worker_tx.send(cmd).is_ok() {
            self.approval_create_in_flight = true;
            self.set_toast("正在向手机端发起零知识协同审批请求...");
        }
    }

    fn dispatch_rekey_and_sync(
        &mut self,
        new_master_pw: String,
        manual_sk: String,
        from_phone_approval: bool,
    ) {
        if self.rekey_in_flight {
            return;
        }
        let (Some(meta), Some(sess)) = (self.meta.clone(), self.session.as_mut()) else {
            return;
        };
        let Ok(worker_sess) = sess.clone_sealed() else {
            return;
        };
        let cmd = VaultWorkerCmd::RekeyAndSync {
            gen: self.session_gen,
            meta,
            session: worker_sess,
            records: self.records.clone(),
            new_master_pw,
            manual_sk,
            has_dpapi: self.has_dpapi,
            from_phone_approval,
        };
        if self.worker_tx.send(cmd).is_ok() {
            self.rekey_in_flight = true;
            self.set_toast("正在后台派生新密钥并全库重加密，界面可继续响应...");
        }
    }

    fn render_vkb(&mut self, ui: &mut egui::Ui, p: &M3Palette, target: &mut String) {
        Frame::none()
            .fill(p.surface_container)
            .rounding(Rounding::same(16.0))
            .inner_margin(Margin::same(12.0))
            .show(ui, |ui| {
                ui.horizontal(|ui| {
                    ui.label(RichText::new("防全局键盘 Hook 安全键盘").size(11.5).strong().color(p.text));
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        if m3::surface_pill_btn(ui, p, "退格").clicked() {
                            target.pop();
                        }
                        if m3::surface_pill_btn(ui, p, "打乱").clicked() {
                            self.vkb_keys = shuffled_keypad(self.vkb_upper);
                        }
                        if m3::surface_pill_btn(ui, p, if self.vkb_upper { "大写" } else { "小写" }).clicked() {
                            self.vkb_upper = !self.vkb_upper;
                            self.vkb_keys = shuffled_keypad(self.vkb_upper);
                        }
                    });
                });
                ui.add_space(6.0);
                egui::Grid::new("vkb_grid").spacing([4.0, 4.0]).show(ui, |ui| {
                    for (idx, ch) in self.vkb_keys.iter().enumerate() {
                        if ui
                            .add_sized(
                                [30.0, 28.0],
                                egui::Button::new(RichText::new(ch.to_string()).size(12.5).color(p.text))
                                    .fill(p.surface_lowest)
                                    .stroke(Stroke::new(0.75_f32, p.outline_variant))
                                    .rounding(Rounding::same(8.0)),
                            )
                            .clicked()
                        {
                            target.push(*ch);
                        }
                        if (idx + 1) % 10 == 0 {
                            ui.end_row();
                        }
                    }
                });
            });
    }

    fn render_seed_swatches(&mut self, ui: &mut egui::Ui, p: &M3Palette) {
        Frame::none()
            .fill(p.surface_lowest)
            .stroke(Stroke::new(0.75_f32, p.outline_variant))
            .rounding(Rounding::same(999.0))
            .inner_margin(Margin::symmetric(8.0, 4.0))
            .show(ui, |ui| {
                ui.horizontal(|ui| {
                    ui.spacing_mut().item_spacing.x = 6.0;
                    for s in M3Seed::ALL {
                        let active = self.seed == s;
                        let (rect, resp) = ui.allocate_exact_size(Vec2::splat(16.0), Sense::click());
                        let c = rect.center();
                        if active {
                            ui.painter().circle_stroke(c, 8.0, Stroke::new(1.5_f32, p.primary));
                        }
                        ui.painter().circle_filled(c, if active { 5.8 } else { 6.5 }, s.swatch());
                        if resp.on_hover_text(format!("Material You 取色：{}", s.label())).clicked() {
                            self.seed = s;
                            vault::save_ui_prefs(self.seed.key(), self.dark_mode);
                        }
                    }
                });
            });
    }

    fn handle_auth_submit(&mut self) {
        if self.auth_in_flight {
            return;
        }
        self.auth_error.clear();
        let now = vault::now_ms();
        if self.meta.is_some() && self.lockout.cooldown_until_ms > now {
            let rem_s = ((self.lockout.cooldown_until_ms - now + 999) / 1000).max(1);
            self.auth_error = format!(
                "防暴力破解冷却中：请等待 {} 秒后再试（已连续失败 {} 次）",
                rem_s, self.lockout.failed_attempts
            );
            return;
        }
        if self.master_password.len() < 8 {
            self.auth_error = "主密码至少需要 8 位字符".into();
            return;
        }
        let using_dpapi = self.meta.is_some() && self.has_dpapi && !self.manual_sk_override;
        if !using_dpapi && self.secret_key.trim().is_empty() {
            self.auth_error = "请输入本地 256-bit Secret Key".into();
            return;
        }

        if self.meta.is_none() {
            if self.email.trim().is_empty() {
                self.auth_error = "请输入邮箱标识".into();
                return;
            }
            if self.setup_mode == SetupMode::Restore {
                let cmd = VaultWorkerCmd::RestoreFromCloud {
                    gen: self.session_gen,
                    email: self.email.clone(),
                    server_url: self.server_url.clone(),
                    master_pw: self.master_password.clone(),
                    secret_key: self.secret_key.clone(),
                    save_dpapi: self.save_dpapi,
                };
                if self.worker_tx.send(cmd).is_ok() {
                    self.auth_in_flight = true;
                    self.auth_busy_label = "正在派生密钥并从云端同步还原...".into();
                }
            } else {
                let cmd = VaultWorkerCmd::CreateVault {
                    gen: self.session_gen,
                    email: self.email.clone(),
                    server_url: self.server_url.clone(),
                    master_pw: self.master_password.clone(),
                    secret_key: self.secret_key.clone(),
                    save_dpapi: self.save_dpapi,
                };
                if self.worker_tx.send(cmd).is_ok() {
                    self.auth_in_flight = true;
                    self.auth_busy_label = "正在派生密钥并注册零知识账号...".into();
                }
            }
        } else if let Some(meta) = self.meta.clone() {
            let cmd = VaultWorkerCmd::UnlockVault {
                gen: self.session_gen,
                meta,
                master_pw: self.master_password.clone(),
                secret_key: if using_dpapi {
                    String::new()
                } else {
                    self.secret_key.clone()
                },
                using_dpapi,
                save_dpapi: self.save_dpapi,
            };
            if self.worker_tx.send(cmd).is_ok() {
                self.auth_in_flight = true;
                self.auth_busy_label = "正在安全派生密钥并解锁保险库...".into();
            }
        }
    }

    /// Initiates 1-click zero-knowledge X25519 passwordless login approved by the same-account Android phone.
    fn handle_remote_phone_login(&mut self) {
        if self.auth_in_flight {
            return;
        }
        self.auth_error.clear();
        let Some(meta) = self.meta.clone() else {
            return;
        };
        let cmd = VaultWorkerCmd::RemotePhoneLogin {
            gen: self.session_gen,
            meta,
        };
        if self.worker_tx.send(cmd).is_ok() {
            self.auth_in_flight = true;
            self.auth_busy_label = "正在发起手机扫脸一键授权请求...".into();
        }
    }

    // =========================================================================
    // AUTH / LOCK SCREEN (Material Design 3 Elevated Dialog Surface)
    // =========================================================================
    fn show_auth_screen(&mut self, ctx: &egui::Context, p: &M3Palette) {
        egui::CentralPanel::default()
            .frame(Frame::none().fill(p.surface))
            .show(ctx, |ui| {
                egui::ScrollArea::vertical().show(ui, |ui| {
                    ui.vertical_centered(|ui| {
                        ui.add_space(40.0);
                        ui.allocate_ui_with_layout(
                            Vec2::new(430.0, 0.0),
                            egui::Layout::top_down(egui::Align::Min),
                            |ui| {
                                Frame::none()
                                    .fill(p.surface_low)
                                    .stroke(Stroke::new(0.75_f32, p.outline_variant))
                                    .rounding(Rounding::same(28.0))
                                    .shadow(p.card_shadow)
                                    .inner_margin(Margin::symmetric(28.0, 26.0))
                                    .show(ui, |ui| {
                                        ui.vertical_centered(|ui| {
                                            Frame::none()
                                                .fill(p.primary_container)
                                                .rounding(Rounding::same(18.0))
                                                .inner_margin(Margin::same(12.0))
                                                .show(ui, |ui| {
                                                    if let Some(ref tex) = self.app_icon_tex {
                                                        ui.add(egui::Image::new(tex).fit_to_exact_size(Vec2::splat(36.0)));
                                                    } else {
                                                        m3::draw_icon(ui, IconKind::Shield, 30.0, p.on_primary_container);
                                                    }
                                                });
                                            ui.add_space(12.0);
                                            let title = if self.meta.is_some() {
                                                "解锁 AegisVault"
                                            } else if self.setup_mode == SetupMode::Restore {
                                                "登录已有账号"
                                            } else {
                                                "注册零知识账号"
                                            };
                                            ui.label(RichText::new(title).size(22.0).strong().color(p.text));
                                            ui.add_space(4.0);
                                            let sub = if let Some(ref m) = self.meta {
                                                format!("当前账号：{} · 物理内存加密保护中", m.email)
                                            } else if self.setup_mode == SetupMode::Restore {
                                                "输入已注册的邮箱、主密码与根密钥，从云端同步还原".into()
                                            } else {
                                                "自动注册 Cloudflare 零知识账号，手机与电脑同步可用".into()
                                            };
                                            ui.label(RichText::new(sub).size(12.0).color(p.text_muted));
                                        });
                                        ui.add_space(18.0);

                                        if self.meta.is_none() {
                                            if let Some(is_create) = m3::segmented_pill(
                                                ui,
                                                p,
                                                "注册新账号",
                                                "登录已有账号",
                                                self.setup_mode == SetupMode::Create,
                                            ) {
                                                self.setup_mode = if is_create { SetupMode::Create } else { SetupMode::Restore };
                                                if is_create && self.secret_key.is_empty() {
                                                    self.secret_key = vault::generate_secret_key();
                                                } else if !is_create {
                                                    self.secret_key.clear();
                                                }
                                                self.auth_error.clear();
                                            }
                                            ui.add_space(14.0);

                                            ui.label(RichText::new("账号邮箱").size(12.0).strong().color(p.text_muted));
                                            m3::m3_input(ui, p, &mut self.email, "name@example.com", false, false);
                                            ui.add_space(10.0);

                                            if self.setup_mode == SetupMode::Restore {
                                                ui.label(RichText::new("Cloudflare 同步地址").size(12.0).strong().color(p.text_muted));
                                                m3::m3_input(ui, p, &mut self.server_url, DEFAULT_CF_URL, false, true);
                                                ui.add_space(10.0);
                                            }
                                        }

                                        let using_dpapi = self.meta.is_some() && self.has_dpapi && !self.manual_sk_override;
                                        if using_dpapi {
                                            Frame::none()
                                                .fill(p.primary_container)
                                                .rounding(Rounding::same(14.0))
                                                .inner_margin(Margin::symmetric(12.0, 9.0))
                                                .show(ui, |ui| {
                                                    ui.horizontal(|ui| {
                                                        m3::draw_icon(ui, IconKind::Shield, 15.0, p.on_primary_container);
                                                        ui.label(RichText::new("DPAPI 已硬件托管根密钥，仅需输入主密码").color(p.on_primary_container).strong().size(12.0));
                                                        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                                                            if ui.link(RichText::new("手动").size(11.5).color(p.primary)).clicked() {
                                                                self.manual_sk_override = true;
                                                            }
                                                        });
                                                    });
                                                });
                                            ui.add_space(12.0);
                                        } else {
                                            ui.horizontal(|ui| {
                                                ui.label(RichText::new("256-bit Secret Key（本地根密钥）").size(12.0).strong().color(p.text_muted));
                                                if self.meta.is_none() && self.setup_mode == SetupMode::Create {
                                                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                                                        if ui.link(RichText::new("导出恢复卡").size(11.5).color(p.primary)).clicked() {
                                                            if let Some(path) = rfd::FileDialog::new().set_file_name("AegisVault-Emergency-Kit.txt").save_file() {
                                                                let content = format!(
                                                                    "AegisVault 紧急恢复卡\n账号: {}\nSecret Key: {}\n请离线妥善保存！\n",
                                                                    self.email, self.secret_key
                                                                );
                                                                let _ = std::fs::write(path, content);
                                                                self.set_toast("紧急恢复卡已保存");
                                                            }
                                                        }
                                                        if ui.link(RichText::new("复制").size(11.5).color(p.primary)).clicked() {
                                                            let sk = self.secret_key.clone();
                                                            self.copy_secret_tracked(&sk, "Secret Key");
                                                        }
                                                    });
                                                }
                                            });
                                            let is_create = self.meta.is_none() && self.setup_mode == SetupMode::Create;
                                            m3::m3_input(ui, p, &mut self.secret_key, "A3-XXXXXX-XXXXXX-...", !is_create, true);

                                            if self.meta.is_none() && self.setup_mode == SetupMode::Restore {
                                                ui.add_space(6.0);
                                                ui.collapsing(RichText::new("用 2 份 Shamir 恢复碎片还原 Secret Key").size(12.0).color(p.text_muted), |ui| {
                                                    m3::m3_input(ui, p, &mut self.restore_shard_a, "碎片 A (AEGIS-SHARD-1OF3-...)", false, true);
                                                    m3::m3_input(ui, p, &mut self.restore_shard_b, "碎片 B (AEGIS-SHARD-2OF3-...)", false, true);
                                                    if m3::tonal_btn(ui, p, "还原并填入", false).clicked() {
                                                        match shamir::combine_shares(&self.restore_shard_a, &self.restore_shard_b) {
                                                            Ok(sk) => {
                                                                self.secret_key = sk;
                                                                self.restore_shard_a.clear();
                                                                self.restore_shard_b.clear();
                                                                self.set_toast("已从 2 份碎片成功还原 Secret Key");
                                                            }
                                                            Err(e) => self.auth_error = e,
                                                        }
                                                    }
                                                });
                                            }
                                            ui.add_space(10.0);
                                        }

                                        ui.horizontal(|ui| {
                                            ui.label(RichText::new("主密码").size(12.0).strong().color(p.text_muted));
                                            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                                                if ui.link(RichText::new(if self.show_vkb_auth { "收起安全键盘" } else { "防Hook安全键盘" }).size(11.5).color(p.primary)).clicked() {
                                                    self.show_vkb_auth = !self.show_vkb_auth;
                                                    self.vkb_keys = shuffled_keypad(self.vkb_upper);
                                                }
                                            });
                                        });
                                        let pw_resp = m3::m3_input(ui, p, &mut self.master_password, "至少 8 位强密码", true, false);
                                        if !self.auth_in_flight && pw_resp.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter)) {
                                            self.handle_auth_submit();
                                        }

                                        if self.show_vkb_auth {
                                            ui.add_space(8.0);
                                            let mut pw = std::mem::take(&mut self.master_password);
                                            self.render_vkb(ui, p, &mut pw);
                                            self.master_password = pw;
                                        }

                                        if !using_dpapi {
                                            ui.add_space(10.0);
                                            ui.horizontal(|ui| {
                                                ui.label(RichText::new("Windows DPAPI 硬件托管根密钥").size(12.0).color(p.text_muted));
                                                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                                                    m3::m3_switch(ui, &mut self.save_dpapi, p);
                                                });
                                            });
                                        }

                                        if !self.auth_error.is_empty() {
                                            ui.add_space(8.0);
                                            Frame::none()
                                                .fill(p.error_container)
                                                .rounding(Rounding::same(12.0))
                                                .inner_margin(Margin::symmetric(12.0, 8.0))
                                                .show(ui, |ui| {
                                                    ui.label(RichText::new(&self.auth_error).color(p.on_error_container).size(12.0).strong());
                                                });
                                        }

                                        if self.auth_in_flight {
                                            ui.add_space(10.0);
                                            Frame::none()
                                                .fill(p.primary_container)
                                                .rounding(Rounding::same(12.0))
                                                .inner_margin(Margin::symmetric(12.0, 8.0))
                                                .show(ui, |ui| {
                                                    ui.horizontal(|ui| {
                                                        ui.spinner();
                                                        ui.label(
                                                            RichText::new(if self.auth_busy_label.is_empty() {
                                                                "正在后台安全处理中..."
                                                            } else {
                                                                &self.auth_busy_label
                                                            })
                                                            .color(p.on_primary_container)
                                                            .size(12.0)
                                                            .strong(),
                                                        );
                                                    });
                                                });
                                        }

                                        ui.add_space(16.0);
                                        let now_ms = vault::now_ms();
                                        let cd_rem_s = if self.meta.is_some() && self.lockout.cooldown_until_ms > now_ms {
                                            ctx.request_repaint_after(Duration::from_millis(500));
                                            ((self.lockout.cooldown_until_ms - now_ms + 999) / 1000).max(1)
                                        } else {
                                            0
                                        };
                                        let btn_text = if self.auth_in_flight {
                                            "正在验证处理中...".into()
                                        } else if cd_rem_s > 0 {
                                            format!("防爆破冷却中（剩余 {} 秒）", cd_rem_s)
                                        } else if self.meta.is_some() {
                                            "解锁保险库".into()
                                        } else if self.setup_mode == SetupMode::Restore {
                                            "登录并从云端同步".into()
                                        } else {
                                            "注册账号并创建保险库".into()
                                        };
                                        if ui
                                            .add_enabled_ui(cd_rem_s == 0 && !self.auth_in_flight, |ui| {
                                                m3::filled_btn(ui, p, &btn_text, true)
                                            })
                                            .inner
                                            .clicked()
                                        {
                                            self.handle_auth_submit();
                                        }

                                        if self.meta.is_some() {
                                            ui.add_space(8.0);
                                            if self.has_dpapi_auth_key {
                                                if ui
                                                    .add_enabled_ui(!self.auth_in_flight, |ui| {
                                                        m3::tonal_btn(ui, p, "手机扫脸一键授权登录（免输主密码）", true)
                                                    })
                                                    .inner
                                                    .clicked()
                                                {
                                                    self.handle_remote_phone_login();
                                                }
                                            } else {
                                                ui.vertical_centered(|ui| {
                                                    ui.label(
                                                        RichText::new("用主密码解锁一次后，即可开启「手机扫脸一键免密登录」")
                                                            .size(11.0)
                                                            .color(p.text_muted),
                                                    );
                                                });
                                            }
                                            ui.add_space(8.0);
                                            if m3::danger_pill_btn(ui, p, "退出当前账号 / 切换账号", true).clicked() {
                                                self.sign_out_account();
                                            }
                                        }

                                        ui.add_space(14.0);
                                        ui.horizontal(|ui| {
                                            self.render_seed_swatches(ui, p);
                                            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                                                if m3::icon_btn(
                                                    ui,
                                                    p,
                                                    if self.dark_mode { IconKind::Sun } else { IconKind::Moon },
                                                    p.text,
                                                    p.surface_lowest,
                                                    "切换深浅色",
                                                )
                                                .clicked()
                                                {
                                                    self.toggle_theme();
                                                }
                                            });
                                        });
                                    });
                            },
                        );
                        ui.add_space(32.0);
                    });
                });
            });
    }

    // =========================================================================
    // MAIN UI (Material Design 3 Expanded Window Class: TopBar + NavRail + Body)
    // =========================================================================
    fn show_main_ui(&mut self, ctx: &egui::Context, p: &M3Palette) {
        // Privacy Curtain on window unfocus
        let focused = ctx.input(|i| i.viewport().focused).unwrap_or(true);
        if !focused {
            self.jit_revealed = None;
            egui::CentralPanel::default()
                .frame(Frame::none().fill(p.surface))
                .show(ctx, |ui| {
                    ui.centered_and_justified(|ui| {
                        ui.vertical_centered(|ui| {
                            ui.add_space(220.0);
                            Frame::none()
                                .fill(p.primary_container)
                                .rounding(Rounding::same(20.0))
                                .inner_margin(Margin::same(16.0))
                                .show(ui, |ui| {
                                    m3::draw_icon(ui, IconKind::Shield, 32.0, p.on_primary_container);
                                });
                            ui.add_space(14.0);
                            ui.label(RichText::new("AegisVault 隐私防窥幕布已激活").size(20.0).strong().color(p.text));
                            ui.add_space(4.0);
                            ui.label(RichText::new("窗口失去焦点，已自动隐藏明文并保护 GPU 帧缓冲").size(13.0).color(p.text_muted));
                        });
                    });
                });
            return;
        }

        // Auto-lock after 5 minutes of inactivity
        if self.last_activity.elapsed() > Duration::from_secs(300) {
            self.lock_vault();
            return;
        }

        // Real-time non-blocking 5-second background sync with Cloudflare & Android!
        self.poll_background_sync();

        // Auto-wipe JIT reveal after 10s
        if let Some(ref jit) = self.jit_revealed {
            if Instant::now() >= jit.expires_at {
                self.jit_revealed = None;
            }
        }

        // Security sentinel events (capture threats every 4s, debugger & DLL audit every 3s,
        // and EXE SHA-256 integrity every 15s) are drained in `update()` via `poll_sentinel_events()`.
        if self.session.is_none() && !self.duress_mode {
            return;
        }

        // Active Defense #6: Active Clipboard Guard (detect external clipboard overwrite during 20s window)
        if let (Some(until), Some(expected_seq)) = (self.clipboard_until, self.clipboard_seq) {
            if Instant::now() < until {
                let cur_seq = platform::clipboard_sequence_number();
                if expected_seq != 0 && cur_seq != expected_seq {
                    self.clipboard_until = None;
                    self.clipboard_seq = None;
                    self.set_toast("剪贴板主动监控：检测到其他程序刚刚改写了剪贴板，已安全解除本次定时清空");
                }
            } else {
                self.clipboard_until = None;
                self.clipboard_seq = None;
            }
        }

        // Keyboard shortcuts: Ctrl+K search, Ctrl+L lock, Ctrl+Shift+C silent copy
        if ctx.input(|i| i.modifiers.ctrl && i.key_pressed(egui::Key::L)) {
            self.lock_vault();
            return;
        }
        if ctx.input(|i| i.modifiers.ctrl && i.key_pressed(egui::Key::K)) {
            self.rail_tab = RailTab::All;
            self.focus_search_next = true;
        }
        if ctx.input(|i| i.modifiers.ctrl && i.modifiers.shift && i.key_pressed(egui::Key::C)) {
            if let Some(svc_id) = self.selected_service_id.clone() {
                if let Some(sum) = self.summaries.iter().find(|s| s.id == svc_id).cloned() {
                    if sum.is_honeypot {
                        self.trigger_honeypot(&sum.title);
                        return;
                    }
                }
                if self.duress_mode {
                    if let Some(full) = self.decoy_services.iter().find(|s| s.id == svc_id).cloned() {
                        if let Some(acc) = full.accounts.first() {
                            self.copy_secret_tracked(&acc.password, "密码（零明文上屏）");
                        }
                    }
                } else if let Some(rec) = self.records.iter().find(|r| r.item_id == svc_id && !r.deleted).cloned() {
                    if let Some(sess) = self.session.as_mut() {
                        if let Ok(full) = sess.decrypt_service_jit(&rec.envelope) {
                            let target_acc = full
                                .accounts
                                .iter()
                                .find(|a| self.selected_account_id.as_deref() == Some(a.id.as_str()))
                                .or_else(|| full.accounts.first());
                            if let Some(acc) = target_acc {
                                let pw = acc.password.clone();
                                self.copy_secret_tracked(&pw, "密码（零明文上屏）");
                            }
                        }
                    }
                }
            }
        }

        let (health_score, weak_count, _no2fa_count, breached_count, _total_logins) = self.compute_health_metrics();
        let risk_count = weak_count + breached_count;
        let trash_count = self.summaries.iter().filter(|s| s.trashed_at.is_some()).count();

        // Top red warning bar if any GPU capture / screen recorder / remote control is active
        if !self.capture_threats.is_empty() {
            egui::TopBottomPanel::top("capture_threat_banner")
                .frame(Frame::none().fill(p.error_container).inner_margin(Margin::symmetric(16.0, 8.0)))
                .show(ctx, |ui| {
                    ui.label(
                        RichText::new(format!(
                            "GPU/录屏安全拦截：检测到 {} 正在运行，已自动禁止明文上屏，请仅使用「安全复制」",
                            self.capture_threats.join("、")
                        ))
                        .color(p.on_error_container)
                        .strong()
                        .size(12.5),
                    );
                });
        }

        // ===== M3 TOP STUDIO BAR (48px) =====
        egui::TopBottomPanel::top("m3_top_bar")
            .exact_height(48.0)
            .show_separator_line(true)
            .frame(Frame::none().fill(p.surface_low).inner_margin(Margin::symmetric(14.0, 6.0)))
            .show(ctx, |ui| {
                ui.horizontal_centered(|ui| {
                    // Brand badge
                    Frame::none()
                        .fill(p.primary_container)
                        .rounding(Rounding::same(11.0))
                        .inner_margin(Margin::same(6.0))
                        .show(ui, |ui| {
                            m3::draw_icon(ui, IconKind::Shield, 16.0, p.on_primary_container);
                        });
                    ui.add_space(2.0);
                    ui.vertical(|ui| {
                        ui.spacing_mut().item_spacing.y = 1.0;
                        ui.label(RichText::new("AegisVault Pro").size(13.5).strong().color(p.text));
                        ui.horizontal(|ui| {
                            ui.spacing_mut().item_spacing.x = 5.0;
                            let (dot_r, _) = ui.allocate_exact_size(Vec2::splat(7.0), Sense::hover());
                            ui.painter().circle_filled(dot_r.center(), 3.2, p.success);
                            ui.label(RichText::new(&self.sync_status_text).size(10.5).color(p.text_muted));
                        });
                    });

                    // Live clipboard auto-clear pill badge
                    if let Some(until) = self.clipboard_until {
                        let rem = until.saturating_duration_since(Instant::now()).as_secs();
                        if rem > 0 {
                            ui.add_space(8.0);
                            Frame::none()
                                .fill(p.tertiary_container)
                                .rounding(Rounding::same(999.0))
                                .inner_margin(Margin::symmetric(10.0, 3.0))
                                .show(ui, |ui| {
                                    ui.label(RichText::new(format!("剪贴板将在 {}s 后清空", rem)).size(10.5).strong().color(p.on_tertiary_container));
                                });
                        } else {
                            self.clipboard_until = None;
                        }
                    }

                    // Right controls: Logout, Lock, Sync, Dark/Light, 4 Material You Seed Dots
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        ui.spacing_mut().item_spacing.x = 6.0;
                        if m3::icon_btn(
                            ui,
                            p,
                            IconKind::Logout,
                            p.error,
                            p.error_container,
                            "退出当前账号（擦除本机密钥）",
                        )
                        .clicked()
                        {
                            self.sign_out_account();
                        }
                        if m3::surface_pill_btn(ui, p, "锁屏").on_hover_text("立即锁定并擦除内存 (Ctrl+L)").clicked() {
                            self.lock_vault();
                        }
                        if m3::tonal_btn(ui, p, "云同步", false).clicked() {
                            self.spawn_bg_sync(true);
                        }
                        if m3::icon_btn(
                            ui,
                            p,
                            if self.dark_mode { IconKind::Sun } else { IconKind::Moon },
                            p.text,
                            p.surface_lowest,
                            "切换深浅色主题",
                        )
                        .clicked()
                        {
                            self.toggle_theme();
                        }
                        self.render_seed_swatches(ui, p);
                    });
                });
            });

        // ===== M3 LEFT NAVIGATION RAIL (80px) =====
        egui::SidePanel::left("m3_nav_rail")
            .exact_width(80.0)
            .resizable(false)
            .show_separator_line(true)
            .frame(Frame::none().fill(p.surface_low).inner_margin(Margin::symmetric(8.0, 12.0)))
            .show(ctx, |ui| {
                ui.vertical_centered(|ui| {
                    // M3 Primary Container FAB
                    if m3::fab_button(ui, p, IconKind::Plus, "新建保险库条目").clicked() {
                        self.form.zeroize_secrets();
                        self.form = EditForm::new(None);
                        self.rail_tab = RailTab::All;
                        self.editing = true;
                        self.show_edit_pw = false;
                        self.jit_revealed = None;
                    }
                    ui.add_space(12.0);
                    ui.spacing_mut().item_spacing.y = 4.0;

                    for (tab, icon, label, badge) in [
                        (RailTab::All, IconKind::Key, "全部", None),
                        (RailTab::Favorites, IconKind::Star, "星标", None),
                        (RailTab::Audit, IconKind::Shield, "安全", Some(risk_count)),
                        (RailTab::Generator, IconKind::Sliders, "生成", None),
                        (RailTab::Settings, IconKind::Settings, "设置", None),
                        (RailTab::Trash, IconKind::Trash, "回收站", Some(trash_count)),
                    ] {
                        if m3::nav_rail_item(ui, p, icon, label, badge, self.rail_tab == tab).clicked() {
                            self.rail_tab = tab;
                            self.editing = false;
                            self.jit_revealed = None;
                        }
                    }

                    // Bottom Health Score Pill
                    ui.with_layout(egui::Layout::bottom_up(egui::Align::Center), |ui| {
                        Frame::none()
                            .fill(p.surface_high)
                            .rounding(Rounding::same(999.0))
                            .inner_margin(Margin::symmetric(10.0, 5.0))
                            .show(ui, |ui| {
                                ui.label(RichText::new(format!("{}分", health_score)).size(11.0).strong().color(p.primary));
                            });
                    });
                });
            });

        // ===== MAIN CONTENT BODY =====
        match self.rail_tab {
            RailTab::Audit => {
                egui::CentralPanel::default()
                    .frame(Frame::none().fill(p.surface).inner_margin(Margin::same(22.0)))
                    .show(ctx, |ui| {
                        egui::ScrollArea::vertical().show(ui, |ui| {
                            ui.set_max_width(820.0);
                            self.show_audit_panel(ui, p);
                        });
                    });
            }
            RailTab::Generator => {
                egui::CentralPanel::default()
                    .frame(Frame::none().fill(p.surface).inner_margin(Margin::same(24.0)))
                    .show(ctx, |ui| {
                        egui::ScrollArea::vertical().show(ui, |ui| self.show_generator_panel(ui, p));
                    });
            }
            RailTab::Settings => {
                egui::CentralPanel::default()
                    .frame(Frame::none().fill(p.surface).inner_margin(Margin::same(22.0)))
                    .show(ctx, |ui| {
                        egui::ScrollArea::vertical().show(ui, |ui| {
                            ui.set_max_width(820.0);
                            self.show_settings_panel(ui, p);
                        });
                    });
            }
            RailTab::All | RailTab::Favorites | RailTab::Trash => {
                // Top Filter Toolbar (Search Pill + Type Filter Chips — right-aligned first so zero overlap!)
                egui::TopBottomPanel::top("vault_filter_bar")
                    .exact_height(54.0)
                    .show_separator_line(true)
                    .frame(Frame::none().fill(p.surface).inner_margin(Margin::symmetric(16.0, 9.0)))
                    .show(ctx, |ui| {
                        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                            ui.spacing_mut().item_spacing.x = 6.0;
                            for (tf, lbl) in [
                                (TypeFilter::Note, "笔记"),
                                (TypeFilter::Card, "银行卡"),
                                (TypeFilter::Login, "登录"),
                                (TypeFilter::All, "全部"),
                            ] {
                                if m3::filter_chip(ui, p, lbl, self.type_filter == tf).clicked() {
                                    self.type_filter = tf;
                                }
                            }
                            ui.add_space(10.0);
                            let search_avail = (ui.available_width() - 4.0).max(160.0);
                            let mut search_resp: Option<egui::Response> = None;
                            Frame::none()
                                .fill(p.surface_high)
                                .rounding(Rounding::same(999.0))
                                .inner_margin(Margin::symmetric(14.0, 7.0))
                                .show(ui, |ui| {
                                    ui.set_width((search_avail - 28.0).max(120.0));
                                    ui.with_layout(egui::Layout::left_to_right(egui::Align::Center), |ui| {
                                        m3::draw_icon(ui, IconKind::Search, 15.0, p.text_muted);
                                        search_resp = Some(
                                            ui.add(
                                                egui::TextEdit::singleline(&mut self.search_query)
                                                    .frame(false)
                                                    .desired_width(ui.available_width())
                                                    .hint_text(RichText::new("搜索登录、银行卡、安全笔记... (Ctrl+K)").color(p.text_muted)),
                                            ),
                                        );
                                    });
                                });
                            if let Some(r) = search_resp {
                                if self.focus_search_next {
                                    r.request_focus();
                                    self.focus_search_next = false;
                                }
                            }
                        });
                    });

                let q = self.search_query.trim().to_lowercase();
                let filtered: Vec<VaultServiceSummary> = self
                    .summaries
                    .iter()
                    .filter(|s| {
                        let in_trash = s.trashed_at.is_some();
                        if self.rail_tab == RailTab::Trash {
                            if !in_trash {
                                return false;
                            }
                        } else if in_trash {
                            return false;
                        }
                        if self.rail_tab == RailTab::Favorites && !s.favorite {
                            return false;
                        }
                        match self.type_filter {
                            TypeFilter::Login if s.category != "login" => return false,
                            TypeFilter::Card if s.category != "card" => return false,
                            TypeFilter::Note if s.category != "note" => return false,
                            _ => {}
                        }
                        if q.is_empty() {
                            return true;
                        }
                        s.title.to_lowercase().contains(&q)
                            || s.url.to_lowercase().contains(&q)
                            || s.accounts
                                .iter()
                                .any(|a| a.label.to_lowercase().contains(&q) || a.username.to_lowercase().contains(&q))
                    })
                    .cloned()
                    .collect();

                // Left Entry List Pane (M3 List Tiles)
                egui::SidePanel::left("m3_entry_list")
                    .exact_width(320.0)
                    .resizable(false)
                    .show_separator_line(true)
                    .frame(Frame::none().fill(p.surface).inner_margin(Margin::symmetric(10.0, 10.0)))
                    .show(ctx, |ui| {
                        egui::ScrollArea::vertical().show(ui, |ui| {
                            ui.spacing_mut().item_spacing.y = 4.0;
                            if filtered.is_empty() {
                                ui.add_space(48.0);
                                ui.vertical_centered(|ui| {
                                    ui.label(RichText::new("暂无匹配条目").size(13.5).strong().color(p.text_muted));
                                    ui.add_space(4.0);
                                    ui.label(RichText::new("点左侧「+」FAB 按钮新建").size(11.5).color(p.text_muted));
                                });
                            }
                            for svc in &filtered {
                                let is_sel = self.selected_service_id.as_deref() == Some(svc.id.as_str());
                                let (col, glyph) = brand_color(&svc.title, &svc.url, &svc.category);
                                let sub: String = svc
                                    .accounts
                                    .iter()
                                    .map(|a| if a.username.is_empty() { a.label.as_str() } else { a.username.as_str() })
                                    .collect::<Vec<_>>()
                                    .join(" · ");
                                let has_weak = svc.category == "login" && svc.accounts.iter().any(|a| a.has_password && a.strength_score <= 1);
                                let has_breach = self
                                    .breach_hits
                                    .as_ref()
                                    .map(|h| h.iter().any(|x| x.service_id == svc.id))
                                    .unwrap_or(false);
                                let risk_dot = if has_breach {
                                    Some(Color32::from_rgb(0xE1, 0x1D, 0x48))
                                } else if has_weak {
                                    Some(Color32::from_rgb(0xF5, 0x9E, 0x0B))
                                } else {
                                    None
                                };
                                if m3::entry_list_tile(
                                    ui,
                                    p,
                                    col,
                                    &glyph,
                                    &svc.title,
                                    &sub,
                                    svc.favorite,
                                    svc.accounts.len(),
                                    risk_dot,
                                    is_sel,
                                )
                                .clicked()
                                {
                                    self.selected_service_id = Some(svc.id.clone());
                                    self.selected_account_id = svc.accounts.first().map(|a| a.id.clone());
                                    self.editing = false;
                                    self.jit_revealed = None;
                                }
                            }
                        });
                    });

                // Right Detail / Edit Panel
                egui::CentralPanel::default()
                    .frame(Frame::none().fill(p.surface).inner_margin(Margin::same(20.0)))
                    .show(ctx, |ui| {
                        egui::ScrollArea::vertical().show(ui, |ui| {
                            ui.set_max_width(780.0);
                            if self.editing {
                                self.show_edit_panel(ui, p);
                            } else {
                                self.show_detail_panel(ui, p);
                            }
                        });
                    });
            }
        }
    }

    // =========================================================================
    // DETAIL PANEL (Material Design 3 Tonal Cards)
    // =========================================================================
    fn show_detail_panel(&mut self, ui: &mut egui::Ui, p: &M3Palette) {
        let Some(svc) = self
            .summaries
            .iter()
            .find(|s| self.selected_service_id.as_deref() == Some(s.id.as_str()))
            .cloned()
        else {
            ui.add_space(120.0);
            ui.vertical_centered(|ui| {
                m3::elevated_card(p).show(ui, |ui| {
                    ui.vertical_centered(|ui| {
                        Frame::none()
                            .fill(p.primary_container)
                            .rounding(Rounding::same(18.0))
                            .inner_margin(Margin::same(14.0))
                            .show(ui, |ui| {
                                m3::draw_icon(ui, IconKind::Key, 26.0, p.on_primary_container);
                            });
                        ui.add_space(12.0);
                        ui.label(RichText::new("选择一个条目查看，或新建条目").size(16.0).strong().color(p.text));
                        ui.add_space(4.0);
                        ui.label(RichText::new("Material Design 3 纯原生内核 · 同服务多子账户 · 按需单条解密").size(12.0).color(p.text_muted));
                        ui.add_space(14.0);
                        if m3::filled_btn(ui, p, "+ 新建保险库条目", false).clicked() {
                            self.form.zeroize_secrets();
                            self.form = EditForm::new(None);
                            self.editing = true;
                            self.show_edit_pw = false;
                            self.jit_revealed = None;
                        }
                    });
                });
            });
            return;
        };

        let acc = svc
            .accounts
            .iter()
            .find(|a| self.selected_account_id.as_deref() == Some(a.id.as_str()))
            .or_else(|| svc.accounts.first())
            .cloned();

        let (col, glyph) = brand_color(&svc.title, &svc.url, &svc.category);
        let cat_lbl = match svc.category.as_str() {
            "card" => "银行卡",
            "note" => "安全笔记",
            _ => "登录账号",
        };

        // Header Row (constrained left text so zero overlap with right action buttons!)
        let hdr_avail = ui.available_width();
        ui.horizontal(|ui| {
            let (b_rect, _) = ui.allocate_exact_size(Vec2::splat(44.0), Sense::hover());
            ui.painter().rect_filled(b_rect, Rounding::same(14.0), col);
            ui.painter().text(
                b_rect.center(),
                egui::Align2::CENTER_CENTER,
                &glyph,
                egui::FontId::proportional(17.0),
                Color32::WHITE,
            );
            ui.add_space(6.0);
            ui.allocate_ui_with_layout(
                Vec2::new((hdr_avail - 280.0).max(160.0), 44.0),
                egui::Layout::top_down(egui::Align::Min),
                |ui| {
                    ui.add(egui::Label::new(RichText::new(&svc.title).size(19.0).strong().color(p.text)).truncate());
                    ui.horizontal(|ui| {
                        ui.spacing_mut().item_spacing.x = 5.0;
                        if let Some(safe_url) = normalize_open_url(&svc.url) {
                            let link_resp = ui
                                .add(
                                    egui::Label::new(RichText::new(&svc.url).size(11.5).color(p.primary).underline())
                                        .sense(Sense::click())
                                        .truncate(),
                                )
                                .on_hover_cursor(egui::CursorIcon::PointingHand)
                                .on_hover_text(format!("点击在浏览器中打开 {}", safe_url));
                            if link_resp.clicked() {
                                ui.ctx().open_url(egui::OpenUrl::new_tab(safe_url));
                            }
                            ui.label(RichText::new(format!("· {} · {} 个子账户", cat_lbl, svc.accounts.len())).size(11.5).color(p.text_muted));
                        } else {
                            ui.add(
                                egui::Label::new(
                                    RichText::new(format!(
                                        "{} · {} · 共 {} 个子账户",
                                        if svc.url.is_empty() { "本地三层加密" } else { &svc.url },
                                        cat_lbl,
                                        svc.accounts.len()
                                    ))
                                    .size(11.5)
                                    .color(p.text_muted),
                                )
                                .truncate(),
                            );
                        }
                    });
                },
            );
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                ui.spacing_mut().item_spacing.x = 6.0;
                if svc.trashed_at.is_some() {
                    if m3::danger_pill_btn(ui, p, "彻底粉碎", false).clicked() {
                        if let Some(sess) = self.session.as_mut() {
                            if let Ok(shred) = sess.shred_envelope(&svc.id) {
                                let now = vault::now_ms();
                                if let Some(r) = self.records.iter_mut().find(|r| r.item_id == svc.id) {
                                    r.envelope = shred;
                                    r.deleted = true;
                                    r.updated_at = now;
                                    r.dirty = true;
                                }
                                let _ = vault::save_records(&self.records);
                                sess.patch_summaries(&mut self.summaries, &self.records, &[svc.id.clone()]);
                                self.bump_local_records_version();
                                self.selected_service_id = None;
                                self.set_toast("已彻底粉碎原密文并销毁");
                                self.do_auto_sync();
                            }
                        }
                    }
                    if m3::tonal_btn(ui, p, "还原条目", false).clicked() {
                        if let Some(rec) = self.records.iter().find(|r| r.item_id == svc.id).cloned() {
                            if let Some(sess) = self.session.as_mut() {
                                if let Ok(mut full) = sess.decrypt_service_jit(&rec.envelope) {
                                    full.trashed_at = None;
                                    full.updated_at = vault::now_ms();
                                    if let Ok(env) = sess.encrypt_service(&full) {
                                        if let Some(r) = self.records.iter_mut().find(|r| r.item_id == svc.id) {
                                            r.envelope = env;
                                            r.updated_at = full.updated_at;
                                            r.dirty = true;
                                        }
                                        let _ = vault::save_records(&self.records);
                                        sess.patch_summaries(&mut self.summaries, &self.records, &[svc.id.clone()]);
                                        self.bump_local_records_version();
                                        self.rail_tab = RailTab::All;
                                        self.set_toast("已从回收站还原");
                                        self.do_auto_sync();
                                    }
                                }
                            }
                        }
                    }
                } else {
                    if let Some(ref cur_acc) = acc {
                        if m3::icon_btn(ui, p, IconKind::Trash, p.error, p.surface_low, "删除当前子账户").clicked() {
                            self.delete_account(&svc.id, &cur_acc.id);
                        }
                        if m3::icon_btn(
                            ui,
                            p,
                            if svc.favorite { IconKind::StarFilled } else { IconKind::Star },
                            if svc.favorite { Color32::from_rgb(0xF5, 0x9E, 0x0B) } else { p.text_muted },
                            p.surface_low,
                            "收藏 / 取消星标",
                        )
                        .clicked()
                        {
                            self.toggle_service_favorite(&svc.id);
                        }
                        if m3::icon_btn(ui, p, IconKind::Edit, p.text, p.surface_low, "编辑当前子账户").clicked() {
                            if let Some(rec) = self.records.iter().find(|r| r.item_id == svc.id).cloned() {
                                if let Some(sess) = self.session.as_mut() {
                                    if let Ok(full) = sess.decrypt_record_jit(&rec.item_id, &rec.envelope) {
                                        if let Some(fa) = full.accounts.iter().find(|x| x.id == cur_acc.id) {
                                            self.form = EditForm {
                                                service_id: Some(svc.id.clone()),
                                                category: svc.category.clone(),
                                                title: svc.title.clone(),
                                                url: svc.url.clone(),
                                                favorite: svc.favorite,
                                                is_honeypot: svc.is_honeypot,
                                                account_id: fa.id.clone(),
                                                label: fa.label.clone(),
                                                username: fa.username.clone(),
                                                original_password: fa.password.clone(),
                                                password: fa.password.clone(),
                                                totp_secret: fa.totp_secret.clone(),
                                                notes: fa.notes.clone(),
                                                custom_fields: fa.custom_fields.clone(),
                                                password_history: fa.password_history.clone(),
                                            };
                                            self.editing = true;
                                            self.show_edit_pw = false;
                                            self.jit_revealed = None;
                                        }
                                    }
                                }
                            }
                        }
                    }
                    if m3::tonal_btn(ui, p, "+ 追加账号", false).clicked() {
                        self.form.zeroize_secrets();
                        self.form = EditForm::new(Some(&svc));
                        self.editing = true;
                        self.show_edit_pw = false;
                        self.jit_revealed = None;
                    }
                }
            });
        });

        // Multi-account switcher chips (pixel-exact non-overlapping chips with clean 8px gaps)
        if svc.accounts.len() > 1 {
            ui.add_space(12.0);
            ui.horizontal_wrapped(|ui| {
                ui.spacing_mut().item_spacing = Vec2::new(8.0, 8.0);
                for a in &svc.accounts {
                    let sel = acc.as_ref().map(|x| x.id == a.id).unwrap_or(false);
                    if m3::filter_chip(ui, p, &a.label, sel).clicked() {
                        self.selected_account_id = Some(a.id.clone());
                        self.jit_revealed = None;
                    }
                }
            });
        }

        ui.add_space(12.0);
        let Some(acc) = acc else { return };

        let is_rev = self.jit_revealed.as_ref().map(|j| j.account_id == acc.id).unwrap_or(false);
        let rem_sec = self
            .jit_revealed
            .as_ref()
            .map(|j| j.expires_at.saturating_duration_since(Instant::now()).as_secs())
            .unwrap_or(0);

        // Main M3 Tonal Fields Card
        m3::tonal_card(p).show(ui, |ui| {
            ui.horizontal(|ui| {
                let status_txt = if is_rev {
                    format!("按需解密生效中：{}s 后自动擦除明文", rem_sec)
                } else {
                    "内存零驻留 · 密文保护中 · Ctrl+Shift+C 静默复制密码".into()
                };
                ui.label(RichText::new(status_txt).size(11.5).color(p.primary).strong());
            });
            m3::divider(ui, p);

            if !acc.username.is_empty() {
                let is_card = svc.category == "card";
                let field_lbl = if is_card { "银行卡号（每 4 位分组显示）" } else { "用户名 / 邮箱" };
                let display_val = if is_card {
                    format_card_number(&acc.username)
                } else {
                    acc.username.clone()
                };
                let row_w = ui.available_width();
                ui.horizontal(|ui| {
                    ui.allocate_ui_with_layout(
                        Vec2::new((row_w - 86.0).max(160.0), 0.0),
                        egui::Layout::top_down(egui::Align::Min),
                        |ui| {
                            ui.label(RichText::new(field_lbl).size(11.0).color(p.text_muted));
                            let rt = if is_card {
                                RichText::new(&display_val).monospace().size(15.0).strong().color(p.text)
                            } else {
                                RichText::new(&display_val).size(14.0).strong().color(p.text)
                            };
                            ui.add(egui::Label::new(rt).wrap());
                        },
                    );
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        if m3::surface_pill_btn(ui, p, "复制").clicked() {
                            if svc.is_honeypot {
                                self.trigger_honeypot(&svc.title);
                                return;
                            }
                            if is_card {
                                let clean: String = acc.username.chars().filter(|c| !c.is_whitespace() && *c != '-').collect();
                                self.copy_secret_tracked(&clean, "纯数字卡号");
                            } else {
                                self.copy_secret_tracked(&acc.username, "用户名");
                            }
                        }
                    });
                });
                m3::divider(ui, p);
            }

            if acc.has_password {
                let is_card = svc.category == "card";
                let strength_label = ["极弱", "较弱", "一般", "强", "极强"][acc.strength_score.min(4) as usize];
                let threats_active = !self.capture_threats.is_empty();
                let pw_lbl = if is_card {
                    "PIN / 安全码 (CVV) · 防 GPU 采集".to_string()
                } else {
                    format!("密码 · 强度：{} · 防 GPU 采集", strength_label)
                };
                let row_w = ui.available_width();
                ui.horizontal(|ui| {
                    ui.allocate_ui_with_layout(
                        Vec2::new((row_w - 196.0).max(150.0), 0.0),
                        egui::Layout::top_down(egui::Align::Min),
                        |ui| {
                            ui.label(RichText::new(pw_lbl).size(11.0).color(p.text_muted));
                            let display = if is_rev && !threats_active {
                                self.jit_revealed.as_ref().map(|j| j.password.as_str()).unwrap_or("••••••••")
                            } else {
                                "••••••••••••••••"
                            };
                            ui.add(egui::Label::new(RichText::new(display).monospace().size(15.0).color(p.text)).wrap());
                        },
                    );
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        ui.spacing_mut().item_spacing.x = 6.0;
                        if m3::filled_btn(ui, p, "安全复制", false).clicked() {
                            if svc.is_honeypot {
                                self.trigger_honeypot(&svc.title);
                                return;
                            }
                            if self.duress_mode {
                                if let Some(full) = self.decoy_services.iter().find(|s| s.id == svc.id).cloned() {
                                    if let Some(fa) = full.accounts.iter().find(|x| x.id == acc.id) {
                                        self.copy_secret_tracked(&fa.password, "密码（零明文上屏）");
                                    }
                                }
                            } else if let Some(rec) = self.records.iter().find(|r| r.item_id == svc.id).cloned() {
                                if let Some(sess) = self.session.as_mut() {
                                    if let Ok(full) = sess.decrypt_service_jit(&rec.envelope) {
                                        if let Some(fa) = full.accounts.iter().find(|x| x.id == acc.id) {
                                            let pw = fa.password.clone();
                                            self.copy_secret_tracked(&pw, "密码（零明文上屏）");
                                        }
                                    }
                                }
                            }
                        }
                        // Hold-to-Peek anti-GPU-capture button
                        let peek_resp = ui.add_enabled(
                            !threats_active,
                            egui::Button::new(RichText::new("按住查看").size(12.0).color(p.text))
                                .fill(p.surface_lowest)
                                .stroke(Stroke::new(0.75_f32, p.outline_variant))
                                .rounding(Rounding::same(999.0)),
                        );
                        if peek_resp.is_pointer_button_down_on() {
                            if svc.is_honeypot {
                                self.trigger_honeypot(&svc.title);
                                return;
                            }
                            if !is_rev {
                                if self.duress_mode {
                                    if let Some(full) = self.decoy_services.iter().find(|s| s.id == svc.id).cloned() {
                                        if let Some(fa) = full.accounts.iter().find(|x| x.id == acc.id) {
                                            self.jit_revealed = Some(JitRevealState {
                                                account_id: fa.id.clone(),
                                                password: fa.password.clone(),
                                                totp_secret: fa.totp_secret.clone(),
                                                notes: fa.notes.clone(),
                                                custom_fields: fa.custom_fields.clone(),
                                                password_history: fa.password_history.clone(),
                                                expires_at: Instant::now() + Duration::from_secs(10),
                                            });
                                        }
                                    }
                                } else if let Some(rec) = self.records.iter().find(|r| r.item_id == svc.id).cloned() {
                                    if let Some(sess) = self.session.as_mut() {
                                        if let Ok(full) = sess.decrypt_record_jit(&rec.item_id, &rec.envelope) {
                                            if let Some(fa) = full.accounts.iter().find(|x| x.id == acc.id) {
                                                self.jit_revealed = Some(JitRevealState {
                                                    account_id: fa.id.clone(),
                                                    password: fa.password.clone(),
                                                    totp_secret: fa.totp_secret.clone(),
                                                    notes: fa.notes.clone(),
                                                    custom_fields: fa.custom_fields.clone(),
                                                    password_history: fa.password_history.clone(),
                                                    expires_at: Instant::now() + Duration::from_secs(10),
                                                });
                                            }
                                        }
                                    }
                                }
                            }
                        } else if is_rev && !ui.ctx().input(|i| i.pointer.primary_down()) {
                            self.jit_revealed = None;
                            ui.ctx().request_repaint();
                        }
                    });
                });
            }

            if acc.has_totp {
                m3::divider(ui, p);
                let (code, rem) = if is_rev {
                    self.jit_revealed
                        .as_ref()
                        .map(|j| vault::generate_totp(&j.totp_secret))
                        .unwrap_or(("------".into(), 30))
                } else {
                    ("••••••".into(), 30)
                };
                ui.horizontal(|ui| {
                    ui.vertical(|ui| {
                        ui.label(RichText::new(format!("TOTP 动态口令 · {}s", rem)).size(11.0).color(p.text_muted));
                        ui.label(RichText::new(&code).monospace().size(18.0).strong().color(p.primary));
                    });
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        if m3::surface_pill_btn(ui, p, "复制验证码").clicked() {
                            if svc.is_honeypot {
                                self.trigger_honeypot(&svc.title);
                                return;
                            }
                            if let Some(rec) = self.records.iter().find(|r| r.item_id == svc.id).cloned() {
                                if let Some(sess) = self.session.as_mut() {
                                    if let Ok(full) = sess.decrypt_service_jit(&rec.envelope) {
                                        if let Some(fa) = full.accounts.iter().find(|x| x.id == acc.id) {
                                            let (c, _) = vault::generate_totp(&fa.totp_secret);
                                            self.copy_secret_tracked(&c, "2FA 动态验证码");
                                        }
                                    }
                                }
                            }
                        }
                    });
                });
            }

            if is_rev {
                if let Some(jit_cf) = self.jit_revealed.as_ref().map(|j| j.custom_fields.clone()) {
                    for cf in &jit_cf {
                        m3::divider(ui, p);
                        ui.horizontal(|ui| {
                            ui.vertical(|ui| {
                                ui.label(RichText::new(&cf.key).size(11.0).color(p.text_muted));
                                ui.label(RichText::new(&cf.value).monospace().color(p.text));
                            });
                            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                                if m3::surface_pill_btn(ui, p, "复制").clicked() {
                                    self.copy_secret_tracked(&cf.value, &cf.key);
                                }
                            });
                        });
                    }
                }
            }

            // Dedicated Encrypted Notes row: 1-click Copy Full Text even while concealed, plus multi-line preview when revealed
            if acc.has_notes {
                m3::divider(ui, p);
                let note_lbl = if svc.category == "note" { "安全笔记正文" } else { "加密备注" };
                let row_w = ui.available_width();
                let threats_active = !self.capture_threats.is_empty();
                let right_reserve = if acc.has_password { 104.0 } else { 196.0 };
                ui.horizontal(|ui| {
                    ui.allocate_ui_with_layout(
                        Vec2::new((row_w - right_reserve).max(160.0), 0.0),
                        egui::Layout::top_down(egui::Align::Min),
                        |ui| {
                            ui.label(RichText::new(note_lbl).size(11.0).color(p.text_muted));
                            if is_rev && !threats_active {
                                if let Some(notes) = self.jit_revealed.as_ref().map(|j| j.notes.clone()) {
                                    ui.add(egui::Label::new(RichText::new(notes).size(13.0).color(p.text)).wrap());
                                }
                            } else {
                                ui.label(
                                    RichText::new("已加密隐藏（按住「查看」预览，或直接一键复制全文）")
                                        .size(12.0)
                                        .color(p.text_muted),
                                );
                            }
                        },
                    );
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        ui.spacing_mut().item_spacing.x = 6.0;
                        if m3::surface_pill_btn(ui, p, "复制全文").clicked() {
                            if svc.is_honeypot {
                                self.trigger_honeypot(&svc.title);
                                return;
                            }
                            if self.duress_mode {
                                if let Some(full) = self.decoy_services.iter().find(|s| s.id == svc.id).cloned() {
                                    if let Some(fa) = full.accounts.iter().find(|x| x.id == acc.id) {
                                        self.copy_secret_tracked(&fa.notes, "加密笔记全文");
                                    }
                                }
                            } else if let Some(rec) = self.records.iter().find(|r| r.item_id == svc.id).cloned() {
                                if let Some(sess) = self.session.as_mut() {
                                    if let Ok(full) = sess.decrypt_record_jit(&rec.item_id, &rec.envelope) {
                                        if let Some(fa) = full.accounts.iter().find(|x| x.id == acc.id) {
                                            let txt = fa.notes.clone();
                                            self.copy_secret_tracked(&txt, "加密笔记全文");
                                        }
                                    }
                                }
                            }
                        }
                        if !acc.has_password {
                            let peek_resp = ui.add_enabled(
                                !threats_active,
                                egui::Button::new(RichText::new("按住查看").size(12.0).color(p.text))
                                    .fill(p.surface_lowest)
                                    .stroke(Stroke::new(0.75_f32, p.outline_variant))
                                    .rounding(Rounding::same(999.0)),
                            );
                            if peek_resp.is_pointer_button_down_on() {
                                if svc.is_honeypot {
                                    self.trigger_honeypot(&svc.title);
                                    return;
                                }
                                if !is_rev {
                                    if self.duress_mode {
                                        if let Some(full) = self.decoy_services.iter().find(|s| s.id == svc.id).cloned() {
                                            if let Some(fa) = full.accounts.iter().find(|x| x.id == acc.id) {
                                                self.jit_revealed = Some(JitRevealState {
                                                    account_id: fa.id.clone(),
                                                    password: fa.password.clone(),
                                                    totp_secret: fa.totp_secret.clone(),
                                                    notes: fa.notes.clone(),
                                                    custom_fields: fa.custom_fields.clone(),
                                                    password_history: fa.password_history.clone(),
                                                    expires_at: Instant::now() + Duration::from_secs(10),
                                                });
                                            }
                                        }
                                    } else if let Some(rec) = self.records.iter().find(|r| r.item_id == svc.id).cloned() {
                                        if let Some(sess) = self.session.as_mut() {
                                            if let Ok(full) = sess.decrypt_record_jit(&rec.item_id, &rec.envelope) {
                                                if let Some(fa) = full.accounts.iter().find(|x| x.id == acc.id) {
                                                    self.jit_revealed = Some(JitRevealState {
                                                        account_id: fa.id.clone(),
                                                        password: fa.password.clone(),
                                                        totp_secret: fa.totp_secret.clone(),
                                                        notes: fa.notes.clone(),
                                                        custom_fields: fa.custom_fields.clone(),
                                                        password_history: fa.password_history.clone(),
                                                        expires_at: Instant::now() + Duration::from_secs(10),
                                                    });
                                                }
                                            }
                                        }
                                    }
                                }
                            } else if is_rev && !ui.ctx().input(|i| i.pointer.primary_down()) {
                                self.jit_revealed = None;
                                ui.ctx().request_repaint();
                            }
                        }
                    });
                });
            }
        });

        // Weak / Breached Password passive alert banner (no accidental one-click overwrite button)
        let is_breached = self
            .breach_hits
            .as_ref()
            .map(|h| h.iter().any(|x| x.account_id == acc.id))
            .unwrap_or(false);
        if acc.has_password && is_breached && svc.trashed_at.is_none() {
            ui.add_space(12.0);
            Frame::none()
                .fill(p.error_container)
                .rounding(Rounding::same(18.0))
                .inner_margin(Margin::symmetric(16.0, 12.0))
                .show(ui, |ui| {
                    ui.label(
                        RichText::new("发现历史数据泄露风险，建议前往对应网站改密后手动编辑更新")
                            .size(12.0)
                            .strong()
                            .color(p.on_error_container),
                    );
                });
        }

        // Password History Tonal Card (when revealed)
        if is_rev {
            if let Some(hist) = self.jit_revealed.as_ref().map(|j| j.password_history.clone()).filter(|h| !h.is_empty()) {
                ui.add_space(12.0);
                m3::tonal_card(p).show(ui, |ui| {
                    ui.label(RichText::new(format!("密码历史记录 ({})", hist.len())).size(11.5).strong().color(p.text_muted));
                    ui.add_space(4.0);
                    for h in &hist {
                        ui.label(RichText::new(&h.password).monospace().size(12.0).color(p.text));
                    }
                });
            }
        }
    }

    fn toggle_service_favorite(&mut self, service_id: &str) {
        let Some(rec) = self.records.iter().find(|r| r.item_id == service_id).cloned() else { return };
        let Some(sess) = self.session.as_mut() else { return };
        let Ok(mut full) = sess.decrypt_service_jit(&rec.envelope) else { return };
        full.favorite = !full.favorite;
        full.updated_at = vault::now_ms();
        let is_fav = full.favorite;
        if let Ok(env) = sess.encrypt_service(&full) {
            if let Some(r) = self.records.iter_mut().find(|r| r.item_id == service_id) {
                r.envelope = env;
                r.updated_at = full.updated_at;
                r.dirty = true;
            }
            let _ = vault::save_records(&self.records);
            sess.patch_summaries(&mut self.summaries, &self.records, &[service_id.to_string()]);
            self.bump_local_records_version();
            self.set_toast(if is_fav { "已加入星标收藏" } else { "已取消星标" });
            self.do_auto_sync();
        }
    }

    fn delete_account(&mut self, service_id: &str, account_id: &str) {
        let Some(rec) = self.records.iter().find(|r| r.item_id == service_id).cloned() else { return };
        let Some(sess) = self.session.as_mut() else { return };
        let Ok(mut full) = sess.decrypt_service_jit(&rec.envelope) else { return };
        let now = vault::now_ms();
        full.accounts.retain(|a| a.id != account_id);
        let toast_msg;
        if full.accounts.is_empty() {
            if let Ok(mut trashed) = sess.decrypt_service_jit(&rec.envelope) {
                trashed.trashed_at = Some(now);
                trashed.updated_at = now;
                if let Ok(env) = sess.encrypt_service(&trashed) {
                    if let Some(r) = self.records.iter_mut().find(|r| r.item_id == service_id) {
                        r.envelope = env;
                        r.updated_at = now;
                        r.dirty = true;
                    }
                }
            }
            toast_msg = "已移入「回收站」，可随时还原或彻底粉碎";
        } else {
            full.updated_at = now;
            if let Ok(env) = sess.encrypt_service(&full) {
                if let Some(r) = self.records.iter_mut().find(|r| r.item_id == service_id) {
                    r.envelope = env;
                    r.updated_at = now;
                    r.dirty = true;
                }
            }
            self.selected_account_id = full.accounts.first().map(|a| a.id.clone());
            toast_msg = "已删除该子账户";
        }
        let _ = vault::save_records(&self.records);
        sess.patch_summaries(&mut self.summaries, &self.records, &[service_id.to_string()]);
        self.bump_local_records_version();
        // If the entire service was moved to Trash, immediately advance selection to the next active item!
        if full.accounts.is_empty() {
            let next_svc = self.summaries.iter().find(|s| s.trashed_at.is_none());
            self.selected_service_id = next_svc.map(|s| s.id.clone());
            self.selected_account_id = next_svc.and_then(|s| s.accounts.first()).map(|a| a.id.clone());
        }
        self.set_toast(toast_msg);
        self.jit_revealed = None;
        self.do_auto_sync();
    }

    // =========================================================================
    // EDIT / CREATE PANEL
    // =========================================================================
    fn show_edit_panel(&mut self, ui: &mut egui::Ui, p: &M3Palette) {
        ui.horizontal(|ui| {
            ui.label(
                RichText::new(if self.form.service_id.is_some() { "编辑 / 追加子账户" } else { "新建保险库条目" })
                    .size(20.0)
                    .strong()
                    .color(p.text),
            );
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                ui.spacing_mut().item_spacing.x = 8.0;
                if m3::filled_btn(ui, p, "三层加密保存", false).clicked() {
                    self.save_edit_form();
                }
                if m3::surface_pill_btn(ui, p, "取消").clicked() {
                    self.form.zeroize_secrets();
                    self.editing = false;
                }
            });
        });
        ui.add_space(14.0);

        m3::tonal_card(p).show(ui, |ui| {
            ui.horizontal(|ui| {
                ui.label(RichText::new("条目类型").size(12.0).strong().color(p.text_muted));
                for (val, lbl) in [("login", "登录账号"), ("card", "银行卡"), ("note", "安全笔记")] {
                    if m3::filter_chip(ui, p, lbl, self.form.category == val).clicked() {
                        self.form.category = val.into();
                    }
                }
            });
            ui.add_space(10.0);
            ui.label(RichText::new("名称 *").size(11.5).strong().color(p.text_muted));
            m3::m3_input(ui, p, &mut self.form.title, "例如：GitHub / Google / 招商银行", false, false);
            ui.add_space(6.0);
            ui.label(RichText::new("网站地址 / 域名").size(11.5).strong().color(p.text_muted));
            m3::m3_input(ui, p, &mut self.form.url, "https://", false, false);
            m3::divider(ui, p);
            ui.label(RichText::new("子账户标签").size(11.5).strong().color(p.text_muted));
            m3::m3_input(ui, p, &mut self.form.label, "主力号 / 工作号 / 个人卡", false, false);
            ui.add_space(6.0);
            ui.label(RichText::new("用户名 / 邮箱 / 卡号").size(11.5).strong().color(p.text_muted));
            m3::m3_input(ui, p, &mut self.form.username, "name@example.com", false, false);
            ui.add_space(6.0);
            ui.horizontal(|ui| {
                ui.label(RichText::new("密码 / 安全码").size(11.5).strong().color(p.text_muted));
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    if ui.link(RichText::new("随机 18 位强密码").size(11.5).color(p.primary)).clicked() {
                        self.form.password = vault::generate_password(18, true, true, true, true);
                    }
                    if ui.link(RichText::new(if self.show_edit_pw { "隐藏明文" } else { "显示明文" }).size(11.5).color(p.primary)).clicked() {
                        self.show_edit_pw = !self.show_edit_pw;
                    }
                    if ui.link(RichText::new(if self.show_vkb_edit { "收起安全键盘" } else { "防Hook安全键盘" }).size(11.5).color(p.primary)).clicked() {
                        self.show_vkb_edit = !self.show_vkb_edit;
                        self.vkb_keys = shuffled_keypad(self.vkb_upper);
                    }
                });
            });
            m3::m3_input(ui, p, &mut self.form.password, "输入或生成高强度密码", !self.show_edit_pw, true);
            if self.show_vkb_edit {
                ui.add_space(6.0);
                let mut pw = std::mem::take(&mut self.form.password);
                self.render_vkb(ui, p, &mut pw);
                self.form.password = pw;
            }
            ui.add_space(6.0);
            ui.label(RichText::new("2FA TOTP 密钥（Base32，可选）").size(11.5).strong().color(p.text_muted));
            m3::m3_input(ui, p, &mut self.form.totp_secret, "JBSWY3DPEHPK3PXP", false, true);

            ui.add_space(10.0);
            ui.horizontal(|ui| {
                ui.label(RichText::new("自定义加密字段").size(11.5).strong().color(p.text_muted));
                if ui.link(RichText::new("+ 添加字段").size(11.5).color(p.primary)).clicked() {
                    self.form.custom_fields.push(CustomField { key: String::new(), value: String::new() });
                }
            });
            let mut remove_idx = None;
            let cf_avail = ui.available_width();
            for (idx, cf) in self.form.custom_fields.iter_mut().enumerate() {
                ui.add_space(4.0);
                ui.horizontal(|ui| {
                    ui.spacing_mut().item_spacing.x = 8.0;
                    let key_w = ((cf_avail - 108.0) * 0.36).clamp(100.0, 180.0);
                    let val_w = (cf_avail - key_w - 116.0).max(120.0);
                    m3::m3_input_id(ui, p, ("cf_key", idx), &mut cf.key, "字段名", false, false, Some(key_w));
                    m3::m3_input_id(ui, p, ("cf_val", idx), &mut cf.value, "字段值", false, true, Some(val_w));
                    if m3::danger_pill_btn(ui, p, "删", false).clicked() {
                        remove_idx = Some(idx);
                    }
                });
            }
            if let Some(i) = remove_idx {
                self.form.custom_fields.remove(i);
            }

            ui.add_space(6.0);
            ui.label(RichText::new("加密备注").size(11.5).strong().color(p.text_muted));
            Frame::none()
                .fill(p.surface_lowest)
                .stroke(Stroke::new(1.0_f32, p.outline_variant))
                .rounding(Rounding::same(14.0))
                .inner_margin(Margin::same(10.0))
                .show(ui, |ui| {
                    ui.add(egui::TextEdit::multiline(&mut self.form.notes).frame(false).desired_width(f32::INFINITY).desired_rows(3));
                });
            ui.add_space(8.0);
            ui.horizontal(|ui| {
                ui.label(RichText::new("设为星标收藏").size(12.5).color(p.text));
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    m3::m3_switch(ui, &mut self.form.favorite, p);
                });
            });
            ui.add_space(6.0);
            ui.horizontal(|ui| {
                ui.vertical(|ui| {
                    ui.label(RichText::new("设为蜜罐诱饵条目（主动反窃取陷阱）").size(12.5).color(p.text));
                    ui.label(RichText::new("开启后不会在列表暴露标记；任何人尝试查看或复制即立即锁屏、擦除内存并向手机雷达报警").size(11.0).color(p.text_muted));
                });
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    m3::m3_switch(ui, &mut self.form.is_honeypot, p);
                });
            });
        });
    }

    fn save_edit_form(&mut self) {
        if self.form.title.trim().is_empty() {
            self.set_toast("请输入条目名称");
            return;
        }
        let now = vault::now_ms();
        let svc_id = self.form.service_id.clone().unwrap_or_else(|| Uuid::new_v4().to_string());
        let existing_full = self
            .records
            .iter()
            .find(|r| r.item_id == svc_id && !r.deleted)
            .cloned()
            .and_then(|r| self.session.as_mut().and_then(|s| s.decrypt_service_jit(&r.envelope).ok()));

        let mut next_history = self.form.password_history.clone();
        if !self.form.original_password.is_empty()
            && !self.form.password.is_empty()
            && self.form.original_password != self.form.password
        {
            next_history.insert(0, PasswordHistoryEntry {
                password: self.form.original_password.clone(),
                changed_at: now,
            });
            next_history.truncate(5);
        }

        let acc = AccountSecret {
            id: self.form.account_id.clone(),
            label: if self.form.label.trim().is_empty() { "主力号".into() } else { self.form.label.trim().into() },
            username: self.form.username.trim().into(),
            password: self.form.password.clone(),
            totp_secret: self.form.totp_secret.trim().into(),
            notes: self.form.notes.clone(),
            custom_fields: self
                .form
                .custom_fields
                .iter()
                .filter(|f| !f.key.trim().is_empty() || !f.value.trim().is_empty())
                .cloned()
                .collect(),
            password_history: next_history,
            updated_at: now,
        };

        let mut accounts = existing_full.map(|s| s.accounts.clone()).unwrap_or_default();
        if let Some(pos) = accounts.iter().position(|a| a.id == acc.id) {
            accounts[pos] = acc.clone();
        } else {
            accounts.push(acc.clone());
        }

        let svc = VaultServiceSecret {
            id: svc_id.clone(),
            category: self.form.category.clone(),
            title: self.form.title.trim().into(),
            url: self.form.url.trim().into(),
            favorite: self.form.favorite,
            is_honeypot: self.form.is_honeypot,
            trashed_at: None,
            accounts,
            updated_at: now,
        };

        if let Some(sess) = self.session.as_mut() {
            if let Ok(env) = sess.encrypt_service(&svc) {
                if let Some(r) = self.records.iter_mut().find(|r| r.item_id == svc_id) {
                    r.envelope = env;
                    r.deleted = false;
                    r.updated_at = now;
                    r.dirty = true;
                } else {
                    self.records.push(StoredEncryptedRecord {
                        item_id: svc_id.clone(),
                        envelope: env,
                        revision: 0,
                        deleted: false,
                        updated_at: now,
                        dirty: true,
                    });
                }
                let _ = vault::save_records(&self.records);
                sess.patch_summaries(&mut self.summaries, &self.records, &[svc_id.clone()]);
                self.bump_local_records_version();
                self.selected_service_id = Some(svc_id);
                self.selected_account_id = Some(acc.id.clone());
                self.form.zeroize_secrets();
                self.editing = false;
                self.set_toast("已三层融合加密并保存");
                self.do_auto_sync();
            }
        }
    }

    // =========================================================================
    // WATCHTOWER AUDIT CENTER (Material Design 3)
    // =========================================================================
    fn show_audit_panel(&mut self, ui: &mut egui::Ui, p: &M3Palette) {
        let (health_score, weak_count, no2fa_count, breached_count, total_logins) = self.compute_health_metrics();
        ui.horizontal(|ui| {
            ui.vertical(|ui| {
                ui.label(RichText::new("安全审计中心 (Watchtower)").size(20.0).strong().color(p.text));
                ui.label(RichText::new("自动扫描弱密码、数据泄露 (HIBP k-Anonymity) 与 2FA 状态").size(12.0).color(p.text_muted));
            });
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                Frame::none()
                    .fill(p.primary_container)
                    .rounding(Rounding::same(16.0))
                    .inner_margin(Margin::symmetric(16.0, 9.0))
                    .show(ui, |ui| {
                        ui.label(RichText::new(format!("健康评分 {} 分", health_score)).size(13.5).strong().color(p.on_primary_container));
                    });
                ui.add_space(6.0);
                let audit_btn_label = if self.breach_audit_in_flight {
                    "正在后台扫描拖库..."
                } else {
                    "立即全库拖库体检"
                };
                if ui
                    .add_enabled_ui(!self.breach_audit_in_flight && !self.duress_mode, |ui| {
                        m3::filled_btn(ui, p, audit_btn_label, false)
                    })
                    .inner
                    .clicked()
                {
                    if let Some(sess) = self.session.as_mut() {
                        if let Ok(worker_sess) = sess.clone_sealed() {
                            let cmd = VaultWorkerCmd::BreachAudit {
                                gen: self.session_gen,
                                session: worker_sess,
                                records: self.records.clone(),
                            };
                            if self.worker_tx.send(cmd).is_ok() {
                                self.breach_audit_in_flight = true;
                                self.set_toast("已在后台启动 HIBP k-Anonymity 全库拖库体检...");
                            }
                        }
                    }
                }
                if self.breach_audit_in_flight {
                    ui.spinner();
                }
            });
        });

        ui.add_space(16.0);
        // 4-Column Metric Grid
        ui.columns(4, |cols| {
            Frame::none()
                .fill(p.error_container)
                .rounding(Rounding::same(18.0))
                .inner_margin(Margin::same(14.0))
                .show(&mut cols[0], |ui| {
                    ui.set_width(ui.available_width());
                    ui.label(RichText::new("泄露告警 (HIBP)").size(11.0).color(p.on_error_container));
                    ui.label(RichText::new(breached_count.to_string()).size(26.0).strong().color(p.on_error_container));
                });
            m3::tonal_card(p).show(&mut cols[1], |ui| {
                ui.set_width(ui.available_width());
                ui.label(RichText::new("弱密码").size(11.0).color(p.text_muted));
                ui.label(RichText::new(weak_count.to_string()).size(26.0).strong().color(Color32::from_rgb(0xE1, 0x1D, 0x48)));
            });
            m3::tonal_card(p).show(&mut cols[2], |ui| {
                ui.set_width(ui.available_width());
                ui.label(RichText::new("未开 2FA").size(11.0).color(p.text_muted));
                ui.label(RichText::new(no2fa_count.to_string()).size(26.0).strong().color(p.primary));
            });
            m3::tonal_card(p).show(&mut cols[3], |ui| {
                ui.set_width(ui.available_width());
                ui.label(RichText::new("已监测登录项").size(11.0).color(p.text_muted));
                ui.label(RichText::new(total_logins.to_string()).size(26.0).strong().color(p.success));
            });
        });

        ui.add_space(16.0);
        let mut jump_target: Option<(String, String)> = None;
        let mut any_risk = false;

        // Breached hits
        if let Some(ref hits) = self.breach_hits {
            for h in hits {
                any_risk = true;
                m3::tonal_card(p).show(ui, |ui| {
                    ui.horizontal(|ui| {
                        ui.vertical(|ui| {
                            ui.label(RichText::new(format!("{} · {}", h.service_title, h.account_label)).size(13.5).strong().color(p.text));
                            ui.label(RichText::new(format!("历史泄露库出现 {} 次 · {}", h.pwn_count, h.username)).size(11.5).color(p.error));
                        });
                        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                            if m3::tonal_btn(ui, p, "立即修复", false).clicked() {
                                jump_target = Some((h.service_id.clone(), h.account_id.clone()));
                            }
                        });
                    });
                });
                ui.add_space(6.0);
            }
        }

        // Weak / No-2FA items
        for svc in self.summaries.iter().filter(|s| s.trashed_at.is_none() && s.category == "login") {
            for acc in &svc.accounts {
                if acc.has_password && (acc.strength_score <= 1 || !acc.has_totp) {
                    any_risk = true;
                    let (col, glyph) = brand_color(&svc.title, &svc.url, &svc.category);
                    m3::tonal_card(p).show(ui, |ui| {
                        ui.horizontal(|ui| {
                            let (r, _) = ui.allocate_exact_size(Vec2::splat(34.0), Sense::hover());
                            ui.painter().rect_filled(r, Rounding::same(10.0), col);
                            ui.painter().text(r.center(), egui::Align2::CENTER_CENTER, &glyph, egui::FontId::proportional(13.0), Color32::WHITE);
                            ui.vertical(|ui| {
                                ui.label(RichText::new(format!("{} · {}", svc.title, acc.label)).size(13.0).strong().color(p.text));
                                let reason = match (acc.strength_score <= 1, !acc.has_totp) {
                                    (true, true) => "密码强度偏弱 · 未开启 2FA 动态口令",
                                    (true, false) => "密码强度偏弱，建议升级为 18 位强密码",
                                    _ => "未开启 2FA 动态口令",
                                };
                                ui.label(RichText::new(reason).size(11.5).color(p.text_muted));
                            });
                            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                                if m3::tonal_btn(ui, p, "前往查看", false).clicked() {
                                    jump_target = Some((svc.id.clone(), acc.id.clone()));
                                }
                            });
                        });
                    });
                    ui.add_space(6.0);
                }
            }
        }

        if !any_risk {
            m3::tonal_card(p).show(ui, |ui| {
                ui.vertical_centered(|ui| {
                    ui.label(RichText::new("保险库安全状态极佳，未发现弱密码或泄露风险").size(14.0).strong().color(p.success));
                });
            });
        }

        if let Some((sid, aid)) = jump_target {
            self.selected_service_id = Some(sid);
            self.selected_account_id = Some(aid);
            self.rail_tab = RailTab::All;
            self.type_filter = TypeFilter::All;
        }
    }

    // =========================================================================
    // GENERATOR PRO (Random + Passphrase, Entropy & Crack Time)
    // =========================================================================
    fn show_generator_panel(&mut self, ui: &mut egui::Ui, p: &M3Palette) {
        ui.vertical_centered(|ui| {
            ui.allocate_ui_with_layout(Vec2::new(560.0, 0.0), egui::Layout::top_down(egui::Align::Min), |ui| {
                ui.label(RichText::new("桌面端密码生成器 Pro").size(20.0).strong().color(p.text));
                ui.add_space(12.0);

                if let Some(is_random) = m3::segmented_pill(ui, p, "随机字符密码", "易记密码短语", !self.gen_passphrase_mode) {
                    self.gen_passphrase_mode = !is_random;
                    self.regenerate_preview();
                }

                ui.add_space(14.0);
                let (_, lbl, bits) = vault::evaluate_strength(&self.gen_preview);
                let crack = vault::crack_time_label(bits);
                m3::elevated_card(p).show(ui, |ui| {
                    ui.horizontal(|ui| {
                        ui.label(RichText::new(&self.gen_preview).monospace().size(18.0).strong().color(p.text));
                        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                            ui.spacing_mut().item_spacing.x = 6.0;
                            if m3::filled_btn(ui, p, "复制", false).clicked() {
                                let pw = self.gen_preview.clone();
                                self.copy_secret_tracked(&pw, "生成的强密码");
                            }
                            if m3::icon_btn(ui, p, IconKind::Refresh, p.text, p.surface_lowest, "重新生成").clicked() {
                                self.regenerate_preview();
                            }
                        });
                    });
                    ui.add_space(8.0);
                    ui.horizontal(|ui| {
                        ui.label(RichText::new(format!("密码熵：{} bits ({})", bits, lbl)).size(12.0).strong().color(p.primary));
                        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                            ui.label(RichText::new(format!("预估破解耗时：{}", crack)).size(12.0).strong().color(p.success));
                        });
                    });
                });

                ui.add_space(14.0);
                m3::tonal_card(p).show(ui, |ui| {
                    if !self.gen_passphrase_mode {
                        ui.horizontal(|ui| {
                            ui.label(RichText::new("密码长度").size(13.0).strong().color(p.text));
                            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                                ui.label(RichText::new(format!("{} 位", self.gen_len)).monospace().strong().color(p.primary));
                            });
                        });
                        if ui.add(egui::Slider::new(&mut self.gen_len, 10..=48).show_value(false)).changed() {
                            self.regenerate_preview();
                        }
                        m3::divider(ui, p);
                        let mut regen = false;
                        ui.columns(2, |cols| {
                            for (col_idx, (flag, title)) in [
                                (&mut self.gen_upper, "大写字母 A-Z"),
                                (&mut self.gen_lower, "小写字母 a-z"),
                                (&mut self.gen_num, "数字 0-9"),
                                (&mut self.gen_sym, "特殊符号 !@#$"),
                            ]
                            .into_iter()
                            .enumerate()
                            {
                                Frame::none()
                                    .fill(p.surface_lowest)
                                    .rounding(Rounding::same(12.0))
                                    .inner_margin(Margin::symmetric(12.0, 8.0))
                                    .show(&mut cols[col_idx % 2], |ui| {
                                        ui.horizontal(|ui| {
                                            ui.label(RichText::new(title).size(12.5).color(p.text));
                                            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                                                if m3::m3_switch(ui, flag, p).changed() {
                                                    regen = true;
                                                }
                                            });
                                        });
                                    });
                                cols[col_idx % 2].add_space(6.0);
                            }
                        });
                        if regen {
                            self.regenerate_preview();
                        }
                    } else {
                        ui.horizontal(|ui| {
                            ui.label(RichText::new("单词数量").size(13.0).strong().color(p.text));
                            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                                ui.label(RichText::new(format!("{} 词", self.gen_word_count)).monospace().strong().color(p.primary));
                            });
                        });
                        if ui.add(egui::Slider::new(&mut self.gen_word_count, 3..=8).show_value(false)).changed() {
                            self.regenerate_preview();
                        }
                        m3::divider(ui, p);
                        ui.horizontal(|ui| {
                            ui.label(RichText::new("首字母大写").size(13.0).color(p.text));
                            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                                if m3::m3_switch(ui, &mut self.gen_capitalize, p).changed() {
                                    self.regenerate_preview();
                                }
                            });
                        });
                    }
                });
            });
        });
    }

    // =========================================================================
    // SETTINGS & SECURITY SHIELD PANEL (Material Design 3)
    // =========================================================================
    fn show_settings_panel(&mut self, ui: &mut egui::Ui, p: &M3Palette) {
        ui.label(RichText::new("桌面端安全与同步设置").size(20.0).strong().color(p.text));
        ui.label(RichText::new("100% 纯 Rust 原生单进程（0 浏览器内核 / 0 WebView2 / 关窗即毁物理内存）").size(12.0).color(p.primary));
        ui.add_space(14.0);

        // 0. Sync Health Status Dashboard (Feature F)
        let active_cnt = self.summaries.iter().filter(|s| s.trashed_at.is_none()).count();
        let trash_cnt = self.summaries.iter().filter(|s| s.trashed_at.is_some()).count();
        let cur_email = self.meta.as_ref().map(|m| m.email.as_str()).unwrap_or("未登录");
        let last_sync_lbl = relative_sync_label(self.last_sync_success);
        m3::tonal_card(p).show(ui, |ui| {
            ui.horizontal(|ui| {
                ui.label(RichText::new("同步健康状态面板").size(14.5).strong().color(p.text));
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    m3::status_pill(ui, self.sync_online, "云端在线", "离线缓存", p);
                });
            });
            ui.add_space(8.0);
            egui::Grid::new("sync_health_grid").num_columns(2).spacing([20.0, 6.0]).show(ui, |ui| {
                ui.label(RichText::new("当前登录账号").size(12.0).color(p.text_muted));
                ui.label(RichText::new(cur_email).size(12.5).strong().color(p.text));
                ui.end_row();

                ui.label(RichText::new("本地三层密文缓存").size(12.0).color(p.text_muted));
                ui.label(
                    RichText::new(format!("有效 {} 条 · 回收站 {} 条（零明文落盘）", active_cnt, trash_cnt))
                        .size(12.5)
                        .strong()
                        .color(p.text),
                );
                ui.end_row();

                ui.label(RichText::new("上次成功同步").size(12.0).color(p.text_muted));
                ui.label(RichText::new(last_sync_lbl).size(12.5).strong().color(p.primary));
                ui.end_row();

                ui.label(RichText::new("加密协议校验").size(12.0).color(p.text_muted));
                ui.label(
                    RichText::new("XChaCha20-Poly1305 + CustomMix + AES-256-GCM（严格 AAD + 防跨条移植）")
                        .size(11.5)
                        .color(p.success),
                );
                ui.end_row();
            });
        });
        ui.add_space(12.0);

        // 1. Cloudflare Sync & Dual-Device Android Biometric Approval
        m3::tonal_card(p).show(ui, |ui| {
            ui.label(RichText::new("Cloudflare 零知识云同步与双端协同授权").size(14.5).strong().color(p.text));
            ui.add_space(8.0);
            ui.horizontal_wrapped(|ui| {
                ui.spacing_mut().item_spacing = Vec2::new(8.0, 8.0);
                m3::m3_input_id(ui, p, "settings_server_url", &mut self.server_url, DEFAULT_CF_URL, false, true, Some(340.0));
                if m3::filled_btn(ui, p, "立即同步", false).clicked() {
                    if let (Some(m), Some(sess)) = (self.meta.as_mut(), self.session.as_mut()) {
                        m.server_url = self.server_url.trim().to_string();
                        m.last_pull_since = 0;
                        m.meta_policy_mac = sess.sign_meta_policy(m);
                        let _ = vault::save_meta(m);
                    }
                    self.cf_token = None;
                    self.spawn_bg_sync(true);
                }
                let purge_label = if self.purge_in_flight {
                    "正在清理云端墓碑..."
                } else {
                    "清空云端墓碑"
                };
                if ui
                    .add_enabled_ui(!self.purge_in_flight, |ui| m3::danger_pill_btn(ui, p, purge_label, false))
                    .inner
                    .clicked()
                {
                    if let (Some(meta), Some(sess)) = (self.meta.clone(), self.session.as_mut()) {
                        if let Ok(worker_sess) = sess.clone_sealed() {
                            let cmd = VaultWorkerCmd::PurgeCloudTombstones {
                                gen: self.session_gen,
                                meta,
                                session: worker_sess,
                                records: self.records.clone(),
                            };
                            if self.worker_tx.send(cmd).is_ok() {
                                self.purge_in_flight = true;
                                self.set_toast("正在后台物理清理 Cloudflare D1 云端墓碑...");
                            }
                        }
                    }
                }
            });
            m3::divider(ui, p);

            let mut want_enable_phone = false;
            let mut want_disable_phone = false;
            if let Some(m) = self.meta.as_mut() {
                let row_w = ui.available_width();
                ui.horizontal(|ui| {
                    ui.allocate_ui_with_layout(
                        Vec2::new((row_w - 64.0).max(200.0), 0.0),
                        egui::Layout::top_down(egui::Align::Min),
                        |ui| {
                            ui.label(RichText::new("自动静默同步").size(13.0).strong().color(p.text));
                            ui.add(egui::Label::new(RichText::new("保存、删除或导入条目后自动端到端加密同步至 Cloudflare").size(11.5).color(p.text_muted)).wrap());
                        },
                    );
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        if m3::m3_switch(ui, &mut m.auto_sync, p).changed() {
                            let _ = vault::save_meta(m);
                        }
                    });
                });
                m3::divider(ui, p);
                let mut ui_checked = m.require_phone_approval;
                let row_w2 = ui.available_width();
                ui.horizontal(|ui| {
                    ui.allocate_ui_with_layout(
                        Vec2::new((row_w2 - 64.0).max(200.0), 0.0),
                        egui::Layout::top_down(egui::Align::Min),
                        |ui| {
                            ui.label(RichText::new("双端协同指纹授权保护（防本地绕过与篡改）").size(13.0).strong().color(p.text));
                            ui.add(egui::Label::new(RichText::new("解锁、导出备份/恢复卡、Shamir 碎片、改密及关闭本开关均须 Android 指纹签名批准").size(11.5).color(p.text_muted)).wrap());
                        },
                    );
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        if m3::m3_switch(ui, &mut ui_checked, p).changed() {
                            if ui_checked {
                                want_enable_phone = true;
                            } else {
                                want_disable_phone = true;
                            }
                        }
                    });
                });
            }
            if want_enable_phone {
                if let (Some(m), Some(sess)) = (self.meta.as_mut(), self.session.as_mut()) {
                    m.require_phone_approval = true;
                    m.meta_policy_mac = sess.sign_meta_policy(m);
                    let _ = vault::save_meta(m);
                    self.set_toast("已开启双端协同授权保护（策略已签名防篡改）");
                }
            } else if want_disable_phone {
                self.dispatch_phone_approval(
                    "关闭 Windows 双端协同授权保护",
                    "高危告警：Windows 电脑请求关闭双端协同审批开关，仅本人操作请放行",
                    "关闭双端授权需手机端指纹批准",
                    "防止本机直接绕过授权：请在手机端 AegisVault「批准」页验证指纹放行",
                    PendingApprovalAction::DisablePhoneApproval,
                );
            }
        });

        ui.add_space(12.0);
        // 2. Backup / Import / Emergency Kit / Shamir / Re-key
        m3::tonal_card(p).show(ui, |ui| {
            ui.label(RichText::new("备份导入 · Shamir 2-of-3 紧急碎片 · 改密重加密").size(14.5).strong().color(p.text));
            ui.add_space(8.0);
            ui.horizontal_wrapped(|ui| {
                ui.spacing_mut().item_spacing = Vec2::new(8.0, 8.0);
                if m3::surface_pill_btn(ui, p, "导入 Chrome/Edge CSV").clicked() {
                    if let Some(path) = rfd::FileDialog::new().add_filter("CSV", &["csv"]).pick_file() {
                        if let Ok(mut text) = std::fs::read_to_string(path) {
                            match vault::parse_browser_csv(&text) {
                                Ok(svcs) => {
                                    let count = svcs.len();
                                    let now = vault::now_ms();
                                    if let Some(sess) = self.session.as_mut() {
                                        for svc in svcs {
                                            if let Ok(env) = sess.encrypt_service(&svc) {
                                                self.records.push(StoredEncryptedRecord {
                                                    item_id: svc.id.clone(),
                                                    envelope: env,
                                                    revision: 0,
                                                    deleted: false,
                                                    updated_at: now,
                                                    dirty: true,
                                                });
                                            }
                                        }
                                        let _ = vault::save_records(&self.records);
                                        self.summaries = sess.build_summaries(&self.records);
                                        self.bump_local_records_version();
                                        self.set_toast(format!("已三层加密导入 {} 个服务", count));
                                        self.do_auto_sync();
                                    }
                                }
                                Err(e) => self.set_toast(e),
                            }
                            text.zeroize();
                        }
                    }
                }
                if m3::tonal_btn(ui, p, "导出离线冷备份 (.aegis)", false).clicked() {
                    let need_phone = self.meta.as_ref().map(|m| m.require_phone_approval).unwrap_or(false);
                    if need_phone {
                        self.dispatch_phone_approval(
                            "导出离线全密文冷备份 (.aegis)",
                            "Windows 电脑请求导出全库密文冷备份",
                            "等待 Android 批准导出冷备份",
                            "请在手机端 AegisVault「批准」页验证指纹后继续导出",
                            PendingApprovalAction::ExportColdBackup,
                        );
                    } else if let Some(meta) = self.meta.as_ref() {
                        if let Some(path) = rfd::FileDialog::new().set_file_name("AegisVault-Backup.aegis").save_file() {
                            let bundle = ColdBackupBundle {
                                format: "aegis-cold-backup-v1".into(),
                                exported_at: vault::now_ms(),
                                meta: meta.clone(),
                                records: self.records.clone(),
                            };
                            if let Ok(json) = serde_json::to_string_pretty(&bundle) {
                                let _ = std::fs::write(path, json);
                                self.set_toast("已导出全密文离线冷备份");
                            }
                        }
                    }
                }
                if m3::surface_pill_btn(ui, p, "导入 .aegis 冷备份").clicked() {
                    if let Some(path) = rfd::FileDialog::new().add_filter("Aegis Backup", &["aegis", "json"]).pick_file() {
                        if let Ok(text) = std::fs::read_to_string(path) {
                            if let Ok(bundle) = serde_json::from_str::<ColdBackupBundle>(&text) {
                                for r in bundle.records {
                                    if !r.deleted && !self.records.iter().any(|x| x.item_id == r.item_id) {
                                        self.records.push(r);
                                    }
                                }
                                let _ = vault::save_records(&self.records);
                                if let Some(sess) = self.session.as_mut() {
                                    self.summaries = sess.build_summaries(&self.records);
                                }
                                self.bump_local_records_version();
                                self.set_toast("冷备份导入完成");
                                self.do_auto_sync();
                            }
                        }
                    }
                }
                if self.has_dpapi {
                    if m3::surface_pill_btn(ui, p, "重导恢复卡").clicked() {
                        let need_phone = self.meta.as_ref().map(|m| m.require_phone_approval).unwrap_or(false);
                        if need_phone {
                            self.dispatch_phone_approval(
                                "导出紧急恢复卡（含明文根密钥）",
                                "高危告警：Windows 电脑请求导出包含 256-bit Secret Key 的紧急恢复卡",
                                "等待 Android 批准导出恢复卡",
                                "请在手机端 AegisVault「批准」页验证指纹后继续",
                                PendingApprovalAction::ExportEmergencyKit,
                            );
                        } else if let Ok(mut sk) = platform::dpapi_load_secret_key() {
                            if let Some(path) = rfd::FileDialog::new().set_file_name("AegisVault-Emergency-Kit.txt").save_file() {
                                let content = format!(
                                    "AegisVault 紧急恢复卡\n账号: {}\nSecret Key: {}\n",
                                    self.meta.as_ref().map(|m| m.email.as_str()).unwrap_or(""),
                                    sk
                                );
                                let _ = std::fs::write(path, content);
                                self.set_toast("紧急恢复卡已导出");
                            }
                            sk.zeroize();
                        }
                    }
                    if m3::danger_pill_btn(ui, p, "清除 DPAPI 托管", false).clicked() {
                        let _ = platform::dpapi_clear_secret_key();
                        self.has_dpapi = false;
                        self.set_toast("已粉碎清除本机 DPAPI 托管根密钥");
                    }
                }
            });

            m3::divider(ui, p);
            // Shamir 2-of-3
            ui.horizontal_wrapped(|ui| {
                ui.spacing_mut().item_spacing = Vec2::new(8.0, 8.0);
                ui.label(RichText::new("Shamir 2-of-3 紧急碎片").size(12.5).strong().color(p.text));
                if !self.has_dpapi {
                    m3::m3_input_id(ui, p, "shamir_sk", &mut self.shamir_manual_sk, "输入 Secret Key", true, true, Some(190.0));
                }
                if m3::surface_pill_btn(ui, p, "生成 3 份碎片").clicked() {
                    let need_phone = self.meta.as_ref().map(|m| m.require_phone_approval).unwrap_or(false);
                    if need_phone {
                        let manual_sk = self.shamir_manual_sk.trim().to_string();
                        self.dispatch_phone_approval(
                            "生成 Shamir 2-of-3 根密钥恢复碎片",
                            "Windows 电脑请求拆分并展示 256-bit 根密钥碎片",
                            "等待 Android 批准生成 Shamir 碎片",
                            "请在手机端 AegisVault「批准」页验证指纹后继续",
                            PendingApprovalAction::GenerateShamirShards { manual_sk },
                        );
                    } else {
                        let sk = if !self.shamir_manual_sk.trim().is_empty() {
                            Ok(self.shamir_manual_sk.trim().to_string())
                        } else {
                            platform::dpapi_load_secret_key()
                        };
                        match sk {
                            Ok(s) => {
                                self.shamir_shares = shamir::split_secret_2of3(&s);
                                self.shamir_manual_sk.zeroize();
                                self.set_toast("已生成 3 份 Shamir 2-of-3 恢复碎片");
                            }
                            Err(e) => self.set_toast(e),
                        }
                    }
                }
            });
            let mut copied_sh: Option<(usize, String)> = None;
            for (i, sh) in self.shamir_shares.iter().enumerate() {
                ui.horizontal(|ui| {
                    ui.label(RichText::new(format!("碎片 {}/3: {}", i + 1, sh)).monospace().size(11.0).color(p.text));
                    if m3::surface_pill_btn(ui, p, "复制").clicked() {
                        copied_sh = Some((i + 1, sh.clone()));
                    }
                });
            }
            if let Some((idx, sh)) = copied_sh {
                self.copy_secret_tracked(&sh, &format!("Shamir 碎片 {}/3", idx));
            }

            m3::divider(ui, p);
            // Master Password Re-Key
            ui.horizontal_wrapped(|ui| {
                ui.spacing_mut().item_spacing = Vec2::new(8.0, 8.0);
                m3::m3_input_id(ui, p, "rekey_new_pw", &mut self.rekey_new_pw, "输入新主密码（≥8位）", true, false, Some(200.0));
                if !self.has_dpapi {
                    m3::m3_input_id(ui, p, "rekey_sk", &mut self.rekey_manual_sk, "输入 Secret Key", true, true, Some(190.0));
                }
                let rekey_btn_label = if self.rekey_in_flight {
                    "正在后台全库重加密..."
                } else {
                    "修改主密码并全库重加密"
                };
                if ui
                    .add_enabled_ui(!self.rekey_in_flight && !self.approval_create_in_flight, |ui| {
                        m3::filled_btn(ui, p, rekey_btn_label, false)
                    })
                    .inner
                    .clicked()
                {
                    if self.rekey_new_pw.len() < 8 {
                        self.set_toast("新主密码至少 8 位");
                    } else {
                        let need_phone = self.meta.as_ref().map(|m| m.require_phone_approval).unwrap_or(false);
                        if need_phone {
                            let new_pw = self.rekey_new_pw.clone();
                            let manual_sk = self.rekey_manual_sk.clone();
                            self.dispatch_phone_approval(
                                "修改主密码并全库重加密",
                                "高危告警：Windows 电脑请求修改主密码并重置云端密钥",
                                "等待 Android 批准修改主密码",
                                "请在手机端 AegisVault「批准」页验证指纹后执行重加密",
                                PendingApprovalAction::RekeyMasterPassword { new_pw, manual_sk },
                            );
                        } else {
                            let new_pw = self.rekey_new_pw.clone();
                            let manual_sk = self.rekey_manual_sk.clone();
                            self.dispatch_rekey_and_sync(new_pw, manual_sk, false);
                        }
                    }
                }
            });
        });

        ui.add_space(12.0);
        // 2.5 Active Defense Center (v1.1)
        m3::tonal_card(p).show(ui, |ui| {
            ui.horizontal(|ui| {
                ui.label(RichText::new("主动防御中心（Active Defense v1.1）").size(14.5).strong().color(p.text));
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    m3::status_pill(ui, self.runtime_integrity_ok, "哨兵运行中", "已告警", p);
                });
            });
            ui.add_space(8.0);
            ui.horizontal(|ui| {
                ui.vertical(|ui| {
                    ui.label(RichText::new("防暴力破解 10 次连错自动自毁本机缓存").size(12.5).strong().color(p.text));
                    ui.label(RichText::new("3次起指数冷却（10s→60s→5分钟）；连续错满 10 次立即粉碎本机 DPAPI 密钥与缓存，云端密文安全无损").size(11.0).color(p.text_muted));
                });
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    let mut sd = self.lockout.self_destruct_enabled;
                    if m3::m3_switch(ui, &mut sd, p).changed() {
                        self.lockout.self_destruct_enabled = sd;
                        vault::save_lockout_state(&self.lockout);
                        self.set_toast(if sd { "已开启 10 次输错自动自毁保护" } else { "已关闭自动自毁（仍保留指数冷却）" });
                    }
                });
            });
            m3::divider(ui, p);
            let has_duress = self.meta.as_ref().map(|m| !m.duress_hash.is_empty()).unwrap_or(false);
            ui.horizontal(|ui| {
                ui.label(RichText::new("胁迫密码与伪装诱饵库 (Duress Mode)").size(12.5).strong().color(p.text));
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    m3::status_pill(ui, has_duress, "已启用", "未设置", p);
                });
            });
            ui.label(RichText::new("若被迫在他人面前解锁，输入胁迫密码将平滑打开逼真诱饵库，同时静默粉碎本机快捷密钥并通知手机端全网吊销会话").size(11.0).color(p.text_muted));
            ui.add_space(6.0);
            ui.horizontal_wrapped(|ui| {
                ui.spacing_mut().item_spacing = Vec2::new(8.0, 8.0);
                m3::m3_input_id(ui, p, "duress_pw_set", &mut self.duress_pw_input, "设置胁迫密码（≥8位且不同于主密码）", true, false, Some(240.0));
                let duress_btn_label = if self.duress_save_in_flight {
                    "正在后台计算哈希..."
                } else {
                    "保存胁迫密码"
                };
                if ui
                    .add_enabled_ui(!self.duress_save_in_flight, |ui| m3::filled_btn(ui, p, duress_btn_label, false))
                    .inner
                    .clicked()
                {
                    if self.duress_mode {
                        self.set_toast("当前处于只读会话");
                    } else if self.duress_pw_input.len() < 8 {
                        self.set_toast("胁迫密码至少需要 8 位字符");
                    } else if let Some(meta) = self.meta.as_ref() {
                        let cmd = VaultWorkerCmd::SetDuressPassword {
                            gen: self.session_gen,
                            salt_b64: meta.salt_b64.clone(),
                            duress_pw: self.duress_pw_input.clone(),
                        };
                        if self.worker_tx.send(cmd).is_ok() {
                            self.duress_save_in_flight = true;
                            self.set_toast("正在后台通过 Argon2id 计算胁迫密码哈希...");
                        }
                    }
                }
                if has_duress && m3::danger_pill_btn(ui, p, "清除胁迫密码", false).clicked() && !self.duress_mode {
                    if let Some(meta) = self.meta.as_mut() {
                        meta.duress_hash.clear();
                        let _ = vault::save_meta(meta);
                        self.set_toast("已清除胁迫密码");
                    }
                }
            });
            m3::divider(ui, p);
            let exe_short = self
                .exe_sha256_baseline
                .as_deref()
                .map(|s| format!("SHA-256 基线 {}… 实时巡检正常", &s[..12.min(s.len())]))
                .unwrap_or_else(|| "正在计算可执行文件 SHA-256 完整性基线...".into());
            ui.label(RichText::new(format!("运行时反篡改哨兵：{} · 主动剪贴板序列监控与噪声覆写已激活", exe_short)).size(11.0).color(p.success));
        });

        ui.add_space(12.0);
        // 3. Windows Native Security Shield Checklist
        m3::tonal_card(p).show(ui, |ui| {
            ui.label(RichText::new("Windows 原生单进程安全盾牌状态").size(14.5).strong().color(p.text));
            ui.add_space(6.0);
            let checks = [
                ("零浏览器内核（0 WebView2 / 纯 Rust 单进程）", true),
                ("防 GPU/录屏/远程控制实时监测（未检测到采集威胁）", self.capture_threats.is_empty()),
                ("防截屏 / 防 DWM GPU 采集 (WDA_EXCLUDEFROMCAPTURE)", self.shield.anti_screen_capture),
                ("反 DLL 注入 (ProcessImageLoadPolicy)", self.shield.anti_dll_injection),
                ("拦截全局钩子注入 (ExtensionPointDisablePolicy)", self.shield.anti_extension_hooks),
                ("进程 DACL 防 ReadProcessMemory 内存读取", self.shield.anti_memory_read_dacl),
                ("主密钥 DPAPI 物理内存加密 (CryptProtectMemory + VirtualLock)", self.shield.crypt_protect_memory),
                ("强制 HTTPS + 严格 TLS 1.2+ 证书校验（兼容系统代理）", self.shield.proxy_bypass_enabled),
                ("进程已加载 DLL 实时巡检（无异常注入模块）", self.shield.suspicious_dlls.is_empty()),
                ("调试器附加检测（未发现调试器）", !self.shield.debugger_detected),
            ];
            for (name, ok) in checks {
                ui.horizontal(|ui| {
                    m3::status_pill(ui, ok, "已生效", "告警", p);
                    ui.label(RichText::new(name).size(12.0).color(p.text));
                });
            }
        });
    }

    // =========================================================================
    // DUAL-DEVICE PHONE APPROVAL MODAL (Material Design 3 Dialog)
    // =========================================================================
    fn poll_and_render_phone_approval(&mut self, ctx: &egui::Context, p: &M3Palette) {
        if self.pending_approval.is_none() {
            return;
        }
        ctx.request_repaint_after(Duration::from_millis(250));

        let mut outcome: Option<Result<vault::ApprovalPollResult, String>> = None;
        let mut remote_outcome: Option<Result<RemoteLoginPollExpanded, String>> = None;
        if let Some(pending) = self.pending_approval.as_mut() {
            // 1. Drain any completed background poll event without blocking the UI thread
            if let Some(rx) = pending.poll_rx.take() {
                match rx.try_recv() {
                    Ok(ApprovalPollEvent::Standard(r)) => outcome = Some(r),
                    Ok(ApprovalPollEvent::Remote(r)) => remote_outcome = Some(r),
                    Err(std::sync::mpsc::TryRecvError::Empty) => {
                        pending.poll_rx = Some(rx);
                    }
                    Err(std::sync::mpsc::TryRecvError::Disconnected) => {}
                }
            }

            // 2. Check timeout or spawn next non-blocking background poll every 2s
            if outcome.is_none() && remote_outcome.is_none() {
                if pending.created_at.elapsed() >= Duration::from_secs(62) {
                    outcome = Some(Ok(vault::ApprovalPollResult::Expired));
                } else if pending.poll_rx.is_none() && pending.last_poll.elapsed() >= Duration::from_secs(2) {
                    pending.last_poll = Instant::now();
                    let handle_clone = pending.handle.clone();
                    match &mut pending.action {
                        PendingApprovalAction::RemotePhoneLogin { meta, secrets } => {
                            let meta_c = meta.clone();
                            let mut ak = secrets.auth_key;
                            let mut wp = secrets.win_priv;
                            let (tx, rx) = std::sync::mpsc::channel();
                            pending.poll_rx = Some(rx);
                            std::thread::spawn(move || {
                                let res = vault::poll_remote_login_status(&meta_c, &ak, &wp, &handle_clone)
                                    .map(|poll| match poll {
                                        vault::RemoteLoginPollResult::Pending => RemoteLoginPollExpanded::Pending,
                                        vault::RemoteLoginPollResult::Denied => RemoteLoginPollExpanded::Denied,
                                        vault::RemoteLoginPollResult::Expired => RemoteLoginPollExpanded::Expired,
                                        vault::RemoteLoginPollResult::Unlocked(mut sess) => {
                                            let recs = vault::load_records();
                                            let mut upgraded_meta = meta_c.clone();
                                            let expected_v2_mac = sess.sign_meta_policy(&upgraded_meta);
                                            if upgraded_meta.meta_policy_mac != expected_v2_mac {
                                                upgraded_meta.meta_policy_mac = expected_v2_mac;
                                                let _ = vault::save_meta(&upgraded_meta);
                                            }
                                            let summaries = sess.build_summaries(&recs);
                                            let has_dpapi = platform::dpapi_has_secret_key();
                                            let has_dpapi_auth_key = platform::dpapi_has_auth_key();
                                            RemoteLoginPollExpanded::Unlocked {
                                                upgraded_meta: Some(upgraded_meta),
                                                session: sess,
                                                records: recs,
                                                summaries,
                                                has_dpapi,
                                                has_dpapi_auth_key,
                                            }
                                        }
                                    });
                                ak.zeroize();
                                wp.zeroize();
                                let _ = tx.send(ApprovalPollEvent::Remote(res));
                            });
                        }
                        PendingApprovalAction::UnlockVault { session, meta, .. } => {
                            if let Ok(mut ak) = session.with_ring(|r| Ok(r.auth_key)) {
                                let meta_c = meta.clone();
                                let (tx, rx) = std::sync::mpsc::channel();
                                pending.poll_rx = Some(rx);
                                std::thread::spawn(move || {
                                    let res = vault::poll_phone_approval_with_auth_key(&meta_c, &ak, &handle_clone);
                                    ak.zeroize();
                                    let _ = tx.send(ApprovalPollEvent::Standard(res));
                                });
                            }
                        }
                        _ => {
                            if let (Some(meta), Some(sess)) = (self.meta.clone(), self.session.as_mut()) {
                                if let Ok(mut ak) = sess.with_ring(|r| Ok(r.auth_key)) {
                                    let (tx, rx) = std::sync::mpsc::channel();
                                    pending.poll_rx = Some(rx);
                                    std::thread::spawn(move || {
                                        let res = vault::poll_phone_approval_with_auth_key(&meta, &ak, &handle_clone);
                                        ak.zeroize();
                                        let _ = tx.send(ApprovalPollEvent::Standard(res));
                                    });
                                }
                            } else {
                                outcome = Some(Err("会话已锁定".into()));
                            }
                        }
                    }
                }
            }
        }

        if let Some(r_res) = remote_outcome {
            match r_res {
                Ok(RemoteLoginPollExpanded::Pending) => {}
                Ok(RemoteLoginPollExpanded::Unlocked {
                    upgraded_meta,
                    session: sess,
                    records: recs,
                    summaries: sums,
                    has_dpapi,
                    has_dpapi_auth_key,
                }) => {
                    let _ = self.pending_approval.take();
                    if let Some(m) = upgraded_meta {
                        self.meta = Some(m);
                    }
                    self.selected_service_id = sums.iter().find(|s| s.trashed_at.is_none()).map(|s| s.id.clone());
                    self.selected_account_id = sums
                        .iter()
                        .find(|s| s.trashed_at.is_none())
                        .and_then(|s| s.accounts.first())
                        .map(|a| a.id.clone());
                    self.records = recs;
                    self.bump_local_records_version();
                    self.summaries = sums;
                    self.session = Some(sess);
                    vault::reset_lockout_state(&mut self.lockout);
                    self.has_dpapi = has_dpapi;
                    self.has_dpapi_auth_key = has_dpapi_auth_key;
                    self.master_password.zeroize();
                    self.secret_key.zeroize();
                    self.set_toast("手机扫脸授权成功，已通过 X25519 端到端免密解锁！");
                    self.do_auto_sync();
                    return;
                }
                Ok(RemoteLoginPollExpanded::Denied) => {
                    self.pending_approval = None;
                    self.auth_error = "手机端已拒绝本次免密登录请求".into();
                    self.set_toast("手机端已拒绝免密登录");
                    return;
                }
                Ok(RemoteLoginPollExpanded::Expired) => {
                    self.pending_approval = None;
                    self.auth_error = "手机端授权已超时（60 秒），请重新发起".into();
                    self.set_toast("手机端授权已超时");
                    return;
                }
                Err(e) => {
                    self.pending_approval = None;
                    self.auth_error = e.clone();
                    self.set_toast(e);
                    return;
                }
            }
        }

        if let Some(res) = outcome {
            match res {
                Ok(vault::ApprovalPollResult::Pending) => {}
                Ok(vault::ApprovalPollResult::Approved) => {
                    if let Some(pending) = self.pending_approval.take() {
                        match pending.action {
                            PendingApprovalAction::RemotePhoneLogin { .. } => {}
                            PendingApprovalAction::UnlockVault { session, meta: _, records, summaries } => {
                                self.selected_service_id = summaries.iter().find(|s| s.trashed_at.is_none()).map(|s| s.id.clone());
                                self.selected_account_id = summaries
                                    .iter()
                                    .find(|s| s.trashed_at.is_none())
                                    .and_then(|s| s.accounts.first())
                                    .map(|a| a.id.clone());
                                self.records = records;
                                self.bump_local_records_version();
                                self.summaries = summaries;
                                self.session = Some(session);
                                self.has_dpapi = platform::dpapi_has_secret_key();
                                self.set_toast("Android 手机端加密签名校验通过，已安全解锁！");
                                self.do_auto_sync();
                            }
                            PendingApprovalAction::ExportColdBackup => {
                                if let Some(meta) = self.meta.as_ref() {
                                    if let Some(path) = rfd::FileDialog::new().set_file_name("AegisVault-Backup.aegis").save_file() {
                                        let bundle = ColdBackupBundle {
                                            format: "aegis-cold-backup-v1".into(),
                                            exported_at: vault::now_ms(),
                                            meta: meta.clone(),
                                            records: self.records.clone(),
                                        };
                                        if let Ok(json) = serde_json::to_string_pretty(&bundle) {
                                            let _ = std::fs::write(path, json);
                                            self.set_toast("手机端批准通过，已导出全密文离线冷备份");
                                        }
                                    }
                                }
                            }
                            PendingApprovalAction::ExportEmergencyKit => {
                                if let Ok(mut sk) = platform::dpapi_load_secret_key() {
                                    if let Some(path) = rfd::FileDialog::new().set_file_name("AegisVault-Emergency-Kit.txt").save_file() {
                                        let content = format!(
                                            "AegisVault 紧急恢复卡\n账号: {}\nSecret Key: {}\n",
                                            self.meta.as_ref().map(|m| m.email.as_str()).unwrap_or(""),
                                            sk
                                        );
                                        let _ = std::fs::write(path, content);
                                        self.set_toast("手机端批准通过，紧急恢复卡已导出");
                                    }
                                    sk.zeroize();
                                }
                            }
                            PendingApprovalAction::GenerateShamirShards { mut manual_sk } => {
                                let sk = if !manual_sk.is_empty() {
                                    Ok(manual_sk.clone())
                                } else {
                                    platform::dpapi_load_secret_key()
                                };
                                manual_sk.zeroize();
                                match sk {
                                    Ok(mut s) => {
                                        self.shamir_shares = shamir::split_secret_2of3(&s);
                                        s.zeroize();
                                        self.shamir_manual_sk.zeroize();
                                        self.set_toast("手机端批准通过，已生成 3 份 Shamir 2-of-3 恢复碎片");
                                    }
                                    Err(e) => self.set_toast(e),
                                }
                            }
                            PendingApprovalAction::RekeyMasterPassword { new_pw, manual_sk } => {
                                self.dispatch_rekey_and_sync(new_pw, manual_sk, true);
                            }
                            PendingApprovalAction::DisablePhoneApproval => {
                                if let (Some(m), Some(sess)) = (self.meta.as_mut(), self.session.as_mut()) {
                                    m.require_phone_approval = false;
                                    m.meta_policy_mac = sess.sign_meta_policy(m);
                                    let _ = vault::save_meta(m);
                                    self.set_toast("手机端指纹批准通过，已关闭双端协同授权保护");
                                }
                            }
                        }
                    }
                    return;
                }
                Ok(vault::ApprovalPollResult::Denied) => {
                    self.pending_approval = None;
                    self.auth_error = "Android 手机端已拒绝本次授权请求".into();
                    self.set_toast("手机端已拒绝本次授权请求");
                    return;
                }
                Ok(vault::ApprovalPollResult::Expired) => {
                    self.pending_approval = None;
                    self.auth_error = "手机端批准已超时（60 秒），请求已自动失效".into();
                    self.set_toast("手机端批准已超时失效");
                    return;
                }
                Err(e) => {
                    self.pending_approval = None;
                    self.auth_error = e.clone();
                    self.set_toast(e);
                    return;
                }
            }
        }

        if let Some(pending) = self.pending_approval.as_ref() {
            let rem = 60u64.saturating_sub(pending.created_at.elapsed().as_secs());
            let title = pending.title.clone();
            let detail = pending.detail.clone();
            let req_short = pending.handle.request_id.chars().take(8).collect::<String>();
            let mut cancel_clicked = false;

            let screen = ctx.screen_rect();
            egui::Area::new(egui::Id::new("phone_approval_backdrop"))
                .order(egui::Order::Middle)
                .fixed_pos(screen.min)
                .show(ctx, |ui| {
                    let (rect, _) = ui.allocate_exact_size(screen.size(), Sense::click());
                    ui.painter().rect_filled(rect, Rounding::ZERO, Color32::from_rgba_unmultiplied(0, 0, 0, 110));
                });

            egui::Window::new("phone_approval_modal")
                .order(egui::Order::Foreground)
                .title_bar(false)
                .collapsible(false)
                .resizable(false)
                .anchor(egui::Align2::CENTER_CENTER, [0.0, 0.0])
                .fixed_size([410.0, 230.0])
                .frame(
                    Frame::none()
                        .fill(p.surface_high)
                        .stroke(Stroke::new(0.75_f32, p.outline_variant))
                        .rounding(Rounding::same(28.0))
                        .inner_margin(Margin::same(26.0))
                        .shadow(p.card_shadow),
                )
                .show(ctx, |ui| {
                    ui.vertical_centered(|ui| {
                        ui.label(RichText::new(title).size(18.0).strong().color(p.text));
                        ui.add_space(8.0);
                        ui.label(RichText::new(detail).size(12.5).color(p.text_muted));
                        ui.add_space(14.0);
                        Frame::none()
                            .fill(p.primary_container)
                            .rounding(Rounding::same(999.0))
                            .inner_margin(Margin::symmetric(14.0, 5.0))
                            .show(ui, |ui| {
                                ui.label(
                                    RichText::new(format!("剩余 {} 秒 · 请求 #{}", rem, req_short))
                                        .size(12.0)
                                        .strong()
                                        .color(p.on_primary_container),
                                );
                            });
                        ui.add_space(8.0);
                        ui.label(RichText::new("端到端零知识签名验证（Cloudflare 无法伪造批准）").size(11.0).color(p.success));
                        ui.add_space(18.0);
                        if m3::danger_pill_btn(ui, p, "取消并销毁待授权会话", true).clicked() {
                            cancel_clicked = true;
                        }
                    });
                });

            if cancel_clicked {
                self.pending_approval = None;
                self.set_toast("已取消本次手机端协同授权请求");
            }
        }
    }
}

impl eframe::App for AegisNativeApp {
    fn clear_color(&self, _visuals: &egui::Visuals) -> [f32; 4] {
        egui::Rgba::from(self.palette().surface).to_array()
    }

    fn update(&mut self, ctx: &egui::Context, _frame: &mut eframe::Frame) {
        self.poll_worker_results();
        self.poll_sentinel_events();

        let p = self.palette();
        m3::apply_m3_style(ctx, &p, self.dark_mode);

        if ctx.input(|i| i.pointer.any_pressed() || !i.events.is_empty()) {
            self.last_activity = Instant::now();
        }

        if self.session.is_none() && !self.duress_mode {
            self.show_auth_screen(ctx, &p);
        } else {
            self.show_main_ui(ctx, &p);
            ctx.request_repaint_after(Duration::from_secs(1));
        }

        self.poll_and_render_phone_approval(ctx, &p);

        if let Some((msg, exp)) = self.toast.clone() {
            if Instant::now() < exp {
                egui::Area::new(egui::Id::new("toast_area"))
                    .order(egui::Order::Tooltip)
                    .anchor(egui::Align2::CENTER_BOTTOM, [0.0, -20.0])
                    .show(ctx, |ui| {
                        Frame::none()
                            .fill(Color32::from_rgba_unmultiplied(24, 24, 28, 240))
                            .rounding(Rounding::same(999.0))
                            .inner_margin(Margin::symmetric(16.0, 9.0))
                            .show(ui, |ui| {
                                ui.label(RichText::new(msg).color(Color32::WHITE).size(12.5));
                            });
                    });
            } else {
                self.toast = None;
            }
        }
    }
}

fn load_window_icon() -> Option<egui::IconData> {
    let bytes = include_bytes!("../../tauri-app/src-tauri/icons/icon.png");
    let img = image::load_from_memory(bytes).ok()?.into_rgba8();
    let (w, h) = img.dimensions();
    Some(egui::IconData {
        rgba: img.into_raw(),
        width: w,
        height: h,
    })
}

fn main() -> eframe::Result<()> {
    let (dll_ok, hooks_ok, dacl_ok) = platform::apply_process_hardening();

    let mut viewport = egui::ViewportBuilder::default()
        .with_title("AegisVault Pro · Material Design 3 零知识密码库")
        .with_inner_size([1160.0, 760.0])
        .with_min_inner_size([940.0, 620.0]);
    if let Some(icon) = load_window_icon() {
        viewport = viewport.with_icon(icon);
    }

    let options = eframe::NativeOptions {
        viewport,
        multisampling: 4,
        ..Default::default()
    };

    eframe::run_native(
        "AegisVault",
        options,
        Box::new(move |cc| Ok(Box::new(AegisNativeApp::new(cc, dll_ok, hooks_ok, dacl_ok)))),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use base64::{engine::general_purpose::STANDARD as B64, Engine as _};

    fn make_test_session() -> VaultSession {
        let salt_b64 = B64.encode([7u8; 32]);
        VaultSession::derive_and_seal(
            "TestMasterPass#2026",
            "A3-ABCDEF-123456-GHIJKL-789012-MNOPQR",
            &salt_b64,
        )
        .expect("derive test session")
    }

    fn make_test_meta(sess: &mut VaultSession) -> VaultMeta {
        let salt_b64 = B64.encode([7u8; 32]);
        let mut meta = VaultMeta {
            email: "test@example.com".into(),
            salt_b64,
            server_url: "https://example.workers.dev".into(),
            auto_sync: true,
            require_phone_approval: false,
            meta_policy_mac: String::new(),
            duress_hash: String::new(),
            last_pull_since: 0,
            canary_envelope: sess.create_canary().expect("canary"),
        };
        meta.meta_policy_mac = sess.sign_meta_policy(&meta);
        meta
    }

    fn make_test_service(idx: usize, password: &str) -> VaultServiceSecret {
        let now = vault::now_ms();
        VaultServiceSecret {
            id: format!("svc-{}", idx),
            category: "login".into(),
            title: format!("Service {}", idx),
            url: format!("https://service{}.example.com", idx),
            favorite: idx % 10 == 0,
            is_honeypot: false,
            trashed_at: None,
            accounts: vec![AccountSecret {
                id: format!("acc-{}", idx),
                label: "主力号".into(),
                username: format!("user{}@example.com", idx),
                password: password.into(),
                totp_secret: String::new(),
                notes: String::new(),
                custom_fields: Vec::new(),
                password_history: Vec::new(),
                updated_at: now,
            }],
            updated_at: now,
        }
    }

    fn make_test_app() -> (
        AegisNativeApp,
        std::sync::mpsc::Receiver<VaultWorkerCmd>,
        std::sync::mpsc::Sender<VaultWorkerResult>,
        std::sync::mpsc::Sender<SentinelEvent>,
    ) {
        let (worker_tx, cmd_rx) = std::sync::mpsc::channel();
        let (res_tx, worker_rx) = std::sync::mpsc::channel();
        let (sentinel_tx, sentinel_rx) = std::sync::mpsc::channel();
        let (stop_tx, _stop_rx) = std::sync::mpsc::channel();

        let app = AegisNativeApp {
            seed: M3Seed::Indigo,
            dark_mode: false,
            raw_hwnd: 0,
            app_icon_tex: None,
            shield: platform::build_status_initial(true, true, true, true),
            capture_threats: Vec::new(),
            meta: None,
            session: None,
            session_gen: 1,
            local_records_version: 0,
            records: Vec::new(),
            summaries: Vec::new(),
            pending_approval: None,
            cf_token: None,
            last_bg_sync: Instant::now(),
            last_sync_success: None,
            sync_online: false,
            sync_in_flight: false,
            sync_pending_rerun: false,
            sync_manual_toast: false,
            sync_status_text: "就绪".into(),
            clipboard_until: None,
            clipboard_seq: None,
            worker_tx,
            worker_rx,
            sentinel_rx,
            _sentinel_stop_tx: stop_tx,
            lockout: vault::LockoutState::default(),
            duress_mode: false,
            decoy_services: Vec::new(),
            duress_pw_input: String::new(),
            exe_sha256_baseline: None,
            baseline_dlls: Vec::new(),
            baseline_dlls_initialized: false,
            runtime_integrity_ok: true,
            auth_in_flight: false,
            auth_busy_label: String::new(),
            breach_audit_in_flight: false,
            approval_create_in_flight: false,
            rekey_in_flight: false,
            purge_in_flight: false,
            duress_save_in_flight: false,
            setup_mode: SetupMode::Create,
            email: "test@example.com".into(),
            server_url: "https://example.workers.dev".into(),
            master_password: String::new(),
            secret_key: String::new(),
            save_dpapi: false,
            has_dpapi: false,
            has_dpapi_auth_key: false,
            manual_sk_override: false,
            show_vkb_auth: false,
            vkb_upper: false,
            vkb_keys: shuffled_keypad(false),
            restore_shard_a: String::new(),
            restore_shard_b: String::new(),
            auth_error: String::new(),
            rail_tab: RailTab::All,
            type_filter: TypeFilter::All,
            search_query: String::new(),
            focus_search_next: false,
            selected_service_id: None,
            selected_account_id: None,
            jit_revealed: None,
            editing: false,
            form: EditForm::new(None),
            show_vkb_edit: false,
            show_edit_pw: false,
            gen_passphrase_mode: false,
            gen_len: 18,
            gen_upper: true,
            gen_lower: true,
            gen_num: true,
            gen_sym: true,
            gen_word_count: 4,
            gen_capitalize: true,
            gen_preview: String::new(),
            breach_hits: None,
            shamir_shares: Vec::new(),
            shamir_manual_sk: String::new(),
            rekey_new_pw: String::new(),
            rekey_manual_sk: String::new(),
            last_activity: Instant::now(),
            toast: None,
        };
        (app, cmd_rx, res_tx, sentinel_tx)
    }

    #[test]
    fn worker_stale_generation_discarded_after_lock() {
        let mut sess = make_test_session();
        let meta = make_test_meta(&mut sess);
        let svc = make_test_service(1, "SecretPass#12345");
        let env = sess.encrypt_service(&svc).expect("encrypt");
        let rec = StoredEncryptedRecord {
            item_id: svc.id.clone(),
            envelope: env,
            revision: 1,
            deleted: false,
            updated_at: svc.updated_at,
            dirty: false,
        };
        let sums = sess.build_summaries(&[rec.clone()]);

        let (mut app, _cmd_rx, res_tx, _sentinel_tx) = make_test_app();
        app.meta = Some(meta.clone());
        app.session = Some(sess.clone_sealed().expect("clone sealed"));
        let stale_gen = app.session_gen;

        // Lock vault while auth, sync, and breach audit jobs are in flight
        app.auth_in_flight = true;
        app.sync_in_flight = true;
        app.breach_audit_in_flight = true;
        app.lock_vault();

        assert!(app.session.is_none());
        assert!(app.session_gen > stale_gen);
        assert!(!app.auth_in_flight);
        assert!(!app.sync_in_flight);
        assert!(!app.breach_audit_in_flight);

        // Deliver late responses tagged with stale_gen
        res_tx
            .send(VaultWorkerResult::UnlockVault {
                gen: stale_gen,
                outcome: UnlockOutcome::Unlocked {
                    meta: meta.clone(),
                    session: sess.clone_sealed().expect("clone sealed"),
                    records: vec![rec.clone()],
                    summaries: sums.clone(),
                    has_dpapi: false,
                    has_dpapi_auth_key: false,
                },
            })
            .unwrap();
        res_tx
            .send(VaultWorkerResult::BgSync {
                gen: stale_gen,
                base_version: app.local_records_version,
                result: Ok(BgSyncDone {
                    token: "stale-tok".into(),
                    records: vec![rec],
                    summaries: Some(sums),
                    remote_changed: true,
                    max_accepted_updated_at: 0,
                }),
            })
            .unwrap();
        res_tx
            .send(VaultWorkerResult::BreachAudit {
                gen: stale_gen,
                result: Ok(vec![BreachHit {
                    service_id: "svc-1".into(),
                    service_title: "Service 1".into(),
                    account_id: "acc-1".into(),
                    account_label: "主力号".into(),
                    username: "user1@example.com".into(),
                    pwn_count: 99,
                }]),
            })
            .unwrap();

        app.poll_worker_results();

        // All stale responses must be discarded; session stays None and state untouched
        assert!(app.session.is_none());
        assert!(app.summaries.is_empty());
        assert!(app.breach_hits.is_none());
        assert!(app.cf_token.is_none());

        // Verify trigger_honeypot, trip_runtime_tamper, and sign_out_account also increment session_gen
        let g1 = app.session_gen;
        app.trigger_honeypot("Decoy");
        assert!(app.session_gen > g1);
        let g2 = app.session_gen;
        app.trip_runtime_tamper("Tamper");
        assert!(app.session_gen > g2);
        let g3 = app.session_gen;
        app.sign_out_account();
        assert!(app.session_gen > g3);
    }

    #[test]
    fn bg_sync_preserves_concurrent_local_edits() {
        let mut sess = make_test_session();
        let meta = make_test_meta(&mut sess);
        let svc_v1 = make_test_service(1, "InitialPass#1");
        let env_v1 = sess.encrypt_service(&svc_v1).expect("encrypt v1");
        let rec_v1 = StoredEncryptedRecord {
            item_id: svc_v1.id.clone(),
            envelope: env_v1,
            revision: 1,
            deleted: false,
            updated_at: 1000,
            dirty: false,
        };

        let (mut app, cmd_rx, res_tx, _sentinel_tx) = make_test_app();
        app.meta = Some(meta);
        app.session = Some(sess.clone_sealed().expect("clone sealed"));
        app.records = vec![rec_v1.clone()];
        app.summaries = sess.build_summaries(&app.records);
        app.local_records_version = 1;

        // Kick off background sync at base_version = 1
        app.spawn_bg_sync(false);
        assert!(app.sync_in_flight);
        let first_cmd = cmd_rx.try_recv().expect("expected first BgSync command");
        match first_cmd {
            VaultWorkerCmd::BgSync { base_version, .. } => assert_eq!(base_version, 1),
            _ => panic!("expected BgSync"),
        }

        // User mutates local records while sync is in flight!
        let svc_v2 = make_test_service(1, "EditedLocally#2");
        let env_v2 = sess.encrypt_service(&svc_v2).expect("encrypt v2");
        let rec_v2 = StoredEncryptedRecord {
            item_id: svc_v2.id.clone(),
            envelope: env_v2,
            revision: 1,
            deleted: false,
            updated_at: 2000,
            dirty: true,
        };
        app.records = vec![rec_v2];
        app.summaries = sess.build_summaries(&app.records);
        app.bump_local_records_version();
        assert_eq!(app.local_records_version, 2);

        // Stale sync finishes for base_version = 1
        res_tx
            .send(VaultWorkerResult::BgSync {
                gen: app.session_gen,
                base_version: 1,
                result: Ok(BgSyncDone {
                    token: "tok-1".into(),
                    records: vec![rec_v1],
                    summaries: Some(Vec::new()),
                    remote_changed: true,
                    max_accepted_updated_at: 0,
                }),
            })
            .unwrap();

        app.poll_worker_results();

        // Local edit must be preserved!
        let decrypted = app
            .session
            .as_mut()
            .unwrap()
            .decrypt_record_jit("svc-1", &app.records[0].envelope)
            .expect("decrypt preserved record");
        assert_eq!(decrypted.accounts[0].password, "EditedLocally#2");
        assert!(app.records[0].dirty);

        // And a follow-up sync must have been triggered with base_version = 2
        assert!(app.sync_in_flight);
        let followup_cmd = cmd_rx.try_recv().expect("expected follow-up BgSync command");
        match &followup_cmd {
            VaultWorkerCmd::BgSync {
                base_version,
                local_records,
                ..
            } => {
                assert_eq!(*base_version, 2);
                assert_eq!(local_records.len(), 1);
                assert!(local_records[0].dirty);
            }
            _ => panic!("expected follow-up BgSync"),
        }
    }

    #[test]
    fn sentinel_events_trip_runtime_tamper_on_debugger_and_dll() {
        let mut sess = make_test_session();
        let meta = make_test_meta(&mut sess);

        // Case 1: Debugger detected
        let (mut app, _cmd_rx, _res_tx, sentinel_tx) = make_test_app();
        app.meta = Some(meta.clone());
        app.session = Some(sess.clone_sealed().expect("clone sealed"));
        let gen_before = app.session_gen;

        sentinel_tx
            .send(SentinelEvent::RuntimeAudit {
                debugger_detected: false,
                suspicious_dlls: vec!["c:\\trusted\\baseline.dll".into()],
            })
            .unwrap();
        app.poll_sentinel_events();
        assert!(app.session.is_some());
        assert!(app.runtime_integrity_ok);

        sentinel_tx
            .send(SentinelEvent::RuntimeAudit {
                debugger_detected: true,
                suspicious_dlls: vec!["c:\\trusted\\baseline.dll".into()],
            })
            .unwrap();
        app.poll_sentinel_events();
        assert!(app.session.is_none());
        assert!(!app.runtime_integrity_ok);
        assert!(app.session_gen > gen_before);

        // Case 2: Newly injected untrusted DLL
        let (mut app2, _cmd_rx2, _res_tx2, sentinel_tx2) = make_test_app();
        app2.meta = Some(meta);
        app2.session = Some(sess.clone_sealed().expect("clone sealed"));
        sentinel_tx2
            .send(SentinelEvent::RuntimeAudit {
                debugger_detected: false,
                suspicious_dlls: vec!["c:\\trusted\\baseline.dll".into()],
            })
            .unwrap();
        app2.poll_sentinel_events();
        assert!(app2.session.is_some());

        sentinel_tx2
            .send(SentinelEvent::RuntimeAudit {
                debugger_detected: false,
                suspicious_dlls: vec![
                    "c:\\trusted\\baseline.dll".into(),
                    "c:\\temp\\injected_hook.dll".into(),
                ],
            })
            .unwrap();
        app2.poll_sentinel_events();
        assert!(app2.session.is_none());
        assert!(!app2.runtime_integrity_ok);
    }

    #[test]
    fn dispatch_handlers_return_under_2ms() {
        let mut sess = make_test_session();
        let meta = make_test_meta(&mut sess);
        let (mut app, cmd_rx, _res_tx, _sentinel_tx) = make_test_app();
        app.meta = Some(meta);
        app.master_password = "TestMasterPass#2026".into();
        app.secret_key = "A3-ABCDEF-123456-GHIJKL-789012-MNOPQR".into();

        let t0 = Instant::now();
        app.handle_auth_submit();
        assert!(
            t0.elapsed() < Duration::from_millis(2),
            "handle_auth_submit took {:?}",
            t0.elapsed()
        );
        assert!(app.auth_in_flight);
        assert!(matches!(cmd_rx.try_recv(), Ok(VaultWorkerCmd::UnlockVault { .. })));

        app.auth_in_flight = false;
        let t1 = Instant::now();
        app.handle_remote_phone_login();
        assert!(
            t1.elapsed() < Duration::from_millis(2),
            "handle_remote_phone_login took {:?}",
            t1.elapsed()
        );
        assert!(matches!(cmd_rx.try_recv(), Ok(VaultWorkerCmd::RemotePhoneLogin { .. })));

        app.session = Some(sess);
        let t2 = Instant::now();
        app.dispatch_phone_approval(
            "Test",
            "Detail",
            "Modal",
            "Detail",
            PendingApprovalAction::ExportColdBackup,
        );
        assert!(
            t2.elapsed() < Duration::from_millis(2),
            "dispatch_phone_approval took {:?}",
            t2.elapsed()
        );
        assert!(matches!(
            cmd_rx.try_recv(),
            Ok(VaultWorkerCmd::CreatePhoneApproval { .. })
        ));

        let t3 = Instant::now();
        app.dispatch_rekey_and_sync("NewMasterPass#2026".into(), "A3-SK".into(), false);
        assert!(
            t3.elapsed() < Duration::from_millis(2),
            "dispatch_rekey_and_sync took {:?}",
            t3.elapsed()
        );
        assert!(matches!(cmd_rx.try_recv(), Ok(VaultWorkerCmd::RekeyAndSync { .. })));
    }

    #[test]
    fn update_frame_time_under_16ms_with_500_records() {
        let mut sess = make_test_session();
        let meta = make_test_meta(&mut sess);

        let mut records = Vec::with_capacity(500);
        for i in 0..500 {
            let svc = make_test_service(i, "StrongPass#2026!XYZ");
            let env = sess.encrypt_service(&svc).expect("encrypt 500 records");
            records.push(StoredEncryptedRecord {
                item_id: svc.id.clone(),
                envelope: env,
                revision: 1,
                deleted: false,
                updated_at: svc.updated_at,
                dirty: false,
            });
        }
        let summaries = sess.build_summaries(&records);
        assert_eq!(summaries.len(), 500);

        let (mut app, _cmd_rx, res_tx, sentinel_tx) = make_test_app();
        app.meta = Some(meta);
        app.session = Some(sess);
        app.records = records.clone();
        app.summaries = summaries.clone();
        app.selected_service_id = summaries.first().map(|s| s.id.clone());
        app.selected_account_id = summaries
            .first()
            .and_then(|s| s.accounts.first())
            .map(|a| a.id.clone());

        let ctx = egui::Context::default();
        let mut raw_input = egui::RawInput::default();
        raw_input.screen_rect = Some(egui::Rect::from_min_size(
            egui::pos2(0.0, 0.0),
            egui::vec2(1160.0, 760.0),
        ));

        // Warm-up frame (initializes egui font atlas & layout cache)
        let _ = ctx.run(raw_input.clone(), |ctx| {
            app.poll_worker_results();
            app.poll_sentinel_events();
            let p = app.palette();
            m3::apply_m3_style(ctx, &p, app.dark_mode);
            app.show_main_ui(ctx, &p);
            app.poll_and_render_phone_approval(ctx, &p);
        });

        // Measure 5 consecutive frames with an active 500-record BgSync completion + Sentinel events
        let mut max_frame = Duration::ZERO;
        let mut max_poll = Duration::ZERO;
        for frame_idx in 0..5 {
            if frame_idx == 2 {
                // Deliver a completed 500-record worker sync result
                app.sync_in_flight = true;
                res_tx
                    .send(VaultWorkerResult::BgSync {
                        gen: app.session_gen,
                        base_version: app.local_records_version,
                        result: Ok(BgSyncDone {
                            token: "fresh-token".into(),
                            records: records.clone(),
                            summaries: Some(summaries.clone()),
                            remote_changed: true,
                            max_accepted_updated_at: 0,
                        }),
                    })
                    .unwrap();
                // Deliver periodic sentinel scan results
                sentinel_tx.send(SentinelEvent::CaptureThreats(Vec::new())).unwrap();
                sentinel_tx
                    .send(SentinelEvent::RuntimeAudit {
                        debugger_detected: false,
                        suspicious_dlls: Vec::new(),
                    })
                    .unwrap();
                sentinel_tx
                    .send(SentinelEvent::ExeSha256(Some("abc123def456".into())))
                    .unwrap();
            }

            let start = Instant::now();
            let _ = ctx.run(raw_input.clone(), |ctx| {
                let poll_start = Instant::now();
                app.poll_worker_results();
                app.poll_sentinel_events();
                let poll_elapsed = poll_start.elapsed();
                if poll_elapsed > max_poll {
                    max_poll = poll_elapsed;
                }
                let p = app.palette();
                m3::apply_m3_style(ctx, &p, app.dark_mode);
                app.show_main_ui(ctx, &p);
                app.poll_and_render_phone_approval(ctx, &p);
            });
            let elapsed = start.elapsed();
            if elapsed > max_frame {
                max_frame = elapsed;
            }
        }

        eprintln!(
            "500-record vault max poll={:?}, max frame={:?} during sync + sentinel events",
            max_poll, max_frame
        );
        assert!(
            max_poll < Duration::from_millis(2),
            "max worker+sentinel poll {:?} exceeded 2 ms budget!",
            max_poll
        );
        let frame_budget = if cfg!(debug_assertions) {
            Duration::from_millis(100)
        } else {
            Duration::from_millis(16)
        };
        assert!(
            max_frame < frame_budget,
            "max frame duration {:?} exceeded {:?} budget!",
            max_frame,
            frame_budget
        );
    }
}
