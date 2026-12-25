pub mod auth_view;
pub mod components;
pub mod quick_access;
pub mod spring;
pub mod theme;
pub mod tools_view;
pub mod update;
pub mod vault_view;

use crate::crypto::AuthOnlyBundle;
use crate::i18n::{t, tf, Lang};
use crate::models::{
    AccountSummary, ApprovalRequestHandle, BreachHit, ColdBackupBundle, CustomField, LockoutState,
    PasswordHistoryEntry, StoredEncryptedRecord, VaultMeta, VaultServiceSummary, DEFAULT_SYNC_URL,
};
use crate::password_tools;
use crate::ui::components::{icon_svg, Icon};
use crate::ui::spring::SpringF32;
use crate::ui::theme::{
    badge_box_style, elevated_card_style, panel_bg, pill_danger_btn, pill_ghost_btn,
    pill_primary_btn, pill_tonal_btn, M3Seed, Palette,
};
use crate::vault::{self, BgSyncResult, VaultSession};
use crate::win_security::{platform, SecurityShieldStatus};
use iced::futures::SinkExt;
use iced::keyboard;
use iced::widget::{
    button, column, container, row, scrollable, stack, text, text_input, Column, Space,
};
use iced::{window, Alignment, Color, Element, Length, Size, Subscription, Task, Theme};
use raw_window_handle::RawWindowHandle;
use std::fmt;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicI64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use zeroize::Zeroize;

static LAST_ACTIVITY_MS: AtomicI64 = AtomicI64::new(0);
static SESSION_UNLOCKED: AtomicBool = AtomicBool::new(false);

pub fn touch_activity() {
    LAST_ACTIVITY_MS.store(crate::models::now_ms(), Ordering::Relaxed);
}

pub fn set_session_unlocked(unlocked: bool) {
    SESSION_UNLOCKED.store(unlocked, Ordering::Relaxed);
    if unlocked {
        touch_activity();
    }
}

/// Zero-idle-redraw background sentinel:
/// - Wakes Iced ONLY when `Ctrl+\` is actually pressed (0ms latency, 0Hz idle)
/// - Wakes Iced ONLY when Win+L / debugger / 5-min idle timeout actually triggers (0Hz normal)
fn bg_sentinel_stream() -> impl iced::futures::Stream<Item = Message> {
    iced::stream::channel(16, |mut output| async move {
        let mut hk_out = output.clone();
        let (std_tx, std_rx) = std::sync::mpsc::channel::<()>();
        platform::spawn_global_hotkey_listener(std_tx);
        std::thread::Builder::new()
            .name("aegis-hotkey-bridge".into())
            .spawn(move || {
                while std_rx.recv().is_ok() {
                    let _ = hk_out.try_send(Message::ToggleQuickAccess);
                }
            })
            .ok();

        let mut sec_interval = tokio::time::interval(Duration::from_secs(2));
        sec_interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        loop {
            sec_interval.tick().await;
            if SESSION_UNLOCKED.load(Ordering::Relaxed) {
                if platform::is_workstation_locked() {
                    SESSION_UNLOCKED.store(false, Ordering::Relaxed);
                    let _ = output
                        .send(Message::SecurityLockTriggered("toast.lock_win_l"))
                        .await;
                } else if platform::is_debugger_attached() {
                    SESSION_UNLOCKED.store(false, Ordering::Relaxed);
                    let _ = output
                        .send(Message::SecurityLockTriggered("toast.lock_debugger"))
                        .await;
                } else {
                    let last = LAST_ACTIVITY_MS.load(Ordering::Relaxed);
                    if last > 0 && crate::models::now_ms() - last > 300_000 {
                        SESSION_UNLOCKED.store(false, Ordering::Relaxed);
                        let _ = output
                            .send(Message::SecurityLockTriggered("toast.lock_idle"))
                            .await;
                    }
                }
            }
        }
    })
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AuthMode {
    Create,
    Restore,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RestoreSource {
    Server,
    LocalBackup,
}

pub struct PendingBackupImport {
    pub file_name: String,
    pub bundle: ColdBackupBundle,
    pub same_vault_key: bool,
    pub master_pw_input: String,
    pub secret_key_input: String,
    pub error: Option<String>,
}

impl Drop for PendingBackupImport {
    fn drop(&mut self) {
        self.master_pw_input.zeroize();
        self.secret_key_input.zeroize();
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RailTab {
    All,
    Favorites,
    Audit,
    Generator,
    Settings,
    Trash,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TypeFilter {
    All,
    Login,
    Card,
    Note,
}

pub struct JitReveal {
    pub account_id: String,
    pub password: String,
    pub totp_secret: String,
    pub notes: String,
    pub password_history: Vec<PasswordHistoryEntry>,
    pub expires_at: Instant,
}

impl Drop for JitReveal {
    fn drop(&mut self) {
        self.password.zeroize();
        self.totp_secret.zeroize();
        self.notes.zeroize();
        for h in &mut self.password_history {
            h.password.zeroize();
        }
    }
}

pub struct EditForm {
    pub service_id: Option<String>,
    pub account_id: String,
    pub category: String,
    pub title: String,
    pub url: String,
    pub label: String,
    pub username: String,
    pub password: String,
    pub original_password: String,
    pub totp_secret: String,
    pub notes: String,
    pub is_honeypot: bool,
    pub favorite: bool,
    pub password_history: Vec<PasswordHistoryEntry>,
    pub custom_fields: Vec<CustomField>,
}

impl Drop for EditForm {
    fn drop(&mut self) {
        self.password.zeroize();
        self.original_password.zeroize();
        self.totp_secret.zeroize();
        self.notes.zeroize();
        for h in &mut self.password_history {
            h.password.zeroize();
        }
        for c in &mut self.custom_fields {
            c.value.zeroize();
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PendingConfirm {
    SignOutLocal,
    ShredService {
        service_id: String,
        service_title: String,
    },
    EnableSelfDestruct,
}

#[derive(Debug, Clone)]
pub struct ToastNotice {
    pub message: String,
    pub expires_at: Instant,
    pub action: Option<(String, Message)>,
}

#[derive(Clone)]
pub struct BoxedSession(Arc<Mutex<Option<VaultSession>>>);

impl BoxedSession {
    pub fn new(session: VaultSession) -> Self {
        Self(Arc::new(Mutex::new(Some(session))))
    }

    pub fn take(&self) -> Option<VaultSession> {
        self.0.lock().ok().and_then(|mut guard| guard.take())
    }
}

impl fmt::Debug for BoxedSession {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("BoxedSession(<redacted>)")
    }
}

#[derive(Debug, Clone)]
pub enum StorageRetryAction {
    SetTrashed { id: String, trashed_at: Option<i64> },
    ToggleFavorite(String),
    ShredService(String),
    SaveEditor,
    WriteColdBackup(PathBuf),
    SaveServerSettings,
    SubmitDuressPassword,
    TriggerSync,
    PurgeTombstones,
}

#[derive(Debug, Clone)]
pub struct StorageErrorBanner {
    pub message: String,
    pub retry: StorageRetryAction,
}

#[derive(Debug, Clone)]
pub struct AuthSetupOutcome {
    pub meta: VaultMeta,
    pub session: BoxedSession,
    pub records: Vec<StoredEncryptedRecord>,
    pub summaries: Vec<VaultServiceSummary>,
    pub registered_online: bool,
}

#[derive(Debug, Clone)]
pub enum UnlockOutcome {
    Unlocked {
        session: BoxedSession,
        records: Vec<StoredEncryptedRecord>,
        summaries: Vec<VaultServiceSummary>,
    },
    Duress {
        session: Option<BoxedSession>,
        summaries: Vec<VaultServiceSummary>,
    },
    WrongPassword,
}

#[derive(Debug, Clone)]
pub enum RemotePollOutcome {
    Pending,
    Unlocked {
        session: BoxedSession,
        records: Vec<StoredEncryptedRecord>,
        summaries: Vec<VaultServiceSummary>,
    },
    Denied,
    Expired,
}

#[derive(Debug, Clone)]
pub enum ColdBackupOutcome {
    Saved,
    Canceled,
    Failed { path: PathBuf, error: String },
}

pub struct AegisApp {
    pub main_window_id: window::Id,
    pub main_hwnd: isize,
    pub quick_window_id: Option<window::Id>,
    pub quick_input_id: text_input::Id,
    pub quick_scroll_id: scrollable::Id,

    // Theme, i18n & Spring physics
    pub lang: Lang,
    pub seed: M3Seed,
    pub dark_mode: bool,
    pub shield: SecurityShieldStatus,
    pub strength_spring: SpringF32,
    pub error_shake_at: Option<Instant>,

    // Auth & Session state
    pub session_epoch: u64,
    pub meta: Option<VaultMeta>,
    pub session: Option<VaultSession>,
    pub records: Vec<StoredEncryptedRecord>,
    pub summaries: Vec<VaultServiceSummary>,
    pub decoy_mode: bool,
    pub lockout: LockoutState,
    pub cached_token: Option<String>,
    pub has_dpapi_sk: bool,
    pub has_dpapi_auth_bundle: bool,
    pub has_dpapi_pin_ring: bool,
    pub pin_busy: bool,

    // Async task abort handles & storage error banner
    pub auth_abort: Option<iced::task::Handle>,
    pub sync_abort: Option<iced::task::Handle>,
    pub breach_abort: Option<iced::task::Handle>,
    pub remote_login_abort: Option<iced::task::Handle>,
    pub rekey_abort: Option<iced::task::Handle>,
    pub purge_abort: Option<iced::task::Handle>,
    pub backup_abort: Option<iced::task::Handle>,
    pub backup_inflight: bool,
    pub remote_login_poll_inflight: bool,
    pub storage_error: Option<StorageErrorBanner>,

    // Auth inputs
    pub auth_mode: AuthMode,
    pub restore_source: RestoreSource,
    pub restore_backup_name: Option<String>,
    pub restore_backup_bundle: Option<ColdBackupBundle>,
    pub email_input: String,
    pub secret_key_input: String,
    pub master_pw_input: String,
    pub master_pw_confirm_input: String,
    pub show_master_pw: bool,
    pub show_master_pw_confirm: bool,
    pub server_url_input: String,
    pub local_only_opt: bool,
    pub allow_insecure_local_opt: bool,
    pub save_dpapi_opt: bool,
    pub auth_error: Option<String>,
    pub busy: bool,
    pub show_vkb: bool,
    pub vkb_keys: Vec<char>,

    // Shamir 2-of-3 recovery (Auth + Settings)
    pub show_shamir_recovery: bool,
    pub shamir_shard1_input: String,
    pub shamir_shard2_input: String,
    pub shamir_recovery_error: Option<String>,
    pub shamir_recovered_sk: Option<String>,

    // Remote phone login (X25519 v2)
    pub remote_login_pending: bool,
    pub remote_login_handle: Option<ApprovalRequestHandle>,
    pub remote_login_priv: Option<[u8; 32]>,
    pub remote_login_bundle: Option<AuthOnlyBundle>,

    // Vault UI navigation
    pub tab: RailTab,
    pub type_filter: TypeFilter,
    pub search_query: String,
    pub selected_service_id: Option<String>,
    pub selected_account_idx: usize,
    pub jit_reveal: Option<JitReveal>,
    pub large_type_pw: Option<String>,
    pub editor: Option<EditForm>,

    // Quick Access overlay
    pub quick_query: String,
    pub quick_selected_idx: usize,

    // Clipboard & Toast & Sync
    pub clipboard_label: Option<String>,
    pub clipboard_until: Option<Instant>,
    pub toast: Option<ToastNotice>,
    pub pending_confirm: Option<PendingConfirm>,
    pub sync_status: String,
    pub sync_inflight: bool,
    pub last_activity: Instant,

    // Watchtower & Generator & Settings
    pub breach_scanning: bool,
    pub breach_scanned: bool,
    pub breach_hits: Vec<BreachHit>,
    pub gen_passphrase_mode: bool,
    pub gen_len: usize,
    pub gen_upper: bool,
    pub gen_lower: bool,
    pub gen_nums: bool,
    pub gen_syms: bool,
    pub gen_words: usize,
    pub gen_capitalize: bool,
    pub gen_preview: String,
    pub gen_strength: (u8, u32, &'static str),
    pub settings_server_url: String,
    pub settings_local_only: bool,
    pub settings_allow_insecure: bool,
    pub rekey_new_pw: String,
    pub duress_pw_input: String,
    pub shamir_shares: Vec<String>,
    pub pending_backup_import: Option<PendingBackupImport>,
}

#[derive(Debug, Clone)]
pub enum Message {
    WindowHandleReady(window::Id, isize, bool),
    WindowClosed(window::Id),
    Tick(Instant),
    CountdownTick,
    SecurityLockTriggered(&'static str),
    KeyEvent(keyboard::Event),

    // Auth
    SetAuthMode(AuthMode),
    SetRestoreSource(RestoreSource),
    PickRestoreBackupFile,
    EmailChanged(String),
    SecretKeyChanged(String),
    MasterPwChanged(String),
    MasterPwConfirmChanged(String),
    ToggleShowMasterPw,
    ToggleShowMasterPwConfirm,
    CopyAuthSecretKey,
    DownloadEmergencyKit,
    ToggleShamirRecovery,
    ShamirShard1Changed(String),
    ShamirShard2Changed(String),
    SubmitShamirRecovery,
    WipeRecoveredSecretKey,
    ServerUrlChanged(String),
    ToggleLocalOnlyOpt(bool),
    ToggleAllowInsecureOpt(bool),
    ToggleSaveDpapi(bool),
    RegenerateSecretKey,
    ToggleVkb,
    VkbChar(char),
    VkbBackspace,
    VkbShuffle,
    SubmitAuthSetup,
    AuthSetupFinished {
        epoch: u64,
        mode: AuthMode,
        result: Result<AuthSetupOutcome, String>,
    },
    SubmitUnlock,
    UnlockFinished {
        epoch: u64,
        outcome: UnlockOutcome,
    },
    RequestPinUnlock,
    PinUnlockFinished {
        epoch: u64,
        result: Result<(), String>,
    },
    EnablePinUnlock,
    EnablePinFinished {
        epoch: u64,
        result: Result<(), String>,
    },
    DisablePinUnlock,
    SignOutLocal,
    ConfirmPendingAction,
    CancelPendingAction,
    ToggleSelfDestruct(bool),
    StartRemotePhoneLogin,
    RemoteLoginCreated {
        epoch: u64,
        result: Result<(ApprovalRequestHandle, [u8; 32]), String>,
    },
    RemoteLoginPollTick,
    RemoteLoginPollFinished {
        epoch: u64,
        result: Result<RemotePollOutcome, String>,
    },
    LockVault,

    // Navigation & List
    SelectTab(RailTab),
    SetTypeFilter(TypeFilter),
    SearchChanged(String),
    SelectService(String),
    SelectAccount(usize),
    JumpToService(String),
    ToggleFavorite(String),
    ToggleRevealAccount(String, String),
    ShowLargeType(String, String),
    CloseLargeType,
    CopyField {
        service_id: String,
        account_id: String,
        field: String,
    },
    CopyRawSecret(String, String),
    ClearClipboardNow,
    MoveToTrash(String),
    RestoreFromTrash(String),
    ShredService(String),

    // Editor
    OpenNewServiceModal,
    OpenAppendAccountModal(String),
    OpenEditServiceModal(String, usize),
    CloseEditor,
    EditCategoryChanged(String),
    EditTitleChanged(String),
    EditUrlChanged(String),
    EditLabelChanged(String),
    EditUsernameChanged(String),
    EditPasswordChanged(String),
    EditGeneratePassword,
    EditTotpChanged(String),
    EditNotesChanged(String),
    EditHoneypotToggled(bool),
    SaveEditor,

    // Sync & Audit
    TriggerSync,
    AutoSyncTick,
    SyncFinished {
        epoch: u64,
        manual: bool,
        result: Result<BgSyncResult, String>,
    },
    CancelSync,
    RunBreachAudit,
    BreachAuditFinished {
        epoch: u64,
        result: Result<Vec<BreachHit>, String>,
    },
    CancelBreachAudit,
    PurgeCloudTombstones,
    PurgeTombstonesFinished {
        epoch: u64,
        result: Result<Option<u64>, String>,
    },

    // Generator
    GenSetPassphraseMode(bool),
    GenLenChanged(usize),
    GenUpperToggled(bool),
    GenLowerToggled(bool),
    GenNumsToggled(bool),
    GenSymsToggled(bool),
    GenWordsChanged(usize),
    GenCapitalizeToggled(bool),
    GenRefresh,
    GenCopy,

    // Settings
    SetSeed(M3Seed),
    ToggleDarkMode,
    ToggleLang,
    SettingsServerUrlChanged(String),
    SettingsLocalOnlyToggled(bool),
    SettingsAllowInsecureToggled(bool),
    SaveServerSettings,
    RekeyNewPwChanged(String),
    SubmitInstantRekey,
    RekeyFinished {
        epoch: u64,
        result: Result<(VaultMeta, BoxedSession, bool), String>,
    },
    DuressPwChanged(String),
    SubmitDuressPassword,
    GenerateShamir,
    ExportColdBackup,
    PickSettingsImportBackup,
    ImportBackupPwChanged(String),
    ImportBackupSkChanged(String),
    ConfirmImportColdBackupMerge,
    ConfirmImportColdBackupReplace,
    CancelImportColdBackup,
    ColdBackupFinished {
        epoch: u64,
        outcome: ColdBackupOutcome,
    },
    DismissStorageError,
    RetryStorageError,

    // Quick Access Spotlight (`Ctrl+\`)
    ToggleQuickAccess,
    CloseQuickAccess,
    QuickQueryChanged(String),
    QuickSelectIndex(usize),
    QuickCopySelectedPassword,
    QuickCopyAndClose {
        service_id: String,
        account_id: String,
        field: String,
    },
    QuickAutoType {
        service_id: String,
        account_id: String,
    },
}

pub fn shuffled_keypad() -> Vec<char> {
    use rand::seq::SliceRandom;
    let mut keys: Vec<char> = "0123456789abcdefghijklmnopqrstuvwxyz!@#$%^&*"
        .chars()
        .collect();
    keys.shuffle(&mut rand::thread_rng());
    keys
}

pub fn extract_hwnd_task(id: window::Id, is_quick: bool) -> Task<Message> {
    window::run_with_handle(id, move |handle| {
        let hwnd = match handle.as_raw() {
            RawWindowHandle::Win32(h) => h.hwnd.get(),
            _ => 0,
        };
        Message::WindowHandleReady(id, hwnd, is_quick)
    })
}

impl AegisApp {
    pub fn boot(dll_ok: bool, hooks_ok: bool, dacl_ok: bool) -> (Self, Task<Message>) {
        let prefs = vault::load_ui_prefs();
        let lang = Lang::from_key(&prefs.lang);
        let seed = M3Seed::from_key(&prefs.seed);
        let dark_mode = prefs.dark_mode;
        let meta = vault::load_meta();
        let gen_preview = password_tools::generate_password(20, true, true, true, true);
        let gen_strength = password_tools::evaluate_strength(&gen_preview, lang);
        let init_score = gen_strength.0;

        let (main_id, open_task) = window::open(window::Settings {
            size: Size::new(1180.0, 740.0),
            min_size: Some(Size::new(960.0, 620.0)),
            position: window::Position::Centered,
            ..Default::default()
        });

        let server_url = meta
            .as_ref()
            .map(|m| m.server_url.clone())
            .unwrap_or_else(|| DEFAULT_SYNC_URL.to_string());
        let local_only = meta
            .as_ref()
            .map(|m| m.local_only)
            .unwrap_or(server_url.is_empty());
        let allow_insecure = meta
            .as_ref()
            .map(|m| m.allow_insecure_local)
            .unwrap_or(false);

        let app = Self {
            main_window_id: main_id,
            main_hwnd: 0,
            quick_window_id: None,
            quick_input_id: text_input::Id::unique(),
            quick_scroll_id: scrollable::Id::unique(),
            lang,
            seed,
            dark_mode,
            shield: platform::build_status_initial(dll_ok, hooks_ok, dacl_ok, false, false),
            strength_spring: SpringF32::new((init_score as f32 + 1.0) / 5.0, 260.0, 26.0),
            error_shake_at: None,
            session_epoch: 0,
            meta: meta.clone(),
            session: None,
            records: Vec::new(),
            summaries: Vec::new(),
            decoy_mode: false,
            lockout: vault::load_lockout_state(),
            cached_token: None,
            has_dpapi_sk: platform::dpapi_has_secret_key(),
            has_dpapi_auth_bundle: platform::dpapi_has_auth_bundle(),
            has_dpapi_pin_ring: platform::dpapi_has_pin_ring(),
            pin_busy: false,
            auth_abort: None,
            sync_abort: None,
            breach_abort: None,
            remote_login_abort: None,
            rekey_abort: None,
            purge_abort: None,
            backup_abort: None,
            backup_inflight: false,
            remote_login_poll_inflight: false,
            storage_error: None,
            auth_mode: AuthMode::Create,
            restore_source: RestoreSource::Server,
            restore_backup_name: None,
            restore_backup_bundle: None,
            email_input: meta.as_ref().map(|m| m.email.clone()).unwrap_or_default(),
            secret_key_input: password_tools::generate_secret_key(),
            master_pw_input: String::new(),
            master_pw_confirm_input: String::new(),
            show_master_pw: false,
            show_master_pw_confirm: false,
            server_url_input: server_url.clone(),
            local_only_opt: local_only,
            allow_insecure_local_opt: allow_insecure,
            save_dpapi_opt: true,
            auth_error: None,
            busy: false,
            show_vkb: false,
            vkb_keys: shuffled_keypad(),
            show_shamir_recovery: false,
            shamir_shard1_input: String::new(),
            shamir_shard2_input: String::new(),
            shamir_recovery_error: None,
            shamir_recovered_sk: None,
            remote_login_pending: false,
            remote_login_handle: None,
            remote_login_priv: None,
            remote_login_bundle: None,
            tab: RailTab::All,
            type_filter: TypeFilter::All,
            search_query: String::new(),
            selected_service_id: None,
            selected_account_idx: 0,
            jit_reveal: None,
            large_type_pw: None,
            editor: None,
            quick_query: String::new(),
            quick_selected_idx: 0,
            clipboard_label: None,
            clipboard_until: None,
            toast: None,
            pending_confirm: None,
            sync_status: t(
                lang,
                if local_only {
                    "vault.sync_local_only"
                } else {
                    "vault.sync_ready"
                },
            )
            .to_string(),
            sync_inflight: false,
            last_activity: Instant::now(),
            breach_scanning: false,
            breach_scanned: false,
            breach_hits: Vec::new(),
            gen_passphrase_mode: false,
            gen_len: 20,
            gen_upper: true,
            gen_lower: true,
            gen_nums: true,
            gen_syms: true,
            gen_words: 5,
            gen_capitalize: true,
            gen_preview,
            gen_strength,
            settings_server_url: server_url,
            settings_local_only: local_only,
            settings_allow_insecure: allow_insecure,
            rekey_new_pw: String::new(),
            duress_pw_input: String::new(),
            shamir_shares: Vec::new(),
            pending_backup_import: None,
        };

        (app, open_task.then(move |id| extract_hwnd_task(id, false)))
    }

    pub fn title(&self, id: window::Id) -> String {
        if self.quick_window_id == Some(id) {
            t(self.lang, "app.quick_title").to_string()
        } else {
            t(self.lang, "app.title").to_string()
        }
    }

    pub fn theme(&self, _id: window::Id) -> Theme {
        Palette::get(self.seed, self.dark_mode).iced_theme()
    }

    pub fn palette(&self) -> Palette {
        Palette::get(self.seed, self.dark_mode)
    }

    pub fn cooldown_remaining_secs(&self) -> i64 {
        let rem_ms = self.lockout.cooldown_until_ms - crate::models::now_ms();
        if rem_ms > 0 {
            (rem_ms + 999) / 1000
        } else {
            0
        }
    }

    pub fn clipboard_banner(&self) -> Option<(String, f32, u64)> {
        let lbl = self.clipboard_label.as_ref()?;
        let until = self.clipboard_until?;
        let now = Instant::now();
        if now >= until {
            return None;
        }
        let rem = until.duration_since(now).as_secs_f32();
        Some((lbl.clone(), (rem / 20.0).clamp(0.0, 1.0), rem.ceil() as u64))
    }

    pub fn filtered_summaries(&self) -> Vec<&VaultServiceSummary> {
        let q = self.search_query.trim().to_lowercase();
        self.summaries
            .iter()
            .filter(|s| {
                match self.tab {
                    RailTab::Trash if s.trashed_at.is_none() => return false,
                    RailTab::Favorites if s.trashed_at.is_some() || !s.favorite => return false,
                    RailTab::Trash | RailTab::Favorites => {}
                    _ if s.trashed_at.is_some() => return false,
                    _ => {}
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
                    || s.accounts.iter().any(|a| {
                        a.username.to_lowercase().contains(&q)
                            || a.label.to_lowercase().contains(&q)
                    })
            })
            .collect()
    }

    pub fn quick_access_matches(&self) -> Vec<(&VaultServiceSummary, &AccountSummary)> {
        let q = self.quick_query.trim().to_lowercase();
        let mut rows = Vec::new();
        for svc in &self.summaries {
            if svc.trashed_at.is_some() {
                continue;
            }
            let svc_matches = q.is_empty()
                || svc.title.to_lowercase().contains(&q)
                || svc.url.to_lowercase().contains(&q);
            for acc in &svc.accounts {
                if svc_matches
                    || acc.username.to_lowercase().contains(&q)
                    || acc.label.to_lowercase().contains(&q)
                {
                    rows.push((svc, acc));
                }
            }
        }
        rows
    }

    pub fn should_auto_sync(&self) -> bool {
        if self.session.is_none() || self.decoy_mode || self.sync_inflight {
            return false;
        }
        self.meta
            .as_ref()
            .map(|m| m.auto_sync && !m.local_only && !m.server_url.trim().is_empty())
            .unwrap_or(false)
    }

    fn needs_anim_tick(&self) -> bool {
        !self.strength_spring.is_settled()
            || self
                .error_shake_at
                .map(|t| t.elapsed().as_secs_f32() < 0.45)
                .unwrap_or(false)
            || self
                .jit_reveal
                .as_ref()
                .map(|j| !j.totp_secret.is_empty())
                .unwrap_or(false)
    }

    fn needs_countdown_tick(&self) -> bool {
        self.clipboard_until.is_some()
            || self.jit_reveal.is_some()
            || self.toast.is_some()
            || self.cooldown_remaining_secs() > 0
    }

    pub fn subscription(&self) -> Subscription<Message> {
        let mut subs = vec![
            window::close_events().map(Message::WindowClosed),
            keyboard::on_key_press(|key, mods| {
                let modified_key = key.clone();
                Some(Message::KeyEvent(keyboard::Event::KeyPressed {
                    key,
                    modified_key,
                    physical_key: keyboard::key::Physical::Unidentified(
                        keyboard::key::NativeCode::Unidentified,
                    ),
                    location: keyboard::Location::Standard,
                    modifiers: mods,
                    text: None,
                }))
            }),
            // Zero-idle-redraw event stream (0Hz when idle; wakes only on Ctrl+\ or Win+L/idle lock)
            Subscription::run(bg_sentinel_stream),
        ];

        if self.needs_anim_tick() {
            subs.push(iced::time::every(Duration::from_millis(33)).map(Message::Tick));
        } else if self.needs_countdown_tick() {
            subs.push(iced::time::every(Duration::from_secs(1)).map(|_| Message::CountdownTick));
        }
        if self.remote_login_pending {
            subs.push(
                iced::time::every(Duration::from_secs(2)).map(|_| Message::RemoteLoginPollTick),
            );
        }
        if self.should_auto_sync() {
            subs.push(iced::time::every(Duration::from_secs(60)).map(|_| Message::AutoSyncTick));
        }

        Subscription::batch(subs)
    }

    pub fn view(&self, id: window::Id) -> Element<'_, Message> {
        let p = self.palette();
        if self.quick_window_id == Some(id) {
            return quick_access::view_quick_access(self, p);
        }

        let base_view: Element<'_, Message> = if self.session.is_none() {
            auth_view::view_auth(self, p)
        } else {
            let main_content: Element<'_, Message> = match self.tab {
                RailTab::Audit => tools_view::view_audit(self, p),
                RailTab::Generator => tools_view::view_generator(self, p),
                RailTab::Settings => tools_view::view_settings(self, p),
                _ => vault_view::view_vault_split(self, p),
            };

            let right_pane: Element<'_, Message> =
                if let Some(err_banner) = view_storage_error_banner(self, p) {
                    column![
                        container(err_banner).padding(iced::Padding {
                            top: 12.0,
                            right: 16.0,
                            bottom: 0.0,
                            left: 16.0,
                        }),
                        main_content
                    ]
                    .width(Length::Fill)
                    .height(Length::Fill)
                    .into()
                } else {
                    main_content
                };

            row![vault_view::view_sidebar(self, p), right_pane]
                .width(Length::Fill)
                .height(Length::Fill)
                .into()
        };

        let mut layers = stack![base_view];
        if self.session.is_some() && self.editor.is_some() {
            layers = layers.push(vault_view::view_editor_modal(self, p));
        }
        if let Some(ref confirm) = self.pending_confirm {
            layers = layers.push(self.view_confirm_modal(confirm, p));
        }
        if let Some(ref toast) = self.toast {
            let mut toast_row = row![
                icon_svg(Icon::Check, 15.0, p.on_primary),
                text(&toast.message).size(13).color(p.on_primary),
            ]
            .spacing(10)
            .align_y(Alignment::Center);

            if let Some((ref action_label, ref action_msg)) = toast.action {
                toast_row = toast_row.push(
                    button(text(action_label).size(12))
                        .padding([4, 12])
                        .style(pill_tonal_btn(p))
                        .on_press(action_msg.clone()),
                );
            }

            let toast_banner = container(
                container(toast_row)
                    .padding([9, 16])
                    .style(badge_box_style(p.primary, 999.0)),
            )
            .width(Length::Fill)
            .height(Length::Fill)
            .padding(18)
            .align_x(Alignment::Center)
            .align_y(Alignment::End);
            layers = layers.push(toast_banner);
        }

        layers.into()
    }

    fn view_confirm_modal<'a>(
        &'a self,
        confirm: &'a PendingConfirm,
        p: Palette,
    ) -> Element<'a, Message> {
        let lang = self.lang;
        let is_local_only = self
            .meta
            .as_ref()
            .map(|m| m.local_only || m.server_url.trim().is_empty())
            .unwrap_or(false);

        let (title, body, local_only_warn, action_label) = match confirm {
            PendingConfirm::SignOutLocal => {
                let account = self
                    .meta
                    .as_ref()
                    .map(|m| m.email.as_str())
                    .filter(|e| !e.trim().is_empty())
                    .unwrap_or("-");
                (
                    t(lang, "confirm.signout_title").to_string(),
                    tf(lang, "confirm.signout_body", &[account]),
                    if is_local_only {
                        Some(t(lang, "confirm.signout_local_only_warn").to_string())
                    } else {
                        None
                    },
                    t(lang, "confirm.signout_action").to_string(),
                )
            }
            PendingConfirm::ShredService { service_title, .. } => (
                t(lang, "confirm.shred_title").to_string(),
                tf(lang, "confirm.shred_body", &[service_title]),
                None,
                t(lang, "confirm.shred_action").to_string(),
            ),
            PendingConfirm::EnableSelfDestruct => (
                t(lang, "confirm.self_destruct_title").to_string(),
                t(lang, "confirm.self_destruct_body").to_string(),
                if is_local_only {
                    Some(t(lang, "confirm.self_destruct_local_only_warn").to_string())
                } else {
                    None
                },
                t(lang, "confirm.self_destruct_action").to_string(),
            ),
        };

        let mut modal_col = Column::new()
            .spacing(14)
            .padding(22)
            .push(
                row![
                    container(icon_svg(Icon::AlertTriangle, 18.0, p.danger))
                        .width(34)
                        .height(34)
                        .align_x(Alignment::Center)
                        .align_y(Alignment::Center)
                        .style(badge_box_style(p.danger_bg, 10.0)),
                    text(title).size(17).color(p.text),
                ]
                .spacing(10)
                .align_y(Alignment::Center),
            )
            .push(text(body).size(13).color(p.text_muted));

        if let Some(warn_text) = local_only_warn {
            modal_col = modal_col.push(
                container(
                    row![
                        icon_svg(Icon::AlertTriangle, 15.0, p.danger),
                        text(warn_text).size(12).color(p.danger),
                    ]
                    .spacing(8)
                    .align_y(Alignment::Center),
                )
                .width(Length::Fill)
                .padding([10, 12])
                .style(badge_box_style(p.danger_bg, 10.0)),
            );
        }

        // Cancel is styled as the prominent safe default; destructive action is explicitly danger-styled.
        modal_col = modal_col.push(
            row![
                Space::with_width(Length::Fill),
                button(text(t(lang, "confirm.cancel")).size(13))
                    .padding([9, 18])
                    .style(pill_primary_btn(p))
                    .on_press(Message::CancelPendingAction),
                button(text(action_label).size(13))
                    .padding([9, 18])
                    .style(pill_danger_btn(p))
                    .on_press(Message::ConfirmPendingAction),
            ]
            .spacing(10)
            .align_y(Alignment::Center),
        );

        let dialog_card = container(column![modal_col])
            .width(460)
            .style(elevated_card_style(p, 16.0));

        container(dialog_card)
            .width(Length::Fill)
            .height(Length::Fill)
            .align_x(Alignment::Center)
            .align_y(Alignment::Center)
            .style(panel_bg(Color::from_rgba(0.0, 0.0, 0.0, 0.48)))
            .into()
    }
}

pub fn view_storage_error_banner<'a>(
    app: &'a AegisApp,
    p: Palette,
) -> Option<Element<'a, Message>> {
    let err = app.storage_error.as_ref()?;
    let lang = app.lang;
    Some(
        container(
            row![
                icon_svg(Icon::AlertTriangle, 16.0, p.danger),
                column![
                    text(t(lang, "storage.err_title")).size(12).color(p.danger),
                    text(&err.message).size(12).color(p.text),
                ]
                .spacing(2)
                .width(Length::Fill),
                button(text(t(lang, "storage.retry")).size(12))
                    .padding([6, 12])
                    .style(pill_danger_btn(p))
                    .on_press(Message::RetryStorageError),
                button(text(t(lang, "storage.dismiss")).size(12))
                    .padding([6, 10])
                    .style(pill_ghost_btn(p, false))
                    .on_press(Message::DismissStorageError),
            ]
            .spacing(10)
            .align_y(Alignment::Center),
        )
        .width(Length::Fill)
        .padding([10, 14])
        .style(badge_box_style(p.danger_bg, 10.0))
        .into(),
    )
}
