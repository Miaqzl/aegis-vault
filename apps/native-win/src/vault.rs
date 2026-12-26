use crate::crypto::{self, AuthOnlyBundle, EncryptedEnvelope, VaultKeyRing, WrappedVaultKey};
use crate::i18n::{t, tf, Lang};
use crate::models::{
    now_ms, AccountSecret, AccountSummary, ApprovalRequestHandle, BreachHit, ColdBackupBundle,
    LockoutState, MergeCloudResult, StoredEncryptedRecord, UiPrefs, VaultMeta, VaultServiceSecret,
    VaultServiceSummary,
};
use crate::net_sync::{self, NetSyncError};
use crate::password_tools;
use crate::storage::{self, StorageError};
use crate::win_security::platform::{self, ProtectedRamBuffer};
use crate::win_security::SecurityError;
use base64::{engine::general_purpose::STANDARD as B64, Engine as _};
use rand::RngCore;
use serde_json::json;
use sha1::{Digest as _, Sha1};
use std::collections::{HashMap, HashSet};
use std::fmt;
use zeroize::Zeroize;

#[allow(dead_code)]
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum VaultError {
    Storage(StorageError),
    Security(SecurityError),
    NetSync(NetSyncError),
    Crypto(String),
    Json(String),
    Base64(String),
    CorruptedKeyBuffer,
    AccountAlreadyExists,
    MissingChallenge,
    MissingSalt,
    MissingWrappedKey,
    InvalidWrappedKey,
    MissingToken,
    AuthFailed,
    LocalOnly,
    ServerNotConfigured,
    MissingRequestId,
    MissingApprovalSignature,
    MissingApprovalPayload,
    ApprovalSignatureInvalid,
    InvalidApprovalPayload,
    MissingApprovalPubKey,
    MissingApprovalNonce,
    MissingApprovalWrappedKey,
    CanaryVerificationFailed,
}

#[allow(dead_code)]
impl VaultError {
    pub fn is_revoked(&self) -> bool {
        matches!(self, VaultError::NetSync(e) if e.is_revoked())
    }

    pub fn is_account_exists(&self) -> bool {
        matches!(self, VaultError::AccountAlreadyExists)
    }

    pub fn is_unavailable(&self) -> bool {
        matches!(self, VaultError::NetSync(e) if e.is_unavailable())
    }

    pub fn localized(&self, lang: Lang) -> String {
        match self {
            VaultError::Storage(e) => e.localized(lang),
            VaultError::Security(e) => e.localized(lang),
            VaultError::NetSync(e) => e.localized(lang),
            VaultError::Crypto(e) => tf(lang, "err.vault_crypto", &[e]),
            VaultError::Json(e) => tf(lang, "err.vault_json", &[e]),
            VaultError::Base64(e) => tf(lang, "err.vault_base64", &[e]),
            VaultError::CorruptedKeyBuffer => t(lang, "err.vault_corrupted_key_buf").to_string(),
            VaultError::AccountAlreadyExists => t(lang, "err.vault_account_exists").to_string(),
            VaultError::MissingChallenge => t(lang, "err.vault_missing_challenge").to_string(),
            VaultError::MissingSalt => t(lang, "err.vault_missing_salt").to_string(),
            VaultError::MissingWrappedKey => t(lang, "err.vault_missing_wrapped_key").to_string(),
            VaultError::InvalidWrappedKey => t(lang, "err.vault_invalid_wrapped_key").to_string(),
            VaultError::MissingToken => t(lang, "err.vault_missing_token").to_string(),
            VaultError::AuthFailed => t(lang, "err.vault_auth_failed").to_string(),
            VaultError::LocalOnly => t(lang, "err.vault_local_only").to_string(),
            VaultError::ServerNotConfigured => {
                t(lang, "err.vault_server_not_configured").to_string()
            }
            VaultError::MissingRequestId => t(lang, "err.vault_missing_request_id").to_string(),
            VaultError::MissingApprovalSignature => {
                t(lang, "err.vault_missing_approval_sig").to_string()
            }
            VaultError::MissingApprovalPayload => {
                t(lang, "err.vault_missing_approval_payload").to_string()
            }
            VaultError::ApprovalSignatureInvalid => {
                t(lang, "err.vault_approval_sig_invalid").to_string()
            }
            VaultError::InvalidApprovalPayload => {
                t(lang, "err.vault_invalid_approval_payload").to_string()
            }
            VaultError::MissingApprovalPubKey => {
                t(lang, "err.vault_missing_approval_pubkey").to_string()
            }
            VaultError::MissingApprovalNonce => {
                t(lang, "err.vault_missing_approval_nonce").to_string()
            }
            VaultError::MissingApprovalWrappedKey => {
                t(lang, "err.vault_missing_approval_wrapped_key").to_string()
            }
            VaultError::CanaryVerificationFailed => t(lang, "err.vault_canary_failed").to_string(),
        }
    }
}

impl fmt::Display for VaultError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.localized(Lang::EnUs))
    }
}

impl std::error::Error for VaultError {}

impl From<StorageError> for VaultError {
    fn from(err: StorageError) -> Self {
        VaultError::Storage(err)
    }
}

impl From<SecurityError> for VaultError {
    fn from(err: SecurityError) -> Self {
        VaultError::Security(err)
    }
}

impl From<NetSyncError> for VaultError {
    fn from(err: NetSyncError) -> Self {
        VaultError::NetSync(err)
    }
}

pub enum RemoteLoginPollResult {
    Pending,
    Unlocked(VaultSession),
    Denied,
    Expired,
}

#[derive(Debug, Clone)]
pub struct BgSyncResult {
    pub token: Option<String>,
    pub backup_token: Option<String>,
    pub accepted: Vec<(String, i64, i64)>,
    pub remote: Vec<StoredEncryptedRecord>,
    pub used_backup: bool,
}

pub fn normalized_backup_url(meta: &VaultMeta) -> Option<String> {
    let primary = meta.server_url.trim().trim_end_matches('/');
    let backup = meta.backup_server_url.trim().trim_end_matches('/');
    if backup.is_empty() || backup == primary {
        None
    } else {
        Some(backup.to_string())
    }
}

pub fn has_configured_sync_server(meta: &VaultMeta) -> bool {
    !meta.local_only
        && (!meta.server_url.trim().is_empty() || !meta.backup_server_url.trim().is_empty())
}

#[derive(Debug, Clone)]
pub struct BreachCandidate {
    pub service_id: String,
    pub service_title: String,
    pub account_id: String,
    pub account_label: String,
    pub username: String,
    pub sha1_prefix: String,
    pub sha1_suffix: String,
}

// ===== Persistence Helpers (Atomic + Backup + Registry Guard) =====

pub fn load_ui_prefs() -> UiPrefs {
    let Some(dir) = storage::data_dir().ok() else {
        return UiPrefs::default();
    };
    let Some(raw) = storage::read_with_backup_fallback(&dir.join("ui_prefs.json"), 1) else {
        return UiPrefs::default();
    };
    serde_json::from_str(&raw).unwrap_or_default()
}

pub fn save_ui_prefs(seed: &str, dark_mode: bool, lang: &str) {
    if let Ok(dir) = storage::data_dir() {
        let prefs = UiPrefs {
            seed: seed.to_string(),
            dark_mode,
            lang: lang.to_string(),
        };
        if let Ok(json) = serde_json::to_string_pretty(&prefs) {
            let _ =
                storage::atomic_write_with_backups(&dir.join("ui_prefs.json"), json.as_bytes(), 1);
        }
    }
}

pub fn load_lockout_state() -> LockoutState {
    let mut state = storage::data_dir()
        .ok()
        .and_then(|dir| storage::read_with_backup_fallback(&dir.join("lockout.json"), 1))
        .and_then(|raw| serde_json::from_str::<LockoutState>(&raw).ok())
        .unwrap_or_default();

    if let Some((reg_fails, reg_until)) = storage::read_registry_lockout_mirror() {
        state.failed_attempts = state.failed_attempts.max(reg_fails);
        state.cooldown_until_ms = state.cooldown_until_ms.max(reg_until);
    }
    state
}

pub fn save_lockout_state(state: &LockoutState) {
    storage::write_registry_lockout_mirror(state.failed_attempts, state.cooldown_until_ms);
    if let Ok(dir) = storage::data_dir() {
        if let Ok(json) = serde_json::to_string_pretty(state) {
            let _ =
                storage::atomic_write_with_backups(&dir.join("lockout.json"), json.as_bytes(), 1);
        }
    }
}

pub fn compute_cooldown_ms(failed_attempts: u32) -> i64 {
    match failed_attempts {
        0..=2 => 0,
        3..=4 => 10_000,
        5..=6 => 60_000,
        _ => 300_000,
    }
}

pub const SELF_DESTRUCT_MAX_ATTEMPTS: u32 = 10;

pub fn record_unlock_failure(state: &mut LockoutState) -> (u32, i64, bool) {
    state.failed_attempts = state.failed_attempts.saturating_add(1);
    if state.self_destruct_enabled && state.failed_attempts >= SELF_DESTRUCT_MAX_ATTEMPTS {
        clear_local_account();
        state.failed_attempts = 0;
        state.cooldown_until_ms = 0;
        save_lockout_state(state);
        return (SELF_DESTRUCT_MAX_ATTEMPTS, 0, true);
    }
    let cd = compute_cooldown_ms(state.failed_attempts);
    state.cooldown_until_ms = if cd > 0 { now_ms() + cd } else { 0 };
    save_lockout_state(state);
    (state.failed_attempts, state.cooldown_until_ms, false)
}

pub fn format_unlock_error(
    lang: Lang,
    fails: u32,
    self_destruct_enabled: bool,
    destroyed: bool,
) -> String {
    if destroyed {
        crate::i18n::t(lang, "auth.err_self_destruct").to_string()
    } else if self_destruct_enabled {
        let remaining = SELF_DESTRUCT_MAX_ATTEMPTS.saturating_sub(fails);
        crate::i18n::tf(
            lang,
            "auth.err_wrong_pw_remaining",
            &[&fails.to_string(), &remaining.to_string()],
        )
    } else {
        crate::i18n::tf(lang, "auth.err_wrong_pw", &[&fails.to_string()])
    }
}

pub fn reset_lockout_state(state: &mut LockoutState) {
    state.failed_attempts = 0;
    state.cooldown_until_ms = 0;
    save_lockout_state(state);
}

pub fn load_meta() -> Option<VaultMeta> {
    let path = storage::data_dir().ok()?.join("vault_meta.json");
    let raw = storage::read_with_backup_fallback(&path, 3)?;
    serde_json::from_str(&raw).ok()
}

pub fn save_meta(meta: &VaultMeta) -> Result<(), VaultError> {
    let path = storage::data_dir()?.join("vault_meta.json");
    let json = serde_json::to_string_pretty(meta).map_err(|e| VaultError::Json(e.to_string()))?;
    storage::atomic_write_with_backups(&path, json.as_bytes(), 3)?;
    Ok(())
}

pub fn load_records() -> Vec<StoredEncryptedRecord> {
    let Ok(dir) = storage::data_dir() else {
        return Vec::new();
    };
    let path = dir.join("vault_records.json");
    let Some(raw) = storage::read_with_backup_fallback(&path, 3) else {
        return Vec::new();
    };
    serde_json::from_str(&raw).unwrap_or_default()
}

pub fn save_records(records: &[StoredEncryptedRecord]) -> Result<(), VaultError> {
    let path = storage::data_dir()?.join("vault_records.json");
    let json = serde_json::to_string(records).map_err(|e| VaultError::Json(e.to_string()))?;
    storage::atomic_write_with_backups(&path, json.as_bytes(), 3)?;
    Ok(())
}

pub fn clear_local_account() {
    if let Ok(dir) = storage::data_dir() {
        for name in ["vault_meta.json", "vault_records.json"] {
            storage::shred_file(&dir.join(name));
            for i in 1..=3 {
                storage::shred_file(&dir.join(format!("{}.bak.{}", name, i)));
            }
        }
    }
    let _ = platform::dpapi_clear_secret_key();
    let _ = platform::dpapi_clear_auth_bundle();
    let _ = platform::dpapi_clear_pin_ring();
}

pub fn build_decoy_services() -> Vec<VaultServiceSecret> {
    let now = now_ms() - 86_400_000 * 12;
    vec![
        VaultServiceSecret {
            id: "decoy-github".into(),
            category: "login".into(),
            title: "GitHub (Personal)".into(),
            url: "https://github.com".into(),
            favorite: true,
            is_honeypot: false,
            trashed_at: None,
            accounts: vec![AccountSecret {
                id: "decoy-gh-1".into(),
                label: "Personal".into(),
                username: "dev_notes_2025@outlook.com".into(),
                password: "Study#2025Notes!".into(),
                totp_secret: String::new(),
                notes: "Study repo backup".into(),
                custom_fields: Vec::new(),
                password_history: Vec::new(),
                updated_at: now,
            }],
            updated_at: now,
        },
        VaultServiceSecret {
            id: "decoy-wifi".into(),
            category: "note".into(),
            title: "Home Wi-Fi".into(),
            url: String::new(),
            favorite: false,
            is_honeypot: false,
            trashed_at: None,
            accounts: vec![AccountSecret {
                id: "decoy-wifi-1".into(),
                label: "Guest".into(),
                username: "Home_5G_Guest".into(),
                password: "HomeWifi@2026".into(),
                totp_secret: String::new(),
                notes: "Router 192.168.1.1".into(),
                custom_fields: Vec::new(),
                password_history: Vec::new(),
                updated_at: now - 86_400_000 * 20,
            }],
            updated_at: now - 86_400_000 * 20,
        },
    ]
}

// ===== Sealed RAM VaultSession =====

pub struct VaultSession {
    sealed_keys: ProtectedRamBuffer,
}

impl VaultSession {
    pub fn from_ring(ring: &VaultKeyRing) -> Result<Self, VaultError> {
        let mut raw = ring.to_bytes();
        let sealed = ProtectedRamBuffer::seal(&raw);
        raw.zeroize();
        Ok(Self {
            sealed_keys: sealed?,
        })
    }

    pub fn create_new(
        email: &str,
        master_pw: &str,
        secret_key: &str,
        salt_b64: &str,
    ) -> Result<(Self, WrappedVaultKey), VaultError> {
        let salt = B64
            .decode(salt_b64)
            .map_err(|e| VaultError::Base64(e.to_string()))?;
        let mk =
            crypto::derive_master_keys(master_pw, secret_key, &salt).map_err(VaultError::Crypto)?;
        let mut vk = crypto::generate_vault_key();
        let wrapped = crypto::wrap_vault_key(&vk, &mk.kek, email).map_err(VaultError::Crypto)?;
        let ring = VaultKeyRing {
            auth_ed25519_seed: mk.auth_ed25519_seed,
            approval_mac_key: mk.approval_mac_key,
            vault_key: vk,
        };
        vk.zeroize();
        Ok((Self::from_ring(&ring)?, wrapped))
    }

    pub fn unlock_from_wrapped(
        email: &str,
        master_pw: &str,
        secret_key: &str,
        salt_b64: &str,
        wrapped: &WrappedVaultKey,
    ) -> Result<Self, VaultError> {
        let salt = B64
            .decode(salt_b64)
            .map_err(|e| VaultError::Base64(e.to_string()))?;
        let mk =
            crypto::derive_master_keys(master_pw, secret_key, &salt).map_err(VaultError::Crypto)?;
        let mut vk =
            crypto::unwrap_vault_key(wrapped, &mk.kek, email).map_err(VaultError::Crypto)?;
        let ring = VaultKeyRing {
            auth_ed25519_seed: mk.auth_ed25519_seed,
            approval_mac_key: mk.approval_mac_key,
            vault_key: vk,
        };
        vk.zeroize();
        Self::from_ring(&ring)
    }

    pub fn auth_bundle(&mut self) -> Result<AuthOnlyBundle, VaultError> {
        self.with_ring(|r| {
            Ok(AuthOnlyBundle {
                auth_ed25519_seed: r.auth_ed25519_seed,
                approval_mac_key: r.approval_mac_key,
            })
        })
    }

    pub fn save_dpapi_auth_bundle(&mut self) {
        if let Ok(bundle) = self.auth_bundle() {
            let _ = platform::dpapi_save_auth_bundle(&bundle);
        }
    }

    pub fn save_dpapi_pin_ring(&mut self) -> Result<(), VaultError> {
        self.with_ring(|r| platform::dpapi_save_pin_ring(r).map_err(VaultError::from))
    }

    pub fn from_dpapi_pin_ring() -> Result<Self, VaultError> {
        let ring = platform::dpapi_load_pin_ring()?;
        Self::from_ring(&ring)
    }

    pub fn with_ring<F, R>(&mut self, f: F) -> Result<R, VaultError>
    where
        F: FnOnce(&VaultKeyRing) -> Result<R, VaultError>,
    {
        self.sealed_keys.with_unsealed(|raw| {
            let ring = VaultKeyRing::from_bytes(raw).map_err(|_| VaultError::CorruptedKeyBuffer)?;
            f(&ring)
        })?
    }

    pub fn create_canary(&mut self) -> Result<EncryptedEnvelope, VaultError> {
        self.with_ring(|r| {
            crypto::encrypt_envelope(r#"{"magic":"AEGIS_VAULT_OK_V2"}"#, "__canary__", r)
                .map_err(VaultError::Crypto)
        })
    }

    pub fn verify_canary(&mut self, env: &EncryptedEnvelope) -> bool {
        self.with_ring(|r| {
            crypto::decrypt_envelope_for_item(env, "__canary__", r).map_err(VaultError::Crypto)
        })
        .map(|s| s.contains("AEGIS_VAULT_OK_V2"))
        .unwrap_or(false)
    }

    pub fn encrypt_service(
        &mut self,
        svc: &VaultServiceSecret,
    ) -> Result<EncryptedEnvelope, VaultError> {
        let mut json = serde_json::to_string(svc).map_err(|e| VaultError::Json(e.to_string()))?;
        let res = self
            .with_ring(|r| crypto::encrypt_envelope(&json, &svc.id, r).map_err(VaultError::Crypto));
        json.zeroize();
        res
    }

    pub fn shred_envelope(&mut self, item_id: &str) -> Result<EncryptedEnvelope, VaultError> {
        let payload = format!(r#"{{"deleted":true,"shreddedAt":{}}}"#, now_ms());
        self.with_ring(|r| {
            crypto::encrypt_envelope(&payload, item_id, r).map_err(VaultError::Crypto)
        })
    }

    fn decrypt_record_with_ring(
        expected_item_id: &str,
        env: &EncryptedEnvelope,
        ring: &VaultKeyRing,
    ) -> Result<VaultServiceSecret, VaultError> {
        let mut json = crypto::decrypt_envelope_for_item(env, expected_item_id, ring)
            .map_err(VaultError::Crypto)?;
        let parsed = serde_json::from_str::<VaultServiceSecret>(&json)
            .map_err(|e| VaultError::Json(e.to_string()));
        json.zeroize();
        parsed
    }

    pub fn decrypt_record_jit(
        &mut self,
        expected_item_id: &str,
        env: &EncryptedEnvelope,
    ) -> Result<VaultServiceSecret, VaultError> {
        self.with_ring(|r| Self::decrypt_record_with_ring(expected_item_id, env, r))
    }

    fn summary_from_service(svc: &VaultServiceSecret) -> VaultServiceSummary {
        let accounts = svc
            .accounts
            .iter()
            .enumerate()
            .map(|(i, a)| AccountSummary {
                id: a.id.clone(),
                label: if a.label.trim().is_empty() {
                    format!("#{}", i + 1)
                } else {
                    a.label.clone()
                },
                username: a.username.clone(),
                has_password: !a.password.is_empty(),
                strength_score: password_tools::evaluate_strength(&a.password, Lang::EnUs).0,
                has_totp: !a.totp_secret.trim().is_empty(),
                has_notes: !a.notes.trim().is_empty(),
                has_custom_fields: !a.custom_fields.is_empty(),
                history_count: a.password_history.len(),
            })
            .collect();
        VaultServiceSummary {
            id: svc.id.clone(),
            category: svc.category.clone(),
            title: svc.title.clone(),
            url: svc.url.clone(),
            favorite: svc.favorite,
            is_honeypot: svc.is_honeypot,
            trashed_at: svc.trashed_at,
            accounts,
            updated_at: svc.updated_at,
        }
    }

    pub fn build_summaries(
        &mut self,
        records: &[StoredEncryptedRecord],
    ) -> Vec<VaultServiceSummary> {
        let active: Vec<&StoredEncryptedRecord> = records
            .iter()
            .filter(|rec| !rec.deleted && rec.item_id == rec.envelope.item_id)
            .collect();
        if active.is_empty() {
            return Vec::new();
        }
        let mut out = self
            .with_ring(|r| {
                let mut list = Vec::with_capacity(active.len());
                for rec in &active {
                    if let Ok(svc) = Self::decrypt_record_with_ring(&rec.item_id, &rec.envelope, r)
                    {
                        list.push(Self::summary_from_service(&svc));
                    }
                }
                Ok(list)
            })
            .unwrap_or_default();
        out.sort_by(|a, b| {
            b.updated_at
                .cmp(&a.updated_at)
                .then_with(|| a.id.cmp(&b.id))
        });
        out
    }

    pub fn sign_meta_policy(&mut self, meta: &VaultMeta) -> String {
        self.with_ring(|r| {
            Ok(crypto::compute_meta_policy_mac(
                &r.approval_mac_key,
                &meta.email,
                &meta.salt_b64,
                &meta.server_url,
                meta.require_phone_approval,
            ))
        })
        .unwrap_or_default()
    }

    pub fn auth_pubkey_b64(&mut self) -> Result<String, VaultError> {
        self.with_ring(|r| Ok(crypto::auth_pubkey_b64(&r.auth_ed25519_seed)))
    }

    pub fn vault_key_copy(&mut self) -> Result<[u8; 32], VaultError> {
        self.with_ring(|r| Ok(r.vault_key))
    }

    pub fn merge_cloud_records_in_memory(
        &mut self,
        local_records: &mut Vec<StoredEncryptedRecord>,
        remote_records: Vec<StoredEncryptedRecord>,
    ) -> MergeCloudResult {
        if remote_records.is_empty() {
            return MergeCloudResult::default();
        }
        let mut merged: HashMap<String, StoredEncryptedRecord> = HashMap::new();
        for r in local_records.drain(..) {
            merged.insert(r.item_id.clone(), r);
        }
        let mut max_accepted_updated_at: i64 = 0;
        let mut candidates: Vec<StoredEncryptedRecord> = Vec::new();
        for sr in remote_records {
            if sr.item_id != sr.envelope.item_id {
                continue;
            }
            if let Some(ex) = merged.get(&sr.item_id) {
                if sr.envelope == ex.envelope
                    && sr.deleted == ex.deleted
                    && (ex.dirty || sr.revision <= ex.revision)
                {
                    max_accepted_updated_at = max_accepted_updated_at.max(sr.updated_at);
                    continue;
                }
            }
            candidates.push(sr);
        }
        if candidates.is_empty() {
            *local_records = merged.into_values().collect();
            return MergeCloudResult {
                changed: false,
                max_accepted_updated_at,
            };
        }

        let mut changed_seen: HashSet<String> = HashSet::new();
        let _ = self.with_ring(|ring| {
            for mut sr in candidates {
                let Some((sr_shred, sr_ts)) = Self::inspect_record(&sr, ring) else {
                    continue;
                };
                if sr_shred {
                    sr.deleted = true;
                }
                sr.dirty = false;
                let mut rejected_rollback = false;
                let take = match merged.get(&sr.item_id) {
                    None => true,
                    Some(ex) => match Self::inspect_record(ex, ring) {
                        Some((ex_shred, ex_ts)) => {
                            if sr_ts < ex_ts {
                                rejected_rollback = true;
                                false
                            } else if sr_ts > ex_ts || (sr_shred && !ex_shred) {
                                true
                            } else {
                                !ex.dirty && sr.revision > ex.revision
                            }
                        }
                        None => true,
                    },
                };
                if rejected_rollback {
                    continue;
                }
                max_accepted_updated_at = max_accepted_updated_at.max(sr.updated_at);
                if take {
                    let id = sr.item_id.clone();
                    merged.insert(id.clone(), sr);
                    changed_seen.insert(id);
                }
            }
            Ok(())
        });

        *local_records = merged.into_values().collect();
        MergeCloudResult {
            changed: !changed_seen.is_empty(),
            max_accepted_updated_at,
        }
    }

    #[allow(dead_code)]
    pub fn merge_cloud_records_with_cursor(
        &mut self,
        local_records: &mut Vec<StoredEncryptedRecord>,
        remote_records: Vec<StoredEncryptedRecord>,
    ) -> MergeCloudResult {
        let res = self.merge_cloud_records_in_memory(local_records, remote_records);
        if res.changed {
            let _ = save_records(local_records);
        }
        res
    }

    pub fn collect_breach_candidates(
        &mut self,
        records: &[StoredEncryptedRecord],
    ) -> Vec<BreachCandidate> {
        let mut out = Vec::new();
        for rec in records {
            if rec.deleted || rec.item_id != rec.envelope.item_id {
                continue;
            }
            let Ok(svc) = self.decrypt_record_jit(&rec.item_id, &rec.envelope) else {
                continue;
            };
            if svc.trashed_at.is_some() {
                continue;
            }
            for acc in &svc.accounts {
                if acc.password.is_empty() {
                    continue;
                }
                let digest = Sha1::digest(acc.password.as_bytes());
                let hex: String = digest.iter().map(|b| format!("{:02X}", b)).collect();
                out.push(BreachCandidate {
                    service_id: svc.id.clone(),
                    service_title: svc.title.clone(),
                    account_id: acc.id.clone(),
                    account_label: acc.label.clone(),
                    username: acc.username.clone(),
                    sha1_prefix: hex[0..5].to_string(),
                    sha1_suffix: hex[5..].to_string(),
                });
            }
        }
        out
    }

    fn inspect_record(rec: &StoredEncryptedRecord, ring: &VaultKeyRing) -> Option<(bool, i64)> {
        if rec.item_id != rec.envelope.item_id {
            return None;
        }
        let mut plain =
            crypto::decrypt_envelope_for_item(&rec.envelope, &rec.item_id, ring).ok()?;
        let parsed = serde_json::from_str::<serde_json::Value>(&plain).ok();
        plain.zeroize();
        let val = parsed?;

        if val
            .get("deleted")
            .and_then(|v| v.as_bool())
            .unwrap_or(false)
        {
            return Some((
                true,
                val.get("shreddedAt").and_then(|v| v.as_i64()).unwrap_or(0),
            ));
        }
        if rec.deleted {
            return None; // Anti-fake-delete
        }
        Some((
            false,
            val.get("updatedAt").and_then(|v| v.as_i64()).unwrap_or(0),
        ))
    }
}

// ===== Async Remote Sync, Rekey, Breach Audit & X25519 Remote Login Helpers =====

async fn register_at_url_async(
    base_url: &str,
    meta: &VaultMeta,
    pubkey: &str,
) -> Result<(), VaultError> {
    let base = base_url.trim().trim_end_matches('/');
    if base.is_empty() {
        return Ok(());
    }
    let res = net_sync::post_json(
        &format!("{}/api/auth/register", base),
        None,
        &json!({
            "email": meta.email,
            "saltB64": meta.salt_b64,
            "kdfParams": { "m": 65536, "t": 3, "p": 4 },
            "authPubKey": pubkey,
            "wrappedVaultKey": meta.wrapped_vault_key
        }),
        meta.allow_insecure_local,
    )
    .await;
    match res {
        Ok(_) => Ok(()),
        Err(e) if e.is_conflict() => Err(VaultError::AccountAlreadyExists),
        Err(e) => Err(VaultError::from(e)),
    }
}

pub async fn register_on_server_async(meta: &VaultMeta, pubkey: &str) -> Result<(), VaultError> {
    if !has_configured_sync_server(meta) {
        return Ok(());
    }
    let primary = meta.server_url.trim().trim_end_matches('/');
    let backup = normalized_backup_url(meta);

    let primary_res = if !primary.is_empty() {
        register_at_url_async(primary, meta, pubkey).await
    } else {
        Ok(())
    };

    if let Some(ref bk_url) = backup {
        // Mirror account registration to backup server so failover & dual-upload work immediately.
        let _ = register_at_url_async(bk_url, meta, pubkey).await;
    }

    primary_res
}

pub async fn pull_with_token_async(
    server_url: &str,
    token: &str,
    since: i64,
    allow_insecure_local: bool,
) -> Result<Vec<StoredEncryptedRecord>, VaultError> {
    let base = server_url.trim_end_matches('/');
    let pull_res = net_sync::post_json(
        &format!("{}/api/sync/pull", base),
        Some(token),
        &json!({ "since": since.max(0) }),
        allow_insecure_local,
    )
    .await?;
    let mut out = Vec::new();
    if let Some(items) = pull_res.get("items").and_then(|v| v.as_array()) {
        for v in items {
            if let Ok(mut sr) = serde_json::from_value::<StoredEncryptedRecord>(v.clone()) {
                if sr.item_id != sr.envelope.item_id {
                    continue;
                }
                sr.dirty = false;
                out.push(sr);
            }
        }
    }
    Ok(out)
}

pub async fn authenticate_at_url_async(
    base_url: &str,
    email: &str,
    allow_insecure_local: bool,
    bundle: &AuthOnlyBundle,
) -> Result<String, VaultError> {
    let base = base_url.trim().trim_end_matches('/');
    let email_clean = email.trim().to_lowercase();
    let ch = net_sync::post_json(
        &format!("{}/api/auth/challenge", base),
        None,
        &json!({ "email": email_clean }),
        allow_insecure_local,
    )
    .await?;
    let challenge = ch
        .get("challenge")
        .and_then(|v| v.as_str())
        .ok_or(VaultError::MissingChallenge)?;
    let sig = crypto::sign_auth_challenge(&bundle.auth_ed25519_seed, &email_clean, challenge)
        .map_err(VaultError::Crypto)?;
    let ver = net_sync::post_json(
        &format!("{}/api/auth/verify", base),
        None,
        &json!({ "email": email_clean, "signature": sig }),
        allow_insecure_local,
    )
    .await?;
    ver.get("token")
        .and_then(|v| v.as_str())
        .map(|s| s.to_string())
        .ok_or(VaultError::AuthFailed)
}

pub async fn authenticate_with_bundle_async(
    meta: &VaultMeta,
    bundle: &AuthOnlyBundle,
) -> Result<String, VaultError> {
    authenticate_at_url_async(
        &meta.server_url,
        &meta.email,
        meta.allow_insecure_local,
        bundle,
    )
    .await
}

pub const COLD_BACKUP_FORMAT_V2: &str = "aegis-cold-backup-v2";

pub fn parse_cold_backup_bundle(raw_json: &str) -> Result<ColdBackupBundle, String> {
    let bundle: ColdBackupBundle =
        serde_json::from_str(raw_json).map_err(|e| format!("Invalid Cold Backup JSON: {}", e))?;
    if bundle.format != COLD_BACKUP_FORMAT_V2 {
        return Err(format!(
            "Unsupported backup format '{}', expected '{}'",
            bundle.format, COLD_BACKUP_FORMAT_V2
        ));
    }
    if bundle.meta.email.trim().is_empty() || bundle.meta.salt_b64.trim().is_empty() {
        return Err("Cold Backup metadata is missing email or salt".into());
    }
    Ok(bundle)
}

pub fn restore_cold_backup_session(
    bundle: &ColdBackupBundle,
    master_pw: &str,
    secret_key: &str,
) -> Result<(VaultMeta, VaultSession, Vec<StoredEncryptedRecord>), String> {
    if bundle.format != COLD_BACKUP_FORMAT_V2 {
        return Err(format!(
            "Unsupported backup format '{}', expected '{}'",
            bundle.format, COLD_BACKUP_FORMAT_V2
        ));
    }
    let email_clean = bundle.meta.email.trim().to_lowercase();
    let mut session = VaultSession::unlock_from_wrapped(
        &email_clean,
        master_pw,
        secret_key,
        &bundle.meta.salt_b64,
        &bundle.meta.wrapped_vault_key,
    )
    .map_err(|_| "Master password or Secret Key failed to unwrap backup VaultKey".to_string())?;

    if !session.verify_canary(&bundle.meta.canary_envelope) {
        return Err("Cold Backup canary verification failed".into());
    }

    let mut validated_records = Vec::new();
    session.merge_cloud_records_with_cursor(&mut validated_records, bundle.records.clone());

    let mut meta = bundle.meta.clone();
    meta.email = email_clean;
    meta.meta_policy_mac = session.sign_meta_policy(&meta);
    Ok((meta, session, validated_records))
}

pub fn persist_restored_cold_backup(
    meta: &VaultMeta,
    session: &mut VaultSession,
    records: &[StoredEncryptedRecord],
    secret_key: &str,
    save_dpapi: bool,
) -> Result<(), String> {
    if save_dpapi && !secret_key.trim().is_empty() {
        let _ = platform::dpapi_save_secret_key(secret_key);
    }
    session.save_dpapi_auth_bundle();
    save_meta(meta).map_err(|e| e.to_string())?;
    save_records(records).map_err(|e| e.to_string())?;
    Ok(())
}

/// Merges authenticated records from `backup_session` into `target_session`.
/// If both sessions share the same `VaultKey`, records are merged directly with anti-rollback checks.
/// If they have different `VaultKey`s, live items are decrypted with `backup_session` and re-encrypted under `target_session`.
pub fn merge_cold_backup_into_session(
    target_session: &mut VaultSession,
    target_records: &mut Vec<StoredEncryptedRecord>,
    backup_session: &mut VaultSession,
    backup_records: &[StoredEncryptedRecord],
) -> Result<usize, String> {
    let same_key = target_session
        .with_ring(|tr| backup_session.with_ring(|br| Ok(tr.vault_key == br.vault_key)))
        .map_err(|e| e.to_string())?;
    if same_key {
        let before_ids: HashSet<String> =
            target_records.iter().map(|r| r.item_id.clone()).collect();
        let res =
            target_session.merge_cloud_records_with_cursor(target_records, backup_records.to_vec());
        if res.changed {
            let after_new = target_records
                .iter()
                .filter(|r| !before_ids.contains(&r.item_id))
                .count();
            return Ok(after_new.max(1));
        }
        return Ok(0);
    }

    let mut reencrypted = Vec::new();
    for rec in backup_records {
        if rec.deleted || rec.item_id != rec.envelope.item_id {
            continue;
        }
        if let Ok(svc) = backup_session.decrypt_record_jit(&rec.item_id, &rec.envelope) {
            let env = target_session
                .encrypt_service(&svc)
                .map_err(|e| e.to_string())?;
            reencrypted.push(StoredEncryptedRecord {
                item_id: svc.id.clone(),
                envelope: env,
                revision: 0,
                deleted: false,
                updated_at: svc.updated_at,
                dirty: true,
            });
        }
    }
    let count = reencrypted.len();
    if count > 0 {
        let _ = target_session.merge_cloud_records_with_cursor(target_records, reencrypted);
        // Ensure re-encrypted cross-vault records stay marked dirty so they sync to cloud
        let target_ids: HashSet<String> = backup_records
            .iter()
            .filter(|r| !r.deleted)
            .map(|r| r.item_id.clone())
            .collect();
        for rec in target_records.iter_mut() {
            if target_ids.contains(&rec.item_id) && rec.revision == 0 {
                rec.dirty = true;
            }
        }
        let _ = save_records(target_records);
    }
    Ok(count)
}

pub fn format_emergency_kit(
    email: &str,
    secret_key: &str,
    server_url: &str,
    local_only: bool,
) -> String {
    let sync_line = if local_only || server_url.trim().is_empty() {
        "Local-only offline mode".to_string()
    } else {
        server_url.trim().to_string()
    };
    format!(
        "========================================================\n\
         AegisVault Pro v2 — Emergency Kit\n\
         ========================================================\n\
         Account Email : {}\n\
         Secret Key    : {}\n\
         Sync Server   : {}\n\
         Created At MS : {}\n\
         --------------------------------------------------------\n\
         IMPORTANT:\n\
         1. Store this Emergency Kit offline in a safe location.\n\
         2. Your Master Password is NEVER written to this file.\n\
         3. You need BOTH your Master Password and this Secret Key\n\
            to unlock or restore your zero-knowledge vault.\n\
         ========================================================\n",
        email.trim().to_lowercase(),
        secret_key.trim(),
        sync_line,
        now_ms()
    )
}

struct RekeyRemotePayload<'a> {
    email: &'a str,
    allow_insecure_local: bool,
    old_bundle: &'a AuthOnlyBundle,
    new_salt_b64: &'a str,
    new_auth_pubkey: &'a str,
    new_wrapped_vk: &'a WrappedVaultKey,
}

async fn rekey_at_url_async(
    base_url: &str,
    old_token: &str,
    payload: &RekeyRemotePayload<'_>,
) -> Result<(), VaultError> {
    let base = base_url.trim().trim_end_matches('/');
    let email_clean = payload.email.trim().to_lowercase();
    let ch = net_sync::post_json(
        &format!("{}/api/auth/challenge", base),
        Some(old_token),
        &json!({ "email": email_clean }),
        payload.allow_insecure_local,
    )
    .await?;
    let challenge = ch
        .get("challenge")
        .and_then(|v| v.as_str())
        .ok_or(VaultError::MissingChallenge)?;
    let current_signature = crypto::sign_auth_challenge(
        &payload.old_bundle.auth_ed25519_seed,
        &email_clean,
        challenge,
    )
    .map_err(VaultError::Crypto)?;
    net_sync::post_json(
        &format!("{}/api/auth/rekey", base),
        Some(old_token),
        &json!({
            "currentSignature": current_signature,
            "newSaltB64": payload.new_salt_b64,
            "newAuthPubKey": payload.new_auth_pubkey,
            "newWrappedVaultKey": payload.new_wrapped_vk
        }),
        payload.allow_insecure_local,
    )
    .await?;
    Ok(())
}

pub async fn rekey_and_sync_async(
    mut meta: VaultMeta,
    mut existing_vk: [u8; 32],
    old_bundle: AuthOnlyBundle,
    mut new_master_pw: String,
    mut secret_key: String,
) -> Result<(VaultMeta, VaultSession, bool), VaultError> {
    let old_token = if meta.local_only || meta.server_url.trim().is_empty() {
        None
    } else {
        authenticate_with_bundle_async(&meta, &old_bundle)
            .await
            .ok()
    };
    let backup_url = if meta.local_only {
        None
    } else {
        normalized_backup_url(&meta)
    };
    let old_backup_token = if let Some(ref bk) = backup_url {
        authenticate_at_url_async(bk, &meta.email, meta.allow_insecure_local, &old_bundle)
            .await
            .ok()
    } else {
        None
    };

    let email_for_kdf = meta.email.clone();
    let (new_salt_b64, new_wrapped_vk, mut new_session, new_auth_pubkey) =
        tokio::task::spawn_blocking(move || {
            let new_salt_b64 = password_tools::generate_salt_b64();
            let new_salt = B64
                .decode(&new_salt_b64)
                .map_err(|e| VaultError::Base64(e.to_string()))?;
            let derived = crypto::derive_master_keys(&new_master_pw, &secret_key, &new_salt);
            new_master_pw.zeroize();
            secret_key.zeroize();
            let new_mk = match derived {
                Ok(mk) => mk,
                Err(e) => {
                    existing_vk.zeroize();
                    return Err(VaultError::Crypto(e));
                }
            };
            let new_wrapped_vk =
                match crypto::wrap_vault_key(&existing_vk, &new_mk.kek, &email_for_kdf) {
                    Ok(w) => w,
                    Err(e) => {
                        existing_vk.zeroize();
                        return Err(VaultError::Crypto(e));
                    }
                };
            let new_ring = VaultKeyRing {
                auth_ed25519_seed: new_mk.auth_ed25519_seed,
                approval_mac_key: new_mk.approval_mac_key,
                vault_key: existing_vk,
            };
            existing_vk.zeroize();
            let new_session = VaultSession::from_ring(&new_ring)?;
            let new_auth_pubkey = B64.encode(new_mk.auth_pubkey);
            Ok::<_, VaultError>((new_salt_b64, new_wrapped_vk, new_session, new_auth_pubkey))
        })
        .await
        .map_err(|e| VaultError::Crypto(e.to_string()))??;

    let rekey_payload = RekeyRemotePayload {
        email: &meta.email,
        allow_insecure_local: meta.allow_insecure_local,
        old_bundle: &old_bundle,
        new_salt_b64: &new_salt_b64,
        new_auth_pubkey: &new_auth_pubkey,
        new_wrapped_vk: &new_wrapped_vk,
    };

    let mut synced = false;
    if let Some(tok) = old_token {
        rekey_at_url_async(&meta.server_url, &tok, &rekey_payload).await?;
        synced = true;
    }

    if let (Some(bk_url), Some(bk_tok)) = (backup_url, old_backup_token) {
        if rekey_at_url_async(&bk_url, &bk_tok, &rekey_payload)
            .await
            .is_ok()
        {
            synced = true;
        }
    }

    meta.salt_b64 = new_salt_b64;
    meta.wrapped_vault_key = new_wrapped_vk;
    meta.meta_policy_mac = new_session.sign_meta_policy(&meta);
    let meta_to_save = meta.clone();
    tokio::task::spawn_blocking(move || save_meta(&meta_to_save))
        .await
        .map_err(|e| VaultError::Crypto(e.to_string()))??;

    new_session.save_dpapi_auth_bundle();
    if platform::dpapi_has_pin_ring() {
        let _ = new_session.save_dpapi_pin_ring();
    }
    Ok((meta, new_session, synced))
}

async fn purge_at_url_async(
    base_url: &str,
    meta: &VaultMeta,
    bundle: &AuthOnlyBundle,
) -> Result<u64, VaultError> {
    let base = base_url.trim().trim_end_matches('/');
    let token =
        authenticate_at_url_async(base, &meta.email, meta.allow_insecure_local, bundle).await?;
    let res = net_sync::post_json(
        &format!("{}/api/sync/purge", base),
        Some(&token),
        &json!({}),
        meta.allow_insecure_local,
    )
    .await?;
    Ok(res.get("purged").and_then(|v| v.as_u64()).unwrap_or(0))
}

pub async fn purge_server_tombstones_async(
    meta: VaultMeta,
    bundle: AuthOnlyBundle,
) -> Result<u64, VaultError> {
    let primary = meta.server_url.trim().trim_end_matches('/').to_string();
    let backup = normalized_backup_url(&meta);
    let primary_res = if !primary.is_empty() {
        Some(purge_at_url_async(&primary, &meta, &bundle).await)
    } else {
        None
    };

    // Always mirror tombstone purges to backup server as well.
    let backup_res = if let Some(ref bk) = backup {
        Some(purge_at_url_async(bk, &meta, &bundle).await)
    } else {
        None
    };

    match (primary_res, backup_res) {
        (Some(Ok(n)), _) => Ok(n),
        (Some(Err(e)), Some(Ok(bn))) if e.is_unavailable() => Ok(bn),
        (Some(Err(e)), _) => Err(e),
        (None, Some(Ok(bn))) => Ok(bn),
        (None, Some(Err(e))) => Err(e),
        (None, None) => Ok(0),
    }
}

pub async fn run_breach_audit_async(
    candidates: Vec<BreachCandidate>,
) -> Result<Vec<BreachHit>, VaultError> {
    let mut cache: HashMap<String, String> = HashMap::new();
    let mut hits = Vec::new();
    for item in candidates {
        let range_text = if let Some(c) = cache.get(&item.sha1_prefix) {
            c.clone()
        } else {
            let fetched = net_sync::fetch_hibp_range_padded(&item.sha1_prefix).await?;
            cache.insert(item.sha1_prefix.clone(), fetched.clone());
            fetched
        };
        for line in range_text.lines() {
            if let Some((suf, cnt_str)) = line.split_once(':') {
                if suf.trim().eq_ignore_ascii_case(&item.sha1_suffix) {
                    let cnt: u64 = cnt_str.trim().parse().unwrap_or(0);
                    if cnt > 0 {
                        hits.push(BreachHit {
                            service_id: item.service_id.clone(),
                            service_title: item.service_title.clone(),
                            account_id: item.account_id.clone(),
                            account_label: item.account_label.clone(),
                            username: item.username.clone(),
                            pwn_count: cnt,
                        });
                    }
                    break;
                }
            }
        }
    }
    Ok(hits)
}

pub async fn restore_from_server_async(
    email: String,
    server_url: String,
    backup_server_url: String,
    allow_insecure_local: bool,
    mut master_pw: String,
    mut secret_key: String,
    save_dpapi: bool,
) -> Result<
    (
        VaultMeta,
        VaultSession,
        Vec<StoredEncryptedRecord>,
        Vec<VaultServiceSummary>,
    ),
    VaultError,
> {
    let primary_base = server_url.trim().trim_end_matches('/').to_string();
    let backup_base = backup_server_url.trim().trim_end_matches('/').to_string();
    let email_clean = email.trim().to_lowercase();

    let (active_base, ch) = if !primary_base.is_empty() {
        match net_sync::post_json(
            &format!("{}/api/auth/challenge", primary_base),
            None,
            &json!({ "email": email_clean }),
            allow_insecure_local,
        )
        .await
        {
            Ok(v) => (primary_base.clone(), v),
            Err(e)
                if e.is_unavailable() && !backup_base.is_empty() && backup_base != primary_base =>
            {
                match net_sync::post_json(
                    &format!("{}/api/auth/challenge", backup_base),
                    None,
                    &json!({ "email": email_clean }),
                    allow_insecure_local,
                )
                .await
                {
                    Ok(v) => (backup_base.clone(), v),
                    Err(be) => {
                        master_pw.zeroize();
                        secret_key.zeroize();
                        return Err(VaultError::from(be));
                    }
                }
            }
            Err(e) => {
                master_pw.zeroize();
                secret_key.zeroize();
                return Err(VaultError::from(e));
            }
        }
    } else if !backup_base.is_empty() {
        match net_sync::post_json(
            &format!("{}/api/auth/challenge", backup_base),
            None,
            &json!({ "email": email_clean }),
            allow_insecure_local,
        )
        .await
        {
            Ok(v) => (backup_base.clone(), v),
            Err(be) => {
                master_pw.zeroize();
                secret_key.zeroize();
                return Err(VaultError::from(be));
            }
        }
    } else {
        master_pw.zeroize();
        secret_key.zeroize();
        return Err(VaultError::ServerNotConfigured);
    };
    let challenge = ch
        .get("challenge")
        .and_then(|v| v.as_str())
        .ok_or_else(|| {
            master_pw.zeroize();
            secret_key.zeroize();
            VaultError::MissingChallenge
        })?
        .to_string();
    let salt_b64 = ch
        .get("saltB64")
        .and_then(|v| v.as_str())
        .ok_or_else(|| {
            master_pw.zeroize();
            secret_key.zeroize();
            VaultError::MissingSalt
        })?
        .to_string();
    let wrapped_vk: WrappedVaultKey = match ch
        .get("wrappedVaultKey")
        .cloned()
        .ok_or(VaultError::MissingWrappedKey)
        .and_then(|v| serde_json::from_value(v).map_err(|_| VaultError::InvalidWrappedKey))
    {
        Ok(w) => w,
        Err(e) => {
            master_pw.zeroize();
            secret_key.zeroize();
            return Err(e);
        }
    };

    let email_kdf = email_clean.clone();
    let salt_kdf = salt_b64.clone();
    let wrapped_kdf = wrapped_vk.clone();
    let challenge_kdf = challenge.clone();
    let (mut session, sig) = tokio::task::spawn_blocking(move || {
        let unlocked = VaultSession::unlock_from_wrapped(
            &email_kdf,
            &master_pw,
            &secret_key,
            &salt_kdf,
            &wrapped_kdf,
        );
        master_pw.zeroize();
        let mut session = match unlocked {
            Ok(s) => s,
            Err(e) => {
                secret_key.zeroize();
                return Err(e);
            }
        };
        if save_dpapi {
            let _ = platform::dpapi_save_secret_key(&secret_key);
        }
        secret_key.zeroize();
        let sig = session.with_ring(|r| {
            crypto::sign_auth_challenge(&r.auth_ed25519_seed, &email_kdf, &challenge_kdf)
                .map_err(VaultError::Crypto)
        })?;
        Ok::<_, VaultError>((session, sig))
    })
    .await
    .map_err(|e| VaultError::Crypto(e.to_string()))??;

    let ver = net_sync::post_json(
        &format!("{}/api/auth/verify", active_base),
        None,
        &json!({ "email": email_clean, "signature": sig }),
        allow_insecure_local,
    )
    .await?;
    let token = ver
        .get("token")
        .and_then(|v| v.as_str())
        .ok_or(VaultError::MissingToken)?;

    let pulled = pull_with_token_async(&active_base, token, 0, allow_insecure_local).await?;

    tokio::task::spawn_blocking(move || {
        let mut records = Vec::new();
        let merge_res = session.merge_cloud_records_in_memory(&mut records, pulled);
        session.save_dpapi_auth_bundle();

        let mut meta = VaultMeta {
            email: email_clean,
            salt_b64,
            server_url: primary_base,
            backup_server_url: backup_base,
            local_only: false,
            allow_insecure_local,
            wrapped_vault_key: wrapped_vk,
            auto_sync: true,
            require_phone_approval: false,
            meta_policy_mac: String::new(),
            duress_hash: String::new(),
            last_pull_since: merge_res.max_accepted_updated_at,
            canary_envelope: session.create_canary()?,
        };
        meta.meta_policy_mac = session.sign_meta_policy(&meta);
        save_meta(&meta)?;
        save_records(&records)?;
        let summaries = session.build_summaries(&records);
        Ok((meta, session, records, summaries))
    })
    .await
    .map_err(|e| VaultError::Crypto(e.to_string()))?
}

async fn auth_or_register_at_url_async(
    base_url: &str,
    meta: &VaultMeta,
    bundle: &AuthOnlyBundle,
) -> Result<String, VaultError> {
    let base = base_url.trim().trim_end_matches('/');
    let allow_http = meta.allow_insecure_local;
    match authenticate_at_url_async(base, &meta.email, allow_http, bundle).await {
        Ok(t) => Ok(t),
        Err(VaultError::NetSync(ref e)) if e.is_not_found() => {
            let email = meta.email.trim().to_lowercase();
            let pubkey = crypto::auth_pubkey_b64(&bundle.auth_ed25519_seed);
            let reg = net_sync::post_json(
                &format!("{}/api/auth/register", base),
                None,
                &json!({
                    "email": email,
                    "saltB64": meta.salt_b64,
                    "kdfParams": { "m": 65536, "t": 3, "p": 4 },
                    "authPubKey": pubkey,
                    "wrappedVaultKey": meta.wrapped_vault_key
                }),
                allow_http,
            )
            .await?;
            reg.get("token")
                .and_then(|v| v.as_str())
                .map(|s| s.to_string())
                .ok_or(VaultError::MissingToken)
        }
        Err(e) => Err(e),
    }
}

/// Pushes uploads & tombstones to a backup server, automatically reconciling independent
/// backup revision numbers via one conflict-retry pass so authoritative writes mirror cleanly.
async fn mirror_push_to_backup_async(
    backup_base: &str,
    meta: &VaultMeta,
    bundle: &AuthOnlyBundle,
    cached_backup_token: Option<String>,
    records_to_push: &[StoredEncryptedRecord],
) -> Result<String, VaultError> {
    let allow_http = meta.allow_insecure_local;
    let mut bk_token = match cached_backup_token {
        Some(t) => t,
        None => auth_or_register_at_url_async(backup_base, meta, bundle).await?,
    };
    if records_to_push.is_empty() {
        return Ok(bk_token);
    }

    let push_url = format!("{}/api/sync/push", backup_base);
    let build_payload = |recs: &[StoredEncryptedRecord], rev_overrides: &HashMap<String, i64>| {
        let items: Vec<_> = recs
            .iter()
            .map(|r| {
                let base_rev = rev_overrides.get(&r.item_id).copied().unwrap_or(r.revision);
                json!({
                    "itemId": r.item_id,
                    "envelope": r.envelope,
                    "baseRevision": base_rev,
                    "deleted": r.deleted
                })
            })
            .collect();
        json!({ "items": items })
    };

    let empty_map = HashMap::new();
    let push_body = build_payload(records_to_push, &empty_map);
    let push_res =
        match net_sync::post_json(&push_url, Some(&bk_token), &push_body, allow_http).await {
            Ok(v) => v,
            Err(e) if e.is_revoked() => return Err(VaultError::from(e)),
            Err(e) if e.is_unauthorized() => {
                bk_token = auth_or_register_at_url_async(backup_base, meta, bundle).await?;
                net_sync::post_json(&push_url, Some(&bk_token), &push_body, allow_http).await?
            }
            Err(e) => return Err(VaultError::from(e)),
        };

    // If backup D1 had higher revision numbers than primary's baseRevision, retry those items once
    // with the backup server's reported serverRevision so uploads/deletes stay mirrored.
    if let Some(conflicts) = push_res.get("conflicts").and_then(|v| v.as_array()) {
        if !conflicts.is_empty() {
            let mut overrides = HashMap::new();
            for c in conflicts {
                if let (Some(id), Some(srev)) = (
                    c.get("itemId").and_then(|v| v.as_str()),
                    c.get("serverRevision").and_then(|v| v.as_i64()),
                ) {
                    overrides.insert(id.to_string(), srev);
                }
            }
            if !overrides.is_empty() {
                let retry_recs: Vec<StoredEncryptedRecord> = records_to_push
                    .iter()
                    .filter(|r| overrides.contains_key(&r.item_id))
                    .cloned()
                    .collect();
                if !retry_recs.is_empty() {
                    let retry_body = build_payload(&retry_recs, &overrides);
                    let _ =
                        net_sync::post_json(&push_url, Some(&bk_token), &retry_body, allow_http)
                            .await;
                }
            }
        }
    }

    Ok(bk_token)
}

async fn sync_single_primary_async(
    primary_base: &str,
    meta: &VaultMeta,
    bundle: &AuthOnlyBundle,
    cached_token: Option<String>,
    dirty_records: &[StoredEncryptedRecord],
) -> Result<(String, Vec<(String, i64, i64)>, Vec<StoredEncryptedRecord>), VaultError> {
    let allow_http = meta.allow_insecure_local;
    let mut token = match cached_token {
        Some(t) => t,
        None => auth_or_register_at_url_async(primary_base, meta, bundle).await?,
    };

    let mut accepted_out = Vec::new();
    let mut had_conflicts = false;
    if !dirty_records.is_empty() {
        let dirty_items: Vec<_> = dirty_records
            .iter()
            .map(|r| json!({ "itemId": r.item_id, "envelope": r.envelope, "baseRevision": r.revision, "deleted": r.deleted }))
            .collect();
        let push_url = format!("{}/api/sync/push", primary_base);
        let push_body = json!({ "items": dirty_items });
        let push_res =
            match net_sync::post_json(&push_url, Some(&token), &push_body, allow_http).await {
                Ok(v) => v,
                Err(e) if e.is_revoked() => return Err(VaultError::from(e)),
                Err(e) if e.is_unauthorized() => {
                    token = auth_or_register_at_url_async(primary_base, meta, bundle).await?;
                    net_sync::post_json(&push_url, Some(&token), &push_body, allow_http).await?
                }
                Err(e) => return Err(VaultError::from(e)),
            };
        had_conflicts = push_res
            .get("conflicts")
            .and_then(|v| v.as_array())
            .map(|a| !a.is_empty())
            .unwrap_or(false);
        if let Some(accepted) = push_res.get("accepted").and_then(|v| v.as_array()) {
            for a in accepted {
                if let (Some(id), Some(rev), Some(ts)) = (
                    a.get("itemId").and_then(|v| v.as_str()),
                    a.get("revision").and_then(|v| v.as_i64()),
                    a.get("updatedAt").and_then(|v| v.as_i64()),
                ) {
                    accepted_out.push((id.to_string(), rev, ts));
                }
            }
        }
    }

    let pull_since = if had_conflicts {
        0
    } else {
        meta.last_pull_since.max(0)
    };
    let remote = match pull_with_token_async(primary_base, &token, pull_since, allow_http).await {
        Ok(r) => r,
        Err(e) if e.is_revoked() => return Err(e),
        Err(VaultError::NetSync(ref e)) if e.is_unauthorized() => {
            token = auth_or_register_at_url_async(primary_base, meta, bundle).await?;
            pull_with_token_async(primary_base, &token, pull_since, allow_http).await?
        }
        Err(e) => return Err(e),
    };

    Ok((token, accepted_out, remote))
}

pub async fn run_bg_sync_job_async(
    meta: VaultMeta,
    bundle: AuthOnlyBundle,
    cached_token: Option<String>,
    cached_backup_token: Option<String>,
    dirty_records: Vec<StoredEncryptedRecord>,
    backup_mirror_records: Vec<StoredEncryptedRecord>,
) -> Result<BgSyncResult, VaultError> {
    if !has_configured_sync_server(&meta) {
        return Err(VaultError::LocalOnly);
    }
    let primary_base = meta.server_url.trim().trim_end_matches('/').to_string();
    let backup_base = normalized_backup_url(&meta);
    let allow_http = meta.allow_insecure_local;

    let mut primary_err: Option<VaultError> = None;
    if !primary_base.is_empty() {
        match sync_single_primary_async(
            &primary_base,
            &meta,
            &bundle,
            cached_token.clone(),
            &dirty_records,
        )
        .await
        {
            Ok((token, accepted, remote)) => {
                // Primary succeeded: mirror uploads/deletes (or full snapshot if newly configured) to backup.
                let next_backup_token = if let Some(ref bk) = backup_base {
                    let mirror_batch = if !backup_mirror_records.is_empty() {
                        &backup_mirror_records
                    } else {
                        &dirty_records
                    };
                    mirror_push_to_backup_async(
                        bk,
                        &meta,
                        &bundle,
                        cached_backup_token.clone(),
                        mirror_batch,
                    )
                    .await
                    .ok()
                    .or(cached_backup_token)
                } else {
                    cached_backup_token
                };

                return Ok(BgSyncResult {
                    token: Some(token),
                    backup_token: next_backup_token,
                    accepted,
                    remote,
                    used_backup: false,
                });
            }
            Err(e) => {
                if !e.is_unavailable() || backup_base.is_none() {
                    return Err(e);
                }
                primary_err = Some(e);
            }
        }
    }

    // Failover path: only reached when primary is unavailable (force majeure) or empty AND backup is configured.
    let Some(bk) = backup_base else {
        return Err(primary_err.unwrap_or(VaultError::ServerNotConfigured));
    };

    let push_batch = if !backup_mirror_records.is_empty() {
        &backup_mirror_records
    } else {
        &dirty_records
    };
    let mut bk_token =
        mirror_push_to_backup_async(&bk, &meta, &bundle, cached_backup_token, push_batch).await?;

    let remote = match pull_with_token_async(&bk, &bk_token, 0, allow_http).await {
        Ok(r) => r,
        Err(e) if e.is_revoked() => return Err(e),
        Err(VaultError::NetSync(ref e)) if e.is_unauthorized() => {
            bk_token = auth_or_register_at_url_async(&bk, &meta, &bundle).await?;
            pull_with_token_async(&bk, &bk_token, 0, allow_http).await?
        }
        Err(e) => return Err(e),
    };

    // Keep `accepted` empty on failover so local dirty records remain queued for upload once primary recovers.
    Ok(BgSyncResult {
        token: cached_token,
        backup_token: Some(bk_token),
        accepted: Vec::new(),
        remote,
        used_backup: true,
    })
}

pub async fn create_remote_login_request_async(
    meta: VaultMeta,
    bundle: AuthOnlyBundle,
) -> Result<(ApprovalRequestHandle, [u8; 32]), VaultError> {
    if meta.local_only || meta.server_url.trim().is_empty() {
        return Err(VaultError::ServerNotConfigured);
    }
    let base = meta.server_url.trim_end_matches('/');
    let token = authenticate_with_bundle_async(&meta, &bundle).await?;
    let mut nonce_raw = [0u8; 32];
    rand::thread_rng().fill_bytes(&mut nonce_raw);
    let challenge_nonce = B64.encode(nonce_raw);

    let (win_priv, win_pub) = crypto::generate_x25519_keypair();
    let win_pub_b64 = B64.encode(win_pub);
    let hmac_sig =
        crypto::sign_remote_login_request(&bundle.approval_mac_key, &win_pub_b64, &challenge_nonce)
            .map_err(VaultError::Crypto)?;
    let action_digest = crypto::compute_remote_login_action_digest(&win_pub_b64, &hmac_sig);
    let host_name = std::env::var("COMPUTERNAME").unwrap_or_else(|_| "Windows PC".into());

    let res = net_sync::post_json(
        &format!("{}/api/approval/create", base),
        Some(&token),
        &json!({
            "requesterDevice": format!("Windows ({})", host_name),
            "challengeNonce": challenge_nonce,
            "ttlSec": 60,
            "actionEnvelope": {
                "v": 2,
                "alg": "X25519-REMOTE-LOGIN-V2",
                "winPubKeyB64": win_pub_b64,
                "hmacSig": hmac_sig
            }
        }),
        meta.allow_insecure_local,
    )
    .await?;

    Ok((
        ApprovalRequestHandle {
            token,
            request_id: res
                .get("requestId")
                .and_then(|v| v.as_str())
                .ok_or(VaultError::MissingRequestId)?
                .to_string(),
            challenge_nonce,
            action_digest,
            expires_at_ms: res
                .get("expiresAt")
                .and_then(|v| v.as_i64())
                .unwrap_or_else(|| now_ms() + 60_000),
        },
        win_priv,
    ))
}

pub async fn poll_remote_login_status_async(
    meta: VaultMeta,
    bundle: AuthOnlyBundle,
    mut win_priv: [u8; 32],
    handle: ApprovalRequestHandle,
) -> Result<RemoteLoginPollResult, VaultError> {
    let base = meta.server_url.trim_end_matches('/');
    let res = net_sync::post_json(
        &format!("{}/api/approval/status", base),
        Some(&handle.token),
        &json!({ "requestId": handle.request_id }),
        meta.allow_insecure_local,
    )
    .await;
    let res = match res {
        Ok(v) => v,
        Err(e) => {
            win_priv.zeroize();
            return Err(VaultError::from(e));
        }
    };
    let out = match res
        .get("status")
        .and_then(|v| v.as_str())
        .unwrap_or("pending")
    {
        "pending" => Ok(RemoteLoginPollResult::Pending),
        "denied" => Ok(RemoteLoginPollResult::Denied),
        "expired" => Ok(RemoteLoginPollResult::Expired),
        "approved" => (|| {
            let sig = res
                .get("approverSignature")
                .and_then(|v| v.as_str())
                .ok_or(VaultError::MissingApprovalSignature)?;
            let payload_str = res
                .get("approverPayload")
                .and_then(|v| v.as_str())
                .ok_or(VaultError::MissingApprovalPayload)?;
            let payload_digest = crypto::compute_payload_digest(Some(payload_str));
            if !crypto::verify_approval_signature_v2(
                &bundle.approval_mac_key,
                &handle.request_id,
                &handle.challenge_nonce,
                "approved",
                &handle.action_digest,
                &payload_digest,
                sig,
            ) {
                return Err(VaultError::ApprovalSignatureInvalid);
            }
            let payload_val: serde_json::Value = serde_json::from_str(payload_str)
                .map_err(|_| VaultError::InvalidApprovalPayload)?;
            let and_pub = payload_val
                .get("andPubKeyB64")
                .and_then(|v| v.as_str())
                .ok_or(VaultError::MissingApprovalPubKey)?;
            let nonce = payload_val
                .get("nonceB64")
                .and_then(|v| v.as_str())
                .ok_or(VaultError::MissingApprovalNonce)?;
            let wrapped = payload_val
                .get("wrappedKeyB64")
                .and_then(|v| v.as_str())
                .ok_or(VaultError::MissingApprovalWrappedKey)?;
            let ring = crypto::unwrap_remote_login_vault_key(
                &win_priv,
                and_pub,
                nonce,
                wrapped,
                &handle.challenge_nonce,
                &bundle,
            )
            .map_err(VaultError::Crypto)?;
            let mut session = VaultSession::from_ring(&ring)?;
            if !session.verify_canary(&meta.canary_envelope) {
                return Err(VaultError::CanaryVerificationFailed);
            }
            Ok(RemoteLoginPollResult::Unlocked(session))
        })(),
        _ => Ok(RemoteLoginPollResult::Pending),
    };
    win_priv.zeroize();
    out
}

pub fn report_security_event_bg(
    meta: VaultMeta,
    bundle: AuthOnlyBundle,
    cached_token: Option<String>,
    event_type: String,
    detail: String,
) {
    if meta.local_only || meta.server_url.trim().is_empty() {
        return;
    }
    let fut = async move {
        let base = meta.server_url.trim_end_matches('/').to_string();
        let host = std::env::var("COMPUTERNAME").unwrap_or_else(|_| "Windows PC".into());
        let token = match cached_token {
            Some(t) => Some(t),
            None => authenticate_with_bundle_async(&meta, &bundle).await.ok(),
        };
        if let Some(tok) = token {
            let body = json!({
                "eventType": event_type,
                "deviceName": format!("Windows ({})", host),
                "detail": detail,
            });
            let url = format!("{}/api/security/report", base);
            let _ = net_sync::post_json(&url, Some(&tok), &body, meta.allow_insecure_local).await;
        }
    };
    if let Ok(handle) = tokio::runtime::Handle::try_current() {
        handle.spawn(fut);
    } else {
        std::thread::spawn(move || {
            if let Ok(rt) = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
            {
                rt.block_on(fut);
            }
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn eff_passphrase_and_zxcvbn_strength_accuracy() {
        let phrase = password_tools::generate_passphrase(5, true);
        assert_eq!(phrase.split('-').count(), 5);
        let (weak_score, _, _) = password_tools::evaluate_strength("Password123!", Lang::EnUs);
        assert!(weak_score <= 2);
        let (strong_score, bits, _) = password_tools::evaluate_strength(
            &password_tools::generate_password(22, true, true, true, true),
            Lang::EnUs,
        );
        assert!(strong_score >= 3 && bits >= 60);
    }

    #[test]
    fn v2_anti_rollback_and_anti_fake_delete_merge() {
        let salt = password_tools::generate_salt_b64();
        let sk = password_tools::generate_secret_key();
        let (mut sess, _) =
            VaultSession::create_new("t@aegis.dev", "MasterPass!2026", &sk, &salt).unwrap();

        let newer_svc = VaultServiceSecret {
            id: "svc-1".into(),
            category: "login".into(),
            title: "GitHub New".into(),
            url: "https://github.com".into(),
            favorite: true,
            is_honeypot: false,
            trashed_at: None,
            accounts: vec![],
            updated_at: 2_000,
        };
        let mut older_svc = newer_svc.clone();
        older_svc.updated_at = 1_000;
        older_svc.title = "GitHub Old".into();

        let newer_env = sess.encrypt_service(&newer_svc).unwrap();
        let older_env = sess.encrypt_service(&older_svc).unwrap();

        let mut local = vec![StoredEncryptedRecord {
            item_id: "svc-1".into(),
            envelope: newer_env.clone(),
            revision: 2,
            deleted: false,
            updated_at: 2_000,
            dirty: false,
        }];

        let rollback = StoredEncryptedRecord {
            item_id: "svc-1".into(),
            envelope: older_env,
            revision: 99,
            deleted: false,
            updated_at: 99_999,
            dirty: false,
        };
        let res1 = sess.merge_cloud_records_with_cursor(&mut local, vec![rollback]);
        assert!(!res1.changed);
        assert_eq!(res1.max_accepted_updated_at, 0);

        let fake_del = StoredEncryptedRecord {
            item_id: "svc-1".into(),
            envelope: newer_env,
            revision: 50,
            deleted: true,
            updated_at: 50_000,
            dirty: false,
        };
        let res2 = sess.merge_cloud_records_with_cursor(&mut local, vec![fake_del]);
        assert!(!res2.changed);
        assert!(!local[0].deleted);
    }

    #[test]
    fn typed_errors_localize_in_english_and_chinese() {
        let storage_err = StorageError::DataDirUnavailable;
        assert_ne!(
            storage_err.localized(Lang::EnUs),
            storage_err.localized(Lang::ZhCn)
        );

        let sec_err = SecurityError::SecretKeyNotSaved;
        assert_ne!(sec_err.localized(Lang::EnUs), sec_err.localized(Lang::ZhCn));

        let shamir_err = crate::shamir::combine_shares("bad", "bad").unwrap_err();
        assert_eq!(shamir_err, crate::shamir::ShamirError::InvalidFormat);
        assert_ne!(
            shamir_err.localized(Lang::EnUs),
            shamir_err.localized(Lang::ZhCn)
        );

        let net_err = NetSyncError::HttpsRequired;
        assert_ne!(net_err.localized(Lang::EnUs), net_err.localized(Lang::ZhCn));

        let http_err = NetSyncError::HttpStatus {
            status: 401,
            message: Some("revoked".into()),
        };
        assert!(http_err.is_unauthorized());
        assert!(http_err.is_revoked());

        let vault_err = VaultError::AccountAlreadyExists;
        assert!(vault_err.is_account_exists());
        assert_ne!(
            vault_err.localized(Lang::EnUs),
            vault_err.localized(Lang::ZhCn)
        );
    }

    #[test]
    fn cold_backup_v2_roundtrip_and_tamper_rejection() {
        let email = "backup@aegis.dev";
        let pw = "StrongMaster#2026!";
        let salt = password_tools::generate_salt_b64();
        let sk = password_tools::generate_secret_key();
        let (mut sess, wrapped_vk) = VaultSession::create_new(email, pw, &sk, &salt).unwrap();
        let canary = sess.create_canary().unwrap();

        let svc = VaultServiceSecret {
            id: "svc-cold-1".into(),
            category: "login".into(),
            title: "Cloudflare".into(),
            url: "https://dash.cloudflare.com".into(),
            favorite: true,
            is_honeypot: false,
            trashed_at: None,
            accounts: vec![AccountSecret {
                id: "acc-1".into(),
                label: "Main".into(),
                username: "admin@aegis.dev".into(),
                password: "Cf#SecretPassword99".into(),
                totp_secret: "JBSWY3DPEHPK3PXP".into(),
                notes: "Recovery note".into(),
                custom_fields: vec![],
                password_history: vec![],
                updated_at: 5_000,
            }],
            updated_at: 5_000,
        };
        let env = sess.encrypt_service(&svc).unwrap();
        let meta = VaultMeta {
            email: email.into(),
            salt_b64: salt,
            server_url: String::new(),
            backup_server_url: String::new(),
            local_only: true,
            allow_insecure_local: false,
            wrapped_vault_key: wrapped_vk,
            auto_sync: false,
            require_phone_approval: false,
            meta_policy_mac: String::new(),
            duress_hash: String::new(),
            last_pull_since: 0,
            canary_envelope: canary,
        };
        let bundle = ColdBackupBundle {
            format: COLD_BACKUP_FORMAT_V2.into(),
            exported_at: now_ms(),
            meta,
            records: vec![StoredEncryptedRecord {
                item_id: svc.id.clone(),
                envelope: env,
                revision: 1,
                deleted: false,
                updated_at: 5_000,
                dirty: false,
            }],
        };

        let json = serde_json::to_string_pretty(&bundle).unwrap();
        assert!(!json.contains("Cf#SecretPassword99"));
        assert!(!json.contains(pw));

        let parsed = parse_cold_backup_bundle(&json).unwrap();
        let (restored_meta, mut restored_sess, restored_recs) =
            restore_cold_backup_session(&parsed, pw, &sk).unwrap();
        assert_eq!(restored_meta.email, email);
        assert_eq!(restored_recs.len(), 1);
        let dec = restored_sess
            .decrypt_record_jit(&restored_recs[0].item_id, &restored_recs[0].envelope)
            .unwrap();
        assert_eq!(dec.title, "Cloudflare");
        assert_eq!(dec.accounts[0].password, "Cf#SecretPassword99");

        // Wrong password must fail
        assert!(restore_cold_backup_session(&parsed, "WrongPass#2026!", &sk).is_err());

        // Wrong format must fail
        let bad_fmt = json.replace("aegis-cold-backup-v2", "aegis-cold-backup-v1");
        assert!(parse_cold_backup_bundle(&bad_fmt).is_err());

        // Tampered canary must fail
        let mut tampered = parsed.clone();
        tampered.meta.canary_envelope.ciphertext = "AAAA".into();
        assert!(restore_cold_backup_session(&tampered, pw, &sk).is_err());
    }

    #[test]
    fn emergency_kit_excludes_master_password() {
        let sk = password_tools::generate_secret_key();
        let kit = format_emergency_kit("Alice@Example.com", &sk, "https://sync.example.com", false);
        assert!(kit.contains("alice@example.com"));
        assert!(kit.contains(&sk));
        assert!(kit.contains("https://sync.example.com"));
    }

    #[test]
    fn lockout_default_disables_self_destruct_and_formats_remaining_attempts() {
        let default_state = LockoutState::default();
        assert!(!default_state.self_destruct_enabled);
        assert_eq!(default_state.failed_attempts, 0);

        let parsed_empty: LockoutState = serde_json::from_str("{}").unwrap();
        assert!(!parsed_empty.self_destruct_enabled);

        let msg_off = format_unlock_error(Lang::EnUs, 3, false, false);
        assert!(msg_off.contains('3'));
        assert!(!msg_off.contains("remaining"));

        let msg_on_en = format_unlock_error(Lang::EnUs, 3, true, false);
        assert!(msg_on_en.contains('3'));
        assert!(msg_on_en.contains('7'));
        assert!(msg_on_en.contains("remaining"));

        let msg_on_zh = format_unlock_error(Lang::ZhCn, 4, true, false);
        assert!(msg_on_zh.contains('4'));
        assert!(msg_on_zh.contains('6'));

        let msg_destroyed = format_unlock_error(Lang::EnUs, 10, true, true);
        assert!(msg_destroyed.contains("cleared") || msg_destroyed.contains("shredded"));
    }

    #[test]
    fn backup_server_dual_uploads_deletes_and_fails_over_only_on_outage() {
        use std::sync::{Arc, Mutex};
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::TcpListener;

        #[derive(Clone, Copy)]
        enum MockMode {
            Healthy,
            Outage503,
            Revoked401,
        }

        async fn spawn_mock_sync_server(
            mode: MockMode,
            pull_items: Vec<StoredEncryptedRecord>,
        ) -> (String, Arc<Mutex<Vec<(String, bool)>>>) {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            let pushed = Arc::new(Mutex::new(Vec::<(String, bool)>::new()));
            let pushed_clone = Arc::clone(&pushed);
            let pull_json = serde_json::to_value(&pull_items).unwrap();

            tokio::spawn(async move {
                loop {
                    let Ok((mut sock, _)) = listener.accept().await else {
                        break;
                    };
                    let pushed_inner = Arc::clone(&pushed_clone);
                    let pull_val = pull_json.clone();
                    tokio::spawn(async move {
                        let mut buf = Vec::new();
                        let mut tmp = [0u8; 4096];
                        let mut header_end = None;
                        let mut content_len = 0usize;
                        loop {
                            let Ok(n) = sock.read(&mut tmp).await else {
                                return;
                            };
                            if n == 0 {
                                break;
                            }
                            buf.extend_from_slice(&tmp[..n]);
                            if header_end.is_none() {
                                if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                                    header_end = Some(pos + 4);
                                    let head = String::from_utf8_lossy(&buf[..pos]);
                                    for line in head.lines() {
                                        if let Some((k, v)) = line.split_once(':') {
                                            if k.trim().eq_ignore_ascii_case("content-length") {
                                                content_len = v.trim().parse().unwrap_or(0);
                                            }
                                        }
                                    }
                                }
                            }
                            if let Some(he) = header_end {
                                if buf.len() >= he + content_len {
                                    break;
                                }
                            }
                        }
                        let Some(he) = header_end else {
                            return;
                        };
                        let head = String::from_utf8_lossy(&buf[..he]);
                        let path = head
                            .lines()
                            .next()
                            .and_then(|l| l.split_whitespace().nth(1))
                            .unwrap_or("/");
                        let body_slice = &buf[he..buf.len().min(he + content_len)];
                        let body_val: serde_json::Value =
                            serde_json::from_slice(body_slice).unwrap_or_default();

                        let (status, resp_body) = match mode {
                            MockMode::Outage503 => (
                                "503 Service Unavailable",
                                json!({ "error": "upstream unavailable" }),
                            ),
                            MockMode::Revoked401 => (
                                "401 Unauthorized",
                                json!({ "error": "Session revoked by kill-switch", "revoked": true }),
                            ),
                            MockMode::Healthy => match path {
                                "/api/auth/challenge" => {
                                    ("200 OK", json!({ "challenge": "test-challenge-nonce" }))
                                }
                                "/api/auth/verify" => ("200 OK", json!({ "token": "tok-mock" })),
                                "/api/sync/push" => {
                                    let mut accepted = Vec::new();
                                    if let Some(items) =
                                        body_val.get("items").and_then(|v| v.as_array())
                                    {
                                        let mut guard = pushed_inner.lock().unwrap();
                                        for it in items {
                                            let id = it
                                                .get("itemId")
                                                .and_then(|v| v.as_str())
                                                .unwrap_or("")
                                                .to_string();
                                            let del = it
                                                .get("deleted")
                                                .and_then(|v| v.as_bool())
                                                .unwrap_or(false);
                                            guard.push((id.clone(), del));
                                            accepted.push(json!({
                                                "itemId": id,
                                                "revision": 2,
                                                "updatedAt": 5000
                                            }));
                                        }
                                    }
                                    ("200 OK", json!({ "accepted": accepted, "conflicts": [] }))
                                }
                                "/api/sync/pull" => ("200 OK", json!({ "items": pull_val })),
                                _ => ("404 Not Found", json!({ "error": "Not found" })),
                            },
                        };

                        let body_bytes = resp_body.to_string();
                        let http = format!(
                            "HTTP/1.1 {}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                            status,
                            body_bytes.len(),
                            body_bytes
                        );
                        let _ = sock.write_all(http.as_bytes()).await;
                        let _ = sock.shutdown().await;
                    });
                }
            });

            (format!("http://{}", addr), pushed)
        }

        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();

        rt.block_on(async {
            let salt = password_tools::generate_salt_b64();
            let sk = password_tools::generate_secret_key();
            let (mut sess, wrapped) =
                VaultSession::create_new("failover@aegis.dev", "MasterPass#2026!", &sk, &salt)
                    .unwrap();
            let bundle = sess.auth_bundle().unwrap();
            let canary = sess.create_canary().unwrap();

            let svc_save = VaultServiceSecret {
                id: "svc-upload-1".into(),
                category: "login".into(),
                title: "GitHub".into(),
                url: "https://github.com".into(),
                favorite: false,
                is_honeypot: false,
                trashed_at: None,
                accounts: vec![],
                updated_at: 3000,
            };
            let dirty_save = StoredEncryptedRecord {
                item_id: svc_save.id.clone(),
                envelope: sess.encrypt_service(&svc_save).unwrap(),
                revision: 1,
                deleted: false,
                updated_at: 3000,
                dirty: true,
            };
            let dirty_delete = StoredEncryptedRecord {
                item_id: "svc-delete-2".into(),
                envelope: sess.shred_envelope("svc-delete-2").unwrap(),
                revision: 1,
                deleted: true,
                updated_at: 3100,
                dirty: true,
            };
            let primary_only_rec = StoredEncryptedRecord {
                item_id: "svc-from-primary".into(),
                envelope: sess
                    .encrypt_service(&VaultServiceSecret {
                        id: "svc-from-primary".into(),
                        category: "login".into(),
                        title: "Primary Item".into(),
                        url: String::new(),
                        favorite: false,
                        is_honeypot: false,
                        trashed_at: None,
                        accounts: vec![],
                        updated_at: 4000,
                    })
                    .unwrap(),
                revision: 1,
                deleted: false,
                updated_at: 4000,
                dirty: false,
            };
            let backup_only_rec = StoredEncryptedRecord {
                item_id: "svc-from-backup".into(),
                envelope: sess
                    .encrypt_service(&VaultServiceSecret {
                        id: "svc-from-backup".into(),
                        category: "login".into(),
                        title: "Backup Item".into(),
                        url: String::new(),
                        favorite: false,
                        is_honeypot: false,
                        trashed_at: None,
                        accounts: vec![],
                        updated_at: 4100,
                    })
                    .unwrap(),
                revision: 1,
                deleted: false,
                updated_at: 4100,
                dirty: false,
            };

            // 1) Primary healthy: pulls from primary ONLY, but mirrors uploads AND deletes to BOTH.
            let (p_url, p_pushed) =
                spawn_mock_sync_server(MockMode::Healthy, vec![primary_only_rec.clone()]).await;
            let (b_url, b_pushed) =
                spawn_mock_sync_server(MockMode::Healthy, vec![backup_only_rec.clone()]).await;

            let meta = VaultMeta {
                email: "failover@aegis.dev".into(),
                salt_b64: salt.clone(),
                server_url: p_url,
                backup_server_url: b_url.clone(),
                local_only: false,
                allow_insecure_local: true,
                wrapped_vault_key: wrapped.clone(),
                auto_sync: true,
                require_phone_approval: false,
                meta_policy_mac: String::new(),
                duress_hash: String::new(),
                last_pull_since: 0,
                canary_envelope: canary.clone(),
            };

            let res1 = run_bg_sync_job_async(
                meta.clone(),
                bundle.clone(),
                Some("tok-p".into()),
                Some("tok-b".into()),
                vec![dirty_save.clone(), dirty_delete.clone()],
                Vec::new(),
            )
            .await
            .expect("healthy primary sync");

            assert!(!res1.used_backup);
            assert_eq!(res1.remote.len(), 1);
            assert_eq!(res1.remote[0].item_id, "svc-from-primary");
            assert_eq!(
                *p_pushed.lock().unwrap(),
                vec![
                    ("svc-upload-1".to_string(), false),
                    ("svc-delete-2".to_string(), true)
                ]
            );
            assert_eq!(
                *b_pushed.lock().unwrap(),
                vec![
                    ("svc-upload-1".to_string(), false),
                    ("svc-delete-2".to_string(), true)
                ]
            );

            // 2) Primary 503 outage: automatically fails over to backup to pull & upload.
            let (down_url, _) = spawn_mock_sync_server(MockMode::Outage503, Vec::new()).await;
            let mut meta_outage = meta.clone();
            meta_outage.server_url = down_url;
            b_pushed.lock().unwrap().clear();

            let res2 = run_bg_sync_job_async(
                meta_outage,
                bundle.clone(),
                Some("tok-p".into()),
                Some("tok-b".into()),
                vec![dirty_save.clone()],
                Vec::new(),
            )
            .await
            .expect("failover to backup on 503");

            assert!(res2.used_backup);
            assert!(res2.accepted.is_empty());
            assert_eq!(res2.remote.len(), 1);
            assert_eq!(res2.remote[0].item_id, "svc-from-backup");
            assert_eq!(
                *b_pushed.lock().unwrap(),
                vec![("svc-upload-1".to_string(), false)]
            );

            // 3) Primary returns 401 revoked: MUST NOT fail over to backup (security boundary).
            let (revoked_url, _) = spawn_mock_sync_server(MockMode::Revoked401, Vec::new()).await;
            let mut meta_revoked = meta;
            meta_revoked.server_url = revoked_url;
            let err3 = run_bg_sync_job_async(
                meta_revoked,
                bundle,
                Some("tok-p".into()),
                Some("tok-b".into()),
                vec![dirty_save],
                Vec::new(),
            )
            .await
            .expect_err("revoked session must never failover");
            assert!(err3.is_revoked());
        });
    }
}
