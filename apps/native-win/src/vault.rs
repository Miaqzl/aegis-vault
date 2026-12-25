use crate::crypto::{self, AuthOnlyBundle, EncryptedEnvelope, VaultKeyRing, WrappedVaultKey};
use crate::i18n::{t, tf, Lang};
use crate::models::{
    now_ms, AccountSecret, AccountSummary, ApprovalRequestHandle, BreachHit, LockoutState,
    MergeCloudResult, StoredEncryptedRecord, UiPrefs, VaultMeta, VaultServiceSecret,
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

pub struct BgSyncResult {
    pub token: String,
    pub accepted: Vec<(String, i64, i64)>,
    pub remote: Vec<StoredEncryptedRecord>,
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

pub fn record_unlock_failure(state: &mut LockoutState) -> (u32, i64, bool) {
    state.failed_attempts = state.failed_attempts.saturating_add(1);
    if state.self_destruct_enabled && state.failed_attempts >= 10 {
        clear_local_account();
        state.failed_attempts = 0;
        state.cooldown_until_ms = 0;
        save_lockout_state(state);
        return (10, 0, true);
    }
    let cd = compute_cooldown_ms(state.failed_attempts);
    state.cooldown_until_ms = if cd > 0 { now_ms() + cd } else { 0 };
    save_lockout_state(state);
    (state.failed_attempts, state.cooldown_until_ms, false)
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
        let mut raw = [0u8; 96];
        raw[0..32].copy_from_slice(&ring.auth_ed25519_seed);
        raw[32..64].copy_from_slice(&ring.approval_mac_key);
        raw[64..96].copy_from_slice(&ring.vault_key);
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
            if raw.len() != 96 {
                return Err(VaultError::CorruptedKeyBuffer);
            }
            let mut ring = VaultKeyRing {
                auth_ed25519_seed: [0u8; 32],
                approval_mac_key: [0u8; 32],
                vault_key: [0u8; 32],
            };
            ring.auth_ed25519_seed.copy_from_slice(&raw[0..32]);
            ring.approval_mac_key.copy_from_slice(&raw[32..64]);
            ring.vault_key.copy_from_slice(&raw[64..96]);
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

    pub fn register_on_server(&mut self, meta: &VaultMeta) -> Result<(), VaultError> {
        if meta.local_only || meta.server_url.trim().is_empty() {
            return Ok(());
        }
        let base = meta.server_url.trim_end_matches('/');
        let pubkey = self.with_ring(|r| Ok(crypto::auth_pubkey_b64(&r.auth_ed25519_seed)))?;
        let res = net_sync::post_json_sync(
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
        );
        match res {
            Ok(_) => Ok(()),
            Err(e) if e.is_conflict() => Err(VaultError::AccountAlreadyExists),
            Err(e) => Err(VaultError::from(e)),
        }
    }

    pub fn authenticate_server(&mut self, meta: &VaultMeta) -> Result<String, VaultError> {
        let bundle = self.auth_bundle()?;
        authenticate_with_bundle(meta, &bundle)
    }

    pub fn pull_with_token(
        server_url: &str,
        token: &str,
        since: i64,
        allow_insecure_local: bool,
    ) -> Result<Vec<StoredEncryptedRecord>, VaultError> {
        let base = server_url.trim_end_matches('/');
        let pull_res = net_sync::post_json_sync(
            &format!("{}/api/sync/pull", base),
            Some(token),
            &json!({ "since": since.max(0) }),
            allow_insecure_local,
        )?;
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

    pub fn merge_cloud_records_with_cursor(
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
        let changed = !changed_seen.is_empty();
        if changed {
            let _ = save_records(local_records);
        }
        MergeCloudResult {
            changed,
            max_accepted_updated_at,
        }
    }

    pub fn rekey_and_sync(
        &mut self,
        meta: &mut VaultMeta,
        new_master_pw: &str,
        secret_key: &str,
    ) -> Result<bool, VaultError> {
        let old_token = if meta.local_only || meta.server_url.trim().is_empty() {
            None
        } else {
            self.authenticate_server(meta).ok()
        };

        let new_salt_b64 = password_tools::generate_salt_b64();
        let new_salt = B64
            .decode(&new_salt_b64)
            .map_err(|e| VaultError::Base64(e.to_string()))?;
        let new_mk = crypto::derive_master_keys(new_master_pw, secret_key, &new_salt)
            .map_err(VaultError::Crypto)?;
        let mut existing_vk = self.with_ring(|r| Ok(r.vault_key))?;
        let new_wrapped_vk = crypto::wrap_vault_key(&existing_vk, &new_mk.kek, &meta.email)
            .map_err(VaultError::Crypto)?;
        let new_ring = VaultKeyRing {
            auth_ed25519_seed: new_mk.auth_ed25519_seed,
            approval_mac_key: new_mk.approval_mac_key,
            vault_key: existing_vk,
        };
        existing_vk.zeroize();
        let mut new_session = Self::from_ring(&new_ring)?;
        let new_auth_pubkey = B64.encode(new_mk.auth_pubkey);

        let mut synced = false;
        if let Some(tok) = old_token {
            let base = meta.server_url.trim_end_matches('/');
            let email = meta.email.trim().to_lowercase();
            let ch = net_sync::post_json_sync(
                &format!("{}/api/auth/challenge", base),
                Some(&tok),
                &json!({ "email": email }),
                meta.allow_insecure_local,
            )?;
            let challenge = ch
                .get("challenge")
                .and_then(|v| v.as_str())
                .ok_or(VaultError::MissingChallenge)?;
            let current_signature = self.with_ring(|r| {
                crypto::sign_auth_challenge(&r.auth_ed25519_seed, &email, challenge)
                    .map_err(VaultError::Crypto)
            })?;
            net_sync::post_json_sync(
                &format!("{}/api/auth/rekey", base),
                Some(&tok),
                &json!({
                    "currentSignature": current_signature,
                    "newSaltB64": new_salt_b64,
                    "newAuthPubKey": new_auth_pubkey,
                    "newWrappedVaultKey": new_wrapped_vk
                }),
                meta.allow_insecure_local,
            )?;
            synced = true;
        }

        meta.salt_b64 = new_salt_b64;
        meta.wrapped_vault_key = new_wrapped_vk;
        meta.meta_policy_mac = new_session.sign_meta_policy(meta);
        save_meta(meta)?;
        self.sealed_keys = new_session.sealed_keys;
        self.save_dpapi_auth_bundle();
        if platform::dpapi_has_pin_ring() {
            let _ = self.save_dpapi_pin_ring();
        }
        Ok(synced)
    }

    pub fn purge_server_tombstones(
        &mut self,
        meta: &VaultMeta,
        local_records: &mut Vec<StoredEncryptedRecord>,
    ) -> Result<u64, VaultError> {
        if meta.local_only || meta.server_url.trim().is_empty() {
            let before = local_records.len();
            local_records.retain(|r| !r.deleted);
            save_records(local_records)?;
            return Ok((before - local_records.len()) as u64);
        }
        let base = meta.server_url.trim_end_matches('/');
        let token = self.authenticate_server(meta)?;
        let res = net_sync::post_json_sync(
            &format!("{}/api/sync/purge", base),
            Some(&token),
            &json!({}),
            meta.allow_insecure_local,
        )?;
        let purged = res.get("purged").and_then(|v| v.as_u64()).unwrap_or(0);
        local_records.retain(|r| !r.deleted);
        save_records(local_records)?;
        Ok(purged)
    }

    pub fn run_breach_audit(
        &mut self,
        records: &[StoredEncryptedRecord],
    ) -> Result<Vec<BreachHit>, VaultError> {
        let mut cache: HashMap<String, String> = HashMap::new();
        let mut hits = Vec::new();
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
                let (prefix, suffix) = (&hex[0..5], &hex[5..]);
                let range_text = if let Some(c) = cache.get(prefix) {
                    c.clone()
                } else {
                    let fetched = net_sync::fetch_hibp_range_padded(prefix)?;
                    cache.insert(prefix.to_string(), fetched.clone());
                    fetched
                };
                for line in range_text.lines() {
                    if let Some((suf, cnt_str)) = line.split_once(':') {
                        if suf.trim().eq_ignore_ascii_case(suffix) {
                            let cnt: u64 = cnt_str.trim().parse().unwrap_or(0);
                            if cnt > 0 {
                                hits.push(BreachHit {
                                    service_id: svc.id.clone(),
                                    service_title: svc.title.clone(),
                                    account_id: acc.id.clone(),
                                    account_label: acc.label.clone(),
                                    username: acc.username.clone(),
                                    pwn_count: cnt,
                                });
                            }
                            break;
                        }
                    }
                }
            }
        }
        Ok(hits)
    }
}

// ===== Remote Sync & X25519 Remote Login Helpers =====

pub fn authenticate_with_bundle(
    meta: &VaultMeta,
    bundle: &AuthOnlyBundle,
) -> Result<String, VaultError> {
    let base = meta.server_url.trim_end_matches('/');
    let email = meta.email.trim().to_lowercase();
    let ch = net_sync::post_json_sync(
        &format!("{}/api/auth/challenge", base),
        None,
        &json!({ "email": email }),
        meta.allow_insecure_local,
    )?;
    let challenge = ch
        .get("challenge")
        .and_then(|v| v.as_str())
        .ok_or(VaultError::MissingChallenge)?;
    let sig = crypto::sign_auth_challenge(&bundle.auth_ed25519_seed, &email, challenge)
        .map_err(VaultError::Crypto)?;
    let ver = net_sync::post_json_sync(
        &format!("{}/api/auth/verify", base),
        None,
        &json!({ "email": email, "signature": sig }),
        meta.allow_insecure_local,
    )?;
    ver.get("token")
        .and_then(|v| v.as_str())
        .map(|s| s.to_string())
        .ok_or(VaultError::AuthFailed)
}

pub fn restore_from_server(
    email: &str,
    server_url: &str,
    allow_insecure_local: bool,
    master_pw: &str,
    secret_key: &str,
    save_dpapi: bool,
) -> Result<(VaultMeta, VaultSession, Vec<StoredEncryptedRecord>), VaultError> {
    let base = server_url.trim_end_matches('/');
    let email_clean = email.trim().to_lowercase();
    let ch = net_sync::post_json_sync(
        &format!("{}/api/auth/challenge", base),
        None,
        &json!({ "email": email_clean }),
        allow_insecure_local,
    )?;
    let challenge = ch
        .get("challenge")
        .and_then(|v| v.as_str())
        .ok_or(VaultError::MissingChallenge)?;
    let salt_b64 = ch
        .get("saltB64")
        .and_then(|v| v.as_str())
        .ok_or(VaultError::MissingSalt)?;
    let wrapped_vk: WrappedVaultKey = serde_json::from_value(
        ch.get("wrappedVaultKey")
            .cloned()
            .ok_or(VaultError::MissingWrappedKey)?,
    )
    .map_err(|_| VaultError::InvalidWrappedKey)?;

    let mut session = VaultSession::unlock_from_wrapped(
        &email_clean,
        master_pw,
        secret_key,
        salt_b64,
        &wrapped_vk,
    )?;
    let sig = session.with_ring(|r| {
        crypto::sign_auth_challenge(&r.auth_ed25519_seed, &email_clean, challenge)
            .map_err(VaultError::Crypto)
    })?;
    let ver = net_sync::post_json_sync(
        &format!("{}/api/auth/verify", base),
        None,
        &json!({ "email": email_clean, "signature": sig }),
        allow_insecure_local,
    )?;
    let token = ver
        .get("token")
        .and_then(|v| v.as_str())
        .ok_or(VaultError::MissingToken)?;

    let pulled = VaultSession::pull_with_token(base, token, 0, allow_insecure_local)?;
    let mut records = Vec::new();
    let merge_res = session.merge_cloud_records_with_cursor(&mut records, pulled);

    if save_dpapi {
        let _ = platform::dpapi_save_secret_key(secret_key);
    }
    session.save_dpapi_auth_bundle();

    let mut meta = VaultMeta {
        email: email_clean,
        salt_b64: salt_b64.to_string(),
        server_url: base.to_string(),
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
    Ok((meta, session, records))
}

pub fn run_bg_sync_job(
    meta: VaultMeta,
    bundle: AuthOnlyBundle,
    cached_token: Option<String>,
    dirty_records: Vec<StoredEncryptedRecord>,
) -> Result<BgSyncResult, VaultError> {
    if meta.local_only || meta.server_url.trim().is_empty() {
        return Err(VaultError::LocalOnly);
    }
    let base = meta.server_url.trim_end_matches('/');
    let allow_http = meta.allow_insecure_local;

    let auth_or_register = |b: &AuthOnlyBundle| -> Result<String, VaultError> {
        match authenticate_with_bundle(&meta, b) {
            Ok(t) => Ok(t),
            Err(VaultError::NetSync(ref e)) if e.is_not_found() => {
                let email = meta.email.trim().to_lowercase();
                let pubkey = crypto::auth_pubkey_b64(&b.auth_ed25519_seed);
                let reg = net_sync::post_json_sync(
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
                )?;
                reg.get("token")
                    .and_then(|v| v.as_str())
                    .map(|s| s.to_string())
                    .ok_or(VaultError::MissingToken)
            }
            Err(e) => Err(e),
        }
    };

    let mut token = match cached_token {
        Some(t) => t,
        None => auth_or_register(&bundle)?,
    };

    let mut accepted_out = Vec::new();
    let mut had_conflicts = false;
    if !dirty_records.is_empty() {
        let dirty_items: Vec<_> = dirty_records
            .iter()
            .map(|r| json!({ "itemId": r.item_id, "envelope": r.envelope, "baseRevision": r.revision, "deleted": r.deleted }))
            .collect();
        let push_url = format!("{}/api/sync/push", base);
        let push_body = json!({ "items": dirty_items });
        let push_res =
            match net_sync::post_json_sync(&push_url, Some(&token), &push_body, allow_http) {
                Ok(v) => v,
                Err(e) if e.is_revoked() => return Err(VaultError::from(e)),
                Err(e) if e.is_unauthorized() => {
                    token = auth_or_register(&bundle)?;
                    net_sync::post_json_sync(&push_url, Some(&token), &push_body, allow_http)?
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
    let remote = match VaultSession::pull_with_token(base, &token, pull_since, allow_http) {
        Ok(r) => r,
        Err(e) if e.is_revoked() => return Err(e),
        Err(VaultError::NetSync(ref e)) if e.is_unauthorized() => {
            token = auth_or_register(&bundle)?;
            VaultSession::pull_with_token(base, &token, pull_since, allow_http)?
        }
        Err(e) => return Err(e),
    };

    Ok(BgSyncResult {
        token,
        accepted: accepted_out,
        remote,
    })
}

pub fn create_remote_login_request(
    meta: &VaultMeta,
    bundle: &AuthOnlyBundle,
) -> Result<(ApprovalRequestHandle, [u8; 32]), VaultError> {
    if meta.local_only || meta.server_url.trim().is_empty() {
        return Err(VaultError::ServerNotConfigured);
    }
    let base = meta.server_url.trim_end_matches('/');
    let token = authenticate_with_bundle(meta, bundle)?;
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

    let res = net_sync::post_json_sync(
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
    )?;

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

pub fn poll_remote_login_status(
    meta: &VaultMeta,
    bundle: &AuthOnlyBundle,
    win_priv: &[u8; 32],
    handle: &ApprovalRequestHandle,
) -> Result<RemoteLoginPollResult, VaultError> {
    let base = meta.server_url.trim_end_matches('/');
    let res = net_sync::post_json_sync(
        &format!("{}/api/approval/status", base),
        Some(&handle.token),
        &json!({ "requestId": handle.request_id }),
        meta.allow_insecure_local,
    )?;
    match res
        .get("status")
        .and_then(|v| v.as_str())
        .unwrap_or("pending")
    {
        "pending" => Ok(RemoteLoginPollResult::Pending),
        "denied" => Ok(RemoteLoginPollResult::Denied),
        "expired" => Ok(RemoteLoginPollResult::Expired),
        "approved" => {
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
                win_priv,
                and_pub,
                nonce,
                wrapped,
                &handle.challenge_nonce,
                bundle,
            )
            .map_err(VaultError::Crypto)?;
            let mut session = VaultSession::from_ring(&ring)?;
            if !session.verify_canary(&meta.canary_envelope) {
                return Err(VaultError::CanaryVerificationFailed);
            }
            Ok(RemoteLoginPollResult::Unlocked(session))
        }
        _ => Ok(RemoteLoginPollResult::Pending),
    }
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
    std::thread::spawn(move || {
        let base = meta.server_url.trim_end_matches('/').to_string();
        let host = std::env::var("COMPUTERNAME").unwrap_or_else(|_| "Windows PC".into());
        let token = cached_token.or_else(|| authenticate_with_bundle(&meta, &bundle).ok());
        if let Some(tok) = token {
            let body = json!({
                "eventType": event_type,
                "deviceName": format!("Windows ({})", host),
                "detail": detail,
            });
            let url = format!("{}/api/security/report", base);
            let _ = net_sync::post_json_sync(&url, Some(&tok), &body, meta.allow_insecure_local);
        }
    });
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
}
