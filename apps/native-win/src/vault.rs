use crate::crypto::{self, AuthOnlyBundle, EncryptedEnvelope, VaultKeyRing, WrappedVaultKey};
use crate::i18n::Lang;
use crate::models::{
    now_ms, AccountSecret, AccountSummary, ApprovalRequestHandle, BreachHit, LockoutState,
    MergeCloudResult, StoredEncryptedRecord, UiPrefs, VaultMeta, VaultServiceSecret,
    VaultServiceSummary,
};
use crate::net_sync;
use crate::password_tools;
use crate::storage;
use crate::win_security::platform::{self, ProtectedRamBuffer};
use base64::{engine::general_purpose::STANDARD as B64, Engine as _};
use rand::RngCore;
use serde_json::json;
use sha1::{Digest as _, Sha1};
use std::collections::{HashMap, HashSet};
use zeroize::Zeroize;

pub enum RemoteLoginPollResult {
    Pending,
    Unlocked(VaultSession),
    Denied,
    Expired,
}

#[derive(Debug, Clone)]
pub struct BgSyncResult {
    pub token: String,
    pub accepted: Vec<(String, i64, i64)>,
    pub remote: Vec<StoredEncryptedRecord>,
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

pub fn save_meta(meta: &VaultMeta) -> Result<(), String> {
    let path = storage::data_dir()?.join("vault_meta.json");
    let json = serde_json::to_string_pretty(meta).map_err(|e| e.to_string())?;
    storage::atomic_write_with_backups(&path, json.as_bytes(), 3)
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

pub fn save_records(records: &[StoredEncryptedRecord]) -> Result<(), String> {
    let path = storage::data_dir()?.join("vault_records.json");
    let json = serde_json::to_string(records).map_err(|e| e.to_string())?;
    storage::atomic_write_with_backups(&path, json.as_bytes(), 3)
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
    pub fn from_ring(ring: &VaultKeyRing) -> Result<Self, String> {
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
    ) -> Result<(Self, WrappedVaultKey), String> {
        let salt = B64.decode(salt_b64).map_err(|e| e.to_string())?;
        let mk = crypto::derive_master_keys(master_pw, secret_key, &salt)?;
        let mut vk = crypto::generate_vault_key();
        let wrapped = crypto::wrap_vault_key(&vk, &mk.kek, email)?;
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
    ) -> Result<Self, String> {
        let salt = B64.decode(salt_b64).map_err(|e| e.to_string())?;
        let mk = crypto::derive_master_keys(master_pw, secret_key, &salt)?;
        let mut vk = crypto::unwrap_vault_key(wrapped, &mk.kek, email)?;
        let ring = VaultKeyRing {
            auth_ed25519_seed: mk.auth_ed25519_seed,
            approval_mac_key: mk.approval_mac_key,
            vault_key: vk,
        };
        vk.zeroize();
        Self::from_ring(&ring)
    }

    pub fn auth_bundle(&mut self) -> Result<AuthOnlyBundle, String> {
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

    pub fn save_dpapi_pin_ring(&mut self) -> Result<(), String> {
        self.with_ring(platform::dpapi_save_pin_ring)
    }

    pub fn from_dpapi_pin_ring() -> Result<Self, String> {
        let ring = platform::dpapi_load_pin_ring()?;
        Self::from_ring(&ring)
    }

    pub fn with_ring<F, R>(&mut self, f: F) -> Result<R, String>
    where
        F: FnOnce(&VaultKeyRing) -> Result<R, String>,
    {
        self.sealed_keys.with_unsealed(|raw| {
            if raw.len() != 96 {
                return Err("Corrupted key buffer".into());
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

    pub fn create_canary(&mut self) -> Result<EncryptedEnvelope, String> {
        self.with_ring(|r| {
            crypto::encrypt_envelope(r#"{"magic":"AEGIS_VAULT_OK_V2"}"#, "__canary__", r)
        })
    }

    pub fn verify_canary(&mut self, env: &EncryptedEnvelope) -> bool {
        self.with_ring(|r| crypto::decrypt_envelope_for_item(env, "__canary__", r))
            .map(|s| s.contains("AEGIS_VAULT_OK_V2"))
            .unwrap_or(false)
    }

    pub fn encrypt_service(
        &mut self,
        svc: &VaultServiceSecret,
    ) -> Result<EncryptedEnvelope, String> {
        let mut json = serde_json::to_string(svc).map_err(|e| e.to_string())?;
        let res = self.with_ring(|r| crypto::encrypt_envelope(&json, &svc.id, r));
        json.zeroize();
        res
    }

    pub fn shred_envelope(&mut self, item_id: &str) -> Result<EncryptedEnvelope, String> {
        let payload = format!(r#"{{"deleted":true,"shreddedAt":{}}}"#, now_ms());
        self.with_ring(|r| crypto::encrypt_envelope(&payload, item_id, r))
    }

    fn decrypt_record_with_ring(
        expected_item_id: &str,
        env: &EncryptedEnvelope,
        ring: &VaultKeyRing,
    ) -> Result<VaultServiceSecret, String> {
        let mut json = crypto::decrypt_envelope_for_item(env, expected_item_id, ring)?;
        let parsed = serde_json::from_str::<VaultServiceSecret>(&json).map_err(|e| e.to_string());
        json.zeroize();
        parsed
    }

    pub fn decrypt_record_jit(
        &mut self,
        expected_item_id: &str,
        env: &EncryptedEnvelope,
    ) -> Result<VaultServiceSecret, String> {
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

    pub fn auth_pubkey_b64(&mut self) -> Result<String, String> {
        self.with_ring(|r| Ok(crypto::auth_pubkey_b64(&r.auth_ed25519_seed)))
    }

    pub fn vault_key_copy(&mut self) -> Result<[u8; 32], String> {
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

pub async fn register_on_server_async(meta: &VaultMeta, pubkey: &str) -> Result<(), String> {
    if meta.local_only || meta.server_url.trim().is_empty() {
        return Ok(());
    }
    let base = meta.server_url.trim_end_matches('/');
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
        Err(e) if e.contains("409") || e.contains("already") => {
            Err("Account already exists on sync server".into())
        }
        Err(e) => Err(e),
    }
}

pub async fn pull_with_token_async(
    server_url: &str,
    token: &str,
    since: i64,
    allow_insecure_local: bool,
) -> Result<Vec<StoredEncryptedRecord>, String> {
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

pub async fn authenticate_with_bundle_async(
    meta: &VaultMeta,
    bundle: &AuthOnlyBundle,
) -> Result<String, String> {
    let base = meta.server_url.trim_end_matches('/');
    let email = meta.email.trim().to_lowercase();
    let ch = net_sync::post_json(
        &format!("{}/api/auth/challenge", base),
        None,
        &json!({ "email": email }),
        meta.allow_insecure_local,
    )
    .await?;
    let challenge = ch
        .get("challenge")
        .and_then(|v| v.as_str())
        .ok_or("Missing challenge")?;
    let sig = crypto::sign_auth_challenge(&bundle.auth_ed25519_seed, &email, challenge)?;
    let ver = net_sync::post_json(
        &format!("{}/api/auth/verify", base),
        None,
        &json!({ "email": email, "signature": sig }),
        meta.allow_insecure_local,
    )
    .await?;
    ver.get("token")
        .and_then(|v| v.as_str())
        .map(|s| s.to_string())
        .ok_or_else(|| "Ed25519 authentication failed".into())
}

pub async fn rekey_and_sync_async(
    mut meta: VaultMeta,
    mut existing_vk: [u8; 32],
    old_bundle: AuthOnlyBundle,
    mut new_master_pw: String,
    mut secret_key: String,
) -> Result<(VaultMeta, VaultSession, bool), String> {
    let old_token = if meta.local_only || meta.server_url.trim().is_empty() {
        None
    } else {
        authenticate_with_bundle_async(&meta, &old_bundle)
            .await
            .ok()
    };

    let email_for_kdf = meta.email.clone();
    let (new_salt_b64, new_wrapped_vk, mut new_session, new_auth_pubkey) =
        tokio::task::spawn_blocking(move || {
            let new_salt_b64 = password_tools::generate_salt_b64();
            let new_salt = B64.decode(&new_salt_b64).map_err(|e| e.to_string())?;
            let derived = crypto::derive_master_keys(&new_master_pw, &secret_key, &new_salt);
            new_master_pw.zeroize();
            secret_key.zeroize();
            let new_mk = match derived {
                Ok(mk) => mk,
                Err(e) => {
                    existing_vk.zeroize();
                    return Err(e);
                }
            };
            let new_wrapped_vk =
                match crypto::wrap_vault_key(&existing_vk, &new_mk.kek, &email_for_kdf) {
                    Ok(w) => w,
                    Err(e) => {
                        existing_vk.zeroize();
                        return Err(e);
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
            Ok::<_, String>((new_salt_b64, new_wrapped_vk, new_session, new_auth_pubkey))
        })
        .await
        .map_err(|e| e.to_string())??;

    let mut synced = false;
    if let Some(tok) = old_token {
        let base = meta.server_url.trim_end_matches('/');
        let email = meta.email.trim().to_lowercase();
        let ch = net_sync::post_json(
            &format!("{}/api/auth/challenge", base),
            Some(&tok),
            &json!({ "email": email }),
            meta.allow_insecure_local,
        )
        .await?;
        let challenge = ch
            .get("challenge")
            .and_then(|v| v.as_str())
            .ok_or("Missing challenge")?;
        let current_signature =
            crypto::sign_auth_challenge(&old_bundle.auth_ed25519_seed, &email, challenge)?;
        net_sync::post_json(
            &format!("{}/api/auth/rekey", base),
            Some(&tok),
            &json!({
                "currentSignature": current_signature,
                "newSaltB64": new_salt_b64,
                "newAuthPubKey": new_auth_pubkey,
                "newWrappedVaultKey": new_wrapped_vk
            }),
            meta.allow_insecure_local,
        )
        .await?;
        synced = true;
    }

    meta.salt_b64 = new_salt_b64;
    meta.wrapped_vault_key = new_wrapped_vk;
    meta.meta_policy_mac = new_session.sign_meta_policy(&meta);
    let meta_to_save = meta.clone();
    tokio::task::spawn_blocking(move || save_meta(&meta_to_save))
        .await
        .map_err(|e| e.to_string())??;

    new_session.save_dpapi_auth_bundle();
    if platform::dpapi_has_pin_ring() {
        let _ = new_session.save_dpapi_pin_ring();
    }
    Ok((meta, new_session, synced))
}

pub async fn purge_server_tombstones_async(
    meta: VaultMeta,
    bundle: AuthOnlyBundle,
) -> Result<u64, String> {
    let base = meta.server_url.trim_end_matches('/');
    let token = authenticate_with_bundle_async(&meta, &bundle).await?;
    let res = net_sync::post_json(
        &format!("{}/api/sync/purge", base),
        Some(&token),
        &json!({}),
        meta.allow_insecure_local,
    )
    .await?;
    Ok(res.get("purged").and_then(|v| v.as_u64()).unwrap_or(0))
}

pub async fn run_breach_audit_async(
    candidates: Vec<BreachCandidate>,
) -> Result<Vec<BreachHit>, String> {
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
    String,
> {
    let base = server_url.trim_end_matches('/').to_string();
    let email_clean = email.trim().to_lowercase();
    let ch = net_sync::post_json(
        &format!("{}/api/auth/challenge", base),
        None,
        &json!({ "email": email_clean }),
        allow_insecure_local,
    )
    .await;
    let ch = match ch {
        Ok(v) => v,
        Err(e) => {
            master_pw.zeroize();
            secret_key.zeroize();
            return Err(e);
        }
    };
    let challenge = ch
        .get("challenge")
        .and_then(|v| v.as_str())
        .ok_or_else(|| {
            master_pw.zeroize();
            secret_key.zeroize();
            "Missing challenge".to_string()
        })?
        .to_string();
    let salt_b64 = ch
        .get("saltB64")
        .and_then(|v| v.as_str())
        .ok_or_else(|| {
            master_pw.zeroize();
            secret_key.zeroize();
            "Missing salt".to_string()
        })?
        .to_string();
    let wrapped_vk: WrappedVaultKey = match ch
        .get("wrappedVaultKey")
        .cloned()
        .ok_or_else(|| "Missing v2 wrappedVaultKey".to_string())
        .and_then(|v| serde_json::from_value(v).map_err(|_| "Invalid wrappedVaultKey".to_string()))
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
        })?;
        Ok::<_, String>((session, sig))
    })
    .await
    .map_err(|e| e.to_string())??;

    let ver = net_sync::post_json(
        &format!("{}/api/auth/verify", base),
        None,
        &json!({ "email": email_clean, "signature": sig }),
        allow_insecure_local,
    )
    .await?;
    let token = ver
        .get("token")
        .and_then(|v| v.as_str())
        .ok_or("Missing token")?;

    let pulled = pull_with_token_async(&base, token, 0, allow_insecure_local).await?;

    tokio::task::spawn_blocking(move || {
        let mut records = Vec::new();
        let merge_res = session.merge_cloud_records_in_memory(&mut records, pulled);
        session.save_dpapi_auth_bundle();

        let mut meta = VaultMeta {
            email: email_clean,
            salt_b64,
            server_url: base,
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
    .map_err(|e| e.to_string())?
}

async fn auth_or_register_async(
    meta: &VaultMeta,
    bundle: &AuthOnlyBundle,
) -> Result<String, String> {
    let base = meta.server_url.trim_end_matches('/');
    let allow_http = meta.allow_insecure_local;
    match authenticate_with_bundle_async(meta, bundle).await {
        Ok(t) => Ok(t),
        Err(e)
            if e.contains("404") || e.contains("not found") || e.contains("Account not found") =>
        {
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
                .ok_or_else(|| "Missing token".into())
        }
        Err(e) => Err(e),
    }
}

pub async fn run_bg_sync_job_async(
    meta: VaultMeta,
    bundle: AuthOnlyBundle,
    cached_token: Option<String>,
    dirty_records: Vec<StoredEncryptedRecord>,
) -> Result<BgSyncResult, String> {
    if meta.local_only || meta.server_url.trim().is_empty() {
        return Err("local_only".into());
    }
    let base = meta.server_url.trim_end_matches('/');
    let allow_http = meta.allow_insecure_local;

    let mut token = match cached_token {
        Some(t) => t,
        None => auth_or_register_async(&meta, &bundle).await?,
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
            match net_sync::post_json(&push_url, Some(&token), &push_body, allow_http).await {
                Ok(v) => v,
                Err(e) if e.contains("revoked") || e.contains("kill-switch") => return Err(e),
                Err(e) if e.contains("401") || e.contains("Unauthorized") => {
                    token = auth_or_register_async(&meta, &bundle).await?;
                    net_sync::post_json(&push_url, Some(&token), &push_body, allow_http).await?
                }
                Err(e) => return Err(e),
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
    let remote = match pull_with_token_async(base, &token, pull_since, allow_http).await {
        Ok(r) => r,
        Err(e) if e.contains("revoked") || e.contains("kill-switch") => return Err(e),
        Err(e) if e.contains("401") || e.contains("Unauthorized") => {
            token = auth_or_register_async(&meta, &bundle).await?;
            pull_with_token_async(base, &token, pull_since, allow_http).await?
        }
        Err(e) => return Err(e),
    };

    Ok(BgSyncResult {
        token,
        accepted: accepted_out,
        remote,
    })
}

pub async fn create_remote_login_request_async(
    meta: VaultMeta,
    bundle: AuthOnlyBundle,
) -> Result<(ApprovalRequestHandle, [u8; 32]), String> {
    if meta.local_only || meta.server_url.trim().is_empty() {
        return Err("Sync server not configured".into());
    }
    let base = meta.server_url.trim_end_matches('/');
    let token = authenticate_with_bundle_async(&meta, &bundle).await?;
    let mut nonce_raw = [0u8; 32];
    rand::thread_rng().fill_bytes(&mut nonce_raw);
    let challenge_nonce = B64.encode(nonce_raw);

    let (win_priv, win_pub) = crypto::generate_x25519_keypair();
    let win_pub_b64 = B64.encode(win_pub);
    let hmac_sig = crypto::sign_remote_login_request(
        &bundle.approval_mac_key,
        &win_pub_b64,
        &challenge_nonce,
    )?;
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
                .ok_or("Missing requestId")?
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
) -> Result<RemoteLoginPollResult, String> {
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
            return Err(e);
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
                .ok_or("Missing signature")?;
            let payload_str = res
                .get("approverPayload")
                .and_then(|v| v.as_str())
                .ok_or("Missing payload")?;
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
                return Err("Approval signature verification failed".into());
            }
            let payload_val: serde_json::Value =
                serde_json::from_str(payload_str).map_err(|_| "Invalid payload JSON")?;
            let and_pub = payload_val
                .get("andPubKeyB64")
                .and_then(|v| v.as_str())
                .ok_or("Missing pubkey")?;
            let nonce = payload_val
                .get("nonceB64")
                .and_then(|v| v.as_str())
                .ok_or("Missing nonce")?;
            let wrapped = payload_val
                .get("wrappedKeyB64")
                .and_then(|v| v.as_str())
                .ok_or("Missing wrappedKey")?;
            let ring = crypto::unwrap_remote_login_vault_key(
                &win_priv,
                and_pub,
                nonce,
                wrapped,
                &handle.challenge_nonce,
                &bundle,
            )?;
            let mut session = VaultSession::from_ring(&ring)?;
            if !session.verify_canary(&meta.canary_envelope) {
                return Err("Canary verification failed".into());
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
        assert!(msg_destroyed.contains("shredded"));
    }
}
