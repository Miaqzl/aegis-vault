use crate::crypto::{EncryptedEnvelope, WrappedVaultKey};
use serde::{Deserialize, Serialize};
use std::time::{SystemTime, UNIX_EPOCH};
use zeroize::{Zeroize, ZeroizeOnDrop};

pub const DEFAULT_SYNC_URL: &str = match option_env!("AEGIS_DEFAULT_SERVER_URL") {
    Some(url) => url,
    None => "",
};

pub fn now_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as i64)
        .unwrap_or(0)
}

fn default_true() -> bool {
    true
}

fn default_seed() -> String {
    "PureWhite".into()
}

fn default_lang() -> String {
    "zh-CN".into()
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct UiPrefs {
    #[serde(default = "default_seed")]
    pub seed: String,
    #[serde(default)]
    pub dark_mode: bool,
    #[serde(default = "default_lang")]
    pub lang: String,
}

impl Default for UiPrefs {
    fn default() -> Self {
        Self {
            seed: default_seed(),
            dark_mode: false, // Default Light Mode
            lang: default_lang(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
#[serde(rename_all = "camelCase")]
pub struct CustomField {
    pub key: String,
    pub value: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
#[serde(rename_all = "camelCase")]
pub struct PasswordHistoryEntry {
    pub password: String,
    #[zeroize(skip)]
    pub changed_at: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
#[serde(rename_all = "camelCase")]
pub struct AccountSecret {
    pub id: String,
    pub label: String,
    pub username: String,
    pub password: String,
    #[serde(default)]
    pub totp_secret: String,
    #[serde(default)]
    pub notes: String,
    #[serde(default)]
    pub custom_fields: Vec<CustomField>,
    #[serde(default)]
    pub password_history: Vec<PasswordHistoryEntry>,
    #[zeroize(skip)]
    pub updated_at: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
#[serde(rename_all = "camelCase")]
pub struct VaultServiceSecret {
    pub id: String,
    pub category: String, // "login" | "card" | "note"
    pub title: String,
    #[serde(default)]
    pub url: String,
    #[serde(default)]
    #[zeroize(skip)]
    pub favorite: bool,
    #[serde(default)]
    #[zeroize(skip)]
    pub is_honeypot: bool,
    #[serde(default)]
    #[zeroize(skip)]
    pub trashed_at: Option<i64>,
    pub accounts: Vec<AccountSecret>,
    #[zeroize(skip)]
    pub updated_at: i64,
}

/// Sanitized metadata kept in UI list RAM — ZERO plaintext passwords or TOTP secrets.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AccountSummary {
    pub id: String,
    pub label: String,
    pub username: String,
    pub has_password: bool,
    pub strength_score: u8,
    pub has_totp: bool,
    pub has_notes: bool,
    pub has_custom_fields: bool,
    pub history_count: usize,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VaultServiceSummary {
    pub id: String,
    pub category: String,
    pub title: String,
    pub url: String,
    pub favorite: bool,
    pub is_honeypot: bool,
    pub trashed_at: Option<i64>,
    pub accounts: Vec<AccountSummary>,
    pub updated_at: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct StoredEncryptedRecord {
    pub item_id: String,
    pub envelope: EncryptedEnvelope,
    #[serde(default)]
    pub revision: i64,
    #[serde(default)]
    pub deleted: bool,
    pub updated_at: i64,
    #[serde(default)]
    pub dirty: bool,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct MergeCloudResult {
    pub changed: bool,
    pub max_accepted_updated_at: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct VaultMeta {
    pub email: String,
    pub salt_b64: String,
    #[serde(default)]
    pub server_url: String,
    #[serde(default)]
    pub local_only: bool,
    #[serde(default)]
    pub allow_insecure_local: bool,
    pub wrapped_vault_key: WrappedVaultKey,
    #[serde(default = "default_true")]
    pub auto_sync: bool,
    #[serde(default)]
    pub require_phone_approval: bool,
    #[serde(default)]
    pub meta_policy_mac: String,
    #[serde(default)]
    pub duress_hash: String,
    #[serde(default)]
    pub last_pull_since: i64,
    pub canary_envelope: EncryptedEnvelope,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct LockoutState {
    #[serde(default)]
    pub failed_attempts: u32,
    #[serde(default)]
    pub cooldown_until_ms: i64,
    #[serde(default = "default_true")]
    pub self_destruct_enabled: bool,
}

impl Default for LockoutState {
    fn default() -> Self {
        Self {
            failed_attempts: 0,
            cooldown_until_ms: 0,
            self_destruct_enabled: true,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ColdBackupBundle {
    pub format: String,
    pub exported_at: i64,
    pub meta: VaultMeta,
    pub records: Vec<StoredEncryptedRecord>,
}

#[derive(Debug, Clone)]
pub struct BreachHit {
    #[allow(dead_code)]
    pub service_id: String,
    pub service_title: String,
    #[allow(dead_code)]
    pub account_id: String,
    pub account_label: String,
    pub username: String,
    pub pwn_count: u64,
}

#[derive(Debug, Clone)]
pub struct ApprovalRequestHandle {
    pub token: String,
    pub request_id: String,
    pub challenge_nonce: String,
    pub action_digest: String,
    #[allow(dead_code)]
    pub expires_at_ms: i64,
}
