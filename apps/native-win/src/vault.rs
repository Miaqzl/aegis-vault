use crate::crypto::{self, DerivedKeyRing, EncryptedEnvelope};
use crate::net_sync;
use crate::win_security::platform::{self, ProtectedRamBuffer};
use base64::{engine::general_purpose::STANDARD as B64, Engine as _};
use hmac::{Hmac, Mac};
use rand::RngCore;
use serde::{Deserialize, Serialize};
use serde_json::json;
use sha1::{Digest as _, Sha1};
use std::collections::HashMap;
use std::path::PathBuf;
use std::time::{SystemTime, UNIX_EPOCH};
use uuid::Uuid;
use zeroize::{Zeroize, ZeroizeOnDrop};

type HmacSha1 = Hmac<Sha1>;

pub const DEFAULT_CF_URL: &str = match option_env!("AEGIS_DEFAULT_SERVER_URL") {
    Some(url) => url,
    None => "https://your-aegis-sync.workers.dev",
};

pub fn now_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as i64)
        .unwrap_or(0)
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
    pub server_url: String,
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

pub fn load_lockout_state() -> LockoutState {
    let Ok(dir) = data_dir() else {
        return LockoutState::default();
    };
    let Ok(raw) = std::fs::read_to_string(dir.join("lockout.json")) else {
        return LockoutState::default();
    };
    serde_json::from_str(&raw).unwrap_or_default()
}

pub fn save_lockout_state(state: &LockoutState) {
    if let Ok(dir) = data_dir() {
        if let Ok(json) = serde_json::to_string_pretty(state) {
            let _ = std::fs::write(dir.join("lockout.json"), json);
        }
    }
}

/// Computes exponential brute-force cooldown duration (ms) for a given consecutive failure count.
pub fn compute_cooldown_ms(failed_attempts: u32) -> i64 {
    match failed_attempts {
        0..=2 => 0,
        3..=4 => 10_000,
        5..=6 => 60_000,
        _ => 300_000,
    }
}

/// Records an unlock failure, updates cooldown, and triggers local self-destruct at >=10 fails if enabled.
/// Returns `(failed_attempts, cooldown_until_ms, self_destructed)`.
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

/// Builds 3 realistic decoy services for Duress Mode (never touches real encrypted vault records).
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
                label: "日常开发".into(),
                username: "dev_notes_2024@outlook.com".into(),
                password: "Study#2024Notes!".into(),
                totp_secret: String::new(),
                notes: "开源学习仓库备用账号".into(),
                custom_fields: Vec::new(),
                password_history: Vec::new(),
                updated_at: now,
            }],
            updated_at: now,
        },
        VaultServiceSecret {
            id: "decoy-bilibili".into(),
            category: "login".into(),
            title: "Bilibili 哔哩哔哩".into(),
            url: "https://www.bilibili.com".into(),
            favorite: false,
            is_honeypot: false,
            trashed_at: None,
            accounts: vec![AccountSecret {
                id: "decoy-bili-1".into(),
                label: "日常号".into(),
                username: "138****4092".into(),
                password: "Bili@Watch992".into(),
                totp_secret: String::new(),
                notes: "大会员自动续费已关闭".into(),
                custom_fields: Vec::new(),
                password_history: Vec::new(),
                updated_at: now - 86_400_000 * 5,
            }],
            updated_at: now - 86_400_000 * 5,
        },
        VaultServiceSecret {
            id: "decoy-wifi".into(),
            category: "note".into(),
            title: "家庭宽带与路由器备忘".into(),
            url: String::new(),
            favorite: false,
            is_honeypot: false,
            trashed_at: None,
            accounts: vec![AccountSecret {
                id: "decoy-wifi-1".into(),
                label: "客厅 Wi-Fi".into(),
                username: "Home_5G_Guest".into(),
                password: "HomeWifi@2025".into(),
                totp_secret: String::new(),
                notes: "管理后台 192.168.1.1".into(),
                custom_fields: Vec::new(),
                password_history: Vec::new(),
                updated_at: now - 86_400_000 * 20,
            }],
            updated_at: now - 86_400_000 * 20,
        },
    ]
}

/// Fire-and-forget background thread to report Active Defense tripwires to Cloudflare Radar.
pub fn report_security_event_bg(
    meta: VaultMeta,
    mut auth_key: [u8; 32],
    cached_token: Option<String>,
    event_type: String,
    detail: String,
) {
    std::thread::spawn(move || {
        let base = meta.server_url.trim_end_matches('/').to_string();
        let host = std::env::var("COMPUTERNAME").unwrap_or_else(|_| "Windows PC".into());
        let device_name = format!("Windows ({})", host);
        let token = match cached_token {
            Some(t) => Some(t),
            None => authenticate_cf_with_auth_key(&meta, &auth_key).ok(),
        };
        if let Some(tok) = token {
            let body = json!({
                "eventType": event_type,
                "deviceName": device_name,
                "detail": detail,
            });
            let url = format!("{}/api/security/report", base);
            if let Err(e) = net_sync::hardened_post_json(&url, Some(&tok), &body) {
                if e.contains("401") && !e.contains("revoked") {
                    if let Ok(fresh) = authenticate_cf_with_auth_key(&meta, &auth_key) {
                        let _ = net_sync::hardened_post_json(&url, Some(&fresh), &body);
                    }
                }
            }
        }
        auth_key.zeroize();
    });
}

fn default_true() -> bool {
    true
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
    pub service_id: String,
    pub service_title: String,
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
    pub expires_at_ms: i64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ApprovalPollResult {
    Pending,
    Approved,
    Denied,
    Expired,
}

pub enum RemoteLoginPollResult {
    Pending,
    Unlocked(VaultSession),
    Denied,
    Expired,
}

fn data_dir() -> Result<PathBuf, String> {
    let base = std::env::var("LOCALAPPDATA")
        .or_else(|_| std::env::var("APPDATA"))
        .map_err(|_| "无法定位 LOCALAPPDATA 目录".to_string())?;
    let dir = PathBuf::from(base).join("AegisVault");
    std::fs::create_dir_all(&dir).map_err(|e| e.to_string())?;
    Ok(dir)
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct UiPrefs {
    pub seed: String,
    pub dark_mode: bool,
}

pub fn load_ui_prefs() -> UiPrefs {
    let fallback = UiPrefs {
        seed: "Indigo".into(),
        dark_mode: false,
    };
    let Some(dir) = data_dir().ok() else {
        return fallback;
    };
    let Ok(raw) = std::fs::read_to_string(dir.join("ui_prefs.json")) else {
        return fallback;
    };
    serde_json::from_str(&raw).unwrap_or(fallback)
}

pub fn save_ui_prefs(seed: &str, dark_mode: bool) {
    if let Ok(dir) = data_dir() {
        let prefs = UiPrefs {
            seed: seed.to_string(),
            dark_mode,
        };
        if let Ok(json) = serde_json::to_string_pretty(&prefs) {
            let _ = std::fs::write(dir.join("ui_prefs.json"), json);
        }
    }
}

pub fn load_meta() -> Option<VaultMeta> {
    let path = data_dir().ok()?.join("vault_meta.json");
    let raw = std::fs::read_to_string(path).ok()?;
    serde_json::from_str(&raw).ok()
}

pub fn save_meta(meta: &VaultMeta) -> Result<(), String> {
    let path = data_dir()?.join("vault_meta.json");
    let json = serde_json::to_string_pretty(meta).map_err(|e| e.to_string())?;
    std::fs::write(path, json).map_err(|e| e.to_string())
}

pub fn load_records() -> Vec<StoredEncryptedRecord> {
    let Ok(dir) = data_dir() else {
        return Vec::new();
    };
    let path = dir.join("vault_records.json");
    let Ok(raw) = std::fs::read_to_string(path) else {
        return Vec::new();
    };
    serde_json::from_str(&raw).unwrap_or_default()
}

pub fn save_records(records: &[StoredEncryptedRecord]) -> Result<(), String> {
    let path = data_dir()?.join("vault_records.json");
    let json = serde_json::to_string(records).map_err(|e| e.to_string())?;
    std::fs::write(path, json).map_err(|e| e.to_string())
}

/// Securely removes local vault metadata, cached ciphertexts, and DPAPI Secret Key when signing out.
pub fn clear_local_account() {
    if let Ok(dir) = data_dir() {
        let _ = std::fs::remove_file(dir.join("vault_meta.json"));
        let _ = std::fs::remove_file(dir.join("vault_records.json"));
    }
    let _ = platform::dpapi_clear_secret_key();
    let _ = platform::dpapi_clear_auth_key();
}

pub fn generate_secret_key() -> String {
    const ALPHABET: &[u8] = b"ABCDEFGHJKLMNPQRSTUVWXYZ23456789";
    let mut raw = [0u8; 30];
    rand::thread_rng().fill_bytes(&mut raw);
    let mut out = String::from("A3");
    for (i, b) in raw.iter().enumerate() {
        if i % 6 == 0 {
            out.push('-');
        }
        out.push(ALPHABET[(*b as usize) % ALPHABET.len()] as char);
    }
    raw.zeroize();
    out
}

pub fn generate_salt_b64() -> String {
    let mut salt = [0u8; 32];
    rand::thread_rng().fill_bytes(&mut salt);
    B64.encode(salt)
}

pub fn generate_password(len: usize, upper: bool, lower: bool, nums: bool, syms: bool) -> String {
    let mut pools: Vec<&[u8]> = Vec::new();
    if upper {
        pools.push(b"ABCDEFGHJKLMNPQRSTUVWXYZ");
    }
    if lower {
        pools.push(b"abcdefghijkmnopqrstuvwxyz");
    }
    if nums {
        pools.push(b"23456789");
    }
    if syms {
        pools.push(b"!@#$%^&*()-_=+[]{}");
    }
    if pools.is_empty() {
        pools.push(b"abcdefghijkmnopqrstuvwxyz");
        pools.push(b"23456789");
    }
    let all: Vec<u8> = pools.iter().flat_map(|p| p.iter().copied()).collect();
    let target = len.clamp(8, 64);
    let mut chars: Vec<u8> = Vec::with_capacity(target);
    let mut rng = rand::thread_rng();

    for p in &pools {
        let mut r = [0u8; 2];
        rng.fill_bytes(&mut r);
        let idx = (((r[0] as usize) << 8) | (r[1] as usize)) % p.len();
        chars.push(p[idx]);
    }
    while chars.len() < target {
        let mut r = [0u8; 2];
        rng.fill_bytes(&mut r);
        let idx = (((r[0] as usize) << 8) | (r[1] as usize)) % all.len();
        chars.push(all[idx]);
    }
    for i in (1..chars.len()).rev() {
        let mut r = [0u8; 2];
        rng.fill_bytes(&mut r);
        let j = (((r[0] as usize) << 8) | (r[1] as usize)) % (i + 1);
        chars.swap(i, j);
    }
    String::from_utf8(chars).unwrap_or_default()
}

pub fn generate_passphrase(word_count: usize, capitalize: bool) -> String {
    const WORDS: &[&str] = &[
        "amber", "anchor", "bamboo", "beacon", "breeze", "canyon", "cedar", "cipher",
        "cobalt", "comet", "coral", "crystal", "delta", "dolphin", "ember", "falcon",
        "fjord", "forest", "galaxy", "glacier", "harbor", "horizon", "indigo", "island",
        "jasper", "kestrel", "lagoon", "lantern", "marble", "meadow", "meteor", "nebula",
        "obsidian", "onyx", "orchid", "osprey", "pebble", "phoenix", "prism", "quartz",
        "raven", "ripple", "saffron", "sequoia", "silver", "solstice", "summit", "timber",
        "topaz", "velvet", "vermilion", "voyager", "willow", "zephyr",
    ];
    let n = word_count.clamp(3, 8);
    let mut rng = rand::thread_rng();
    let mut parts = Vec::with_capacity(n);
    for _ in 0..n {
        let mut r = [0u8; 2];
        rng.fill_bytes(&mut r);
        let idx = (((r[0] as usize) << 8) | (r[1] as usize)) % WORDS.len();
        let w = WORDS[idx];
        if capitalize {
            let mut cs = w.chars();
            let cap = match cs.next() {
                Some(first) => first.to_uppercase().collect::<String>() + cs.as_str(),
                None => String::new(),
            };
            parts.push(cap);
        } else {
            parts.push(w.to_string());
        }
    }
    parts.join("-")
}

pub fn crack_time_label(bits: u32) -> &'static str {
    if bits < 45 {
        "数小时内"
    } else if bits < 65 {
        "数十年"
    } else if bits < 85 {
        "数千年"
    } else {
        "数百万年以上"
    }
}

pub fn evaluate_strength(pw: &str) -> (u8, &'static str, u32) {
    if pw.is_empty() {
        return (0, "极弱", 0);
    }
    let mut charset: f64 = 0.0;
    if pw.chars().any(|c| c.is_ascii_lowercase()) {
        charset += 26.0;
    }
    if pw.chars().any(|c| c.is_ascii_uppercase()) {
        charset += 26.0;
    }
    if pw.chars().any(|c| c.is_ascii_digit()) {
        charset += 10.0;
    }
    if pw.chars().any(|c| !c.is_ascii_alphanumeric()) {
        charset += 32.0;
    }
    let bits = (pw.len() as f64 * charset.max(1.0).log2()).round() as u32;
    let (score, label) = if bits < 36 || pw.len() < 8 {
        (0, "极弱")
    } else if bits < 52 {
        (1, "较弱")
    } else if bits < 72 {
        (2, "一般")
    } else if bits < 96 {
        (3, "强")
    } else {
        (4, "极强")
    };
    (score, label, bits)
}

pub fn generate_totp(secret_base32: &str) -> (String, u64) {
    const ALPHA: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
    let mut bits: u32 = 0;
    let mut value: u32 = 0;
    let mut key: Vec<u8> = Vec::new();
    for ch in secret_base32.to_uppercase().bytes() {
        if let Some(pos) = ALPHA.iter().position(|&b| b == ch) {
            value = (value << 5) | (pos as u32);
            bits += 5;
            if bits >= 8 {
                key.push(((value >> (bits - 8)) & 0xff) as u8);
                bits -= 8;
            }
        }
    }
    if key.is_empty() {
        return ("------".into(), 30);
    }
    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let counter = secs / 30;
    let rem = 30 - (secs % 30);
    let mut mac = <HmacSha1 as Mac>::new_from_slice(&key).expect("HMAC key");
    mac.update(&counter.to_be_bytes());
    let digest = mac.finalize().into_bytes();
    let off = (digest[digest.len() - 1] & 0x0f) as usize;
    let bin = (((digest[off] & 0x7f) as u32) << 24)
        | ((digest[off + 1] as u32) << 16)
        | ((digest[off + 2] as u32) << 8)
        | (digest[off + 3] as u32);
    let code = format!("{:06}", bin % 1_000_000);
    key.zeroize();
    (code, rem)
}

pub fn copy_with_auto_clear(secret: &str, delay_secs: u64) -> Result<u32, String> {
    platform::copy_secret_protected(secret)?;
    let seq = platform::clipboard_sequence_number();
    std::thread::spawn(move || {
        std::thread::sleep(std::time::Duration::from_secs(delay_secs.clamp(5, 60)));
        if seq == 0 || platform::clipboard_sequence_number() == seq {
            platform::clear_clipboard();
        }
    });
    Ok(seq)
}

#[cfg(test)]
mod perf_counters {
    use std::cell::Cell;

    thread_local! {
        static UNSEAL_COUNT: Cell<usize> = const { Cell::new(0) };
        static DECRYPT_COUNT: Cell<usize> = const { Cell::new(0) };
    }

    pub fn reset() {
        UNSEAL_COUNT.with(|c| c.set(0));
        DECRYPT_COUNT.with(|c| c.set(0));
    }

    pub fn inc_unseal() {
        UNSEAL_COUNT.with(|c| c.set(c.get() + 1));
    }

    pub fn inc_decrypt() {
        DECRYPT_COUNT.with(|c| c.set(c.get() + 1));
    }

    pub fn unseals() -> usize {
        UNSEAL_COUNT.with(|c| c.get())
    }

    pub fn decrypts() -> usize {
        DECRYPT_COUNT.with(|c| c.get())
    }
}

/// Sealed session holding the master key ring ONLY inside Win32 CryptProtectMemory + VirtualLock RAM.
pub struct VaultSession {
    sealed_keys: ProtectedRamBuffer,
}

impl VaultSession {
    pub fn from_ring(ring: &DerivedKeyRing) -> Result<Self, String> {
        let mut raw = [0u8; 128];
        raw[0..32].copy_from_slice(&ring.auth_key);
        raw[32..64].copy_from_slice(&ring.inner_key);
        raw[64..96].copy_from_slice(&ring.custom_key);
        raw[96..128].copy_from_slice(&ring.outer_key);
        let sealed = ProtectedRamBuffer::seal(&raw);
        raw.zeroize();
        Ok(Self { sealed_keys: sealed? })
    }

    pub fn derive_and_seal(master_pw: &str, secret_key: &str, salt_b64: &str) -> Result<Self, String> {
        let salt = B64.decode(salt_b64).map_err(|e| e.to_string())?;
        let ring = crypto::derive_key_ring(master_pw, secret_key, &salt)?;
        Self::from_ring(&ring)
    }

    /// Creates an independent `VaultSession` sealed in its own `ProtectedRamBuffer`
    /// (`CryptProtectMemory` + `VirtualLock`) for safe transfer to the background worker thread.
    pub fn clone_sealed(&mut self) -> Result<Self, String> {
        self.with_ring(Self::from_ring)
    }

    /// Seals ONLY `auth_key` (cannot decrypt vault items) into Windows DPAPI so future logins
    /// can trigger 1-click phone-approved X25519 passwordless login.
    pub fn save_dpapi_auth_key(&mut self) {
        let _ = self.with_ring(|r| platform::dpapi_save_auth_key(&r.auth_key));
    }

    pub fn with_ring<F, R>(&mut self, f: F) -> Result<R, String>
    where
        F: FnOnce(&DerivedKeyRing) -> Result<R, String>,
    {
        #[cfg(test)]
        perf_counters::inc_unseal();
        self.sealed_keys.with_unsealed(|raw| {
            if raw.len() != 128 {
                return Err("密钥缓冲区异常".into());
            }
            let mut ring = DerivedKeyRing {
                auth_key: [0u8; 32],
                inner_key: [0u8; 32],
                custom_key: [0u8; 32],
                outer_key: [0u8; 32],
            };
            ring.auth_key.copy_from_slice(&raw[0..32]);
            ring.inner_key.copy_from_slice(&raw[32..64]);
            ring.custom_key.copy_from_slice(&raw[64..96]);
            ring.outer_key.copy_from_slice(&raw[96..128]);
            f(&ring)
        })?
    }

    pub fn create_canary(&mut self) -> Result<EncryptedEnvelope, String> {
        self.with_ring(|r| crypto::encrypt_envelope(r#"{"magic":"AEGIS_VAULT_OK_V1"}"#, "__canary__", r))
    }

    pub fn verify_canary(&mut self, env: &EncryptedEnvelope) -> bool {
        self.with_ring(|r| crypto::decrypt_envelope(env, r))
            .map(|s| s.contains("AEGIS_VAULT_OK_V1"))
            .unwrap_or(false)
    }

    pub fn encrypt_service(&mut self, svc: &VaultServiceSecret) -> Result<EncryptedEnvelope, String> {
        let mut json = serde_json::to_string(svc).map_err(|e| e.to_string())?;
        let res = self.with_ring(|r| crypto::encrypt_envelope(&json, &svc.id, r));
        json.zeroize();
        res
    }

    pub fn shred_envelope(&mut self, item_id: &str) -> Result<EncryptedEnvelope, String> {
        let payload = format!(r#"{{"deleted":true,"shreddedAt":{}}}"#, now_ms());
        self.with_ring(|r| crypto::encrypt_envelope(&payload, item_id, r))
    }

    pub fn decrypt_service_jit(&mut self, env: &EncryptedEnvelope) -> Result<VaultServiceSecret, String> {
        self.decrypt_record_jit(&env.item_id, env)
    }

    /// Decrypts a stored record envelope using an already-unsealed key ring while enforcing
    /// `expected_item_id == env.item_id` (anti-transplant).
    fn decrypt_record_with_ring(
        expected_item_id: &str,
        env: &EncryptedEnvelope,
        ring: &DerivedKeyRing,
    ) -> Result<VaultServiceSecret, String> {
        #[cfg(test)]
        perf_counters::inc_decrypt();
        let mut json = crypto::decrypt_envelope_for_item(env, expected_item_id, ring)?;
        let parsed = serde_json::from_str::<VaultServiceSecret>(&json).map_err(|e| e.to_string());
        json.zeroize();
        parsed
    }

    /// Decrypts a stored record envelope while enforcing `expected_item_id == env.item_id` (anti-transplant).
    pub fn decrypt_record_jit(&mut self, expected_item_id: &str, env: &EncryptedEnvelope) -> Result<VaultServiceSecret, String> {
        self.with_ring(|r| Self::decrypt_record_with_ring(expected_item_id, env, r))
    }

    fn summary_from_service(svc: &VaultServiceSecret) -> VaultServiceSummary {
        let accounts = svc
            .accounts
            .iter()
            .map(|a| AccountSummary {
                id: a.id.clone(),
                label: if a.label.is_empty() { "主力号".into() } else { a.label.clone() },
                username: a.username.clone(),
                has_password: !a.password.is_empty(),
                strength_score: evaluate_strength(&a.password).0,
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

    fn sort_summaries(summaries: &mut [VaultServiceSummary]) {
        summaries.sort_by(|a, b| b.updated_at.cmp(&a.updated_at).then_with(|| a.id.cmp(&b.id)));
    }

    pub fn build_summaries(&mut self, records: &[StoredEncryptedRecord]) -> Vec<VaultServiceSummary> {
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
                    if let Ok(svc) = Self::decrypt_record_with_ring(&rec.item_id, &rec.envelope, r) {
                        list.push(Self::summary_from_service(&svc));
                    }
                }
                Ok(list)
            })
            .unwrap_or_default();
        Self::sort_summaries(&mut out);
        out
    }

    /// Incrementally updates, inserts, or removes only the specified `changed_ids` in `summaries`
    /// using a single batched key-ring unseal, preserving descending `updated_at` order.
    pub fn patch_summaries(
        &mut self,
        summaries: &mut Vec<VaultServiceSummary>,
        records: &[StoredEncryptedRecord],
        changed_ids: &[String],
    ) {
        if changed_ids.is_empty() {
            return;
        }
        let changed_set: std::collections::HashSet<&str> =
            changed_ids.iter().map(|s| s.as_str()).collect();
        summaries.retain(|s| !changed_set.contains(s.id.as_str()));

        let to_decrypt: Vec<&StoredEncryptedRecord> = records
            .iter()
            .filter(|rec| {
                changed_set.contains(rec.item_id.as_str())
                    && !rec.deleted
                    && rec.item_id == rec.envelope.item_id
            })
            .collect();

        if !to_decrypt.is_empty() {
            if let Ok(patched) = self.with_ring(|r| {
                let mut list = Vec::with_capacity(to_decrypt.len());
                for rec in &to_decrypt {
                    if let Ok(svc) = Self::decrypt_record_with_ring(&rec.item_id, &rec.envelope, r) {
                        list.push(Self::summary_from_service(&svc));
                    }
                }
                Ok(list)
            }) {
                summaries.extend(patched);
            }
        }
        Self::sort_summaries(summaries);
    }

    pub fn authenticate_cf(&mut self, meta: &VaultMeta) -> Result<String, String> {
        let base = meta.server_url.trim_end_matches('/');
        let email = meta.email.trim().to_lowercase();
        let verifier = self.with_ring(|r| Ok(crypto::compute_auth_verifier(&r.auth_key, &email)))?;

        if let Ok(ch) = net_sync::hardened_post_json(
            &format!("{}/api/auth/challenge", base),
            None,
            &json!({ "email": email }),
        ) {
            if let Some(challenge) = ch.get("challenge").and_then(|v| v.as_str()) {
                let sig = self.with_ring(|r| crypto::sign_auth_challenge(&r.auth_key, &email, challenge))?;
                let ver = net_sync::hardened_post_json(
                    &format!("{}/api/auth/verify", base),
                    None,
                    &json!({ "email": email, "signature": sig }),
                )?;
                return ver
                    .get("token")
                    .and_then(|v| v.as_str())
                    .map(|s| s.to_string())
                    .ok_or_else(|| "服务端未返回 token".into());
            }
        }

        let reg = net_sync::hardened_post_json(
            &format!("{}/api/auth/register", base),
            None,
            &json!({
                "email": email,
                "saltB64": meta.salt_b64,
                "kdfParams": { "m": 65536, "t": 3, "p": 4 },
                "authVerifier": verifier
            }),
        )?;
        reg.get("token")
            .and_then(|v| v.as_str())
            .map(|s| s.to_string())
            .ok_or_else(|| "注册未返回 token".into())
    }

    /// Lightweight pull using an already-authenticated Bearer token (safe to run on a background thread!).
    pub fn pull_cloud_with_token(server_url: &str, token: &str, since: i64) -> Result<Vec<StoredEncryptedRecord>, String> {
        let base = server_url.trim_end_matches('/');
        let pull_res = net_sync::hardened_post_json(
            &format!("{}/api/sync/pull", base),
            Some(token),
            &json!({ "since": since.max(0) }),
        )?;
        let mut out = Vec::new();
        if let Some(items) = pull_res.get("items").and_then(|v| v.as_array()) {
            for v in items {
                if let Ok(mut sr) = serde_json::from_value::<StoredEncryptedRecord>(v.clone()) {
                    // Reject any record whose outer itemId does not match the authenticated envelope.itemId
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

    /// Inspects an encrypted record by decrypting and authenticating its inner JSON payload
    /// using an already-unsealed key ring.
    /// Returns `Some((is_genuine_shredded_tombstone, authenticated_inner_updated_at_ms))`.
    /// Rejects tampered ciphertexts, cross-item transplants, and fake server-flipped `deleted = true` flags.
    fn inspect_authenticated_record_with_ring(
        rec: &StoredEncryptedRecord,
        ring: &DerivedKeyRing,
    ) -> Option<(bool, i64)> {
        if rec.item_id != rec.envelope.item_id {
            return None;
        }
        #[cfg(test)]
        perf_counters::inc_decrypt();
        let mut plain = crypto::decrypt_envelope_for_item(&rec.envelope, &rec.item_id, ring).ok()?;
        let parsed = serde_json::from_str::<serde_json::Value>(&plain).ok();
        plain.zeroize();
        let val = parsed?;

        let inner_deleted = val.get("deleted").and_then(|v| v.as_bool()).unwrap_or(false);
        if inner_deleted {
            let shredded_ts = val.get("shreddedAt").and_then(|v| v.as_i64()).unwrap_or(0);
            return Some((true, shredded_ts));
        }

        // Anti-fake-delete: if server flipped outer `deleted = true` on a LIVE encrypted item, reject it!
        if rec.deleted {
            return None;
        }

        let inner_ts = val.get("updatedAt").and_then(|v| v.as_i64()).unwrap_or(0);
        Some((false, inner_ts))
    }

    /// Internal unified merge engine combining PR #9's pre-unseal short-circuit & batched unseal
    /// with PR #8's validated high-water-mark pull cursor tracking.
    fn merge_cloud_records_internal(
        &mut self,
        local_records: &mut Vec<StoredEncryptedRecord>,
        remote_records: Vec<StoredEncryptedRecord>,
    ) -> (Vec<String>, i64) {
        if remote_records.is_empty() {
            return (Vec::new(), 0);
        }

        let mut merged: HashMap<String, StoredEncryptedRecord> = HashMap::new();
        for r in local_records.drain(..) {
            merged.insert(r.item_id.clone(), r);
        }

        let mut max_accepted_updated_at: i64 = 0;

        // Pre-filter before unsealing the key ring: skip identical envelopes whose `deleted` flag
        // matches and that do not advance `revision` on a clean local record.
        // Never short-circuit when `sr.deleted != ex.deleted` so fake server-flipped deletions
        // still fall through to authenticated inspection and get rejected.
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
                    if sr.updated_at > max_accepted_updated_at {
                        max_accepted_updated_at = sr.updated_at;
                    }
                    continue;
                }
            }
            candidates.push(sr);
        }

        if candidates.is_empty() {
            *local_records = merged.into_values().collect();
            return (Vec::new(), max_accepted_updated_at);
        }

        let mut changed_ids: Vec<String> = Vec::new();
        let mut changed_seen: std::collections::HashSet<String> = std::collections::HashSet::new();
        let _ = self.with_ring(|ring| {
            for mut sr in candidates {
                let Some((sr_shred, sr_inner_ts)) =
                    Self::inspect_authenticated_record_with_ring(&sr, ring)
                else {
                    // Skip undecryptable, transplanted, or fake-deleted record! Never advance cursor from it.
                    continue;
                };
                if sr_shred {
                    sr.deleted = true;
                }
                sr.dirty = false;

                let mut rejected_rollback = false;
                let take = match merged.get(&sr.item_id) {
                    None => true,
                    Some(ex) => {
                        if let Some((ex_shred, ex_inner_ts)) =
                            Self::inspect_authenticated_record_with_ring(ex, ring)
                        {
                            if sr_inner_ts < ex_inner_ts {
                                // Anti-rollback: never overwrite a newer authenticated state with an older ciphertext!
                                rejected_rollback = true;
                                false
                            } else if sr_inner_ts > ex_inner_ts {
                                true
                            } else if sr_shred && !ex_shred {
                                true
                            } else {
                                !ex.dirty && sr.revision > ex.revision
                            }
                        } else {
                            true
                        }
                    }
                };
                if rejected_rollback {
                    continue;
                }
                if sr.updated_at > max_accepted_updated_at {
                    max_accepted_updated_at = sr.updated_at;
                }
                if take {
                    let id = sr.item_id.clone();
                    merged.insert(id.clone(), sr);
                    if changed_seen.insert(id.clone()) {
                        changed_ids.push(id);
                    }
                }
            }
            Ok(())
        });

        *local_records = merged.into_values().collect();
        if !changed_ids.is_empty() {
            let _ = save_records(local_records);
        }
        (changed_ids, max_accepted_updated_at)
    }

    /// Merges remote cloud records into local_records with authenticated anti-rollback & anti-fake-delete checks.
    /// Returns both whether local records changed and the maximum `updated_at` among validated non-rollback records.
    pub fn merge_cloud_records_with_cursor(
        &mut self,
        local_records: &mut Vec<StoredEncryptedRecord>,
        remote_records: Vec<StoredEncryptedRecord>,
    ) -> MergeCloudResult {
        let (changed_ids, max_accepted_updated_at) =
            self.merge_cloud_records_internal(local_records, remote_records);
        MergeCloudResult {
            changed: !changed_ids.is_empty(),
            max_accepted_updated_at,
        }
    }

    /// Short-circuits byte-identical envelopes before unsealing the key ring, batches key-ring unsealing
    /// once for all non-identical candidates, and returns the list of changed `item_id`s.
    pub fn merge_cloud_records_with_changes(
        &mut self,
        local_records: &mut Vec<StoredEncryptedRecord>,
        remote_records: Vec<StoredEncryptedRecord>,
    ) -> Vec<String> {
        self.merge_cloud_records_internal(local_records, remote_records).0
    }

    /// Merges remote cloud records into local_records with authenticated anti-rollback & anti-fake-delete checks.
    /// Rejects older replayed ciphertexts even if a malicious server bumps outer `revision` or `updatedAt`.
    pub fn merge_cloud_records(
        &mut self,
        local_records: &mut Vec<StoredEncryptedRecord>,
        remote_records: Vec<StoredEncryptedRecord>,
    ) -> bool {
        !self
            .merge_cloud_records_with_changes(local_records, remote_records)
            .is_empty()
    }

    pub fn sync_cloudflare(
        &mut self,
        meta: &mut VaultMeta,
        local_records: &mut Vec<StoredEncryptedRecord>,
    ) -> Result<(String, String), String> {
        let base = meta.server_url.trim_end_matches('/').to_string();
        let token = self.authenticate_cf(meta)?;

        // Only push records that are new (revision == 0) or locally modified (dirty == true)!
        let dirty_items: Vec<_> = local_records
            .iter()
            .filter(|r| r.dirty || r.revision == 0)
            .map(|r| {
                json!({
                    "itemId": r.item_id,
                    "envelope": r.envelope,
                    "baseRevision": r.revision,
                    "deleted": r.deleted
                })
            })
            .collect();

        let mut had_conflicts = false;
        if !dirty_items.is_empty() {
            let push_res = net_sync::hardened_post_json(
                &format!("{}/api/sync/push", base),
                Some(&token),
                &json!({ "items": dirty_items }),
            )?;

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
                        if let Some(rec) = local_records.iter_mut().find(|r| r.item_id == id) {
                            rec.revision = rev;
                            rec.updated_at = ts;
                            rec.dirty = false;
                        }
                    }
                }
            }
        }

        let pull_since = if had_conflicts { 0 } else { meta.last_pull_since.max(0) };
        let remote = Self::pull_cloud_with_token(&base, &token, pull_since)?;
        let merge_res = self.merge_cloud_records_with_cursor(local_records, remote);
        if merge_res.max_accepted_updated_at > meta.last_pull_since {
            meta.last_pull_since = merge_res.max_accepted_updated_at;
            let _ = save_meta(meta);
        }
        save_records(local_records)?;
        let active_n = local_records.iter().filter(|r| !r.deleted).count();
        Ok((format!("已同步 {} 条三层密文记录", active_n), token))
    }

    pub fn purge_cloud_tombstones(
        &mut self,
        meta: &VaultMeta,
        local_records: &mut Vec<StoredEncryptedRecord>,
    ) -> Result<u64, String> {
        let base = meta.server_url.trim_end_matches('/');
        let token = self.authenticate_cf(meta)?;
        let res = net_sync::hardened_post_json(
            &format!("{}/api/sync/purge", base),
            Some(&token),
            &json!({}),
        )?;
        let purged = res.get("purged").and_then(|v| v.as_u64()).unwrap_or(0);
        local_records.retain(|r| !r.deleted);
        save_records(local_records)?;
        Ok(purged)
    }

    pub fn rekey_and_sync(
        &mut self,
        meta: &mut VaultMeta,
        records: &mut Vec<StoredEncryptedRecord>,
        new_master_pw: &str,
        secret_key: &str,
    ) -> Result<bool, String> {
        let old_token = self.authenticate_cf(meta).ok();
        let new_salt_b64 = generate_salt_b64();
        let mut new_session = Self::derive_and_seal(new_master_pw, secret_key, &new_salt_b64)?;

        let mut next_records = Vec::with_capacity(records.len());
        let now = now_ms();
        for rec in records.iter() {
            if rec.item_id != rec.envelope.item_id {
                continue;
            }
            let mut plain = self.with_ring(|r| crypto::decrypt_envelope_for_item(&rec.envelope, &rec.item_id, r))?;
            let new_env = new_session.with_ring(|r| crypto::encrypt_envelope(&plain, &rec.item_id, r))?;
            plain.zeroize();
            next_records.push(StoredEncryptedRecord {
                item_id: rec.item_id.clone(),
                envelope: new_env,
                revision: 1,
                deleted: rec.deleted,
                updated_at: now,
                dirty: false,
            });
        }

        let new_canary = new_session.create_canary()?;
        let new_verifier = new_session.with_ring(|r| Ok(crypto::compute_auth_verifier(&r.auth_key, &meta.email)))?;

        let mut cloud_synced = false;
        if let Some(tok) = old_token {
            let base = meta.server_url.trim_end_matches('/');
            let email = meta.email.trim().to_lowercase();
            let ch = net_sync::hardened_post_json(
                &format!("{}/api/auth/challenge", base),
                Some(&tok),
                &json!({ "email": email }),
            )?;
            let challenge = ch
                .get("challenge")
                .and_then(|v| v.as_str())
                .ok_or_else(|| "服务端未返回重加密挑战码".to_string())?;
            let current_signature =
                self.with_ring(|r| crypto::sign_auth_challenge(&r.auth_key, &email, challenge))?;
            let payload_items: Vec<_> = next_records
                .iter()
                .map(|r| json!({ "itemId": r.item_id, "envelope": r.envelope, "deleted": r.deleted }))
                .collect();
            net_sync::hardened_post_json(
                &format!("{}/api/auth/rekey", base),
                Some(&tok),
                &json!({
                    "currentSignature": current_signature,
                    "newSaltB64": new_salt_b64,
                    "newAuthVerifier": new_verifier,
                    "items": payload_items
                }),
            )?;
            cloud_synced = true;
        }

        meta.salt_b64 = new_salt_b64;
        meta.canary_envelope = new_canary;
        meta.last_pull_since = 0;
        meta.meta_policy_mac = new_session.sign_meta_policy(meta);
        save_meta(meta)?;
        save_records(&next_records)?;
        *records = next_records;
        self.sealed_keys = new_session.sealed_keys;
        self.save_dpapi_auth_key();
        Ok(cloud_synced)
    }

    pub fn run_breach_audit(&mut self, records: &[StoredEncryptedRecord]) -> Result<Vec<BreachHit>, String> {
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
                let prefix = &hex[0..5];
                let suffix = &hex[5..];
                let range_text = if let Some(cached) = cache.get(prefix) {
                    cached.clone()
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

    /// Signs VaultMeta security policy (server_url + require_phone_approval) so editing vault_meta.json on disk is detected.
    pub fn sign_meta_policy(&mut self, meta: &VaultMeta) -> String {
        self.with_ring(|r| {
            Ok(crypto::compute_meta_policy_mac(
                &r.auth_key,
                &meta.email,
                &meta.salt_b64,
                &meta.server_url,
                meta.require_phone_approval,
            ))
        })
        .unwrap_or_default()
    }

    /// Verifies VaultMeta security policy MAC. Returns false if vault_meta.json (including server_url) was tampered on disk.
    pub fn verify_meta_policy(&mut self, meta: &VaultMeta) -> bool {
        if meta.meta_policy_mac.is_empty() {
            // Backward compatibility for legacy vaults ONLY if server_url is still default and phone approval is off
            return !meta.require_phone_approval
                && meta.server_url.trim().trim_end_matches('/') == DEFAULT_CF_URL;
        }
        self.with_ring(|r| {
            Ok(crypto::verify_meta_policy_mac(
                &r.auth_key,
                &meta.email,
                &meta.salt_b64,
                &meta.server_url,
                meta.require_phone_approval,
                &meta.meta_policy_mac,
                DEFAULT_CF_URL,
            ))
        })
        .unwrap_or(false)
    }

    /// Registers this zero-knowledge account on Cloudflare immediately after creation.
    pub fn register_on_cloudflare(&mut self, meta: &VaultMeta) -> Result<(), String> {
        let base = meta.server_url.trim_end_matches('/');
        let verifier = self.with_ring(|r| Ok(crypto::compute_auth_verifier(&r.auth_key, &meta.email)))?;
        let res = net_sync::hardened_post_json(
            &format!("{}/api/auth/register", base),
            None,
            &json!({
                "email": meta.email,
                "saltB64": meta.salt_b64,
                "authVerifier": verifier
            }),
        );
        match res {
            Ok(_) => Ok(()),
            Err(e) if e.contains("409") || e.contains("already") => Err("该邮箱已在云端注册，请切换到「登录已有账号」".into()),
            Err(e) => Err(e),
        }
    }

    /// Creates a zero-knowledge encrypted approval request on Cloudflare for Android to sign.
    pub fn create_phone_approval(
        &mut self,
        meta: &VaultMeta,
        title: &str,
        detail: &str,
    ) -> Result<ApprovalRequestHandle, String> {
        let base = meta.server_url.trim_end_matches('/');
        let token = self.authenticate_cf(meta)?;

        let mut nonce_raw = [0u8; 32];
        rand::thread_rng().fill_bytes(&mut nonce_raw);
        let challenge_nonce = B64.encode(nonce_raw);

        let action_id = format!("approval:{}", Uuid::new_v4());
        let action_json = serde_json::to_string(&json!({
            "title": title,
            "detail": detail,
            "requestedAt": now_ms()
        }))
        .map_err(|e| e.to_string())?;
        let action_envelope = self.with_ring(|r| crypto::encrypt_envelope(&action_json, &action_id, r))?;
        let action_digest = crypto::compute_envelope_action_digest(&action_envelope);

        let host_name = std::env::var("COMPUTERNAME").unwrap_or_else(|_| "Windows PC".into());
        let res = net_sync::hardened_post_json(
            &format!("{}/api/approval/create", base),
            Some(&token),
            &json!({
                "requesterDevice": format!("Windows ({})", host_name),
                "actionEnvelope": action_envelope,
                "challengeNonce": challenge_nonce,
                "ttlSec": 60
            }),
        )?;

        let request_id = res
            .get("requestId")
            .and_then(|v| v.as_str())
            .ok_or("服务端未返回 requestId")?
            .to_string();
        let expires_at_ms = res
            .get("expiresAt")
            .and_then(|v| v.as_i64())
            .unwrap_or_else(|| now_ms() + 60_000);

        Ok(ApprovalRequestHandle {
            token,
            request_id,
            challenge_nonce,
            action_digest,
            expires_at_ms,
        })
    }

    /// Polls Cloudflare for Android's decision and cryptographically verifies the v2 HMAC-SHA-256 signature
    /// binding requestId + challengeNonce + decision + actionDigest + payloadDigest.
    pub fn poll_phone_approval(
        &mut self,
        meta: &VaultMeta,
        handle: &ApprovalRequestHandle,
    ) -> Result<ApprovalPollResult, String> {
        let base = meta.server_url.trim_end_matches('/');
        let res = net_sync::hardened_post_json(
            &format!("{}/api/approval/status", base),
            Some(&handle.token),
            &json!({ "requestId": handle.request_id }),
        )?;
        let status = res.get("status").and_then(|v| v.as_str()).unwrap_or("pending");
        match status {
            "pending" => Ok(ApprovalPollResult::Pending),
            "denied" => Ok(ApprovalPollResult::Denied),
            "expired" => Ok(ApprovalPollResult::Expired),
            "approved" => {
                let sig = res
                    .get("approverSignature")
                    .and_then(|v| v.as_str())
                    .ok_or("安全拦截：缺少手机端签名")?;
                let payload_opt = res.get("approverPayload").and_then(|v| v.as_str());
                let payload_digest = crypto::compute_payload_digest(payload_opt);
                let valid = self.with_ring(|r| {
                    Ok(crypto::verify_approval_signature_v2(
                        &r.auth_key,
                        &handle.request_id,
                        &handle.challenge_nonce,
                        "approved",
                        &handle.action_digest,
                        &payload_digest,
                        sig,
                    ))
                })?;
                if valid {
                    Ok(ApprovalPollResult::Approved)
                } else {
                    Err("安全告警：手机端加密签名校验失败（疑似中继篡改操作或载荷）！".into())
                }
            }
            _ => Ok(ApprovalPollResult::Pending),
        }
    }
}

pub fn restore_from_cloudflare(
    email: &str,
    server_url: &str,
    master_pw: &str,
    secret_key: &str,
    save_dpapi: bool,
) -> Result<(VaultMeta, VaultSession, Vec<StoredEncryptedRecord>), String> {
    let base = server_url.trim_end_matches('/');
    let email_clean = email.trim().to_lowercase();
    let ch = net_sync::hardened_post_json(
        &format!("{}/api/auth/challenge", base),
        None,
        &json!({ "email": email_clean }),
    )?;
    let challenge = ch.get("challenge").and_then(|v| v.as_str()).ok_or("缺少挑战码")?;
    let salt_b64 = ch.get("saltB64").and_then(|v| v.as_str()).ok_or("缺少盐值")?;

    let mut session = VaultSession::derive_and_seal(master_pw, secret_key, salt_b64)?;
    let sig = session.with_ring(|r| crypto::sign_auth_challenge(&r.auth_key, &email_clean, challenge))?;
    let ver = net_sync::hardened_post_json(
        &format!("{}/api/auth/verify", base),
        None,
        &json!({ "email": email_clean, "signature": sig }),
    )?;
    let token = ver.get("token").and_then(|v| v.as_str()).ok_or("认证失败")?;

    let pulled = VaultSession::pull_cloud_with_token(base, token, 0)?;
    let mut records = Vec::new();
    let merge_res = session.merge_cloud_records_with_cursor(&mut records, pulled);

    if save_dpapi {
        let _ = platform::dpapi_save_secret_key(secret_key);
    }
    session.save_dpapi_auth_key();

    let mut meta = VaultMeta {
        email: email_clean,
        salt_b64: salt_b64.to_string(),
        server_url: base.to_string(),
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

/// Authenticates to Cloudflare using ONLY `auth_key` (no vault decryption keys needed).
pub fn authenticate_cf_with_auth_key(meta: &VaultMeta, auth_key: &[u8; 32]) -> Result<String, String> {
    let base = meta.server_url.trim_end_matches('/');
    let email = meta.email.trim().to_lowercase();
    let ch = net_sync::hardened_post_json(
        &format!("{}/api/auth/challenge", base),
        None,
        &json!({ "email": email }),
    )?;
    let challenge = ch
        .get("challenge")
        .and_then(|v| v.as_str())
        .ok_or("云端未返回登录挑战码（请确认账号已同步至云端）")?;
    let sig = crypto::sign_auth_challenge(auth_key, &email, challenge)?;
    let ver = net_sync::hardened_post_json(
        &format!("{}/api/auth/verify", base),
        None,
        &json!({ "email": email, "signature": sig }),
    )?;
    ver.get("token")
        .and_then(|v| v.as_str())
        .map(|s| s.to_string())
        .ok_or_else(|| "云端身份校验失败，请改用主密码登录".into())
}

pub struct BgSyncResult {
    pub token: String,
    pub accepted: Vec<(String, i64, i64)>,
    pub remote: Vec<StoredEncryptedRecord>,
}

/// Runs a complete non-blocking Cloudflare push+pull sync job on a background worker thread.
/// Automatically re-authenticates (or registers if 404) using `auth_key`, retries once on 401,
/// and zeroizes `auth_key` immediately after use. Never touches vault decryption keys!
pub fn run_bg_sync_job(
    meta: VaultMeta,
    mut auth_key: [u8; 32],
    cached_token: Option<String>,
    dirty_records: Vec<StoredEncryptedRecord>,
) -> Result<BgSyncResult, String> {
    let base = meta.server_url.trim_end_matches('/');

    let auth_or_register = |ak: &[u8; 32]| -> Result<String, String> {
        match authenticate_cf_with_auth_key(&meta, ak) {
            Ok(t) => Ok(t),
            Err(e) if e.contains("404") || e.contains("not found") || e.contains("Account not found") => {
                let email = meta.email.trim().to_lowercase();
                let verifier = crypto::compute_auth_verifier(ak, &email);
                let reg = net_sync::hardened_post_json(
                    &format!("{}/api/auth/register", base),
                    None,
                    &json!({
                        "email": email,
                        "saltB64": meta.salt_b64,
                        "kdfParams": { "m": 65536, "t": 3, "p": 4 },
                        "authVerifier": verifier
                    }),
                )?;
                reg.get("token")
                    .and_then(|v| v.as_str())
                    .map(|s| s.to_string())
                    .ok_or_else(|| "注册未返回 token".into())
            }
            Err(e) => Err(e),
        }
    };

    let mut token = match cached_token {
        Some(t) => t,
        None => match auth_or_register(&auth_key) {
            Ok(t) => t,
            Err(e) => {
                auth_key.zeroize();
                return Err(e);
            }
        },
    };

    let mut accepted_out: Vec<(String, i64, i64)> = Vec::new();
    let mut had_conflicts = false;
    if !dirty_records.is_empty() {
        let dirty_items: Vec<_> = dirty_records
            .iter()
            .map(|r| {
                json!({
                    "itemId": r.item_id,
                    "envelope": r.envelope,
                    "baseRevision": r.revision,
                    "deleted": r.deleted
                })
            })
            .collect();
        let push_url = format!("{}/api/sync/push", base);
        let push_body = json!({ "items": dirty_items });
        let push_res = match net_sync::hardened_post_json(&push_url, Some(&token), &push_body) {
            Ok(v) => v,
            Err(e) if e.contains("revoked") || e.contains("kill-switch") => {
                auth_key.zeroize();
                return Err(e);
            }
            Err(e) if e.contains("401") || e.contains("Unauthorized") => {
                token = match auth_or_register(&auth_key) {
                    Ok(t) => t,
                    Err(ae) => {
                        auth_key.zeroize();
                        return Err(ae);
                    }
                };
                match net_sync::hardened_post_json(&push_url, Some(&token), &push_body) {
                    Ok(v) => v,
                    Err(pe) => {
                        auth_key.zeroize();
                        return Err(pe);
                    }
                }
            }
            Err(e) => {
                auth_key.zeroize();
                return Err(e);
            }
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

    let pull_since = if had_conflicts { 0 } else { meta.last_pull_since.max(0) };
    let remote = match VaultSession::pull_cloud_with_token(base, &token, pull_since) {
        Ok(r) => r,
        Err(e) if e.contains("revoked") || e.contains("kill-switch") => {
            auth_key.zeroize();
            return Err(e);
        }
        Err(e) if e.contains("401") || e.contains("Unauthorized") => {
            token = match auth_or_register(&auth_key) {
                Ok(t) => t,
                Err(ae) => {
                    auth_key.zeroize();
                    return Err(ae);
                }
            };
            match VaultSession::pull_cloud_with_token(base, &token, pull_since) {
                Ok(r) => r,
                Err(pe) => {
                    auth_key.zeroize();
                    return Err(pe);
                }
            }
        }
        Err(e) => {
            auth_key.zeroize();
            return Err(e);
        }
    };

    auth_key.zeroize();
    Ok(BgSyncResult {
        token,
        accepted: accepted_out,
        remote,
    })
}

/// Non-blocking friendly approval poll using only `auth_key` (safe to run on a background thread!).
pub fn poll_phone_approval_with_auth_key(
    meta: &VaultMeta,
    auth_key: &[u8; 32],
    handle: &ApprovalRequestHandle,
) -> Result<ApprovalPollResult, String> {
    let base = meta.server_url.trim_end_matches('/');
    let res = net_sync::hardened_post_json(
        &format!("{}/api/approval/status", base),
        Some(&handle.token),
        &json!({ "requestId": handle.request_id }),
    )?;
    let status = res.get("status").and_then(|v| v.as_str()).unwrap_or("pending");
    match status {
        "pending" => Ok(ApprovalPollResult::Pending),
        "denied" => Ok(ApprovalPollResult::Denied),
        "expired" => Ok(ApprovalPollResult::Expired),
        "approved" => {
            let sig = res
                .get("approverSignature")
                .and_then(|v| v.as_str())
                .ok_or("安全拦截：缺少手机端签名")?;
            let payload_opt = res.get("approverPayload").and_then(|v| v.as_str());
            let payload_digest = crypto::compute_payload_digest(payload_opt);
            if crypto::verify_approval_signature_v2(
                auth_key,
                &handle.request_id,
                &handle.challenge_nonce,
                "approved",
                &handle.action_digest,
                &payload_digest,
                sig,
            ) {
                Ok(ApprovalPollResult::Approved)
            } else {
                Err("安全告警：手机端加密签名校验失败（疑似中继篡改操作或载荷）！".into())
            }
        }
        _ => Ok(ApprovalPollResult::Pending),
    }
}

/// Initiates a zero-knowledge X25519 ephemeral key-handoff login request to Android.
/// Windows never stores vault decryption keys on disk; Android encrypts them specifically for `win_pub`.
pub fn create_remote_login_request(
    meta: &VaultMeta,
    auth_key: &[u8; 32],
) -> Result<(ApprovalRequestHandle, [u8; 32]), String> {
    let base = meta.server_url.trim_end_matches('/');
    let token = authenticate_cf_with_auth_key(meta, auth_key)?;

    let mut nonce_raw = [0u8; 32];
    rand::thread_rng().fill_bytes(&mut nonce_raw);
    let challenge_nonce = B64.encode(nonce_raw);

    let (win_priv, win_pub) = crypto::generate_x25519_keypair();
    let win_pub_b64 = B64.encode(win_pub);
    let hmac_sig = crypto::sign_remote_login_request(auth_key, &win_pub_b64, &challenge_nonce)?;
    let action_digest = crypto::compute_remote_login_action_digest(&win_pub_b64, &hmac_sig);

    let host_name = std::env::var("COMPUTERNAME").unwrap_or_else(|_| "Windows PC".into());
    let res = net_sync::hardened_post_json(
        &format!("{}/api/approval/create", base),
        Some(&token),
        &json!({
            "requesterDevice": format!("Windows ({})", host_name),
            "challengeNonce": challenge_nonce,
            "ttlSec": 60,
            "actionEnvelope": {
                "v": 1,
                "alg": "X25519-REMOTE-LOGIN-V1",
                "winPubKeyB64": win_pub_b64,
                "hmacSig": hmac_sig
            }
        }),
    )?;

    let request_id = res
        .get("requestId")
        .and_then(|v| v.as_str())
        .ok_or("服务端未返回 requestId")?
        .to_string();
    let expires_at_ms = res
        .get("expiresAt")
        .and_then(|v| v.as_i64())
        .unwrap_or_else(|| now_ms() + 60_000);

    Ok((
        ApprovalRequestHandle {
            token,
            request_id,
            challenge_nonce,
            action_digest,
            expires_at_ms,
        },
        win_priv,
    ))
}

/// Polls Cloudflare for Android's X25519 key handoff response, verifies v2 HMAC (bound to action + payload)
/// + AES-GCM + Canary, and seals the received vault keys directly into Windows DPAPI ProtectedRamBuffer.
pub fn poll_remote_login_status(
    meta: &VaultMeta,
    auth_key: &[u8; 32],
    win_priv: &[u8; 32],
    handle: &ApprovalRequestHandle,
) -> Result<RemoteLoginPollResult, String> {
    let base = meta.server_url.trim_end_matches('/');
    let res = net_sync::hardened_post_json(
        &format!("{}/api/approval/status", base),
        Some(&handle.token),
        &json!({ "requestId": handle.request_id }),
    )?;
    let status = res.get("status").and_then(|v| v.as_str()).unwrap_or("pending");
    match status {
        "pending" => Ok(RemoteLoginPollResult::Pending),
        "denied" => Ok(RemoteLoginPollResult::Denied),
        "expired" => Ok(RemoteLoginPollResult::Expired),
        "approved" => {
            let sig = res
                .get("approverSignature")
                .and_then(|v| v.as_str())
                .ok_or("安全拦截：缺少手机端签名")?;
            let payload_str = res
                .get("approverPayload")
                .and_then(|v| v.as_str())
                .ok_or("手机端未返回端到端加密密钥载荷（请升级手机端至最新版）")?;
            let payload_digest = crypto::compute_payload_digest(Some(payload_str));
            if !crypto::verify_approval_signature_v2(
                auth_key,
                &handle.request_id,
                &handle.challenge_nonce,
                "approved",
                &handle.action_digest,
                &payload_digest,
                sig,
            ) {
                return Err("安全告警：手机端授权签名校验失败（疑似中继篡改操作或密钥载荷）！".into());
            }
            let payload_val: serde_json::Value = serde_json::from_str(payload_str)
                .map_err(|_| "手机端密钥载荷 JSON 格式无效".to_string())?;
            let and_pub_b64 = payload_val
                .get("andPubKeyB64")
                .and_then(|v| v.as_str())
                .ok_or("缺少手机端临时公钥")?;
            let nonce_b64 = payload_val
                .get("nonceB64")
                .and_then(|v| v.as_str())
                .ok_or("缺少密钥封装 Nonce")?;
            let wrapped_keys_b64 = payload_val
                .get("wrappedKeysB64")
                .and_then(|v| v.as_str())
                .ok_or("缺少密钥密文")?;

            let ring = crypto::unwrap_remote_login_keys(
                win_priv,
                and_pub_b64,
                nonce_b64,
                wrapped_keys_b64,
                &handle.challenge_nonce,
                *auth_key,
            )?;
            let mut session = VaultSession::from_ring(&ring)?;
            if !session.verify_canary(&meta.canary_envelope) {
                return Err("安全拦截：接收到的密钥无法解密本机保险库校验金丝雀（账号可能已改密）".into());
            }
            Ok(RemoteLoginPollResult::Unlocked(session))
        }
        _ => Ok(RemoteLoginPollResult::Pending),
    }
}

pub fn parse_browser_csv(csv_text: &str) -> Result<Vec<VaultServiceSecret>, String> {
    let mut rows: Vec<Vec<String>> = Vec::new();
    let mut row: Vec<String> = Vec::new();
    let mut cell = String::new();
    let mut in_quotes = false;
    let chars: Vec<char> = csv_text.trim_start_matches('\u{feff}').chars().collect();
    let mut i = 0;
    while i < chars.len() {
        let ch = chars[i];
        let next = chars.get(i + 1).copied();
        if in_quotes {
            if ch == '"' && next == Some('"') {
                cell.push('"');
                i += 2;
                continue;
            } else if ch == '"' {
                in_quotes = false;
            } else {
                cell.push(ch);
            }
        } else if ch == '"' {
            in_quotes = true;
        } else if ch == ',' {
            row.push(std::mem::take(&mut cell));
        } else if ch == '\n' || (ch == '\r' && next == Some('\n')) {
            if ch == '\r' {
                i += 1;
            }
            row.push(std::mem::take(&mut cell));
            if row.iter().any(|c| !c.trim().is_empty()) {
                rows.push(std::mem::take(&mut row));
            } else {
                row.clear();
            }
        } else if ch != '\r' {
            cell.push(ch);
        }
        i += 1;
    }
    if !cell.is_empty() || !row.is_empty() {
        row.push(cell);
        if row.iter().any(|c| !c.trim().is_empty()) {
            rows.push(row);
        }
    }
    if rows.len() < 2 {
        return Err("CSV 内容为空".into());
    }
    let header: Vec<String> = rows[0].iter().map(|s| s.trim().to_lowercase()).collect();
    let find_col = |names: &[&str]| header.iter().position(|h| names.iter().any(|n| h == n));
    let idx_name = find_col(&["name", "title", "标题"]);
    let idx_url = find_col(&["url", "login_uri", "网站"]);
    let idx_user = find_col(&["username", "login_username", "用户名"]);
    let idx_pass = find_col(&["password", "login_password", "密码"]);
    let idx_note = find_col(&["note", "notes", "备注"]);

    if idx_user.is_none() && idx_pass.is_none() {
        return Err("无法识别的 CSV 表头".into());
    }

    let now = now_ms();
    let mut grouped: HashMap<String, VaultServiceSecret> = HashMap::new();
    for r in rows.iter().skip(1) {
        let get = |idx: Option<usize>| idx.and_then(|k| r.get(k)).cloned().unwrap_or_default();
        let name = get(idx_name);
        let url = get(idx_url);
        let username = get(idx_user).trim().to_string();
        let password = get(idx_pass);
        let notes = get(idx_note);
        if username.is_empty() && password.is_empty() {
            continue;
        }
        let host = reqwest::Url::parse(url.trim())
            .ok()
            .and_then(|u| u.host_str().map(|h| h.trim_start_matches("www.").to_lowercase()))
            .unwrap_or_else(|| name.trim().to_lowercase());
        let key = if host.is_empty() { "imported".into() } else { host.clone() };
        let title = if name.trim().is_empty() { key.clone() } else { name.trim().to_string() };

        let entry = grouped.entry(key).or_insert_with(|| VaultServiceSecret {
            id: Uuid::new_v4().to_string(),
            category: "login".into(),
            title,
            url: url.trim().to_string(),
            favorite: false,
            is_honeypot: false,
            trashed_at: None,
            accounts: Vec::new(),
            updated_at: now,
        });
        let label = if entry.accounts.is_empty() {
            "主力号".into()
        } else {
            format!("账户 {}", entry.accounts.len() + 1)
        };
        entry.accounts.push(AccountSecret {
            id: Uuid::new_v4().to_string(),
            label,
            username,
            password,
            totp_secret: String::new(),
            notes,
            custom_fields: Vec::new(),
            password_history: Vec::new(),
            updated_at: now,
        });
    }
    Ok(grouped.into_values().collect())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Audit Acceptance Test #9: Server replaying an older valid envelope with bumped `revision`
    /// OR flipping outer `deleted = true` on a live item is strictly rejected by `merge_cloud_records`.
    #[test]
    fn audit_9_merge_blocks_rollback_and_fake_delete() {
        let salt_b64 = B64.encode([42u8; 32]);
        let mut sess = VaultSession::derive_and_seal("StrongPass#2026", "A3-ABCDEF-123456-GHIJKL-789012-MNOPQR", &salt_b64).unwrap();

        let svc_old = VaultServiceSecret {
            id: "svc-rollback-1".into(),
            category: "login".into(),
            title: "GitHub".into(),
            url: "https://github.com".into(),
            favorite: false,
            is_honeypot: false,
            trashed_at: None,
            accounts: vec![AccountSecret {
                id: "acc-1".into(),
                label: "主力号".into(),
                username: "me".into(),
                password: "OLD_PASSWORD".into(),
                totp_secret: String::new(),
                notes: String::new(),
                custom_fields: Vec::new(),
                password_history: Vec::new(),
                updated_at: 1000,
            }],
            updated_at: 1000,
        };
        let mut svc_new = svc_old.clone();
        svc_new.accounts[0].password = "NEW_PASSWORD".into();
        svc_new.accounts[0].updated_at = 2000;
        svc_new.updated_at = 2000;

        let env_old = sess.encrypt_service(&svc_old).unwrap();
        let env_new = sess.encrypt_service(&svc_new).unwrap();

        let mut local = vec![StoredEncryptedRecord {
            item_id: "svc-rollback-1".into(),
            envelope: env_new.clone(),
            revision: 2,
            deleted: false,
            updated_at: 2000,
            dirty: false,
        }];

        // Attack 1: Malicious server bumps revision=99 and replays env_old (inner updatedAt=1000 < 2000)
        let rollback_attack = vec![StoredEncryptedRecord {
            item_id: "svc-rollback-1".into(),
            envelope: env_old,
            revision: 99,
            deleted: false,
            updated_at: 999999,
            dirty: false,
        }];
        assert!(!sess.merge_cloud_records(&mut local, rollback_attack));
        let dec1 = sess.decrypt_record_jit("svc-rollback-1", &local[0].envelope).unwrap();
        assert_eq!(dec1.accounts[0].password, "NEW_PASSWORD");

        // Attack 2: Malicious server flips plaintext `deleted = true` on a live encrypted envelope
        let fake_delete_attack = vec![StoredEncryptedRecord {
            item_id: "svc-rollback-1".into(),
            envelope: env_new,
            revision: 100,
            deleted: true,
            updated_at: 999999,
            dirty: false,
        }];
        assert!(!sess.merge_cloud_records(&mut local, fake_delete_attack));
        assert!(!local[0].deleted);

        // Legitimate client shred tombstone (inner deleted=true, shreddedAt=3000 > 2000) IS accepted
        let shred_env = sess.shred_envelope("svc-rollback-1").unwrap();
        let genuine_shred = vec![StoredEncryptedRecord {
            item_id: "svc-rollback-1".into(),
            envelope: shred_env,
            revision: 3,
            deleted: true,
            updated_at: now_ms(),
            dirty: false,
        }];
        assert!(sess.merge_cloud_records(&mut local, genuine_shred));
        assert!(local[0].deleted);
    }

    #[test]
    fn active_defense_lockout_exponential_cooldown() {
        assert_eq!(compute_cooldown_ms(1), 0);
        assert_eq!(compute_cooldown_ms(2), 0);
        assert_eq!(compute_cooldown_ms(3), 10_000);
        assert_eq!(compute_cooldown_ms(4), 10_000);
        assert_eq!(compute_cooldown_ms(5), 60_000);
        assert_eq!(compute_cooldown_ms(7), 300_000);
        assert_eq!(compute_cooldown_ms(9), 300_000);
        assert_eq!(build_decoy_services().len(), 3);
    }

    #[test]
    fn incremental_cursor_defaults_and_preserves_meta_policy_mac() {
        let salt_b64 = B64.encode([7u8; 32]);
        let mut sess = VaultSession::derive_and_seal(
            "CursorPass#2026",
            "A3-ABCDEF-123456-GHIJKL-789012-MNOPQR",
            &salt_b64,
        )
        .unwrap();
        let canary = sess.create_canary().unwrap();
        let mut meta = VaultMeta {
            email: "cursor@aegis.local".into(),
            salt_b64,
            server_url: DEFAULT_CF_URL.into(),
            auto_sync: true,
            require_phone_approval: true,
            meta_policy_mac: String::new(),
            duress_hash: String::new(),
            last_pull_since: 0,
            canary_envelope: canary,
        };
        meta.meta_policy_mac = sess.sign_meta_policy(&meta);
        assert!(sess.verify_meta_policy(&meta));

        // Legacy vault_meta.json without lastPullSince deserializes with last_pull_since == 0
        let mut legacy_val = serde_json::to_value(&meta).unwrap();
        legacy_val.as_object_mut().unwrap().remove("lastPullSince");
        let mut deserialized: VaultMeta = serde_json::from_value(legacy_val).unwrap();
        assert_eq!(deserialized.last_pull_since, 0);
        assert!(sess.verify_meta_policy(&deserialized));

        // Advancing last_pull_since keeps meta_policy_mac valid without re-signing
        deserialized.last_pull_since = 1_760_000_000_000;
        assert!(sess.verify_meta_policy(&deserialized));
    }

    #[test]
    fn incremental_cursor_never_advances_on_rejected_records_and_short_circuits_empty_delta() {
        let salt_b64 = B64.encode([9u8; 32]);
        let mut sess = VaultSession::derive_and_seal(
            "CursorPass#2026",
            "A3-ABCDEF-123456-GHIJKL-789012-MNOPQR",
            &salt_b64,
        )
        .unwrap();

        let make_svc = |id: &str, pw: &str, ts: i64| VaultServiceSecret {
            id: id.into(),
            category: "login".into(),
            title: format!("Service {}", id),
            url: "https://example.com".into(),
            favorite: false,
            is_honeypot: false,
            trashed_at: None,
            accounts: vec![AccountSecret {
                id: "acc-1".into(),
                label: "主力号".into(),
                username: "u".into(),
                password: pw.into(),
                totp_secret: String::new(),
                notes: String::new(),
                custom_fields: Vec::new(),
                password_history: Vec::new(),
                updated_at: ts,
            }],
            updated_at: ts,
        };

        let env_v1 = sess.encrypt_service(&make_svc("svc-1", "OLD", 1000)).unwrap();
        let env_v2 = sess.encrypt_service(&make_svc("svc-1", "NEW", 2000)).unwrap();
        let mut local = vec![StoredEncryptedRecord {
            item_id: "svc-1".into(),
            envelope: env_v2.clone(),
            revision: 2,
            deleted: false,
            updated_at: 2000,
            dirty: false,
        }];

        // Empty delta short-circuits cleanly
        let empty_res = sess.merge_cloud_records_with_cursor(&mut local, Vec::new());
        assert!(!empty_res.changed);
        assert_eq!(empty_res.max_accepted_updated_at, 0);

        // Rollback + fake-delete + tampered envelopes must NEVER advance cursor
        let mut tampered_env = env_v2.clone();
        tampered_env.ciphertext = "AAAA".into();
        let malicious_batch = vec![
            StoredEncryptedRecord {
                item_id: "svc-1".into(),
                envelope: env_v1,
                revision: 99,
                deleted: false,
                updated_at: 999_999,
                dirty: false,
            },
            StoredEncryptedRecord {
                item_id: "svc-1".into(),
                envelope: env_v2,
                revision: 100,
                deleted: true,
                updated_at: 888_888,
                dirty: false,
            },
            StoredEncryptedRecord {
                item_id: "svc-bad".into(),
                envelope: tampered_env,
                revision: 1,
                deleted: false,
                updated_at: 777_777,
                dirty: false,
            },
        ];
        let mal_res = sess.merge_cloud_records_with_cursor(&mut local, malicious_batch);
        assert!(!mal_res.changed);
        assert_eq!(mal_res.max_accepted_updated_at, 0);

        // Valid newer update advances cursor to its server updated_at
        let env_v3 = sess.encrypt_service(&make_svc("svc-1", "NEWER", 3500)).unwrap();
        let valid_res = sess.merge_cloud_records_with_cursor(
            &mut local,
            vec![StoredEncryptedRecord {
                item_id: "svc-1".into(),
                envelope: env_v3,
                revision: 3,
                deleted: false,
                updated_at: 4200,
                dirty: false,
            }],
        );
        assert!(valid_res.changed);
        assert_eq!(valid_res.max_accepted_updated_at, 4200);
    }

    #[test]
    fn pull_and_bg_sync_send_incremental_since_cursor_and_fallback_on_conflict() {
        use std::io::{Read, Write};
        use std::net::TcpListener;
        use std::sync::{Arc, Mutex};

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let recorded_since = Arc::new(Mutex::new(Vec::<i64>::new()));
        let recorded_clone = Arc::clone(&recorded_since);

        let salt_b64 = B64.encode([11u8; 32]);
        let mut sess = VaultSession::derive_and_seal(
            "NetSyncPass#2026",
            "A3-ABCDEF-123456-GHIJKL-789012-MNOPQR",
            &salt_b64,
        )
        .unwrap();
        let auth_key = sess.with_ring(|r| Ok(r.auth_key)).unwrap();
        let canary = sess.create_canary().unwrap();
        let svc = VaultServiceSecret {
            id: "svc-net-1".into(),
            category: "login".into(),
            title: "GitHub".into(),
            url: "https://github.com".into(),
            favorite: false,
            is_honeypot: false,
            trashed_at: None,
            accounts: Vec::new(),
            updated_at: 5000,
        };
        let env = sess.encrypt_service(&svc).unwrap();
        let rec = StoredEncryptedRecord {
            item_id: "svc-net-1".into(),
            envelope: env,
            revision: 1,
            deleted: false,
            updated_at: 5000,
            dirty: false,
        };
        let rec_json = serde_json::to_value(&rec).unwrap();

        // Spawn tiny HTTP/1.1 mock sync server handling 4 requests:
        // 1) pull(since=0) -> [rec]
        // 2) pull(since=5000) -> []
        // 3) push(dirty) -> conflicts:[{itemId:"svc-net-1",serverRevision:2}]
        // 4) pull(since=0) -> [rec] (conflict fallback)
        let handle = std::thread::spawn(move || {
            for _ in 0..4 {
                let (mut stream, _) = listener.accept().unwrap();
                let mut buf = vec![0u8; 16384];
                let n = stream.read(&mut buf).unwrap_or(0);
                let req_str = String::from_utf8_lossy(&buf[..n]);
                let first_line = req_str.lines().next().unwrap_or("");
                let body_str = req_str.split("\r\n\r\n").nth(1).unwrap_or("{}");
                let body_val: serde_json::Value = serde_json::from_str(body_str).unwrap_or(json!({}));

                let resp_json = if first_line.contains("/api/sync/push") {
                    json!({
                        "accepted": [],
                        "conflicts": [{ "itemId": "svc-net-1", "serverRevision": 2 }],
                        "serverTime": 9000
                    })
                } else {
                    let since = body_val.get("since").and_then(|v| v.as_i64()).unwrap_or(-1);
                    recorded_clone.lock().unwrap().push(since);
                    let items = if since < 5000 { vec![rec_json.clone()] } else { vec![] };
                    json!({ "items": items, "serverTime": 9000 })
                };
                let resp_body = resp_json.to_string();
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    resp_body.len(),
                    resp_body
                );
                let _ = stream.write_all(resp.as_bytes());
            }
        });

        let server_url = format!("http://{}", addr);
        let mut meta = VaultMeta {
            email: "net@aegis.local".into(),
            salt_b64,
            server_url,
            auto_sync: true,
            require_phone_approval: false,
            meta_policy_mac: String::new(),
            duress_hash: String::new(),
            last_pull_since: 0,
            canary_envelope: canary,
        };

        // 1. Initial bg sync sends since: 0 and receives 1 item
        let res1 = run_bg_sync_job(meta.clone(), auth_key, Some("tok".into()), Vec::new()).unwrap();
        assert_eq!(res1.remote.len(), 1);
        let mut local = Vec::new();
        let m1 = sess.merge_cloud_records_with_cursor(&mut local, res1.remote);
        assert_eq!(m1.max_accepted_updated_at, 5000);
        meta.last_pull_since = m1.max_accepted_updated_at;

        // 2. Idle steady-state bg sync sends since: 5000 and receives 0 items
        let res2 = run_bg_sync_job(meta.clone(), auth_key, Some("tok".into()), Vec::new()).unwrap();
        assert!(res2.remote.is_empty());

        // 3. Conflict on push forces fallback pull with since: 0
        let mut dirty_rec = rec.clone();
        dirty_rec.dirty = true;
        let res3 = run_bg_sync_job(meta.clone(), auth_key, Some("tok".into()), vec![dirty_rec]).unwrap();
        assert_eq!(res3.remote.len(), 1);

        handle.join().unwrap();
        assert_eq!(*recorded_since.lock().unwrap(), vec![0, 5000, 0]);
    }

    fn make_test_session() -> VaultSession {
        let ring = DerivedKeyRing {
            auth_key: [11u8; 32],
            inner_key: [22u8; 32],
            custom_key: [33u8; 32],
            outer_key: [44u8; 32],
        };
        VaultSession::from_ring(&ring).unwrap()
    }

    fn make_test_service(id: &str, title: &str, updated_at: i64, account_count: usize) -> VaultServiceSecret {
        let accounts = (0..account_count)
            .map(|i| AccountSecret {
                id: format!("{}-acc-{}", id, i),
                label: if i == 0 { "主力号".into() } else { format!("账户 {}", i + 1) },
                username: format!("user{}@example.com", i),
                password: format!("S3cure!Pass#{}", i),
                totp_secret: String::new(),
                notes: String::new(),
                custom_fields: Vec::new(),
                password_history: Vec::new(),
                updated_at,
            })
            .collect();
        VaultServiceSecret {
            id: id.into(),
            category: "login".into(),
            title: title.into(),
            url: format!("https://{}.example.com", id),
            favorite: false,
            is_honeypot: false,
            trashed_at: None,
            accounts,
            updated_at,
        }
    }

    fn make_stored_record(
        sess: &mut VaultSession,
        svc: &VaultServiceSecret,
        revision: i64,
    ) -> StoredEncryptedRecord {
        let env = sess.encrypt_service(svc).unwrap();
        StoredEncryptedRecord {
            item_id: svc.id.clone(),
            envelope: env,
            revision,
            deleted: false,
            updated_at: svc.updated_at,
            dirty: false,
        }
    }

    #[test]
    fn merge_idle_poll_short_circuits_zero_decrypts_zero_unseals() {
        let mut sess = make_test_session();
        let n = 50usize;
        let mut local: Vec<StoredEncryptedRecord> = (0..n)
            .map(|i| {
                let svc = make_test_service(&format!("svc-{:03}", i), &format!("App {}", i), 1000 + i as i64, 1);
                make_stored_record(&mut sess, &svc, 1)
            })
            .collect();
        let remote = local.clone();

        perf_counters::reset();
        let changed = sess.merge_cloud_records(&mut local, remote);
        assert!(!changed);
        assert_eq!(perf_counters::decrypts(), 0, "idle poll must perform 0 decryptions");
        assert_eq!(perf_counters::unseals(), 0, "idle poll must perform 0 with_ring unseals");
    }

    #[test]
    fn merge_k_changed_of_n_unseals_once_and_updates_only_k() {
        let mut sess = make_test_session();
        let n = 40usize;
        let k = 3usize;
        let mut local: Vec<StoredEncryptedRecord> = (0..n)
            .map(|i| {
                let svc = make_test_service(&format!("svc-{:03}", i), &format!("App {}", i), 1000 + i as i64, 1);
                make_stored_record(&mut sess, &svc, 1)
            })
            .collect();

        let mut remote = local.clone();
        let mut expected_changed = Vec::new();
        for idx in [2usize, 15, 37] {
            let id = format!("svc-{:03}", idx);
            let mut updated_svc = make_test_service(&id, &format!("App {} Updated", idx), 5000 + idx as i64, 1);
            updated_svc.favorite = true;
            remote[idx] = make_stored_record(&mut sess, &updated_svc, 2);
            expected_changed.push(id);
        }

        let mut summaries = sess.build_summaries(&local);

        perf_counters::reset();
        let changed_ids = sess.merge_cloud_records_with_changes(&mut local, remote);
        let merge_unseals = perf_counters::unseals();
        let merge_decrypts = perf_counters::decrypts();

        assert_eq!(changed_ids.len(), k);
        for id in &expected_changed {
            assert!(changed_ids.contains(id));
        }
        assert_eq!(merge_unseals, 1, "merge batch must unseal key ring exactly once");
        assert!(
            merge_decrypts <= 2 * k,
            "merge must decrypt at most 2K={} records, got {}",
            2 * k,
            merge_decrypts
        );

        perf_counters::reset();
        sess.patch_summaries(&mut summaries, &local, &changed_ids);
        assert_eq!(perf_counters::unseals(), 1, "patch_summaries must unseal key ring once");
        assert_eq!(perf_counters::decrypts(), k, "patch_summaries must decrypt only K changed items");

        let full = sess.build_summaries(&local);
        assert_eq!(summaries, full, "patched summaries must match full build_summaries");
    }

    #[test]
    fn incremental_patch_summaries_matches_build_summaries_for_single_item_mutations() {
        let mut sess = make_test_session();
        let mut records: Vec<StoredEncryptedRecord> = (0..25)
            .map(|i| {
                let svc = make_test_service(&format!("svc-{:02}", i), &format!("Service {}", i), 1000 + i as i64 * 10, 2);
                make_stored_record(&mut sess, &svc, 1)
            })
            .collect();
        let mut summaries = sess.build_summaries(&records);

        // 1. Simulate toggle_service_favorite on svc-05
        {
            let target_id = "svc-05";
            let rec = records.iter().find(|r| r.item_id == target_id).unwrap().clone();
            let mut full_svc = sess.decrypt_service_jit(&rec.envelope).unwrap();
            full_svc.favorite = !full_svc.favorite;
            full_svc.updated_at = 9000;
            let env = sess.encrypt_service(&full_svc).unwrap();
            let r = records.iter_mut().find(|r| r.item_id == target_id).unwrap();
            r.envelope = env;
            r.updated_at = full_svc.updated_at;
            r.dirty = true;

            perf_counters::reset();
            sess.patch_summaries(&mut summaries, &records, &[target_id.to_string()]);
            assert_eq!(perf_counters::unseals(), 1);
            assert_eq!(perf_counters::decrypts(), 1);
            assert_eq!(summaries, sess.build_summaries(&records));
            assert_eq!(summaries[0].id, target_id);
            assert!(summaries[0].favorite);
        }

        // 2. Simulate delete_account (sub-account removal) on svc-10
        {
            let target_id = "svc-10";
            let rec = records.iter().find(|r| r.item_id == target_id).unwrap().clone();
            let mut full_svc = sess.decrypt_service_jit(&rec.envelope).unwrap();
            full_svc.accounts.retain(|a| a.id != "svc-10-acc-1");
            full_svc.updated_at = 9100;
            let env = sess.encrypt_service(&full_svc).unwrap();
            let r = records.iter_mut().find(|r| r.item_id == target_id).unwrap();
            r.envelope = env;
            r.updated_at = full_svc.updated_at;
            r.dirty = true;

            perf_counters::reset();
            sess.patch_summaries(&mut summaries, &records, &[target_id.to_string()]);
            assert_eq!(perf_counters::unseals(), 1);
            assert_eq!(perf_counters::decrypts(), 1);
            assert_eq!(summaries, sess.build_summaries(&records));
            assert_eq!(summaries[0].id, target_id);
            assert_eq!(summaries[0].accounts.len(), 1);
        }

        // 3. Simulate delete_account (last account -> moved to Trash) on svc-10
        {
            let target_id = "svc-10";
            let rec = records.iter().find(|r| r.item_id == target_id).unwrap().clone();
            let mut trashed = sess.decrypt_service_jit(&rec.envelope).unwrap();
            trashed.trashed_at = Some(9200);
            trashed.updated_at = 9200;
            let env = sess.encrypt_service(&trashed).unwrap();
            let r = records.iter_mut().find(|r| r.item_id == target_id).unwrap();
            r.envelope = env;
            r.updated_at = 9200;
            r.dirty = true;

            perf_counters::reset();
            sess.patch_summaries(&mut summaries, &records, &[target_id.to_string()]);
            assert_eq!(perf_counters::unseals(), 1);
            assert_eq!(perf_counters::decrypts(), 1);
            assert_eq!(summaries, sess.build_summaries(&records));
            assert_eq!(summaries[0].trashed_at, Some(9200));
        }

        // 4. Simulate save_edit_form (create new service)
        {
            let new_id = "svc-new-99";
            let new_svc = make_test_service(new_id, "New Vault Entry", 9300, 1);
            let env = sess.encrypt_service(&new_svc).unwrap();
            records.push(StoredEncryptedRecord {
                item_id: new_id.into(),
                envelope: env,
                revision: 0,
                deleted: false,
                updated_at: 9300,
                dirty: true,
            });

            perf_counters::reset();
            sess.patch_summaries(&mut summaries, &records, &[new_id.to_string()]);
            assert_eq!(perf_counters::unseals(), 1);
            assert_eq!(perf_counters::decrypts(), 1);
            assert_eq!(summaries, sess.build_summaries(&records));
            assert_eq!(summaries[0].id, new_id);
        }

        // 5. Simulate permanent shred (deleted = true removes item with 0 decryptions)
        {
            let target_id = "svc-00";
            let shred_env = sess.shred_envelope(target_id).unwrap();
            let r = records.iter_mut().find(|r| r.item_id == target_id).unwrap();
            r.envelope = shred_env;
            r.deleted = true;
            r.updated_at = 9400;
            r.dirty = true;

            perf_counters::reset();
            sess.patch_summaries(&mut summaries, &records, &[target_id.to_string()]);
            assert_eq!(perf_counters::unseals(), 0);
            assert_eq!(perf_counters::decrypts(), 0);
            assert_eq!(summaries, sess.build_summaries(&records));
            assert!(!summaries.iter().any(|s| s.id == target_id));
        }
    }

    #[test]
    fn benchmark_500_item_vault_idle_and_k_changed_poll() {
        use std::time::Instant;

        let mut sess = make_test_session();
        let n = 500usize;
        let mut local: Vec<StoredEncryptedRecord> = (0..n)
            .map(|i| {
                let svc = make_test_service(&format!("svc-{:04}", i), &format!("Item {}", i), 10_000 + i as i64, 1);
                make_stored_record(&mut sess, &svc, 1)
            })
            .collect();

        // Measure full build_summaries (batched to 1 unseal)
        perf_counters::reset();
        let t0 = Instant::now();
        let mut summaries = sess.build_summaries(&local);
        let build_ms = t0.elapsed().as_secs_f64() * 1000.0;
        let build_unseals = perf_counters::unseals();
        let build_decrypts = perf_counters::decrypts();
        assert_eq!(summaries.len(), n);
        assert_eq!(build_unseals, 1);
        assert_eq!(build_decrypts, n);

        // Measure idle poll (N unchanged remote records)
        let remote_idle = local.clone();
        perf_counters::reset();
        let t1 = Instant::now();
        let idle_changed = sess.merge_cloud_records_with_changes(&mut local, remote_idle);
        let idle_ms = t1.elapsed().as_secs_f64() * 1000.0;
        let idle_unseals = perf_counters::unseals();
        let idle_decrypts = perf_counters::decrypts();
        assert!(idle_changed.is_empty());
        assert_eq!(idle_decrypts, 0);
        assert_eq!(idle_unseals, 0);

        // Measure K=3 changed records out of 500
        let mut remote_k = local.clone();
        for idx in [10usize, 250, 499] {
            let id = format!("svc-{:04}", idx);
            let mut updated = make_test_service(&id, &format!("Item {} Edited", idx), 50_000 + idx as i64, 1);
            updated.favorite = true;
            let pos = remote_k.iter().position(|r| r.item_id == id).unwrap();
            remote_k[pos] = make_stored_record(&mut sess, &updated, 2);
        }
        perf_counters::reset();
        let t2 = Instant::now();
        let k_changed = sess.merge_cloud_records_with_changes(&mut local, remote_k);
        let k_merge_unseals = perf_counters::unseals();
        let k_merge_decrypts = perf_counters::decrypts();
        sess.patch_summaries(&mut summaries, &local, &k_changed);
        let k_total_ms = t2.elapsed().as_secs_f64() * 1000.0;
        let k_total_unseals = perf_counters::unseals();
        let k_total_decrypts = perf_counters::decrypts();

        assert_eq!(k_changed.len(), 3);
        assert_eq!(k_merge_unseals, 1);
        assert_eq!(k_merge_decrypts, 6);
        assert_eq!(k_total_unseals, 2); // 1 for merge + 1 for patch_summaries
        assert_eq!(k_total_decrypts, 9); // 6 merge + 3 summary patch

        println!(
            "[BENCH 500 items] full_build: {:.2}ms (unseals={}, decrypts={}) | idle_poll: {:.3}ms (unseals={}, decrypts={}) | k3_poll+patch: {:.2}ms (unseals={}, decrypts={})",
            build_ms, build_unseals, build_decrypts,
            idle_ms, idle_unseals, idle_decrypts,
            k_total_ms, k_total_unseals, k_total_decrypts
        );
    }
}
