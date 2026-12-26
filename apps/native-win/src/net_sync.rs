use crate::i18n::{t, tf, Lang};
use base64::{engine::general_purpose::STANDARD as B64, Engine as _};
use hmac::{Hmac, Mac};
use rand::RngCore;
use reqwest::Client;
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::fmt;
use std::sync::OnceLock;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

type HmacSha256 = Hmac<Sha256>;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NetSyncError {
    ClientInit(String),
    HttpsRequired,
    InvalidUrl(String),
    SystemClock(String),
    SigningInit(String),
    Serialize(String),
    Network(String),
    InvalidJson(String),
    HttpStatus {
        status: u16,
        message: Option<String>,
    },
    InvalidHibpPrefix,
    HibpRequest(String),
    HibpHttpStatus(u16),
    HibpRead(String),
}

impl NetSyncError {
    pub fn is_revoked(&self) -> bool {
        match self {
            NetSyncError::HttpStatus {
                message: Some(msg), ..
            } => msg.contains("revoked") || msg.contains("kill-switch"),
            _ => false,
        }
    }

    pub fn is_unauthorized(&self) -> bool {
        match self {
            NetSyncError::HttpStatus { status: 401, .. } => true,
            NetSyncError::HttpStatus {
                message: Some(msg), ..
            } => msg.contains("Unauthorized"),
            _ => false,
        }
    }

    pub fn is_not_found(&self) -> bool {
        match self {
            NetSyncError::HttpStatus { status: 404, .. } => true,
            NetSyncError::HttpStatus {
                message: Some(msg), ..
            } => msg.contains("not found") || msg.contains("Account not found"),
            _ => false,
        }
    }

    pub fn is_conflict(&self) -> bool {
        match self {
            NetSyncError::HttpStatus { status: 409, .. } => true,
            NetSyncError::HttpStatus {
                message: Some(msg), ..
            } => msg.contains("already"),
            _ => false,
        }
    }

    /// Returns true only for force-majeure server availability failures (network unreachable,
    /// timeout, TLS/DNS failure, invalid/HTML gateway error, HTTP 408/429/5xx) where falling
    /// back to the configured backup sync server is safe. Never returns true for 401/403/404/423.
    pub fn is_unavailable(&self) -> bool {
        match self {
            NetSyncError::Network(_) | NetSyncError::InvalidJson(_) => true,
            NetSyncError::HttpStatus { status, .. } => {
                *status == 408 || *status == 429 || *status >= 500
            }
            _ => false,
        }
    }

    pub fn localized(&self, lang: Lang) -> String {
        match self {
            NetSyncError::ClientInit(e) => tf(lang, "err.net_client_init", &[e]),
            NetSyncError::HttpsRequired => t(lang, "err.net_https_required").to_string(),
            NetSyncError::InvalidUrl(e) => tf(lang, "err.net_invalid_url", &[e]),
            NetSyncError::SystemClock(e) => tf(lang, "err.net_system_clock", &[e]),
            NetSyncError::SigningInit(e) => tf(lang, "err.net_signing_init", &[e]),
            NetSyncError::Serialize(e) => tf(lang, "err.net_serialize", &[e]),
            NetSyncError::Network(e) => tf(lang, "err.net_network", &[e]),
            NetSyncError::InvalidJson(e) => tf(lang, "err.net_invalid_json", &[e]),
            NetSyncError::HttpStatus { status, message } => {
                let status_str = status.to_string();
                let detail = message
                    .as_deref()
                    .filter(|m| !m.trim().is_empty())
                    .unwrap_or_else(|| t(lang, "err.net_request_rejected"));
                tf(lang, "err.net_http_status", &[&status_str, detail])
            }
            NetSyncError::InvalidHibpPrefix => t(lang, "err.net_hibp_invalid_prefix").to_string(),
            NetSyncError::HibpRequest(e) => tf(lang, "err.net_hibp_request", &[e]),
            NetSyncError::HibpHttpStatus(status) => {
                tf(lang, "err.net_hibp_http", &[&status.to_string()])
            }
            NetSyncError::HibpRead(e) => tf(lang, "err.net_hibp_read", &[e]),
        }
    }
}

impl fmt::Display for NetSyncError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.localized(Lang::EnUs))
    }
}

impl std::error::Error for NetSyncError {}

static HTTPS_CLIENT: OnceLock<Result<Client, NetSyncError>> = OnceLock::new();
static SELF_HOSTED_CLIENT: OnceLock<Result<Client, NetSyncError>> = OnceLock::new();

fn build_hardened_client(https_only: bool) -> Result<Client, NetSyncError> {
    Client::builder()
        .https_only(https_only)
        .min_tls_version(reqwest::tls::Version::TLS_1_2)
        .timeout(Duration::from_secs(15))
        .user_agent("AegisVault-Native/2.5 (PureRust-ZeroWebView)")
        .build()
        .map_err(|e| NetSyncError::ClientInit(e.to_string()))
}

fn shared_client(https_only: bool) -> Result<&'static Client, NetSyncError> {
    let slot = if https_only {
        &HTTPS_CLIENT
    } else {
        &SELF_HOSTED_CLIENT
    };
    slot.get_or_init(|| build_hardened_client(https_only))
        .as_ref()
        .map_err(|e| e.clone())
}

/// Checks if a URL points to localhost or private RFC1918 LAN (for self-hosted NAS/Docker servers).
fn is_local_or_lan_http(url: &str) -> bool {
    let Ok(parsed) = reqwest::Url::parse(url) else {
        return false;
    };
    if parsed.scheme() != "http" {
        return false;
    }
    match parsed.host_str() {
        Some("localhost") | Some("127.0.0.1") | Some("::1") => true,
        Some(h) if h.starts_with("192.168.") || h.starts_with("10.") || h.starts_with("172.") => {
            true
        }
        _ => false,
    }
}

fn build_anti_replay_headers(
    url: &str,
    raw_body: &str,
    token: &str,
) -> Result<(String, String, String), NetSyncError> {
    let parsed = reqwest::Url::parse(url).map_err(|e| NetSyncError::InvalidUrl(e.to_string()))?;
    let path = parsed.path();
    let ts = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|e| NetSyncError::SystemClock(e.to_string()))?
        .as_millis()
        .to_string();

    let mut nonce_bytes = [0u8; 24];
    rand::thread_rng().fill_bytes(&mut nonce_bytes);
    let nonce = B64.encode(nonce_bytes);

    let body_hash = B64.encode(Sha256::digest(raw_body.as_bytes()));
    let mut mac =
        <HmacSha256 as Mac>::new_from_slice(format!("aegis-req-key:{}", token).as_bytes())
            .map_err(|e| NetSyncError::SigningInit(e.to_string()))?;
    mac.update(format!("POST|{}|{}|{}|{}", path, ts, nonce, body_hash).as_bytes());
    let sig = B64.encode(mac.finalize().into_bytes());
    Ok((ts, nonce, sig))
}

/// Sends a zero-knowledge signed POST request to any v2-compatible sync server
/// (Cloudflare Workers, self-hosted VPS/Docker HTTPS, or opt-in LAN/localhost HTTP).
pub async fn post_json(
    url: &str,
    bearer_token: Option<&str>,
    body: &Value,
    allow_insecure_local: bool,
) -> Result<Value, NetSyncError> {
    let https_only = !(allow_insecure_local && is_local_or_lan_http(url));
    if https_only && !url.starts_with("https://") {
        return Err(NetSyncError::HttpsRequired);
    }
    let raw_body =
        serde_json::to_string(body).map_err(|e| NetSyncError::Serialize(e.to_string()))?;
    let client = shared_client(https_only)?;
    let mut req = client
        .post(url)
        .header("Content-Type", "application/json")
        .body(raw_body.clone());

    if let Some(tok) = bearer_token {
        let (ts, nonce, sig) = build_anti_replay_headers(url, &raw_body, tok)?;
        req = req
            .bearer_auth(tok)
            .header("X-Aegis-Timestamp", ts)
            .header("X-Aegis-Nonce", nonce)
            .header("X-Aegis-Signature", sig);
    }

    let resp = req
        .send()
        .await
        .map_err(|e| NetSyncError::Network(e.to_string()))?;
    let status = resp.status();
    let json: Value = resp
        .json()
        .await
        .map_err(|e| NetSyncError::InvalidJson(e.to_string()))?;
    if !status.is_success() {
        let msg = json
            .get("error")
            .and_then(|v| v.as_str())
            .map(|s| s.to_string());
        return Err(NetSyncError::HttpStatus {
            status: status.as_u16(),
            message: msg,
        });
    }
    Ok(json)
}

pub async fn fetch_hibp_range_padded(prefix5: &str) -> Result<String, NetSyncError> {
    if prefix5.len() != 5 || !prefix5.chars().all(|c| c.is_ascii_hexdigit()) {
        return Err(NetSyncError::InvalidHibpPrefix);
    }
    let client = shared_client(true)?;
    let url = format!(
        "https://api.pwnedpasswords.com/range/{}",
        prefix5.to_uppercase()
    );
    let resp = client
        .get(&url)
        .header("Add-Padding", "true")
        .send()
        .await
        .map_err(|e| NetSyncError::HibpRequest(e.to_string()))?;
    if !resp.status().is_success() {
        return Err(NetSyncError::HibpHttpStatus(resp.status().as_u16()));
    }
    resp.text()
        .await
        .map_err(|e| NetSyncError::HibpRead(e.to_string()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn shared_client_reuses_same_instance() {
        let c1 = shared_client(true).expect("https client") as *const Client;
        let c2 = shared_client(true).expect("https client") as *const Client;
        assert_eq!(c1, c2);
        assert!(is_local_or_lan_http("http://192.168.1.50:8787/api/health"));
        assert!(!is_local_or_lan_http("http://example.com/api/health"));
    }

    #[test]
    fn post_json_enforces_https_policy_and_lan_opt_in() {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("tokio rt");
        rt.block_on(async {
            let body = serde_json::json!({ "ping": true });

            // Remote HTTP must always be rejected even when allow_insecure_local = true
            let err_remote = post_json("http://example.com/api/v2/sync", None, &body, true)
                .await
                .expect_err("remote HTTP must be rejected");
            assert_eq!(err_remote, NetSyncError::HttpsRequired);

            // LAN HTTP must be rejected when allow_insecure_local = false
            let err_lan = post_json("http://192.168.1.50:8787/api/v2/sync", None, &body, false)
                .await
                .expect_err("LAN HTTP without opt-in must be rejected");
            assert_eq!(err_lan, NetSyncError::HttpsRequired);
        });
    }

    #[test]
    fn fetch_hibp_range_padded_rejects_invalid_prefix() {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("tokio rt");
        rt.block_on(async {
            assert!(fetch_hibp_range_padded("1234").await.is_err());
            assert!(fetch_hibp_range_padded("ZZZZZ").await.is_err());
        });
    }
}
