use base64::{engine::general_purpose::STANDARD as B64, Engine as _};
use hmac::{Hmac, Mac};
use rand::RngCore;
use reqwest::Client;
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

type HmacSha256 = Hmac<Sha256>;

/// Hardened native HTTP client for Cloudflare Workers zero-knowledge sync:
/// 1. Explicitly ignores OS/environment MITM proxies (`no_proxy()`) so Fiddler/Charles/WinINET
///    proxies cannot intercept traffic.
/// 2. Enforces HTTPS for all non-localhost endpoints (prevents plaintext HTTP downgrade).
/// 3. Attaches HMAC-SHA-256 anti-replay headers (X-Aegis-Timestamp, X-Aegis-Nonce, X-Aegis-Signature)
///    so captured packets cannot be replayed or tampered with.
pub fn build_hardened_client(require_https: bool) -> Result<Client, String> {
    Client::builder()
        .no_proxy()
        .https_only(require_https)
        .min_tls_version(reqwest::tls::Version::TLS_1_2)
        .timeout(Duration::from_secs(15))
        .user_agent("AegisVault/1.0 (ZeroKnowledge-Hardened-CF)")
        .build()
        .map_err(|e| e.to_string())
}

fn is_localhost_url(url: &str) -> bool {
    url.starts_with("http://127.0.0.1") || url.starts_with("http://localhost")
}

fn build_anti_replay_headers(url: &str, raw_body: &str, token: &str) -> Result<(String, String, String), String> {
    let parsed = reqwest::Url::parse(url).map_err(|e| e.to_string())?;
    let path = parsed.path();

    let ts = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|e| e.to_string())?
        .as_millis()
        .to_string();

    let mut nonce_bytes = [0u8; 24];
    rand::thread_rng().fill_bytes(&mut nonce_bytes);
    let nonce = B64.encode(nonce_bytes);

    let body_hash = B64.encode(Sha256::digest(raw_body.as_bytes()));
    let mut mac = HmacSha256::new_from_slice(format!("aegis-req-key:{}", token).as_bytes())
        .map_err(|e| e.to_string())?;
    mac.update(format!("POST|{}|{}|{}|{}", path, ts, nonce, body_hash).as_bytes());
    let sig = B64.encode(mac.finalize().into_bytes());

    Ok((ts, nonce, sig))
}

pub async fn hardened_post_json(
    url: &str,
    bearer_token: Option<&str>,
    body: Value,
) -> Result<Value, String> {
    let require_https = !is_localhost_url(url);
    if require_https && !url.starts_with("https://") {
        return Err("Refused: non-localhost sync endpoints must use HTTPS".into());
    }

    let raw_body = serde_json::to_string(&body).map_err(|e| e.to_string())?;
    let client = build_hardened_client(require_https)?;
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

    let resp = req.send().await.map_err(|e| format!("Network error: {}", e))?;
    let status = resp.status();
    let json: Value = resp.json().await.map_err(|e| format!("Invalid JSON: {}", e))?;
    if !status.is_success() {
        return Err(format!("Server rejected ({}): {}", status, json));
    }
    Ok(json)
}

/// Privacy-preserving k-Anonymity breach lookup (HIBP Pwned Passwords Range API).
/// Sends ONLY the 5-character hex prefix of SHA-1(password) with `Add-Padding: true`
/// and `.no_proxy()` over HTTPS TLS 1.2+. Never sends any password or full hash.
pub async fn fetch_hibp_range_padded(prefix5: &str) -> Result<String, String> {
    if prefix5.len() != 5 || !prefix5.chars().all(|c| c.is_ascii_hexdigit()) {
        return Err("Invalid 5-char hex prefix".into());
    }
    let client = build_hardened_client(true)?;
    let url = format!("https://api.pwnedpasswords.com/range/{}", prefix5.to_uppercase());
    let resp = client
        .get(&url)
        .header("Add-Padding", "true")
        .send()
        .await
        .map_err(|e| format!("HIBP network error: {}", e))?;
    if !resp.status().is_success() {
        return Err(format!("HIBP returned HTTP {}", resp.status()));
    }
    resp.text().await.map_err(|e| e.to_string())
}
