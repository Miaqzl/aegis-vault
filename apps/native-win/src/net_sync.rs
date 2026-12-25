use base64::{engine::general_purpose::STANDARD as B64, Engine as _};
use hmac::{Hmac, Mac};
use rand::RngCore;
use reqwest::Client;
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::sync::OnceLock;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

type HmacSha256 = Hmac<Sha256>;

static HTTPS_CLIENT: OnceLock<Result<Client, String>> = OnceLock::new();
static SELF_HOSTED_CLIENT: OnceLock<Result<Client, String>> = OnceLock::new();

fn build_hardened_client(https_only: bool) -> Result<Client, String> {
    Client::builder()
        .https_only(https_only)
        .min_tls_version(reqwest::tls::Version::TLS_1_2)
        .timeout(Duration::from_secs(15))
        .user_agent("AegisVault-Native/2.5 (PureRust-ZeroWebView)")
        .build()
        .map_err(|e| e.to_string())
}

fn shared_client(https_only: bool) -> Result<&'static Client, String> {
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
) -> Result<(String, String, String), String> {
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
    let mut mac =
        <HmacSha256 as Mac>::new_from_slice(format!("aegis-req-key:{}", token).as_bytes())
            .map_err(|e| e.to_string())?;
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
) -> Result<Value, String> {
    let https_only = !(allow_insecure_local && is_local_or_lan_http(url));
    if https_only && !url.starts_with("https://") {
        return Err("Remote sync servers require HTTPS (enable LAN HTTP option in Settings for local self-hosted servers)".into());
    }
    let raw_body = serde_json::to_string(body).map_err(|e| e.to_string())?;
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
        .map_err(|e| format!("Network error: {}", e))?;
    let status = resp.status();
    let json: Value = resp
        .json()
        .await
        .map_err(|e| format!("Invalid JSON response: {}", e))?;
    if !status.is_success() {
        let msg = json
            .get("error")
            .and_then(|v| v.as_str())
            .unwrap_or("Request rejected");
        return Err(format!("HTTP {}: {}", status.as_u16(), msg));
    }
    Ok(json)
}

pub async fn fetch_hibp_range_padded(prefix5: &str) -> Result<String, String> {
    if prefix5.len() != 5 || !prefix5.chars().all(|c| c.is_ascii_hexdigit()) {
        return Err("Invalid prefix".into());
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
        .map_err(|e| format!("HIBP request failed: {}", e))?;
    if !resp.status().is_success() {
        return Err(format!("HIBP HTTP {}", resp.status()));
    }
    resp.text().await.map_err(|e| e.to_string())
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
            assert!(err_remote.contains("HTTPS"));

            // LAN HTTP must be rejected when allow_insecure_local = false
            let err_lan = post_json("http://192.168.1.50:8787/api/v2/sync", None, &body, false)
                .await
                .expect_err("LAN HTTP without opt-in must be rejected");
            assert!(err_lan.contains("HTTPS"));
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
