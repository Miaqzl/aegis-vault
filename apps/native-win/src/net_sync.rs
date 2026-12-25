use base64::{engine::general_purpose::STANDARD as B64, Engine as _};
use hmac::{Hmac, Mac};
use rand::RngCore;
use reqwest::blocking::Client;
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::sync::OnceLock;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

type HmacSha256 = Hmac<Sha256>;

static HTTPS_CLIENT: OnceLock<Result<Client, String>> = OnceLock::new();
static LOCAL_CLIENT: OnceLock<Result<Client, String>> = OnceLock::new();

fn build_hardened_client(require_https: bool) -> Result<Client, String> {
    // Respect OS system proxy / VPN (required to reach *.workers.dev in restricted networks),
    // while strictly enforcing HTTPS + TLS 1.2+ + full system CA certificate verification
    // (all vault payloads are already 3-layer zero-knowledge encrypted before leaving RAM).
    Client::builder()
        .https_only(require_https)
        .min_tls_version(reqwest::tls::Version::TLS_1_2)
        .timeout(Duration::from_secs(15))
        .user_agent("AegisVault-Native/2.0 (PureRust-ZeroWebView)")
        .build()
        .map_err(|e| e.to_string())
}

fn shared_hardened_client(require_https: bool) -> Result<&'static Client, String> {
    let slot = if require_https {
        &HTTPS_CLIENT
    } else {
        &LOCAL_CLIENT
    };
    slot.get_or_init(|| build_hardened_client(require_https))
        .as_ref()
        .map_err(|e| e.clone())
}

fn is_localhost_url(url: &str) -> bool {
    #[cfg(debug_assertions)]
    {
        url.starts_with("http://127.0.0.1") || url.starts_with("http://localhost")
    }
    #[cfg(not(debug_assertions))]
    {
        let _ = url;
        false
    }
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
    let mut mac = <HmacSha256 as Mac>::new_from_slice(format!("aegis-req-key:{}", token).as_bytes())
        .map_err(|e| e.to_string())?;
    mac.update(format!("POST|{}|{}|{}|{}", path, ts, nonce, body_hash).as_bytes());
    let sig = B64.encode(mac.finalize().into_bytes());
    Ok((ts, nonce, sig))
}

pub fn hardened_post_json(url: &str, bearer_token: Option<&str>, body: &Value) -> Result<Value, String> {
    let require_https = !is_localhost_url(url);
    if require_https && !url.starts_with("https://") {
        return Err("安全拦截：非本地同步地址必须使用 HTTPS".into());
    }
    let raw_body = serde_json::to_string(body).map_err(|e| e.to_string())?;
    let client = shared_hardened_client(require_https)?;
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

    let resp = req.send().map_err(|e| format!("网络请求失败: {}", e))?;
    let status = resp.status();
    let json: Value = resp.json().map_err(|e| format!("响应解析失败: {}", e))?;
    if !status.is_success() {
        let msg = json.get("error").and_then(|v| v.as_str()).unwrap_or("请求被拒绝");
        return Err(format!("服务端返回 {}: {}", status.as_u16(), msg));
    }
    Ok(json)
}

pub fn fetch_hibp_range_padded(prefix5: &str) -> Result<String, String> {
    if prefix5.len() != 5 || !prefix5.chars().all(|c| c.is_ascii_hexdigit()) {
        return Err("Invalid prefix".into());
    }
    let client = shared_hardened_client(true)?;
    let url = format!("https://api.pwnedpasswords.com/range/{}", prefix5.to_uppercase());
    let resp = client
        .get(&url)
        .header("Add-Padding", "true")
        .send()
        .map_err(|e| format!("HIBP 请求失败: {}", e))?;
    if !resp.status().is_success() {
        return Err(format!("HIBP HTTP {}", resp.status()));
    }
    resp.text().map_err(|e| e.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn shared_client_reuses_same_instance() {
        let c1 = shared_hardened_client(true).expect("https client") as *const Client;
        let c2 = shared_hardened_client(true).expect("https client") as *const Client;
        assert_eq!(c1, c2);

        let l1 = shared_hardened_client(false).expect("local client") as *const Client;
        let l2 = shared_hardened_client(false).expect("local client") as *const Client;
        assert_eq!(l1, l2);
        assert_ne!(c1, l1);
    }
}
