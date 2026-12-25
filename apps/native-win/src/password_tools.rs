use crate::i18n::Lang;
use crate::win_security::platform;
use base64::{engine::general_purpose::STANDARD as B64, Engine as _};
use hmac::{Hmac, Mac};
use rand::RngCore;
use sha1::Sha1;
use std::time::{SystemTime, UNIX_EPOCH};
use zeroize::Zeroize;

type HmacSha1 = Hmac<Sha1>;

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
        chars.push(p[(((r[0] as usize) << 8) | (r[1] as usize)) % p.len()]);
    }
    while chars.len() < target {
        let mut r = [0u8; 2];
        rng.fill_bytes(&mut r);
        chars.push(all[(((r[0] as usize) << 8) | (r[1] as usize)) % all.len()]);
    }
    for i in (1..chars.len()).rev() {
        let mut r = [0u8; 2];
        rng.fill_bytes(&mut r);
        let j = (((r[0] as usize) << 8) | (r[1] as usize)) % (i + 1);
        chars.swap(i, j);
    }
    String::from_utf8(chars).unwrap_or_default()
}

/// High-entropy EFF Large Wordlist (7,776 words, ~12.92 bits/word).
pub fn generate_passphrase(word_count: usize, capitalize: bool) -> String {
    let n = word_count.clamp(4, 10);
    let mut parts = Vec::with_capacity(n);
    for _ in 0..n {
        let w = eff_wordlist::large::random_word();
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

/// Real Dropbox `zxcvbn` entropy & pattern-aware strength evaluation.
/// Returns `(score 0..=4, estimated_bits, localized_crack_time)`.
pub fn evaluate_strength(pw: &str, lang: Lang) -> (u8, u32, &'static str) {
    if pw.is_empty() {
        return (
            0,
            0,
            match lang {
                Lang::ZhCn => "瞬间",
                Lang::EnUs => "instant",
            },
        );
    }
    let est = zxcvbn::zxcvbn(pw, &[]);
    let score: u8 = u8::from(est.score()).min(4);
    let bits = (est.guesses_log10() * std::f64::consts::LOG2_10)
        .round()
        .clamp(0.0, 256.0) as u32;
    let crack = match lang {
        Lang::ZhCn => {
            if bits < 30 {
                "数秒内"
            } else if bits < 44 {
                "数小时内"
            } else if bits < 58 {
                "数月至数年"
            } else if bits < 74 {
                "数百年"
            } else {
                "数百万年以上"
            }
        }
        Lang::EnUs => {
            if bits < 30 {
                "seconds"
            } else if bits < 44 {
                "hours"
            } else if bits < 58 {
                "years"
            } else if bits < 74 {
                "centuries"
            } else {
                "millions of years"
            }
        }
    };
    (score, bits, crack)
}

/// Decodes an RFC 4648 Base32 secret strictly (ignoring whitespace, hyphens, and trailing `=`).
/// Returns `Ok(key_bytes)` if valid and non-empty, or `Err` on any invalid Base32 character.
fn decode_base32_strict(secret_base32: &str) -> Result<Vec<u8>, &'static str> {
    const ALPHA: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
    let cleaned: String = secret_base32
        .chars()
        .filter(|c| !c.is_whitespace() && *c != '-')
        .collect();
    let trimmed = cleaned.trim_end_matches('=');
    if trimmed.is_empty() {
        return Err("empty_secret");
    }

    let mut bits: u32 = 0;
    let mut value: u32 = 0;
    let mut key: Vec<u8> = Vec::new();
    for ch in trimmed.to_ascii_uppercase().bytes() {
        let Some(pos) = ALPHA.iter().position(|&b| b == ch) else {
            key.zeroize();
            return Err("invalid_base32");
        };
        value = (value << 5) | (pos as u32);
        bits += 5;
        if bits >= 8 {
            key.push(((value >> (bits - 8)) & 0xff) as u8);
            bits -= 8;
        }
    }
    if key.is_empty() {
        return Err("invalid_base32");
    }
    Ok(key)
}

fn percent_decode(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            let hi = (bytes[i + 1] as char).to_digit(16);
            let lo = (bytes[i + 2] as char).to_digit(16);
            if let (Some(h), Some(l)) = (hi, lo) {
                out.push(((h << 4) | l) as u8);
                i += 3;
                continue;
            }
        } else if bytes[i] == b'+' {
            out.push(b' ');
            i += 1;
            continue;
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// Parses either a raw Base32 secret or an `otpauth://totp/...` URI into a normalized uppercase
/// Base32 secret. Empty input returns `Ok(String::new())`.
pub fn parse_totp_input(raw: &str) -> Result<String, &'static str> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Ok(String::new());
    }

    let candidate = if trimmed.to_ascii_lowercase().starts_with("otpauth://") {
        let lower = trimmed.to_ascii_lowercase();
        if !lower.starts_with("otpauth://totp/") {
            return Err("invalid_uri");
        }
        let Some((_, query)) = trimmed.split_once('?') else {
            return Err("missing_secret");
        };
        let query = query.split('#').next().unwrap_or(query);
        let mut found: Option<String> = None;
        for pair in query.split('&') {
            if let Some((k, v)) = pair.split_once('=') {
                if k.eq_ignore_ascii_case("secret") {
                    found = Some(percent_decode(v));
                    break;
                }
            }
        }
        let Some(sec) = found else {
            return Err("missing_secret");
        };
        sec
    } else {
        trimmed.to_string()
    };

    let mut key = decode_base32_strict(&candidate)?;
    key.zeroize();

    let normalized: String = candidate
        .chars()
        .filter(|c| !c.is_whitespace() && *c != '-')
        .collect::<String>()
        .trim_end_matches('=')
        .to_ascii_uppercase();
    Ok(normalized)
}

/// RFC 6238 TOTP returning `Some((6-digit code, whole seconds left, smooth 0.0..=1.0 remaining fraction))`,
/// or `None` if the secret is not valid Base32 / `otpauth://totp/...`.
pub fn try_generate_totp_smooth(secret_input: &str) -> Option<(String, u64, f32)> {
    let normalized = parse_totp_input(secret_input).ok()?;
    if normalized.is_empty() {
        return None;
    }
    let mut key = decode_base32_strict(&normalized).ok()?;
    let ms = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0);
    let secs = ms / 1000;
    let counter = secs / 30;
    let rem_ms = 30_000 - (ms % 30_000);
    let rem_secs = rem_ms.div_ceil(1000);
    let frac = (rem_ms as f32) / 30_000.0;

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
    Some((code, rem_secs, frac))
}

/// RFC 6238 TOTP returning `(6-digit code, whole seconds left, smooth 0.0..=1.0 remaining fraction)`.
#[allow(dead_code)]
pub fn generate_totp_smooth(secret_base32: &str) -> (String, u64, f32) {
    try_generate_totp_smooth(secret_base32).unwrap_or_else(|| ("------".into(), 30, 1.0))
}

/// Formats a Unix epoch timestamp in milliseconds as `YYYY-MM-DD HH:MM UTC`.
pub fn format_timestamp_ms(ts_ms: i64) -> String {
    if ts_ms <= 0 {
        return "—".into();
    }
    let secs = ts_ms / 1000;
    let days = secs.div_euclid(86_400);
    let secs_of_day = secs.rem_euclid(86_400);
    let hour = secs_of_day / 3600;
    let minute = (secs_of_day % 3600) / 60;

    // Howard Hinnant's civil_from_days algorithm (UTC proleptic Gregorian calendar)
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = (yoe as i64) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = y + if m <= 2 { 1 } else { 0 };

    format!(
        "{:04}-{:02}-{:02} {:02}:{:02} UTC",
        year, m, d, hour, minute
    )
}

pub fn copy_with_auto_clear(
    secret: &str,
    delay_secs: u64,
) -> Result<u32, crate::win_security::SecurityError> {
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
mod tests {
    use super::*;

    #[test]
    fn parses_raw_base32_and_otpauth_uri() {
        assert_eq!(parse_totp_input("").unwrap(), "");
        assert_eq!(
            parse_totp_input("jbsw y3dp-ehpk3pxp==").unwrap(),
            "JBSWY3DPEHPK3PXP"
        );
        let uri = "otpauth://totp/GitHub:alice@example.com?secret=JBSWY3DPEHPK3PXP&issuer=GitHub&digits=6";
        assert_eq!(parse_totp_input(uri).unwrap(), "JBSWY3DPEHPK3PXP");
        let uri_encoded = "otpauth://totp/Test?secret=jbsw%20y3dp%3D%3D&period=30";
        assert_eq!(parse_totp_input(uri_encoded).unwrap(), "JBSWY3DP");
    }

    #[test]
    fn rejects_invalid_base32_and_non_totp_uri() {
        assert!(parse_totp_input("INVALID!1890").is_err());
        assert!(parse_totp_input("A").is_err());
        assert!(parse_totp_input("otpauth://hotp/Test?secret=JBSWY3DPEHPK3PXP").is_err());
        assert!(parse_totp_input("otpauth://totp/Test?issuer=GitHub").is_err());
        assert!(try_generate_totp_smooth("INVALID!1890").is_none());
        let (code, rem, frac) = try_generate_totp_smooth("JBSWY3DPEHPK3PXP").unwrap();
        assert_eq!(code.len(), 6);
        assert!(code.chars().all(|c| c.is_ascii_digit()));
        assert!((1..=30).contains(&rem));
        assert!((0.0..=1.0).contains(&frac));
    }

    #[test]
    fn formats_timestamps_in_utc() {
        assert_eq!(format_timestamp_ms(0), "—");
        // 2026-01-15 14:30:00 UTC = 1768487400000 ms
        assert_eq!(
            format_timestamp_ms(1_768_487_400_000),
            "2026-01-15 14:30 UTC"
        );
    }
}
