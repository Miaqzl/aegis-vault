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

/// RFC 6238 TOTP returning `(6-digit code, whole seconds left, smooth 0.0..=1.0 remaining fraction)`.
pub fn generate_totp_smooth(secret_base32: &str) -> (String, u64, f32) {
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
        return ("------".into(), 30, 1.0);
    }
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
    (code, rem_secs, frac)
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
