use crate::i18n::{t, Lang};
use base64::{engine::general_purpose::URL_SAFE_NO_PAD as B64URL, Engine as _};
use rand::RngCore;
use std::fmt;
use zeroize::Zeroize;

#[allow(dead_code)]
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ShamirError {
    InvalidFormat,
    CorruptedStructure,
    InvalidIndex,
    DecodeFailed,
    DuplicateShares,
    LengthMismatch,
    InvalidUtf8,
}

#[allow(dead_code)]
impl ShamirError {
    pub fn localized(&self, lang: Lang) -> String {
        let key = match self {
            ShamirError::InvalidFormat => "err.shamir_invalid_format",
            ShamirError::CorruptedStructure => "err.shamir_corrupted",
            ShamirError::InvalidIndex => "err.shamir_invalid_index",
            ShamirError::DecodeFailed => "err.shamir_decode_failed",
            ShamirError::DuplicateShares => "err.shamir_duplicate",
            ShamirError::LengthMismatch => "err.shamir_length_mismatch",
            ShamirError::InvalidUtf8 => "err.shamir_invalid_utf8",
        };
        t(lang, key).to_string()
    }
}

impl fmt::Display for ShamirError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.localized(Lang::EnUs))
    }
}

impl std::error::Error for ShamirError {}

/// GF(256) Shamir's Secret Sharing (AES polynomial 0x11B) — 100% compatible with @aegis/crypto-core.
struct Gf256 {
    exp: [u8; 512],
    log: [u8; 256],
}

impl Gf256 {
    fn new() -> Self {
        let mut exp = [0u8; 512];
        let mut log = [0u8; 256];
        let mut x: u8 = 1;
        for (i, slot) in exp.iter_mut().enumerate().take(255) {
            *slot = x;
            log[x as usize] = i as u8;
            let hi = x & 0x80;
            let x2 = (x << 1) ^ if hi != 0 { 0x1b } else { 0 };
            x ^= x2;
        }
        for i in 255..512 {
            exp[i] = exp[i - 255];
        }
        Self { exp, log }
    }

    fn mul(&self, a: u8, b: u8) -> u8 {
        if a == 0 || b == 0 {
            return 0;
        }
        self.exp[self.log[a as usize] as usize + self.log[b as usize] as usize]
    }

    #[allow(dead_code)]
    fn div(&self, a: u8, b: u8) -> u8 {
        if a == 0 {
            return 0;
        }
        self.exp[self.log[a as usize] as usize + 255 - self.log[b as usize] as usize]
    }
}

pub fn split_secret_2of3(secret: &str) -> Vec<String> {
    let gf = Gf256::new();
    let mut secret_bytes = secret.as_bytes().to_vec();
    let len = secret_bytes.len();
    let mut coeff = vec![0u8; len];
    rand::thread_rng().fill_bytes(&mut coeff);

    let mut shares = Vec::with_capacity(3);
    for x in 1..=3u8 {
        let mut y = vec![0u8; len];
        for i in 0..len {
            y[i] = secret_bytes[i] ^ gf.mul(coeff[i], x);
        }
        shares.push(format!("AEGIS-SHARD-{}OF3-T2-{}", x, B64URL.encode(&y)));
        y.zeroize();
    }
    secret_bytes.zeroize();
    coeff.zeroize();
    shares
}

#[allow(dead_code)]
pub fn combine_shares(s1: &str, s2: &str) -> Result<String, ShamirError> {
    let parse = |s: &str| -> Result<(u8, Vec<u8>), ShamirError> {
        let trimmed = s.trim();
        let rest = trimmed
            .strip_prefix("AEGIS-SHARD-")
            .ok_or(ShamirError::InvalidFormat)?;
        let parts: Vec<&str> = rest.splitn(3, '-').collect();
        if parts.len() != 3 {
            return Err(ShamirError::CorruptedStructure);
        }
        let x: u8 = parts[0]
            .split("OF")
            .next()
            .and_then(|n| n.parse().ok())
            .ok_or(ShamirError::InvalidIndex)?;
        let y = B64URL
            .decode(parts[2])
            .map_err(|_| ShamirError::DecodeFailed)?;
        Ok((x, y))
    };

    let (x1, mut y1) = parse(s1)?;
    let (x2, mut y2) = parse(s2)?;
    if x1 == x2 {
        return Err(ShamirError::DuplicateShares);
    }
    if y1.len() != y2.len() {
        return Err(ShamirError::LengthMismatch);
    }
    let gf = Gf256::new();
    let denom = x1 ^ x2;
    let l1 = gf.div(x2, denom);
    let l2 = gf.div(x1, denom);
    let mut out = vec![0u8; y1.len()];
    for i in 0..y1.len() {
        out[i] = gf.mul(y1[i], l1) ^ gf.mul(y2[i], l2);
    }
    y1.zeroize();
    y2.zeroize();
    let res = String::from_utf8(out.clone()).map_err(|_| ShamirError::InvalidUtf8);
    out.zeroize();
    res
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn split_and_combine_2of3_roundtrip() {
        let secret = "A3-ABCDEF-123456-GHIJKL-789012-MNOPQR";
        let shares = split_secret_2of3(secret);
        assert_eq!(shares.len(), 3);
        assert_eq!(combine_shares(&shares[0], &shares[1]).unwrap(), secret);
        assert_eq!(combine_shares(&shares[0], &shares[2]).unwrap(), secret);
        assert_eq!(combine_shares(&shares[1], &shares[2]).unwrap(), secret);
    }
}
