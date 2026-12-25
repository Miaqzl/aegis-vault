use crate::i18n::{t, Lang};
use base64::{engine::general_purpose::URL_SAFE_NO_PAD as B64URL, Engine as _};
use rand::RngCore;
use std::fmt;
use zeroize::Zeroize;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ShamirError {
    EmptyInput,
    InvalidFormat,
    CorruptedStructure,
    InvalidIndex,
    DecodeFailed,
    DuplicateShard,
    LengthMismatch,
    InvalidUtf8,
}

impl ShamirError {
    pub fn i18n_key(self) -> &'static str {
        match self {
            ShamirError::EmptyInput => "shamir.err_empty",
            ShamirError::InvalidFormat => "shamir.err_format",
            ShamirError::CorruptedStructure => "shamir.err_structure",
            ShamirError::InvalidIndex => "shamir.err_index",
            ShamirError::DecodeFailed => "shamir.err_decode",
            ShamirError::DuplicateShard => "shamir.err_duplicate",
            ShamirError::LengthMismatch => "shamir.err_length",
            ShamirError::InvalidUtf8 => "shamir.err_utf8",
        }
    }

    #[allow(dead_code)]
    pub fn localized(&self, lang: Lang) -> String {
        t(lang, self.i18n_key()).to_string()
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

pub fn combine_shares(s1: &str, s2: &str) -> Result<String, ShamirError> {
    if s1.trim().is_empty() || s2.trim().is_empty() {
        return Err(ShamirError::EmptyInput);
    }
    let parse = |s: &str| -> Result<(u8, Vec<u8>), ShamirError> {
        let trimmed = s.trim();
        let rest = trimmed
            .strip_prefix("AEGIS-SHARD-")
            .ok_or(ShamirError::InvalidFormat)?;
        let parts: Vec<&str> = rest.splitn(3, '-').collect();
        if parts.len() != 3 || parts[2].is_empty() {
            return Err(ShamirError::CorruptedStructure);
        }
        let x: u8 = parts[0]
            .split("OF")
            .next()
            .and_then(|n| n.parse().ok())
            .filter(|&n| (1..=3).contains(&n))
            .ok_or(ShamirError::InvalidIndex)?;
        let y = B64URL
            .decode(parts[2])
            .map_err(|_| ShamirError::DecodeFailed)?;
        if y.is_empty() {
            return Err(ShamirError::CorruptedStructure);
        }
        Ok((x, y))
    };

    let (x1, mut y1) = parse(s1)?;
    let (x2, mut y2) = parse(s2)?;
    if x1 == x2 {
        y1.zeroize();
        y2.zeroize();
        return Err(ShamirError::DuplicateShard);
    }
    if y1.len() != y2.len() {
        y1.zeroize();
        y2.zeroize();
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

    #[test]
    fn combine_shares_rejects_duplicate_and_malformed_inputs() {
        let secret = "A3-ABCDEF-123456-GHIJKL-789012-MNOPQR";
        let shares = split_secret_2of3(secret);
        assert_eq!(
            combine_shares("", &shares[1]).unwrap_err(),
            ShamirError::EmptyInput
        );
        assert_eq!(
            combine_shares(&shares[0], &shares[0]).unwrap_err(),
            ShamirError::DuplicateShard
        );
        assert_eq!(
            combine_shares("NOT-A-SHARD", &shares[1]).unwrap_err(),
            ShamirError::InvalidFormat
        );
        assert_eq!(
            combine_shares("AEGIS-SHARD-1OF3-T2-!!!invalid!!!", &shares[1]).unwrap_err(),
            ShamirError::DecodeFailed
        );
        let short_shares = split_secret_2of3("A3-SHORT");
        assert_eq!(
            combine_shares(&shares[0], &short_shares[1]).unwrap_err(),
            ShamirError::LengthMismatch
        );
    }
}
