use base64::{engine::general_purpose::URL_SAFE_NO_PAD as B64URL, Engine as _};
use rand::RngCore;
use zeroize::Zeroize;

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
        for i in 0..255 {
            exp[i] = x;
            log[x as usize] = i as u8;
            let hi = x & 0x80;
            let x2 = (x << 1) ^ if hi != 0 { 0x1b } else { 0 };
            x = x2 ^ x;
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
        self.exp[(self.log[a as usize] as usize + 255 - self.log[b as usize] as usize) % 255]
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

pub fn combine_shares(s1: &str, s2: &str) -> Result<String, String> {
    let parse = |raw: &str| -> Result<(u8, Vec<u8>), String> {
        let trimmed = raw.trim();
        let rest = trimmed
            .strip_prefix("AEGIS-SHARD-")
            .ok_or_else(|| "无效的碎片前缀".to_string())?;
        let parts: Vec<&str> = rest.splitn(3, '-').collect();
        if parts.len() != 3 {
            return Err("碎片格式不正确".into());
        }
        let x: u8 = parts[0]
            .split("OF")
            .next()
            .and_then(|n| n.parse().ok())
            .ok_or_else(|| "无效的碎片编号".to_string())?;
        let bytes = B64URL.decode(parts[2]).map_err(|_| "碎片解码失败".to_string())?;
        Ok((x, bytes))
    };

    let (x1, y1) = parse(s1)?;
    let (x2, y2) = parse(s2)?;
    if x1 == x2 {
        return Err("两份碎片编号相同，请提供不同的碎片".into());
    }
    if y1.len() != y2.len() {
        return Err("碎片长度不匹配".into());
    }

    let gf = Gf256::new();
    let b1 = gf.div(x2, x1 ^ x2);
    let b2 = gf.div(x1, x2 ^ x1);
    let mut out = vec![0u8; y1.len()];
    for i in 0..y1.len() {
        out[i] = gf.mul(y1[i], b1) ^ gf.mul(y2[i], b2);
    }
    let res = String::from_utf8(out.clone()).map_err(|_| "还原结果不是有效 UTF-8".to_string())?;
    out.zeroize();
    Ok(res)
}
