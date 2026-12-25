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
