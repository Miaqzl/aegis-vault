use aes_gcm::{aead::Aead, aead::Payload, Aes256Gcm, KeyInit, Nonce as AesNonce};
use argon2::{Algorithm, Argon2, Params, Version};
use base64::{engine::general_purpose::STANDARD as B64, Engine as _};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use hkdf::Hkdf;
use hmac::{Hmac, Mac};
use rand::RngCore;
use serde::{Deserialize, Serialize};
use sha2::{Sha256, Sha512};
use zeroize::{Zeroize, ZeroizeOnDrop};

type HmacSha256 = Hmac<Sha256>;

#[derive(Zeroize, ZeroizeOnDrop)]
pub struct DerivedKeyRing {
    pub auth_key: [u8; 32],
    pub inner_key: [u8; 32],
    pub custom_key: [u8; 32],
    pub outer_key: [u8; 32],
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct EncryptedEnvelope {
    pub v: u8,
    pub alg: String,
    pub item_id: String,
    pub inner_nonce: String,
    pub custom_tweak: String,
    pub outer_nonce: String,
    pub ciphertext: String,
}

fn normalize_secret_key(secret_key: &str) -> String {
    secret_key
        .trim()
        .to_uppercase()
        .chars()
        .filter(|c| c.is_ascii_alphanumeric())
        .collect()
}

/// Derives isolated 256-bit keys via Argon2id (64 MiB, 3 iterations, 4 lanes) + HKDF-SHA-512.
pub fn derive_key_ring(
    master_password: &str,
    secret_key: &str,
    salt: &[u8],
) -> Result<DerivedKeyRing, String> {
    if master_password.is_empty() || secret_key.is_empty() || salt.len() < 16 {
        return Err("Invalid KDF inputs".into());
    }

    let norm_sk = normalize_secret_key(secret_key);
    let mut combined = Vec::with_capacity(master_password.len() + 10 + norm_sk.len());
    combined.extend_from_slice(master_password.as_bytes());
    combined.extend_from_slice(b"|aegis-v1|");
    combined.extend_from_slice(norm_sk.as_bytes());

    let mut salt_hasher = blake3::Hasher::new();
    salt_hasher.update(salt);
    salt_hasher.update(b"aegis-argon2-salt-v1");
    let mut kdf_salt = [0u8; 32];
    kdf_salt.copy_from_slice(salt_hasher.finalize().as_bytes());

    let params = Params::new(65536, 3, 4, Some(64)).map_err(|e| e.to_string())?;
    let argon2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
    let mut master_seed = [0u8; 64];
    argon2
        .hash_password_into(&combined, &kdf_salt, &mut master_seed)
        .map_err(|e| e.to_string())?;

    let hk = Hkdf::<Sha512>::new(Some(salt), &master_seed);
    let mut auth_key = [0u8; 32];
    let mut inner_key = [0u8; 32];
    let mut custom_key = [0u8; 32];
    let mut outer_key = [0u8; 32];

    hk.expand(b"aegis-vault:v1:auth-key", &mut auth_key).map_err(|e| e.to_string())?;
    hk.expand(b"aegis-vault:v1:xchacha-inner", &mut inner_key).map_err(|e| e.to_string())?;
    hk.expand(b"aegis-vault:v1:custom-mix", &mut custom_key).map_err(|e| e.to_string())?;
    hk.expand(b"aegis-vault:v1:aesgcm-outer", &mut outer_key).map_err(|e| e.to_string())?;

    combined.zeroize();
    kdf_salt.zeroize();
    master_seed.zeroize();

    Ok(DerivedKeyRing {
        auth_key,
        inner_key,
        custom_key,
        outer_key,
    })
}

fn derive_dynamic_sbox(key: &[u8; 32], tweak: &[u8]) -> ([u8; 256], [u8; 256]) {
    let mut sbox = [0u8; 256];
    for i in 0..256 {
        sbox[i] = i as u8;
    }

    let mut hasher = blake3::Hasher::new_keyed(key);
    hasher.update(b"aegis-custom-sbox-v1");
    hasher.update(tweak);
    let mut prng = [0u8; 512];
    hasher.finalize_xof().fill(&mut prng);

    for i in (1..256).rev() {
        let rand16 = ((prng[i * 2] as usize) << 8) | (prng[i * 2 + 1] as usize);
        let j = rand16 % (i + 1);
        sbox.swap(i, j);
    }

    let mut inv_sbox = [0u8; 256];
    for i in 0..256 {
        inv_sbox[sbox[i] as usize] = i as u8;
    }

    prng.zeroize();
    (sbox, inv_sbox)
}

fn feistel_round_mask(half: &[u8], out_len: usize, round: u8, key: &[u8; 32], tweak: &[u8]) -> Vec<u8> {
    let mut hasher = blake3::Hasher::new_keyed(key);
    hasher.update(b"aegis-feistel-v1");
    hasher.update(&[round]);
    hasher.update(tweak);
    hasher.update(half);
    let mut mask = vec![0u8; out_len];
    hasher.finalize_xof().fill(&mut mask);
    mask
}

/// CustomMix v1: Dynamic S-Box + 4-round balanced Feistel + BLAKE3 keystream whitening.
/// Byte-for-byte compatible with @aegis/crypto-core TypeScript implementation.
pub fn custom_mix_encrypt(data: &[u8], key: &[u8; 32], tweak: &[u8]) -> Vec<u8> {
    if data.is_empty() {
        return Vec::new();
    }
    let (mut sbox, mut inv_sbox) = derive_dynamic_sbox(key, tweak);
    let mut buf = data.to_vec();

    for b in buf.iter_mut() {
        *b = sbox[*b as usize];
    }

    if buf.len() >= 2 {
        let mid = buf.len() / 2;
        for r in 0..4u8 {
            let (left, right) = buf.split_at_mut(mid);
            if r % 2 == 0 {
                let mut mask = feistel_round_mask(right, left.len(), r, key, tweak);
                for (l, m) in left.iter_mut().zip(mask.iter()) {
                    *l ^= *m;
                }
                mask.zeroize();
            } else {
                let mut mask = feistel_round_mask(left, right.len(), r, key, tweak);
                for (rv, m) in right.iter_mut().zip(mask.iter()) {
                    *rv ^= *m;
                }
                mask.zeroize();
            }
        }
    }

    let mut whiten_hasher = blake3::Hasher::new_keyed(key);
    whiten_hasher.update(b"aegis-whiten-v1");
    whiten_hasher.update(tweak);
    let mut whitening = vec![0u8; buf.len()];
    whiten_hasher.finalize_xof().fill(&mut whitening);
    for (b, w) in buf.iter_mut().zip(whitening.iter()) {
        *b ^= *w;
    }

    sbox.zeroize();
    inv_sbox.zeroize();
    whitening.zeroize();
    buf
}

pub fn custom_mix_decrypt(data: &[u8], key: &[u8; 32], tweak: &[u8]) -> Vec<u8> {
    if data.is_empty() {
        return Vec::new();
    }
    let (mut sbox, mut inv_sbox) = derive_dynamic_sbox(key, tweak);
    let mut buf = data.to_vec();

    let mut whiten_hasher = blake3::Hasher::new_keyed(key);
    whiten_hasher.update(b"aegis-whiten-v1");
    whiten_hasher.update(tweak);
    let mut whitening = vec![0u8; buf.len()];
    whiten_hasher.finalize_xof().fill(&mut whitening);
    for (b, w) in buf.iter_mut().zip(whitening.iter()) {
        *b ^= *w;
    }

    if buf.len() >= 2 {
        let mid = buf.len() / 2;
        for r in (0..4u8).rev() {
            let (left, right) = buf.split_at_mut(mid);
            if r % 2 == 0 {
                let mut mask = feistel_round_mask(right, left.len(), r, key, tweak);
                for (l, m) in left.iter_mut().zip(mask.iter()) {
                    *l ^= *m;
                }
                mask.zeroize();
            } else {
                let mut mask = feistel_round_mask(left, right.len(), r, key, tweak);
                for (rv, m) in right.iter_mut().zip(mask.iter()) {
                    *rv ^= *m;
                }
                mask.zeroize();
            }
        }
    }

    for b in buf.iter_mut() {
        *b = inv_sbox[*b as usize];
    }

    sbox.zeroize();
    inv_sbox.zeroize();
    whitening.zeroize();
    buf
}

pub fn encrypt_envelope(
    plaintext_json: &str,
    item_id: &str,
    keys: &DerivedKeyRing,
) -> Result<EncryptedEnvelope, String> {
    let mut rng = rand::thread_rng();
    let mut inner_nonce = [0u8; 24];
    let mut custom_tweak = [0u8; 24];
    let mut outer_nonce = [0u8; 12];
    rng.fill_bytes(&mut inner_nonce);
    rng.fill_bytes(&mut custom_tweak);
    rng.fill_bytes(&mut outer_nonce);

    let inner_nonce_b64 = B64.encode(inner_nonce);
    let custom_tweak_b64 = B64.encode(custom_tweak);
    let outer_nonce_b64 = B64.encode(outer_nonce);

    let inner_aad = format!("aegis-envelope:v1:inner:{}:{}", item_id, inner_nonce_b64);
    let xchacha = XChaCha20Poly1305::new((&keys.inner_key).into());
    let mut layer1 = xchacha
        .encrypt(
            XNonce::from_slice(&inner_nonce),
            Payload {
                msg: plaintext_json.as_bytes(),
                aad: inner_aad.as_bytes(),
            },
        )
        .map_err(|_| "Layer 1 encryption failed".to_string())?;

    let mut layer2 = custom_mix_encrypt(&layer1, &keys.custom_key, &custom_tweak);

    let outer_aad = format!(
        "aegis-envelope:v1:outer:{}:{}.{}.{}",
        item_id, inner_nonce_b64, custom_tweak_b64, outer_nonce_b64
    );
    let aes = Aes256Gcm::new((&keys.outer_key).into());
    let layer3 = aes
        .encrypt(
            AesNonce::from_slice(&outer_nonce),
            Payload {
                msg: &layer2,
                aad: outer_aad.as_bytes(),
            },
        )
        .map_err(|_| "Layer 3 encryption failed".to_string())?;

    layer1.zeroize();
    layer2.zeroize();

    Ok(EncryptedEnvelope {
        v: 1,
        alg: "XCHACHA20P1305+CUSTOMMIX+AES256GCM".into(),
        item_id: item_id.into(),
        inner_nonce: inner_nonce_b64,
        custom_tweak: custom_tweak_b64,
        outer_nonce: outer_nonce_b64,
        ciphertext: B64.encode(layer3),
    })
}

pub fn decrypt_envelope(env: &EncryptedEnvelope, keys: &DerivedKeyRing) -> Result<String, String> {
    decrypt_envelope_for_item(env, &env.item_id, keys)
}

/// Strictly authenticates and decrypts an envelope, binding `expected_item_id == env.item_id`
/// to prevent cross-item transplant attacks.
pub fn decrypt_envelope_for_item(
    env: &EncryptedEnvelope,
    expected_item_id: &str,
    keys: &DerivedKeyRing,
) -> Result<String, String> {
    if env.v != 1 || env.alg != "XCHACHA20P1305+CUSTOMMIX+AES256GCM" {
        return Err("Unsupported envelope version or algorithm".into());
    }
    if expected_item_id.is_empty() || env.item_id != expected_item_id {
        return Err("Envelope itemId mismatch".into());
    }

    let inner_nonce = B64.decode(&env.inner_nonce).map_err(|e| e.to_string())?;
    let custom_tweak = B64.decode(&env.custom_tweak).map_err(|e| e.to_string())?;
    let outer_nonce = B64.decode(&env.outer_nonce).map_err(|e| e.to_string())?;
    let layer3 = B64.decode(&env.ciphertext).map_err(|e| e.to_string())?;

    if inner_nonce.len() != 24
        || custom_tweak.len() != 24
        || outer_nonce.len() != 12
        || layer3.len() < 32
    {
        return Err("Malformed envelope parameters".into());
    }

    let outer_aad = format!(
        "aegis-envelope:v1:outer:{}:{}.{}.{}",
        expected_item_id, env.inner_nonce, env.custom_tweak, env.outer_nonce
    );
    let aes = Aes256Gcm::new((&keys.outer_key).into());
    let mut layer2 = aes
        .decrypt(
            AesNonce::from_slice(&outer_nonce),
            Payload {
                msg: &layer3,
                aad: outer_aad.as_bytes(),
            },
        )
        .map_err(|_| "Authentication failed (outer AES-256-GCM)".to_string())?;

    let mut layer1 = custom_mix_decrypt(&layer2, &keys.custom_key, &custom_tweak);
    layer2.zeroize();

    let inner_aad = format!("aegis-envelope:v1:inner:{}:{}", expected_item_id, env.inner_nonce);
    let xchacha = XChaCha20Poly1305::new((&keys.inner_key).into());
    let mut plaintext = xchacha
        .decrypt(
            XNonce::from_slice(&inner_nonce),
            Payload {
                msg: &layer1,
                aad: inner_aad.as_bytes(),
            },
        )
        .map_err(|_| {
            layer1.zeroize();
            "Authentication failed (inner XChaCha20-Poly1305)".to_string()
        })?;
    layer1.zeroize();

    let out = String::from_utf8(plaintext.clone()).map_err(|e| {
        plaintext.zeroize();
        e.to_string()
    })?;
    plaintext.zeroize();
    Ok(out)
}

/// Computes server-safe registration verifier from auth_key (identical to @aegis/crypto-core).
pub fn compute_auth_verifier(auth_key: &[u8; 32], email: &str) -> String {
    let mut hasher = blake3::Hasher::new_keyed(auth_key);
    hasher.update(b"aegis-auth-verifier:");
    hasher.update(email.trim().to_lowercase().as_bytes());
    B64.encode(hasher.finalize().as_bytes())
}

/// Signs a server login challenge using HMAC-SHA-256 (identical to @aegis/crypto-core & CF Worker).
pub fn sign_auth_challenge(auth_key: &[u8; 32], email: &str, challenge: &str) -> Result<String, String> {
    let verifier = compute_auth_verifier(auth_key, email);
    let mut mac = <HmacSha256 as Mac>::new_from_slice(verifier.as_bytes()).map_err(|e| e.to_string())?;
    mac.update(format!("aegis-challenge:{}", challenge).as_bytes());
    Ok(B64.encode(mac.finalize().into_bytes()))
}
