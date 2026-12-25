use aes_gcm::{aead::Aead, aead::Payload, Aes256Gcm, KeyInit, Nonce as AesNonce};
use argon2::{Algorithm, Argon2, Params, Version};
use base64::{engine::general_purpose::STANDARD as B64, Engine as _};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use hkdf::Hkdf;
use hmac::{Hmac, Mac};
use rand::RngCore;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256, Sha512};
use x25519_dalek::{PublicKey as X25519PublicKey, StaticSecret as X25519StaticSecret};
use zeroize::{Zeroize, ZeroizeOnDrop};

type HmacSha256 = Hmac<Sha256>;

#[derive(Zeroize, ZeroizeOnDrop)]
pub struct DerivedKeyRing {
    pub auth_key: [u8; 32],
    pub inner_key: [u8; 32],
    pub custom_key: [u8; 32],
    pub outer_key: [u8; 32],
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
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
/// to prevent cross-item transplant attacks, validating exact canonical nonce/tweak byte lengths
/// prior to slicing (preventing malformed-input panics), and returning a single unified error
/// message so no layer-distinguishing oracle is exposed.
pub fn decrypt_envelope_for_item(
    env: &EncryptedEnvelope,
    expected_item_id: &str,
    keys: &DerivedKeyRing,
) -> Result<String, String> {
    const UNIFIED_ERR: &str = "解密认证失败";

    if env.v != 1
        || env.alg != "XCHACHA20P1305+CUSTOMMIX+AES256GCM"
        || expected_item_id.is_empty()
        || env.item_id != expected_item_id
    {
        return Err(UNIFIED_ERR.into());
    }

    let inner_nonce = B64.decode(&env.inner_nonce).map_err(|_| UNIFIED_ERR.to_string())?;
    let custom_tweak = B64.decode(&env.custom_tweak).map_err(|_| UNIFIED_ERR.to_string())?;
    let outer_nonce = B64.decode(&env.outer_nonce).map_err(|_| UNIFIED_ERR.to_string())?;
    let layer3 = B64.decode(&env.ciphertext).map_err(|_| UNIFIED_ERR.to_string())?;

    // Strict canonical Base64 + exact length checks (24B XChaCha nonce, 24B tweak, 12B GCM nonce, >=32B tags)
    if inner_nonce.len() != 24
        || custom_tweak.len() != 24
        || outer_nonce.len() != 12
        || layer3.len() < 32
        || B64.encode(&inner_nonce) != env.inner_nonce
        || B64.encode(&custom_tweak) != env.custom_tweak
        || B64.encode(&outer_nonce) != env.outer_nonce
        || B64.encode(&layer3) != env.ciphertext
    {
        return Err(UNIFIED_ERR.into());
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
        .map_err(|_| UNIFIED_ERR.to_string())?;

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
            UNIFIED_ERR.to_string()
        })?;
    layer1.zeroize();

    let out = String::from_utf8(plaintext.clone()).map_err(|_| {
        plaintext.zeroize();
        UNIFIED_ERR.to_string()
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

/// Computes canonical SHA-256 digest of a standard 3-layer approval action envelope.
/// Bound into `aegis-approval-v2` HMAC so a compromised relay CANNOT swap what action Android sees.
pub fn compute_envelope_action_digest(env: &EncryptedEnvelope) -> String {
    let canonical = format!(
        "env-v1|{}|{}|{}|{}|{}",
        env.item_id, env.inner_nonce, env.custom_tweak, env.outer_nonce, env.ciphertext
    );
    B64.encode(Sha256::digest(canonical.as_bytes()))
}

/// Computes canonical SHA-256 digest of an X25519 remote login request envelope.
pub fn compute_remote_login_action_digest(win_pub_b64: &str, hmac_sig: &str) -> String {
    let canonical = format!("x25519-login-v1|{}|{}", win_pub_b64.trim(), hmac_sig.trim());
    B64.encode(Sha256::digest(canonical.as_bytes()))
}

/// Computes canonical SHA-256 digest of the approver's optional response payload (e.g. X25519 wrapped keys).
pub fn compute_payload_digest(payload: Option<&str>) -> String {
    B64.encode(Sha256::digest(payload.unwrap_or("").as_bytes()))
}

/// Cryptographically verifies an Android phone approval decision (v2) signed with `auth_key`,
/// strictly binding requestId, challengeNonce, decision, actionDigest, AND payloadDigest.
pub fn verify_approval_signature_v2(
    auth_key: &[u8; 32],
    request_id: &str,
    challenge_nonce: &str,
    decision: &str,
    action_digest: &str,
    payload_digest: &str,
    signature_b64: &str,
) -> bool {
    let Ok(sig_bytes) = B64.decode(signature_b64.trim()) else {
        return false;
    };
    let Ok(mut mac) = <HmacSha256 as Mac>::new_from_slice(auth_key) else {
        return false;
    };
    mac.update(
        format!(
            "aegis-approval-v2|{}|{}|{}|{}|{}",
            request_id, challenge_nonce, decision, action_digest, payload_digest
        )
        .as_bytes(),
    );
    mac.verify_slice(&sig_bytes).is_ok()
}

/// Computes tamper-evident HMAC-SHA-256 (v2) over local security policy & sync endpoint,
/// preventing disk tampering of `require_phone_approval` OR redirecting `server_url`.
pub fn compute_meta_policy_mac(
    auth_key: &[u8; 32],
    email: &str,
    salt_b64: &str,
    server_url: &str,
    require_phone_approval: bool,
) -> String {
    let Ok(mut mac) = <HmacSha256 as Mac>::new_from_slice(auth_key) else {
        return String::new();
    };
    mac.update(
        format!(
            "aegis-meta-policy-v2|{}|{}|{}|{}",
            email.trim().to_lowercase(),
            salt_b64,
            server_url.trim().trim_end_matches('/'),
            if require_phone_approval { "1" } else { "0" }
        )
        .as_bytes(),
    );
    B64.encode(mac.finalize().into_bytes())
}

pub fn verify_meta_policy_mac(
    auth_key: &[u8; 32],
    email: &str,
    salt_b64: &str,
    server_url: &str,
    require_phone_approval: bool,
    mac_b64: &str,
    default_url: &str,
) -> bool {
    let Ok(sig_bytes) = B64.decode(mac_b64.trim()) else {
        return false;
    };
    // Verify v2 MAC (binds server_url + require_phone_approval)
    if let Ok(mut mac_v2) = <HmacSha256 as Mac>::new_from_slice(auth_key) {
        mac_v2.update(
            format!(
                "aegis-meta-policy-v2|{}|{}|{}|{}",
                email.trim().to_lowercase(),
                salt_b64,
                server_url.trim().trim_end_matches('/'),
                if require_phone_approval { "1" } else { "0" }
            )
            .as_bytes(),
        );
        if mac_v2.verify_slice(&sig_bytes).is_ok() {
            return true;
        }
    }
    // Backward-compatible v1 fallback ONLY if server_url has not been redirected away from default_url
    if server_url.trim().trim_end_matches('/') == default_url.trim().trim_end_matches('/') {
        if let Ok(mut mac_v1) = <HmacSha256 as Mac>::new_from_slice(auth_key) {
            mac_v1.update(
                format!(
                    "aegis-meta-policy-v1|{}|{}|{}",
                    email.trim().to_lowercase(),
                    salt_b64,
                    if require_phone_approval { "1" } else { "0" }
                )
                .as_bytes(),
            );
            if mac_v1.verify_slice(&sig_bytes).is_ok() {
                return true;
            }
        }
    }
    false
}

/// Generates an ephemeral X25519 keypair (private 32B, public 32B) for zero-knowledge remote login handoff.
pub fn generate_x25519_keypair() -> ([u8; 32], [u8; 32]) {
    let mut priv_bytes = [0u8; 32];
    rand::thread_rng().fill_bytes(&mut priv_bytes);
    let secret = X25519StaticSecret::from(priv_bytes);
    let public = X25519PublicKey::from(&secret);
    let pub_bytes = public.to_bytes();
    (priv_bytes, pub_bytes)
}

/// Computes HMAC-SHA-256 over the ephemeral Windows X25519 public key and challenge nonce using `auth_key`.
/// Prevents even a compromised Cloudflare relay from substituting its own public key (anti-MITM).
pub fn sign_remote_login_request(
    auth_key: &[u8; 32],
    win_pub_b64: &str,
    challenge_nonce: &str,
) -> Result<String, String> {
    let mut mac = <HmacSha256 as Mac>::new_from_slice(auth_key).map_err(|e| e.to_string())?;
    mac.update(
        format!(
            "aegis-remote-login-req-v1|{}|{}",
            win_pub_b64.trim(),
            challenge_nonce.trim()
        )
        .as_bytes(),
    );
    Ok(B64.encode(mac.finalize().into_bytes()))
}

/// Unwraps the 96-byte vault key bundle (`inner_key || custom_key || outer_key`) sent by Android
/// via ephemeral X25519 ECDH + HKDF-SHA-512 + AES-256-GCM.
pub fn unwrap_remote_login_keys(
    win_priv: &[u8; 32],
    and_pub_b64: &str,
    nonce_b64: &str,
    wrapped_keys_b64: &str,
    challenge_nonce: &str,
    auth_key: [u8; 32],
) -> Result<DerivedKeyRing, String> {
    let and_pub_vec = B64
        .decode(and_pub_b64.trim())
        .map_err(|e| format!("手机端公钥解码失败: {}", e))?;
    if and_pub_vec.len() != 32 {
        return Err("手机端 X25519 公钥长度无效".into());
    }
    let mut and_pub = [0u8; 32];
    and_pub.copy_from_slice(&and_pub_vec);

    let nonce_vec = B64
        .decode(nonce_b64.trim())
        .map_err(|e| format!("Nonce 解码失败: {}", e))?;
    if nonce_vec.len() != 12 {
        return Err("AES-GCM Nonce 长度无效".into());
    }
    let ct = B64
        .decode(wrapped_keys_b64.trim())
        .map_err(|e| format!("密钥密文解码失败: {}", e))?;

    let secret = X25519StaticSecret::from(*win_priv);
    let mut shared = secret.diffie_hellman(&X25519PublicKey::from(and_pub)).to_bytes();
    if shared.iter().all(|&b| b == 0) {
        shared.zeroize();
        return Err("安全拦截：检测到无效的低阶 X25519 共享密钥".into());
    }

    let hk = Hkdf::<Sha512>::new(Some(challenge_nonce.trim().as_bytes()), &shared);
    let mut wrap_key = [0u8; 32];
    hk.expand(b"aegis-remote-login-wrap-v1", &mut wrap_key)
        .map_err(|e| e.to_string())?;
    shared.zeroize();

    let aad = format!("aegis-remote-login-aad-v1|{}", challenge_nonce.trim());
    let aes = Aes256Gcm::new((&wrap_key).into());
    let mut plain = aes
        .decrypt(
            AesNonce::from_slice(&nonce_vec),
            Payload {
                msg: &ct,
                aad: aad.as_bytes(),
            },
        )
        .map_err(|_| "端到端密钥解包认证失败（AES-256-GCM 校验未通过）".to_string())?;
    wrap_key.zeroize();

    if plain.len() != 96 {
        plain.zeroize();
        return Err("解包密钥长度异常".into());
    }

    let mut inner_key = [0u8; 32];
    let mut custom_key = [0u8; 32];
    let mut outer_key = [0u8; 32];
    inner_key.copy_from_slice(&plain[0..32]);
    custom_key.copy_from_slice(&plain[32..64]);
    outer_key.copy_from_slice(&plain[64..96]);
    plain.zeroize();

    Ok(DerivedKeyRing {
        auth_key,
        inner_key,
        custom_key,
        outer_key,
    })
}

/// Computes a memory-hard Argon2id (16 MiB, t=2, p=1) verifier for the optional Duress Password.
/// Stored in `vault_meta.json` without ever revealing the duress password itself.
pub fn compute_duress_hash(duress_pw: &str, salt_b64: &str) -> Result<String, String> {
    let mut salt_hasher = Sha256::new();
    salt_hasher.update(b"aegis-duress-salt-v1|");
    salt_hasher.update(salt_b64.as_bytes());
    let derived_salt = salt_hasher.finalize();
    let params = Params::new(16384, 2, 1, Some(32)).map_err(|e| e.to_string())?;
    let argon2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
    let mut out = [0u8; 32];
    argon2
        .hash_password_into(duress_pw.as_bytes(), &derived_salt[..16], &mut out)
        .map_err(|e| e.to_string())?;
    let encoded = B64.encode(out);
    out.zeroize();
    Ok(encoded)
}

/// Constant-time verification of a candidate password against the stored Duress Password hash.
pub fn verify_duress_password(input_pw: &str, salt_b64: &str, expected_hash: &str) -> bool {
    if expected_hash.trim().is_empty() || input_pw.is_empty() {
        return false;
    }
    let Ok(cand) = compute_duress_hash(input_pw, salt_b64) else {
        return false;
    };
    let a = cand.as_bytes();
    let b = expected_hash.trim().as_bytes();
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (x, y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cross_platform_kdf_and_envelope_vector() {
        let mut salt = [0u8; 32];
        for i in 0..32 {
            salt[i] = (i + 5) as u8;
        }
        let ring = derive_key_ring("MyStrongPass123!", "A3-ABCDEF-123456-GHIJKL-789012-MNOPQR", &salt).unwrap();
        assert_eq!(B64.encode(ring.auth_key), "uqkzHTW1WRooaqJlwu0TW+UX3Xgq+xs4i8wV34UKm+E=");
        assert_eq!(B64.encode(ring.inner_key), "BSoNi7dQNPEtlqcZH/Sg2H4t/rcWhv+Ow4MYz6/6XMw=");
        assert_eq!(B64.encode(ring.custom_key), "6N9dTqrRuAhYev7/jRRagohfj/fXMn+cug+dBhvP/cs=");
        assert_eq!(B64.encode(ring.outer_key), "WEnow/JPTicTFJBuscy7pPHakcV//tA6qqCHipGs/2w=");
        let env = encrypt_envelope("{\"id\":\"svc1\",\"title\":\"GitHub\"}", "svc1", &ring).unwrap();
        println!("RUST_ENV_JSON={}", serde_json::to_string(&env).unwrap());
        let dec = decrypt_envelope(&env, &ring).unwrap();
        assert_eq!(dec, "{\"id\":\"svc1\",\"title\":\"GitHub\"}");
    }

    #[test]
    fn x25519_remote_login_deterministic_vector() {
        let mut win_priv = [0u8; 32];
        let mut and_priv = [0u8; 32];
        for i in 0..32 {
            win_priv[i] = (i + 1) as u8;
            and_priv[i] = (i + 41) as u8;
        }
        let win_pub = X25519PublicKey::from(&X25519StaticSecret::from(win_priv)).to_bytes();
        let and_pub = X25519PublicKey::from(&X25519StaticSecret::from(and_priv)).to_bytes();
        let challenge = "TEST_CHALLENGE_NONCE_123456";
        let shared = X25519StaticSecret::from(and_priv)
            .diffie_hellman(&X25519PublicKey::from(win_pub))
            .to_bytes();
        let hk = Hkdf::<Sha512>::new(Some(challenge.as_bytes()), &shared);
        let mut wrap_key = [0u8; 32];
        hk.expand(b"aegis-remote-login-wrap-v1", &mut wrap_key).unwrap();
        let nonce = [7u8; 12];
        let mut plain = [0u8; 96];
        for i in 0..96 {
            plain[i] = (i as u8).wrapping_mul(3).wrapping_add(11);
        }
        let aad = format!("aegis-remote-login-aad-v1|{}", challenge);
        let ct = Aes256Gcm::new((&wrap_key).into())
            .encrypt(AesNonce::from_slice(&nonce), Payload { msg: &plain, aad: aad.as_bytes() })
            .unwrap();
        let auth_key = [9u8; 32];
        let unwrapped = unwrap_remote_login_keys(
            &win_priv,
            &B64.encode(and_pub),
            &B64.encode(nonce),
            &B64.encode(&ct),
            challenge,
            auth_key,
        )
        .unwrap();
        assert_eq!(&unwrapped.inner_key[..], &plain[0..32]);
        assert_eq!(&unwrapped.custom_key[..], &plain[32..64]);
        assert_eq!(&unwrapped.outer_key[..], &plain[64..96]);
        println!("X25519_WIN_PUB={}", B64.encode(win_pub));
        println!("X25519_AND_PUB={}", B64.encode(and_pub));
        println!("X25519_WRAP_KEY={}", B64.encode(wrap_key));
        println!("X25519_CT={}", B64.encode(&ct));
    }

    fn test_ring(seed: u8) -> DerivedKeyRing {
        DerivedKeyRing {
            auth_key: [seed; 32],
            inner_key: [seed.wrapping_add(1); 32],
            custom_key: [seed.wrapping_add(2); 32],
            outer_key: [seed.wrapping_add(3); 32],
        }
    }

    /// Audit Acceptance Test #1: Tampering alg, v, itemId, nonces, tweak, or ciphertext all fail.
    #[test]
    fn audit_1_tamper_every_field_fails() {
        let ring = test_ring(0x11);
        let env = encrypt_envelope(r#"{"title":"GitHub"}"#, "item-A", &ring).unwrap();
        assert_eq!(decrypt_envelope_for_item(&env, "item-A", &ring).unwrap(), r#"{"title":"GitHub"}"#);

        let mut bad_v = env.clone();
        bad_v.v = 2;
        assert!(decrypt_envelope_for_item(&bad_v, "item-A", &ring).is_err());

        let mut bad_alg = env.clone();
        bad_alg.alg = "AES256GCM".into();
        assert!(decrypt_envelope_for_item(&bad_alg, "item-A", &ring).is_err());

        let mut bad_id = env.clone();
        bad_id.item_id = "item-B".into();
        assert!(decrypt_envelope_for_item(&bad_id, "item-B", &ring).is_err());

        let flip_b64 = |s: &str| {
            let mut raw = B64.decode(s).unwrap();
            raw[0] ^= 0x01;
            B64.encode(raw)
        };
        let mut bad_in = env.clone();
        bad_in.inner_nonce = flip_b64(&env.inner_nonce);
        assert!(decrypt_envelope_for_item(&bad_in, "item-A", &ring).is_err());

        let mut bad_tw = env.clone();
        bad_tw.custom_tweak = flip_b64(&env.custom_tweak);
        assert!(decrypt_envelope_for_item(&bad_tw, "item-A", &ring).is_err());

        let mut bad_out = env.clone();
        bad_out.outer_nonce = flip_b64(&env.outer_nonce);
        assert!(decrypt_envelope_for_item(&bad_out, "item-A", &ring).is_err());

        let mut bad_ct = env.clone();
        bad_ct.ciphertext = flip_b64(&env.ciphertext);
        assert!(decrypt_envelope_for_item(&bad_ct, "item-A", &ring).is_err());
    }

    /// Audit Acceptance Test #2: Cross-item envelope transplant (Item A envelope placed under Item B record) fails.
    #[test]
    fn audit_2_cross_item_transplant_fails() {
        let ring = test_ring(0x22);
        let env_a = encrypt_envelope(r#"{"title":"Bank"}"#, "item-A", &ring).unwrap();
        assert!(decrypt_envelope_for_item(&env_a, "item-B", &ring).is_err());
    }

    /// Audit Acceptance Test #3 & #4: Truncated ciphertext, flipped tag, and fresh CSPRNG nonces per encryption.
    #[test]
    fn audit_3_4_truncation_tag_flip_and_nonce_uniqueness() {
        let ring = test_ring(0x33);
        let e1 = encrypt_envelope(r#"{"pw":"same"}"#, "id-1", &ring).unwrap();
        let e2 = encrypt_envelope(r#"{"pw":"same"}"#, "id-1", &ring).unwrap();
        assert_ne!(e1.inner_nonce, e2.inner_nonce);
        assert_ne!(e1.custom_tweak, e2.custom_tweak);
        assert_ne!(e1.outer_nonce, e2.outer_nonce);
        assert_ne!(e1.ciphertext, e2.ciphertext);

        // Truncate ciphertext
        let raw = B64.decode(&e1.ciphertext).unwrap();
        let mut trunc = e1.clone();
        trunc.ciphertext = B64.encode(&raw[..raw.len() - 4]);
        assert!(decrypt_envelope_for_item(&trunc, "id-1", &ring).is_err());

        // Flip last byte (outer GCM tag)
        let mut tag_flip = e1.clone();
        let mut raw2 = raw.clone();
        let last = raw2.len() - 1;
        raw2[last] ^= 0x80;
        tag_flip.ciphertext = B64.encode(&raw2);
        assert!(decrypt_envelope_for_item(&tag_flip, "id-1", &ring).is_err());
    }

    /// Audit Acceptance Test #5: Wrong key vs corrupted outer tag vs corrupted inner layer return the EXACT same error.
    #[test]
    fn audit_5_unified_error_no_layer_oracle() {
        let ring_good = test_ring(0x44);
        let ring_wrong = test_ring(0x55);
        let env = encrypt_envelope(r#"{"secret":"ok"}"#, "id-5", &ring_good).unwrap();

        let err_wrong_key = decrypt_envelope_for_item(&env, "id-5", &ring_wrong).unwrap_err();

        let mut raw = B64.decode(&env.ciphertext).unwrap();
        raw[0] ^= 0xFF;
        let mut corrupted_outer = env.clone();
        corrupted_outer.ciphertext = B64.encode(&raw);
        let err_corrupt_outer = decrypt_envelope_for_item(&corrupted_outer, "id-5", &ring_good).unwrap_err();

        // Forge valid outer AES-GCM around corrupted inner payload to test inner Poly1305 failure error message
        let outer_aad = format!(
            "aegis-envelope:v1:outer:{}:{}.{}.{}",
            env.item_id, env.inner_nonce, env.custom_tweak, env.outer_nonce
        );
        let outer_nonce = B64.decode(&env.outer_nonce).unwrap();
        let fake_l3 = Aes256Gcm::new((&ring_good.outer_key).into())
            .encrypt(
                AesNonce::from_slice(&outer_nonce),
                Payload {
                    msg: &[0xAAu8; 32],
                    aad: outer_aad.as_bytes(),
                },
            )
            .unwrap();
        let mut corrupted_inner = env.clone();
        corrupted_inner.ciphertext = B64.encode(fake_l3);
        let err_corrupt_inner = decrypt_envelope_for_item(&corrupted_inner, "id-5", &ring_good).unwrap_err();

        assert_eq!(err_wrong_key, err_corrupt_outer);
        assert_eq!(err_wrong_key, err_corrupt_inner);
    }

    /// Audit Acceptance Test #6: Fuzzing malformed nonces, invalid Base64, empty ciphertext, non-canonical Base64 never panics.
    #[test]
    fn audit_6_malformed_fuzz_never_panics() {
        let ring = test_ring(0x66);
        let cases = vec![
            EncryptedEnvelope {
                v: 1,
                alg: "XCHACHA20P1305+CUSTOMMIX+AES256GCM".into(),
                item_id: "x".into(),
                inner_nonce: "!!!not-base64!!!".into(),
                custom_tweak: B64.encode([0u8; 24]),
                outer_nonce: B64.encode([0u8; 12]),
                ciphertext: B64.encode([0u8; 40]),
            },
            EncryptedEnvelope {
                v: 1,
                alg: "XCHACHA20P1305+CUSTOMMIX+AES256GCM".into(),
                item_id: "x".into(),
                inner_nonce: B64.encode([0u8; 99]), // oversized nonce must NOT panic!
                custom_tweak: B64.encode([0u8; 24]),
                outer_nonce: B64.encode([0u8; 3]), // undersized nonce must NOT panic!
                ciphertext: B64.encode([0u8; 40]),
            },
            EncryptedEnvelope {
                v: 1,
                alg: "XCHACHA20P1305+CUSTOMMIX+AES256GCM".into(),
                item_id: "x".into(),
                inner_nonce: B64.encode([0u8; 24]),
                custom_tweak: B64.encode([0u8; 24]),
                outer_nonce: B64.encode([0u8; 12]),
                ciphertext: B64.encode([0u8; 5]), // too short for tags
            },
            EncryptedEnvelope {
                v: 1,
                alg: "XCHACHA20P1305+CUSTOMMIX+AES256GCM\0\u{FFFF}".into(),
                item_id: "".into(),
                inner_nonce: "".into(),
                custom_tweak: "".into(),
                outer_nonce: "".into(),
                ciphertext: "".into(),
            },
        ];
        for c in cases {
            assert!(decrypt_envelope_for_item(&c, "x", &ring).is_err());
        }
    }

    /// Audit Acceptance Test #7: Tampering server_url or require_phone_approval in vault_meta.json fails MAC verification.
    #[test]
    fn audit_7_meta_policy_mac_detects_server_url_tampering() {
        let ring = test_ring(0x77);
        let default_url = "https://your-aegis-sync.workers.dev";
        let mac = compute_meta_policy_mac(&ring.auth_key, "u@example.com", "SALT123", default_url, true);
        assert!(verify_meta_policy_mac(&ring.auth_key, "u@example.com", "SALT123", default_url, true, &mac, default_url));
        // Tamper require_phone_approval -> rejected
        assert!(!verify_meta_policy_mac(&ring.auth_key, "u@example.com", "SALT123", default_url, false, &mac, default_url));
        // Tamper server_url -> rejected
        assert!(!verify_meta_policy_mac(&ring.auth_key, "u@example.com", "SALT123", "https://evil.attacker.tld", true, &mac, default_url));
    }

    /// Audit Acceptance Test #8: Approval v2 HMAC binds actionEnvelope AND approverPayload (anti-action-swap).
    #[test]
    fn audit_8_approval_v2_binds_action_and_payload() {
        let ring = test_ring(0x88);
        let env_real = encrypt_envelope(r#"{"title":"导出恢复卡"}"#, "approval:1", &ring).unwrap();
        let env_fake = encrypt_envelope(r#"{"title":"解锁电脑"}"#, "approval:2", &ring).unwrap();
        let digest_real = compute_envelope_action_digest(&env_real);
        let digest_fake = compute_envelope_action_digest(&env_fake);
        let payload = r#"{"v":1,"andPubKeyB64":"AAA","nonceB64":"BBB","wrappedKeysB64":"CCC"}"#;
        let p_digest = compute_payload_digest(Some(payload));
        let p_tampered = compute_payload_digest(Some(r#"{"v":1,"andPubKeyB64":"EVIL","nonceB64":"BBB","wrappedKeysB64":"CCC"}"#));

        let mut mac = <HmacSha256 as Mac>::new_from_slice(&ring.auth_key).unwrap();
        mac.update(format!("aegis-approval-v2|req-1|nonce-1|approved|{}|{}", digest_real, p_digest).as_bytes());
        let sig = B64.encode(mac.finalize().into_bytes());

        assert!(verify_approval_signature_v2(&ring.auth_key, "req-1", "nonce-1", "approved", &digest_real, &p_digest, &sig));
        // Swapping actionEnvelope -> REJECTED!
        assert!(!verify_approval_signature_v2(&ring.auth_key, "req-1", "nonce-1", "approved", &digest_fake, &p_digest, &sig));
        // Swapping approverPayload -> REJECTED!
        assert!(!verify_approval_signature_v2(&ring.auth_key, "req-1", "nonce-1", "approved", &digest_real, &p_tampered, &sig));
        // Deterministic cross-platform vector check for auth challenge:
        let mut salt = [0u8; 32];
        for i in 0..32 {
            salt[i] = (i + 5) as u8;
        }
        let kdf_ring = derive_key_ring("MyStrongPass123!", "A3-ABCDEF-123456-GHIJKL-789012-MNOPQR", &salt).unwrap();
        let ch_sig = sign_auth_challenge(&kdf_ring.auth_key, "vector@aegis.dev", "FIXED_CROSS_PLATFORM_CHALLENGE_2026").unwrap();
        println!("CROSS_AUTH_CHALLENGE_SIG={}", ch_sig);
        println!("APPROVAL_V2_FIXED_ACTION_DIGEST={}", compute_remote_login_action_digest("B6N8vBQgk8i3VdwbEOhstCY3StFqqFPtC9/AsrhtHHw=", "SIG123"));
    }

    #[test]
    fn active_defense_duress_hash_constant_time() {
        let salt = B64.encode([7u8; 32]);
        let h = compute_duress_hash("FakePanicPass!99", &salt).unwrap();
        assert!(verify_duress_password("FakePanicPass!99", &salt, &h));
        assert!(!verify_duress_password("RealMasterPass!99", &salt, &h));
        assert!(!verify_duress_password("FakePanicPass!99", "DIFFERENT_SALT", &h));
        assert!(!verify_duress_password("", &salt, &h));
    }
}
