use aes_gcm::{aead::Aead, aead::Payload, Aes256Gcm, KeyInit, Nonce as AesNonce};
use aes_gcm_siv::{Aes256GcmSiv, Nonce as SivNonce};
use argon2::{Algorithm, Argon2, Params, Version};
use base64::{engine::general_purpose::STANDARD as B64, Engine as _};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use ed25519_dalek::{Signer, SigningKey};
use hkdf::Hkdf;
use hmac::{Hmac, Mac};
use rand::RngCore;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256, Sha512};
use x25519_dalek::{PublicKey as X25519PublicKey, StaticSecret as X25519StaticSecret};
use zeroize::{Zeroize, ZeroizeOnDrop};

type HmacSha256 = Hmac<Sha256>;

/// Keys derived directly from (Master Password + Local 256-bit Secret Key + Salt).
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct MasterDerivedKeys {
    /// 32-byte Ed25519 private signing seed (NEVER sent to server)
    pub auth_ed25519_seed: [u8; 32],
    /// 32-byte Ed25519 public key (stored on Cloudflare; NOT password-equivalent)
    pub auth_pubkey: [u8; 32],
    /// 32-byte symmetric HMAC key for device-to-device anti-MITM approval binding
    pub approval_mac_key: [u8; 32],
    /// 32-byte Key Encryption Key used exclusively to wrap/unwrap the random VaultKey
    pub kek: [u8; 32],
}

/// Active unlocked runtime key ring (96 bytes total, sealed in Win32 ProtectedRamBuffer).
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct VaultKeyRing {
    pub auth_ed25519_seed: [u8; 32],
    pub approval_mac_key: [u8; 32],
    /// Random 256-bit Data Encryption Key (DEK) decoupled from master password
    pub vault_key: [u8; 32],
}

impl VaultKeyRing {
    pub const BYTE_LEN: usize = 96;

    pub fn to_bytes(&self) -> [u8; Self::BYTE_LEN] {
        let mut raw = [0u8; Self::BYTE_LEN];
        raw[0..32].copy_from_slice(&self.auth_ed25519_seed);
        raw[32..64].copy_from_slice(&self.approval_mac_key);
        raw[64..96].copy_from_slice(&self.vault_key);
        raw
    }

    pub fn from_bytes(raw: &[u8]) -> Result<Self, String> {
        if raw.len() != Self::BYTE_LEN {
            return Err("Invalid VaultKeyRing length".into());
        }
        let mut auth_ed25519_seed = [0u8; 32];
        let mut approval_mac_key = [0u8; 32];
        let mut vault_key = [0u8; 32];
        auth_ed25519_seed.copy_from_slice(&raw[0..32]);
        approval_mac_key.copy_from_slice(&raw[32..64]);
        vault_key.copy_from_slice(&raw[64..96]);
        Ok(Self {
            auth_ed25519_seed,
            approval_mac_key,
            vault_key,
        })
    }
}

/// Device-only passwordless login credentials (64 bytes sealed in DPAPI `ak.dpapi`).
/// Contains ZERO vault decryption keys (`vault_key` / `kek`).
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct AuthOnlyBundle {
    pub auth_ed25519_seed: [u8; 32],
    pub approval_mac_key: [u8; 32],
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct WrappedVaultKey {
    pub v: u8,
    pub alg: String,
    pub nonce: String,
    pub ciphertext: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct EncryptedEnvelope {
    pub v: u8,
    pub alg: String,
    pub item_id: String,
    pub inner_nonce: String,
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

/// AegisVault v2 KDF: Argon2id (64 MiB, t=3, p=4) + HKDF-SHA-512 domain separation.
/// Byte-for-byte compatible with @aegis/crypto-core v2 and Android Kotlin AegisCrypto v2.
pub fn derive_master_keys(
    master_password: &str,
    secret_key: &str,
    salt: &[u8],
) -> Result<MasterDerivedKeys, String> {
    if master_password.is_empty() || secret_key.is_empty() || salt.len() < 16 {
        return Err("Invalid KDF inputs".into());
    }

    let norm_sk = normalize_secret_key(secret_key);
    let mut combined = Vec::with_capacity(master_password.len() + 10 + norm_sk.len());
    combined.extend_from_slice(master_password.as_bytes());
    combined.extend_from_slice(b"|aegis-v2|");
    combined.extend_from_slice(norm_sk.as_bytes());

    let mut salt_hasher = blake3::Hasher::new();
    salt_hasher.update(salt);
    salt_hasher.update(b"aegis-argon2-salt-v2");
    let mut kdf_salt = [0u8; 32];
    kdf_salt.copy_from_slice(salt_hasher.finalize().as_bytes());

    let params = Params::new(65536, 3, 4, Some(64)).map_err(|e| e.to_string())?;
    let argon2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
    let mut master_seed = [0u8; 64];
    argon2
        .hash_password_into(&combined, &kdf_salt, &mut master_seed)
        .map_err(|e| e.to_string())?;

    let hk = Hkdf::<Sha512>::new(Some(salt), &master_seed);
    let mut auth_ed25519_seed = [0u8; 32];
    let mut approval_mac_key = [0u8; 32];
    let mut kek = [0u8; 32];

    hk.expand(b"aegis-vault:v2:auth-ed25519", &mut auth_ed25519_seed)
        .map_err(|e| e.to_string())?;
    hk.expand(b"aegis-vault:v2:approval-mac", &mut approval_mac_key)
        .map_err(|e| e.to_string())?;
    hk.expand(b"aegis-vault:v2:vault-kek", &mut kek)
        .map_err(|e| e.to_string())?;

    let signing = SigningKey::from_bytes(&auth_ed25519_seed);
    let auth_pubkey = signing.verifying_key().to_bytes();

    combined.zeroize();
    kdf_salt.zeroize();
    master_seed.zeroize();

    Ok(MasterDerivedKeys {
        auth_ed25519_seed,
        auth_pubkey,
        approval_mac_key,
        kek,
    })
}

pub fn generate_vault_key() -> [u8; 32] {
    let mut vk = [0u8; 32];
    rand::thread_rng().fill_bytes(&mut vk);
    vk
}

pub fn wrap_vault_key(
    vault_key: &[u8; 32],
    kek: &[u8; 32],
    email: &str,
) -> Result<WrappedVaultKey, String> {
    let mut nonce = [0u8; 24];
    rand::thread_rng().fill_bytes(&mut nonce);
    let aad = format!("aegis-vault:v2:wrap-vk|{}", email.trim().to_lowercase());
    let cipher = XChaCha20Poly1305::new(kek.into());
    let ct = cipher
        .encrypt(
            XNonce::from_slice(&nonce),
            Payload {
                msg: vault_key.as_slice(),
                aad: aad.as_bytes(),
            },
        )
        .map_err(|_| "VaultKey 封装失败".to_string())?;
    Ok(WrappedVaultKey {
        v: 2,
        alg: "XCHACHA20P1305".into(),
        nonce: B64.encode(nonce),
        ciphertext: B64.encode(ct),
    })
}

pub fn unwrap_vault_key(
    wrapped: &WrappedVaultKey,
    kek: &[u8; 32],
    email: &str,
) -> Result<[u8; 32], String> {
    if wrapped.v != 2 || wrapped.alg != "XCHACHA20P1305" {
        return Err("不支持的 VaultKey 封装格式".into());
    }
    let nonce = B64
        .decode(&wrapped.nonce)
        .map_err(|_| "VaultKey Nonce 解码失败".to_string())?;
    let ct = B64
        .decode(&wrapped.ciphertext)
        .map_err(|_| "VaultKey 密文解码失败".to_string())?;
    if nonce.len() != 24
        || ct.len() != 48
        || B64.encode(&nonce) != wrapped.nonce
        || B64.encode(&ct) != wrapped.ciphertext
    {
        return Err("VaultKey 封装长度或编码无效".into());
    }
    let aad = format!("aegis-vault:v2:wrap-vk|{}", email.trim().to_lowercase());
    let cipher = XChaCha20Poly1305::new(kek.into());
    let mut plain = cipher
        .decrypt(
            XNonce::from_slice(&nonce),
            Payload {
                msg: &ct,
                aad: aad.as_bytes(),
            },
        )
        .map_err(|_| "主密码或 Secret Key 错误（VaultKey 解包失败）".to_string())?;
    if plain.len() != 32 {
        plain.zeroize();
        return Err("解包 VaultKey 长度异常".into());
    }
    let mut vk = [0u8; 32];
    vk.copy_from_slice(&plain);
    plain.zeroize();
    Ok(vk)
}

fn derive_item_keys(vault_key: &[u8; 32], item_id: &str) -> Result<([u8; 32], [u8; 32]), String> {
    let hk = Hkdf::<Sha512>::new(Some(item_id.as_bytes()), vault_key);
    let mut inner_key = [0u8; 32];
    let mut outer_key = [0u8; 32];
    hk.expand(b"aegis-vault:v2:item-xchacha", &mut inner_key)
        .map_err(|e| e.to_string())?;
    hk.expand(b"aegis-vault:v2:item-aes-gcm-siv", &mut outer_key)
        .map_err(|e| e.to_string())?;
    Ok((inner_key, outer_key))
}

/// Encrypts a JSON payload using pure-standard dual-AEAD cascade (v2):
/// Layer 1 (Inner): XChaCha20-Poly1305 (24B nonce)
/// Layer 2 (Outer): AES-256-GCM-SIV (RFC 8452, 12B nonce, nonce-misuse resistant)
pub fn encrypt_envelope(
    plaintext_json: &str,
    item_id: &str,
    keys: &VaultKeyRing,
) -> Result<EncryptedEnvelope, String> {
    if item_id.is_empty() {
        return Err("item_id is required".into());
    }
    let (mut inner_key, mut outer_key) = derive_item_keys(&keys.vault_key, item_id)?;

    let mut rng = rand::thread_rng();
    let mut inner_nonce = [0u8; 24];
    let mut outer_nonce = [0u8; 12];
    rng.fill_bytes(&mut inner_nonce);
    rng.fill_bytes(&mut outer_nonce);

    let inner_nonce_b64 = B64.encode(inner_nonce);
    let outer_nonce_b64 = B64.encode(outer_nonce);

    let inner_aad = format!("aegis-envelope:v2:inner:{}:{}", item_id, inner_nonce_b64);
    let xchacha = XChaCha20Poly1305::new((&inner_key).into());
    let mut layer1 = xchacha
        .encrypt(
            XNonce::from_slice(&inner_nonce),
            Payload {
                msg: plaintext_json.as_bytes(),
                aad: inner_aad.as_bytes(),
            },
        )
        .map_err(|_| {
            inner_key.zeroize();
            outer_key.zeroize();
            "Layer 1 encryption failed".to_string()
        })?;

    let outer_aad = format!(
        "aegis-envelope:v2:outer:{}:{}.{}",
        item_id, inner_nonce_b64, outer_nonce_b64
    );
    let gcmsiv = Aes256GcmSiv::new((&outer_key).into());
    let layer2 = gcmsiv
        .encrypt(
            SivNonce::from_slice(&outer_nonce),
            Payload {
                msg: &layer1,
                aad: outer_aad.as_bytes(),
            },
        )
        .map_err(|_| {
            layer1.zeroize();
            inner_key.zeroize();
            outer_key.zeroize();
            "Layer 2 encryption failed".to_string()
        })?;

    layer1.zeroize();
    inner_key.zeroize();
    outer_key.zeroize();

    Ok(EncryptedEnvelope {
        v: 2,
        alg: "XCHACHA20P1305+AES256GCMSIV".into(),
        item_id: item_id.into(),
        inner_nonce: inner_nonce_b64,
        outer_nonce: outer_nonce_b64,
        ciphertext: B64.encode(layer2),
    })
}

/// Strictly authenticates and decrypts a v2 dual-AEAD envelope, binding `expected_item_id == env.item_id`
/// and returning a single unified error message so no layer-distinguishing oracle is exposed.
pub fn decrypt_envelope_for_item(
    env: &EncryptedEnvelope,
    expected_item_id: &str,
    keys: &VaultKeyRing,
) -> Result<String, String> {
    const UNIFIED_ERR: &str = "解密认证失败";

    if env.v != 2
        || env.alg != "XCHACHA20P1305+AES256GCMSIV"
        || expected_item_id.is_empty()
        || env.item_id != expected_item_id
    {
        return Err(UNIFIED_ERR.into());
    }

    let inner_nonce = B64
        .decode(&env.inner_nonce)
        .map_err(|_| UNIFIED_ERR.to_string())?;
    let outer_nonce = B64
        .decode(&env.outer_nonce)
        .map_err(|_| UNIFIED_ERR.to_string())?;
    let layer2 = B64
        .decode(&env.ciphertext)
        .map_err(|_| UNIFIED_ERR.to_string())?;

    if inner_nonce.len() != 24
        || outer_nonce.len() != 12
        || layer2.len() < 32
        || B64.encode(&inner_nonce) != env.inner_nonce
        || B64.encode(&outer_nonce) != env.outer_nonce
        || B64.encode(&layer2) != env.ciphertext
    {
        return Err(UNIFIED_ERR.into());
    }

    let (mut inner_key, mut outer_key) =
        derive_item_keys(&keys.vault_key, expected_item_id).map_err(|_| UNIFIED_ERR.to_string())?;

    let outer_aad = format!(
        "aegis-envelope:v2:outer:{}:{}.{}",
        expected_item_id, env.inner_nonce, env.outer_nonce
    );
    let gcmsiv = Aes256GcmSiv::new((&outer_key).into());
    let mut layer1 = gcmsiv
        .decrypt(
            SivNonce::from_slice(&outer_nonce),
            Payload {
                msg: &layer2,
                aad: outer_aad.as_bytes(),
            },
        )
        .map_err(|_| {
            inner_key.zeroize();
            outer_key.zeroize();
            UNIFIED_ERR.to_string()
        })?;
    outer_key.zeroize();

    let inner_aad = format!(
        "aegis-envelope:v2:inner:{}:{}",
        expected_item_id, env.inner_nonce
    );
    let xchacha = XChaCha20Poly1305::new((&inner_key).into());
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
            inner_key.zeroize();
            UNIFIED_ERR.to_string()
        })?;
    layer1.zeroize();
    inner_key.zeroize();

    let out = String::from_utf8(plaintext.clone()).map_err(|_| {
        plaintext.zeroize();
        UNIFIED_ERR.to_string()
    })?;
    plaintext.zeroize();
    Ok(out)
}

/// Returns Base64-encoded 32-byte raw Ed25519 public key for server registration.
pub fn auth_pubkey_b64(auth_ed25519_seed: &[u8; 32]) -> String {
    let sk = SigningKey::from_bytes(auth_ed25519_seed);
    B64.encode(sk.verifying_key().to_bytes())
}

/// Signs a zero-knowledge Ed25519 login challenge.
/// Byte-for-byte compatible with Cloudflare Worker WebCrypto Ed25519 and Android BouncyCastle Ed25519.
pub fn sign_auth_challenge(
    auth_ed25519_seed: &[u8; 32],
    email: &str,
    challenge: &str,
) -> Result<String, String> {
    let sk = SigningKey::from_bytes(auth_ed25519_seed);
    let msg = format!(
        "aegis-auth-v2|{}|{}",
        email.trim().to_lowercase(),
        challenge
    );
    let sig = sk.sign(msg.as_bytes());
    Ok(B64.encode(sig.to_bytes()))
}

pub fn compute_remote_login_action_digest(win_pub_b64: &str, hmac_sig: &str) -> String {
    let canonical = format!("x25519-login-v2|{}|{}", win_pub_b64.trim(), hmac_sig.trim());
    B64.encode(Sha256::digest(canonical.as_bytes()))
}

pub fn compute_payload_digest(payload: Option<&str>) -> String {
    B64.encode(Sha256::digest(payload.unwrap_or("").as_bytes()))
}

pub fn verify_approval_signature_v2(
    approval_mac_key: &[u8; 32],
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
    let Ok(mut mac) = <HmacSha256 as Mac>::new_from_slice(approval_mac_key) else {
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

pub fn compute_meta_policy_mac(
    approval_mac_key: &[u8; 32],
    email: &str,
    salt_b64: &str,
    server_url: &str,
    require_phone_approval: bool,
) -> String {
    let Ok(mut mac) = <HmacSha256 as Mac>::new_from_slice(approval_mac_key) else {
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

pub fn generate_x25519_keypair() -> ([u8; 32], [u8; 32]) {
    let mut priv_bytes = [0u8; 32];
    rand::thread_rng().fill_bytes(&mut priv_bytes);
    let secret = X25519StaticSecret::from(priv_bytes);
    let public = X25519PublicKey::from(&secret);
    (priv_bytes, public.to_bytes())
}

pub fn sign_remote_login_request(
    approval_mac_key: &[u8; 32],
    win_pub_b64: &str,
    challenge_nonce: &str,
) -> Result<String, String> {
    let mut mac =
        <HmacSha256 as Mac>::new_from_slice(approval_mac_key).map_err(|e| e.to_string())?;
    mac.update(
        format!(
            "aegis-remote-login-req-v2|{}|{}",
            win_pub_b64.trim(),
            challenge_nonce.trim()
        )
        .as_bytes(),
    );
    Ok(B64.encode(mac.finalize().into_bytes()))
}

/// Unwraps the 32-byte `vault_key` sent by Android via ephemeral X25519 ECDH + HKDF-SHA-512 + AES-256-GCM.
pub fn unwrap_remote_login_vault_key(
    win_priv: &[u8; 32],
    and_pub_b64: &str,
    nonce_b64: &str,
    wrapped_key_b64: &str,
    challenge_nonce: &str,
    auth_bundle: &AuthOnlyBundle,
) -> Result<VaultKeyRing, String> {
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
        .decode(wrapped_key_b64.trim())
        .map_err(|e| format!("密钥密文解码失败: {}", e))?;

    let secret = X25519StaticSecret::from(*win_priv);
    let mut shared = secret
        .diffie_hellman(&X25519PublicKey::from(and_pub))
        .to_bytes();
    if shared.iter().all(|&b| b == 0) {
        shared.zeroize();
        return Err("安全拦截：检测到无效的低阶 X25519 共享密钥".into());
    }

    let hk = Hkdf::<Sha512>::new(Some(challenge_nonce.trim().as_bytes()), &shared);
    let mut wrap_key = [0u8; 32];
    hk.expand(b"aegis-remote-login-wrap-v2", &mut wrap_key)
        .map_err(|e| e.to_string())?;
    shared.zeroize();

    let aad = format!("aegis-remote-login-aad-v2|{}", challenge_nonce.trim());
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

    if plain.len() != 32 {
        plain.zeroize();
        return Err("解包 VaultKey 长度异常".into());
    }

    let mut vault_key = [0u8; 32];
    vault_key.copy_from_slice(&plain);
    plain.zeroize();

    Ok(VaultKeyRing {
        auth_ed25519_seed: auth_bundle.auth_ed25519_seed,
        approval_mac_key: auth_bundle.approval_mac_key,
        vault_key,
    })
}

pub fn compute_duress_hash(duress_pw: &str, salt_b64: &str) -> Result<String, String> {
    let mut salt_hasher = Sha256::new();
    salt_hasher.update(b"aegis-duress-salt-v2|");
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
    use ed25519_dalek::{Signature, Verifier, VerifyingKey};

    fn verify_auth_challenge(
        pubkey_b64: &str,
        email: &str,
        challenge: &str,
        sig_b64: &str,
    ) -> bool {
        let Ok(pub_vec) = B64.decode(pubkey_b64.trim()) else {
            return false;
        };
        let Ok(sig_vec) = B64.decode(sig_b64.trim()) else {
            return false;
        };
        if pub_vec.len() != 32 || sig_vec.len() != 64 {
            return false;
        }
        let mut pub_arr = [0u8; 32];
        pub_arr.copy_from_slice(&pub_vec);
        let mut sig_arr = [0u8; 64];
        sig_arr.copy_from_slice(&sig_vec);
        let Ok(vk) = VerifyingKey::from_bytes(&pub_arr) else {
            return false;
        };
        let sig = Signature::from_bytes(&sig_arr);
        let msg = format!(
            "aegis-auth-v2|{}|{}",
            email.trim().to_lowercase(),
            challenge
        );
        vk.verify(msg.as_bytes(), &sig).is_ok()
    }

    /// Verifies exact byte-for-byte parity with TypeScript `@aegis/crypto-core` v2 test vector!
    #[test]
    fn cross_platform_v2_kdf_ed25519_vector_parity() {
        let mut salt = [0u8; 32];
        for (i, byte) in salt.iter_mut().enumerate() {
            *byte = (i + 5) as u8;
        }
        let mk = derive_master_keys(
            "MyStrongPass123!",
            "A3-ABCDEF-123456-GHIJKL-789012-MNOPQR",
            &salt,
        )
        .unwrap();
        assert_eq!(
            B64.encode(mk.auth_ed25519_seed),
            "ufqkZSwlLH3rliGEds5/9PVx8jQsHmT7XGEAz3+Ttsg="
        );
        assert_eq!(
            B64.encode(mk.auth_pubkey),
            "8DLvTP+1PFYGyT+V6c64LP0jXuFuVR1pJWCNzjjs9l0="
        );
        assert_eq!(
            B64.encode(mk.approval_mac_key),
            "t5eABHVh4oTWJWy67c5OF+8gpFT4N6Y4rouzZvNAI9I="
        );
        assert_eq!(
            B64.encode(mk.kek),
            "ZAfrh9NsTCNiOjQigKIwfYQCzoYkC4AmUxfuZMsDqyI="
        );

        let sig = sign_auth_challenge(
            &mk.auth_ed25519_seed,
            "vector@aegis.dev",
            "FIXED_V2_CHALLENGE_2026",
        )
        .unwrap();
        assert_eq!(
            sig,
            "tLfxHDVlGF+NNmZRhdbK2KdWa7mPsPB2RZKro50WHrQJjlWkPzznSbPZZoike28Ey2V9uLumFQ+vYdVWIg8OBA=="
        );
        assert!(verify_auth_challenge(
            &B64.encode(mk.auth_pubkey),
            "vector@aegis.dev",
            "FIXED_V2_CHALLENGE_2026",
            &sig
        ));
    }

    #[test]
    fn v2_vault_key_wrap_and_dual_aead_tamper_resistance() {
        let mut salt = [0u8; 32];
        rand::thread_rng().fill_bytes(&mut salt);
        let mk = derive_master_keys(
            "VaultPass#2026!",
            "A3-ABCDEF-123456-GHIJKL-789012-MNOPQR",
            &salt,
        )
        .unwrap();
        let vk = generate_vault_key();
        let wrapped = wrap_vault_key(&vk, &mk.kek, "alice@aegis.dev").unwrap();
        assert_eq!(
            unwrap_vault_key(&wrapped, &mk.kek, "ALICE@AEGIS.DEV").unwrap(),
            vk
        );
        assert!(unwrap_vault_key(&wrapped, &mk.kek, "eve@aegis.dev").is_err());

        let ring = VaultKeyRing {
            auth_ed25519_seed: mk.auth_ed25519_seed,
            approval_mac_key: mk.approval_mac_key,
            vault_key: vk,
        };
        let env = encrypt_envelope(
            r#"{"title":"GitHub","pw":"UltraSecret#9"}"#,
            "item-A",
            &ring,
        )
        .unwrap();
        assert_eq!(env.v, 2);
        assert_eq!(env.alg, "XCHACHA20P1305+AES256GCMSIV");
        assert_eq!(
            decrypt_envelope_for_item(&env, "item-A", &ring).unwrap(),
            r#"{"title":"GitHub","pw":"UltraSecret#9"}"#
        );

        // Cross-item transplant fails
        assert!(decrypt_envelope_for_item(&env, "item-B", &ring).is_err());

        // Nonce & ciphertext tampering fail with unified error
        let mut bad_ct = env.clone();
        let mut raw = B64.decode(&env.ciphertext).unwrap();
        raw[0] ^= 0x01;
        bad_ct.ciphertext = B64.encode(&raw);
        assert_eq!(
            decrypt_envelope_for_item(&bad_ct, "item-A", &ring).unwrap_err(),
            "解密认证失败"
        );
    }

    #[test]
    fn v2_x25519_remote_login_handoff_roundtrip() {
        let (win_priv, win_pub) = generate_x25519_keypair();
        let (and_priv, and_pub) = generate_x25519_keypair();
        let challenge = "TEST_V2_CHALLENGE_NONCE_999";
        let shared = X25519StaticSecret::from(and_priv)
            .diffie_hellman(&X25519PublicKey::from(win_pub))
            .to_bytes();
        let hk = Hkdf::<Sha512>::new(Some(challenge.as_bytes()), &shared);
        let mut wrap_key = [0u8; 32];
        hk.expand(b"aegis-remote-login-wrap-v2", &mut wrap_key)
            .unwrap();
        let nonce = [7u8; 12];
        let vault_key = generate_vault_key();
        let aad = format!("aegis-remote-login-aad-v2|{}", challenge);
        let ct = Aes256Gcm::new((&wrap_key).into())
            .encrypt(
                AesNonce::from_slice(&nonce),
                Payload {
                    msg: &vault_key,
                    aad: aad.as_bytes(),
                },
            )
            .unwrap();

        let bundle = AuthOnlyBundle {
            auth_ed25519_seed: [3u8; 32],
            approval_mac_key: [5u8; 32],
        };
        let unwrapped = unwrap_remote_login_vault_key(
            &win_priv,
            &B64.encode(and_pub),
            &B64.encode(nonce),
            &B64.encode(&ct),
            challenge,
            &bundle,
        )
        .unwrap();
        assert_eq!(unwrapped.vault_key, vault_key);
    }

    #[test]
    fn vault_key_ring_bytes_roundtrip() {
        let mut auth_ed25519_seed = [0u8; 32];
        let mut approval_mac_key = [0u8; 32];
        let mut vault_key = [0u8; 32];
        for i in 0..32 {
            auth_ed25519_seed[i] = i as u8;
            approval_mac_key[i] = (i + 32) as u8;
            vault_key[i] = (i + 64) as u8;
        }
        let ring = VaultKeyRing {
            auth_ed25519_seed,
            approval_mac_key,
            vault_key,
        };

        let packed = ring.to_bytes();
        assert_eq!(packed.len(), VaultKeyRing::BYTE_LEN);
        assert_eq!(&packed[0..32], &auth_ed25519_seed);
        assert_eq!(&packed[32..64], &approval_mac_key);
        assert_eq!(&packed[64..96], &vault_key);

        let unpacked = VaultKeyRing::from_bytes(&packed).unwrap();
        assert_eq!(unpacked.auth_ed25519_seed, auth_ed25519_seed);
        assert_eq!(unpacked.approval_mac_key, approval_mac_key);
        assert_eq!(unpacked.vault_key, vault_key);
    }

    #[test]
    fn vault_key_ring_from_bytes_rejects_invalid_length() {
        assert!(VaultKeyRing::from_bytes(&[]).is_err());
        assert!(VaultKeyRing::from_bytes(&[0u8; 95]).is_err());
        assert!(VaultKeyRing::from_bytes(&[0u8; 97]).is_err());
    }
}
