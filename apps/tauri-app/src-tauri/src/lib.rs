mod crypto;
mod net_sync;
mod win_security;

use base64::{engine::general_purpose::STANDARD as B64, Engine as _};
use serde::{Deserialize, Serialize};
use std::sync::Mutex;
use tauri::{Manager, State};
use win_security::{platform::ProtectedRamBuffer, SecurityShieldStatus};
use zeroize::Zeroize;

struct AppSecurityState {
    status: Mutex<SecurityShieldStatus>,
    /// Master key material stored encrypted in physical RAM via CryptProtectMemory + VirtualLock.
    /// NEVER exposed to the WebView2 JavaScript layer.
    sealed_keys: Mutex<Option<ProtectedRamBuffer>>,
}

fn seal_ring(ring: &crypto::DerivedKeyRing) -> Result<ProtectedRamBuffer, String> {
    let mut raw = [0u8; 128];
    raw[0..32].copy_from_slice(&ring.auth_key);
    raw[32..64].copy_from_slice(&ring.inner_key);
    raw[64..96].copy_from_slice(&ring.custom_key);
    raw[96..128].copy_from_slice(&ring.outer_key);
    let sealed = ProtectedRamBuffer::seal(&raw);
    raw.zeroize();
    sealed
}

fn with_key_ring<F, R>(state: &State<'_, AppSecurityState>, f: F) -> Result<R, String>
where
    F: FnOnce(&crypto::DerivedKeyRing) -> Result<R, String>,
{
    let mut guard = state.sealed_keys.lock().map_err(|_| "Lock poisoned")?;
    let buf = guard.as_mut().ok_or("Vault is locked")?;
    buf.with_unsealed(|raw| {
        if raw.len() != 128 {
            return Err("Corrupted key buffer".into());
        }
        let mut ring = crypto::DerivedKeyRing {
            auth_key: [0u8; 32],
            inner_key: [0u8; 32],
            custom_key: [0u8; 32],
            outer_key: [0u8; 32],
        };
        ring.auth_key.copy_from_slice(&raw[0..32]);
        ring.inner_key.copy_from_slice(&raw[32..64]);
        ring.custom_key.copy_from_slice(&raw[64..96]);
        ring.outer_key.copy_from_slice(&raw[96..128]);
        f(&ring)
    })?
}

#[tauri::command]
fn get_security_shield_status(state: State<'_, AppSecurityState>) -> SecurityShieldStatus {
    state.status.lock().unwrap().clone()
}

#[tauri::command]
fn unlock_vault_native(
    master_password: String,
    secret_key: String,
    salt_b64: String,
    save_secret_key_dpapi: Option<bool>,
    state: State<'_, AppSecurityState>,
) -> Result<(), String> {
    let salt = B64.decode(salt_b64).map_err(|e| e.to_string())?;
    let ring = crypto::derive_key_ring(&master_password, &secret_key, &salt)?;
    let sealed = seal_ring(&ring)?;
    if save_secret_key_dpapi.unwrap_or(false) {
        let _ = win_security::platform::dpapi_save_secret_key(&secret_key);
    }
    *state.sealed_keys.lock().map_err(|_| "Lock poisoned")? = Some(sealed);
    Ok(())
}

#[tauri::command]
fn unlock_vault_with_dpapi_native(
    master_password: String,
    salt_b64: String,
    state: State<'_, AppSecurityState>,
) -> Result<(), String> {
    let mut secret_key = win_security::platform::dpapi_load_secret_key()?;
    let salt = B64.decode(salt_b64).map_err(|e| e.to_string())?;
    let ring_res = crypto::derive_key_ring(&master_password, &secret_key, &salt);
    secret_key.zeroize();
    let ring = ring_res?;
    let sealed = seal_ring(&ring)?;
    *state.sealed_keys.lock().map_err(|_| "Lock poisoned")? = Some(sealed);
    Ok(())
}

#[tauri::command]
fn dpapi_has_secret_key_native() -> bool {
    win_security::platform::dpapi_has_secret_key()
}

#[tauri::command]
fn dpapi_clear_secret_key_native() -> Result<(), String> {
    win_security::platform::dpapi_clear_secret_key()
}

#[tauri::command]
fn dpapi_export_secret_key_native(state: State<'_, AppSecurityState>) -> Result<String, String> {
    // Only allow exporting the DPAPI-stored Secret Key when the vault is currently unlocked
    let guard = state.sealed_keys.lock().map_err(|_| "Lock poisoned")?;
    if guard.is_none() {
        return Err("Vault must be unlocked to export Secret Key".into());
    }
    drop(guard);
    win_security::platform::dpapi_load_secret_key()
}

#[tauri::command]
fn lock_vault_native(state: State<'_, AppSecurityState>) {
    if let Ok(mut guard) = state.sealed_keys.lock() {
        *guard = None; // Drop triggers zeroize + VirtualUnlock
    }
    win_security::platform::clear_clipboard();
}

#[tauri::command]
fn compute_auth_verifier_native(email: String, state: State<'_, AppSecurityState>) -> Result<String, String> {
    with_key_ring(&state, |ring| Ok(crypto::compute_auth_verifier(&ring.auth_key, &email)))
}

#[tauri::command]
fn sign_auth_challenge_native(
    email: String,
    challenge: String,
    state: State<'_, AppSecurityState>,
) -> Result<String, String> {
    with_key_ring(&state, |ring| {
        crypto::sign_auth_challenge(&ring.auth_key, &email, &challenge)
    })
}

#[tauri::command]
fn encrypt_service_native(
    plaintext_json: String,
    item_id: String,
    state: State<'_, AppSecurityState>,
) -> Result<crypto::EncryptedEnvelope, String> {
    with_key_ring(&state, |ring| crypto::encrypt_envelope(&plaintext_json, &item_id, ring))
}

#[tauri::command]
fn decrypt_service_jit_native(
    envelope: crypto::EncryptedEnvelope,
    expected_item_id: String,
    state: State<'_, AppSecurityState>,
) -> Result<String, String> {
    with_key_ring(&state, |ring| {
        crypto::decrypt_envelope_for_item(&envelope, &expected_item_id, ring)
    })
}

/// Decrypts a single account field strictly inside Rust RAM, writes directly to Win32 protected clipboard
/// (excluding Win+V history, Cloud Sync & clipboard monitors), zeroes RAM, and auto-clears after 20s.
/// Plaintext password NEVER enters WebView2 JavaScript memory!
#[tauri::command]
fn copy_account_field_direct_native(
    envelope: crypto::EncryptedEnvelope,
    expected_item_id: String,
    account_id: String,
    field: String,
    clear_after_secs: Option<u64>,
    state: State<'_, AppSecurityState>,
) -> Result<(), String> {
    let mut json_str = with_key_ring(&state, |ring| {
        crypto::decrypt_envelope_for_item(&envelope, &expected_item_id, ring)
    })?;
    let val: serde_json::Value = serde_json::from_str(&json_str).map_err(|e| e.to_string())?;
    json_str.zeroize();

    let mut extracted = String::new();
    if let Some(accounts) = val.get("accounts").and_then(|a| a.as_array()) {
        if let Some(acc) = accounts
            .iter()
            .find(|a| a.get("id").and_then(|id| id.as_str()) == Some(account_id.as_str()))
        {
            if let Some(s) = acc.get(&field).and_then(|v| v.as_str()) {
                extracted.push_str(s);
            }
        }
    }

    if extracted.is_empty() {
        return Err("Requested field is empty or not found".into());
    }

    win_security::platform::copy_secret_protected(&extracted)?;
    extracted.zeroize();

    let delay = clear_after_secs.unwrap_or(20).clamp(5, 60);
    tauri::async_runtime::spawn(async move {
        tokio::time::sleep(std::time::Duration::from_secs(delay)).await;
        win_security::platform::clear_clipboard();
    });
    Ok(())
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct RekeyItemInput {
    item_id: String,
    envelope: crypto::EncryptedEnvelope,
    deleted: bool,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct RekeyItemOutput {
    item_id: String,
    envelope: crypto::EncryptedEnvelope,
    deleted: bool,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct RekeyResult {
    new_canary: crypto::EncryptedEnvelope,
    new_auth_verifier: String,
    items: Vec<RekeyItemOutput>,
}

/// Atomically re-encrypts the entire vault inside Rust with a brand-new Master Password & Salt.
#[tauri::command]
fn rekey_vault_native(
    new_master_password: String,
    secret_key_opt: Option<String>,
    new_salt_b64: String,
    email: String,
    items: Vec<RekeyItemInput>,
    state: State<'_, AppSecurityState>,
) -> Result<RekeyResult, String> {
    let mut secret_key = match secret_key_opt {
        Some(sk) if !sk.trim().is_empty() => sk,
        _ => win_security::platform::dpapi_load_secret_key()?,
    };
    let new_salt = B64.decode(&new_salt_b64).map_err(|e| e.to_string())?;
    let new_ring = crypto::derive_key_ring(&new_master_password, &secret_key, &new_salt)?;
    secret_key.zeroize();

    let mut reencrypted = Vec::with_capacity(items.len());
    with_key_ring(&state, |old_ring| {
        for item in &items {
            if item.item_id.is_empty() || item.envelope.item_id != item.item_id {
                return Err("Envelope itemId mismatch during rekey".into());
            }
            let mut plain =
                crypto::decrypt_envelope_for_item(&item.envelope, &item.item_id, old_ring)?;
            let new_env = crypto::encrypt_envelope(&plain, &item.item_id, &new_ring)?;
            plain.zeroize();
            reencrypted.push(RekeyItemOutput {
                item_id: item.item_id.clone(),
                envelope: new_env,
                deleted: item.deleted,
            });
        }
        Ok(())
    })?;

    let new_canary = crypto::encrypt_envelope(r#"{"magic":"AEGIS_VAULT_OK_V1"}"#, "__canary__", &new_ring)?;
    let new_auth_verifier = crypto::compute_auth_verifier(&new_ring.auth_key, &email);
    let new_sealed = seal_ring(&new_ring)?;
    *state.sealed_keys.lock().map_err(|_| "Lock poisoned")? = Some(new_sealed);

    Ok(RekeyResult {
        new_canary,
        new_auth_verifier,
        items: reencrypted,
    })
}

#[tauri::command]
fn copy_secret_with_auto_clear(secret: String, clear_after_secs: Option<u64>) -> Result<(), String> {
    win_security::platform::copy_secret_protected(&secret)?;
    let delay = clear_after_secs.unwrap_or(20).clamp(5, 60);
    tauri::async_runtime::spawn(async move {
        tokio::time::sleep(std::time::Duration::from_secs(delay)).await;
        win_security::platform::clear_clipboard();
    });
    Ok(())
}

#[tauri::command]
async fn hardened_sync_post(
    url: String,
    bearer_token: Option<String>,
    body: serde_json::Value,
) -> Result<serde_json::Value, String> {
    net_sync::hardened_post_json(&url, bearer_token.as_deref(), body).await
}

#[tauri::command]
async fn check_hibp_prefix_native(prefix5: String) -> Result<String, String> {
    net_sync::fetch_hibp_range_padded(&prefix5).await
}

#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    let (dll_ok, hooks_ok, dacl_ok) = win_security::platform::apply_process_hardening();

    tauri::Builder::default()
        .setup(move |app| {
            let mut capture_ok = false;
            if let Some(window) = app.get_webview_window("main") {
                #[cfg(windows)]
                if let Ok(hwnd) = window.hwnd() {
                    capture_ok = win_security::platform::protect_window_from_capture(hwnd.0 as isize);
                }
                #[cfg(not(windows))]
                {
                    let _ = window;
                    capture_ok = true;
                }
            }

            let status = win_security::platform::build_status(dll_ok, hooks_ok, dacl_ok, capture_ok);
            app.manage(AppSecurityState {
                status: Mutex::new(status),
                sealed_keys: Mutex::new(None),
            });
            Ok(())
        })
        .invoke_handler(tauri::generate_handler![
            get_security_shield_status,
            unlock_vault_native,
            unlock_vault_with_dpapi_native,
            dpapi_has_secret_key_native,
            dpapi_clear_secret_key_native,
            dpapi_export_secret_key_native,
            lock_vault_native,
            compute_auth_verifier_native,
            sign_auth_challenge_native,
            encrypt_service_native,
            decrypt_service_jit_native,
            copy_account_field_direct_native,
            rekey_vault_native,
            copy_secret_with_auto_clear,
            hardened_sync_post,
            check_hibp_prefix_native,
        ])
        .run(tauri::generate_context!())
        .expect("error while running AegisVault");
}
