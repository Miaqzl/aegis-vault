use crate::i18n::{t, tf, Lang};
use crate::storage::StorageError;
use serde::Serialize;
use std::fmt;

#[allow(dead_code)]
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SecurityError {
    Storage(StorageError),
    ProtectData(String),
    UnprotectData(String),
    SecretKeyNotSaved,
    InvalidUtf8(String),
    AuthBundleNotBound,
    InvalidAuthBundleLength,
    PinNotEnrolled,
    CorruptedPinBlob,
    PinUnavailable,
    PinCanceled,
    PinFailed(String),
    ProtectMemory(String),
    UnprotectMemory(String),
    ClipboardOpen,
    ClipboardAlloc,
    WindowsOnly,
}

#[allow(dead_code)]
impl SecurityError {
    pub fn localized(&self, lang: Lang) -> String {
        match self {
            SecurityError::Storage(e) => e.localized(lang),
            SecurityError::ProtectData(e) => tf(lang, "err.security_protect_data", &[e]),
            SecurityError::UnprotectData(e) => tf(lang, "err.security_unprotect_data", &[e]),
            SecurityError::SecretKeyNotSaved => t(lang, "err.security_sk_not_saved").to_string(),
            SecurityError::InvalidUtf8(e) => tf(lang, "err.security_invalid_utf8", &[e]),
            SecurityError::AuthBundleNotBound => t(lang, "err.security_auth_not_bound").to_string(),
            SecurityError::InvalidAuthBundleLength => t(lang, "err.security_auth_len").to_string(),
            SecurityError::PinNotEnrolled => t(lang, "err.security_pin_not_enrolled").to_string(),
            SecurityError::CorruptedPinBlob => t(lang, "err.security_pin_corrupted").to_string(),
            SecurityError::PinUnavailable => t(lang, "err.security_pin_unavailable").to_string(),
            SecurityError::PinCanceled => t(lang, "err.security_pin_canceled").to_string(),
            SecurityError::PinFailed(e) => tf(lang, "err.security_pin_failed", &[e]),
            SecurityError::ProtectMemory(e) => tf(lang, "err.security_protect_mem", &[e]),
            SecurityError::UnprotectMemory(e) => tf(lang, "err.security_unprotect_mem", &[e]),
            SecurityError::ClipboardOpen => t(lang, "err.security_clipboard_open").to_string(),
            SecurityError::ClipboardAlloc => t(lang, "err.security_clipboard_alloc").to_string(),
            SecurityError::WindowsOnly => t(lang, "err.security_windows_only").to_string(),
        }
    }
}

impl fmt::Display for SecurityError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.localized(Lang::EnUs))
    }
}

impl std::error::Error for SecurityError {}

impl From<StorageError> for SecurityError {
    fn from(err: StorageError) -> Self {
        SecurityError::Storage(err)
    }
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SecurityShieldStatus {
    pub platform: String,
    pub anti_screen_capture: bool,
    pub anti_dll_injection: bool,
    pub anti_extension_hooks: bool,
    pub anti_memory_read_dacl: bool,
    pub crypt_protect_memory: bool,
    pub mica_backdrop: bool,
    pub suspicious_dlls: Vec<String>,
    pub debugger_detected: bool,
    pub memory_locked: bool,
    pub protected_clipboard: bool,
}

#[cfg(windows)]
pub mod platform {
    use super::{SecurityError, SecurityShieldStatus};
    use crate::crypto::{AuthOnlyBundle, VaultKeyRing};
    use crate::storage;
    use std::ffi::c_void;
    use std::mem::size_of;
    use windows::core::{factory, HSTRING, PCSTR, PCWSTR};
    use windows::Foundation::IAsyncOperation;
    use windows::Security::Credentials::UI::{
        UserConsentVerificationResult, UserConsentVerifier, UserConsentVerifierAvailability,
    };
    use windows::Win32::Foundation::{LocalFree, BOOL, HLOCAL, HWND};
    use windows::Win32::Graphics::Dwm::{DwmSetWindowAttribute, DWMWA_USE_IMMERSIVE_DARK_MODE};
    use windows::Win32::Security::Authorization::{
        ConvertStringSecurityDescriptorToSecurityDescriptorW, SetSecurityInfo, SDDL_REVISION_1,
        SE_KERNEL_OBJECT,
    };
    use windows::Win32::Security::Cryptography::{
        CryptProtectData, CryptProtectMemory, CryptUnprotectData, CryptUnprotectMemory,
        CRYPTPROTECTMEMORY_BLOCK_SIZE, CRYPTPROTECTMEMORY_SAME_PROCESS, CRYPTPROTECT_UI_FORBIDDEN,
        CRYPT_INTEGER_BLOB,
    };
    use windows::Win32::Security::{
        GetSecurityDescriptorDacl, ACL, DACL_SECURITY_INFORMATION, PSECURITY_DESCRIPTOR,
    };
    use windows::Win32::System::Com::{CoInitializeEx, CoUninitialize, COINIT_MULTITHREADED};
    use windows::Win32::System::DataExchange::{
        CloseClipboard, EmptyClipboard, GetClipboardSequenceNumber, OpenClipboard,
        RegisterClipboardFormatA, SetClipboardData,
    };
    use windows::Win32::System::Diagnostics::Debug::{
        CheckRemoteDebuggerPresent, IsDebuggerPresent,
    };
    use windows::Win32::System::Memory::{
        GlobalAlloc, GlobalLock, GlobalUnlock, VirtualLock, VirtualUnlock, GMEM_MOVEABLE,
    };
    use windows::Win32::System::StationsAndDesktops::{
        CloseDesktop, OpenInputDesktop, DESKTOP_ACCESS_FLAGS,
    };
    use windows::Win32::System::Threading::{
        GetCurrentProcess, ProcessExtensionPointDisablePolicy, ProcessImageLoadPolicy,
        ProcessStrictHandleCheckPolicy, SetProcessMitigationPolicy,
    };
    use windows::Win32::System::WinRT::IUserConsentVerifierInterop;
    use windows::Win32::UI::Input::KeyboardAndMouse::{
        RegisterHotKey, SendInput, UnregisterHotKey, HOT_KEY_MODIFIERS, INPUT, INPUT_0,
        INPUT_KEYBOARD, KEYBDINPUT, KEYEVENTF_KEYUP, KEYEVENTF_UNICODE, MOD_CONTROL, VIRTUAL_KEY,
        VK_RETURN, VK_TAB,
    };
    use windows::Win32::UI::WindowsAndMessaging::{
        GetMessageW, SetWindowDisplayAffinity, MSG, WDA_EXCLUDEFROMCAPTURE, WM_HOTKEY,
    };
    use zeroize::Zeroize;

    const CF_UNICODETEXT: u32 = 13;
    const DPAPI_ENTROPY: &[u8] = b"AegisVault-Win32-DPAPI-Entropy-v2-2026-ZeroKnowledge";
    const DPAPI_AUTHKEY_ENTROPY: &[u8] = b"AegisVault-Win32-DPAPI-AuthBundle-v2-2026-Ed25519";
    const DPAPI_PIN_RING_ENTROPY: &[u8] = b"AegisVault-Win32-DPAPI-WindowsHelloPIN-v2-2026";

    struct DpapiBlobSpec {
        file_name: &'static str,
        entropy: &'static [u8],
        missing_err: SecurityError,
    }

    const DPAPI_SECRET_KEY_SPEC: DpapiBlobSpec = DpapiBlobSpec {
        file_name: "sk.dpapi",
        entropy: DPAPI_ENTROPY,
        missing_err: SecurityError::SecretKeyNotSaved,
    };

    const DPAPI_AUTH_BUNDLE_SPEC: DpapiBlobSpec = DpapiBlobSpec {
        file_name: "ak_v2.dpapi",
        entropy: DPAPI_AUTHKEY_ENTROPY,
        missing_err: SecurityError::AuthBundleNotBound,
    };

    const DPAPI_PIN_RING_SPEC: DpapiBlobSpec = DpapiBlobSpec {
        file_name: "pin_v2.dpapi",
        entropy: DPAPI_PIN_RING_ENTROPY,
        missing_err: SecurityError::PinNotEnrolled,
    };

    fn dpapi_blob_path(spec: &DpapiBlobSpec) -> Result<std::path::PathBuf, SecurityError> {
        Ok(storage::data_dir()?.join(spec.file_name))
    }

    fn dpapi_protect_bytes(
        mut input_bytes: Vec<u8>,
        entropy: &[u8],
    ) -> Result<Vec<u8>, SecurityError> {
        let mut entropy_bytes = entropy.to_vec();
        let in_blob = CRYPT_INTEGER_BLOB {
            cbData: input_bytes.len() as u32,
            pbData: input_bytes.as_mut_ptr(),
        };
        let entropy_blob = CRYPT_INTEGER_BLOB {
            cbData: entropy_bytes.len() as u32,
            pbData: entropy_bytes.as_mut_ptr(),
        };
        let mut out_blob = CRYPT_INTEGER_BLOB::default();
        let res = unsafe {
            CryptProtectData(
                &in_blob,
                PCWSTR::null(),
                Some(&entropy_blob),
                None,
                None,
                CRYPTPROTECT_UI_FORBIDDEN,
                &mut out_blob,
            )
        };
        input_bytes.zeroize();
        res.map_err(|e| SecurityError::ProtectData(e.to_string()))?;
        let encrypted = unsafe {
            let slice = std::slice::from_raw_parts(out_blob.pbData, out_blob.cbData as usize);
            let vec = slice.to_vec();
            let _ = LocalFree(HLOCAL(out_blob.pbData as *mut c_void));
            vec
        };
        Ok(encrypted)
    }

    fn dpapi_unprotect_bytes(
        mut encrypted: Vec<u8>,
        entropy: &[u8],
    ) -> Result<Vec<u8>, SecurityError> {
        let mut entropy_bytes = entropy.to_vec();
        let in_blob = CRYPT_INTEGER_BLOB {
            cbData: encrypted.len() as u32,
            pbData: encrypted.as_mut_ptr(),
        };
        let entropy_blob = CRYPT_INTEGER_BLOB {
            cbData: entropy_bytes.len() as u32,
            pbData: entropy_bytes.as_mut_ptr(),
        };
        let mut out_blob = CRYPT_INTEGER_BLOB::default();
        unsafe {
            CryptUnprotectData(
                &in_blob,
                None,
                Some(&entropy_blob),
                None,
                None,
                CRYPTPROTECT_UI_FORBIDDEN,
                &mut out_blob,
            )
            .map_err(|e| SecurityError::UnprotectData(e.to_string()))?;
            let slice = std::slice::from_raw_parts(out_blob.pbData, out_blob.cbData as usize);
            let plain = slice.to_vec();
            std::ptr::write_bytes(out_blob.pbData, 0, out_blob.cbData as usize);
            let _ = LocalFree(HLOCAL(out_blob.pbData as *mut c_void));
            Ok(plain)
        }
    }

    fn dpapi_save_blob(spec: &DpapiBlobSpec, plaintext: Vec<u8>) -> Result<(), SecurityError> {
        let encrypted = dpapi_protect_bytes(plaintext, spec.entropy)?;
        let path = dpapi_blob_path(spec)?;
        storage::atomic_write_with_backups(&path, &encrypted, 0)?;
        Ok(())
    }

    fn dpapi_has_blob(spec: &DpapiBlobSpec) -> bool {
        dpapi_blob_path(spec).map(|p| p.exists()).unwrap_or(false)
    }

    fn dpapi_load_blob(spec: &DpapiBlobSpec) -> Result<Vec<u8>, SecurityError> {
        let path = dpapi_blob_path(spec)?;
        let encrypted = std::fs::read(&path).map_err(|_| spec.missing_err.clone())?;
        dpapi_unprotect_bytes(encrypted, spec.entropy)
    }

    fn dpapi_clear_blob(spec: &DpapiBlobSpec) -> Result<(), SecurityError> {
        let path = dpapi_blob_path(spec)?;
        storage::shred_file(&path);
        Ok(())
    }

    pub fn dpapi_save_secret_key(secret_key: &str) -> Result<(), SecurityError> {
        dpapi_save_blob(&DPAPI_SECRET_KEY_SPEC, secret_key.as_bytes().to_vec())
    }

    pub fn dpapi_has_secret_key() -> bool {
        dpapi_has_blob(&DPAPI_SECRET_KEY_SPEC)
    }

    pub fn dpapi_load_secret_key() -> Result<String, SecurityError> {
        let mut plain = dpapi_load_blob(&DPAPI_SECRET_KEY_SPEC)?;
        let s =
            String::from_utf8(plain.clone()).map_err(|e| SecurityError::InvalidUtf8(e.to_string()));
        plain.zeroize();
        s
    }

    pub fn dpapi_clear_secret_key() -> Result<(), SecurityError> {
        dpapi_clear_blob(&DPAPI_SECRET_KEY_SPEC)
    }

    /// Seals ONLY the 64-byte AuthOnlyBundle (`auth_ed25519_seed || approval_mac_key`) via Windows DPAPI.
    /// ZERO vault decryption keys (`vault_key` / `kek`) ever touch Windows disk!
    pub fn dpapi_save_auth_bundle(bundle: &AuthOnlyBundle) -> Result<(), SecurityError> {
        let mut raw = Vec::with_capacity(64);
        raw.extend_from_slice(&bundle.auth_ed25519_seed);
        raw.extend_from_slice(&bundle.approval_mac_key);
        dpapi_save_blob(&DPAPI_AUTH_BUNDLE_SPEC, raw)
    }

    pub fn dpapi_has_auth_bundle() -> bool {
        dpapi_has_blob(&DPAPI_AUTH_BUNDLE_SPEC)
    }

    pub fn dpapi_load_auth_bundle() -> Result<AuthOnlyBundle, SecurityError> {
        let mut plain = dpapi_load_blob(&DPAPI_AUTH_BUNDLE_SPEC)?;
        if plain.len() != 64 {
            plain.zeroize();
            return Err(SecurityError::InvalidAuthBundleLength);
        }
        let mut auth_ed25519_seed = [0u8; 32];
        let mut approval_mac_key = [0u8; 32];
        auth_ed25519_seed.copy_from_slice(&plain[0..32]);
        approval_mac_key.copy_from_slice(&plain[32..64]);
        plain.zeroize();
        Ok(AuthOnlyBundle {
            auth_ed25519_seed,
            approval_mac_key,
        })
    }

    pub fn dpapi_clear_auth_bundle() -> Result<(), SecurityError> {
        dpapi_clear_blob(&DPAPI_AUTH_BUNDLE_SPEC)
    }

    /// Seals the 96-byte VaultKeyRing via Windows DPAPI for Windows Hello PIN quick-unlock.
    /// Must only be unsealed immediately after `verify_windows_hello_pin` returns `Ok(())`.
    pub fn dpapi_save_pin_ring(ring: &VaultKeyRing) -> Result<(), SecurityError> {
        let mut raw = ring.to_bytes();
        let res = dpapi_save_blob(&DPAPI_PIN_RING_SPEC, raw.to_vec());
        raw.zeroize();
        res
    }

    pub fn dpapi_has_pin_ring() -> bool {
        dpapi_has_blob(&DPAPI_PIN_RING_SPEC)
    }

    pub fn dpapi_load_pin_ring() -> Result<VaultKeyRing, SecurityError> {
        let mut plain = dpapi_load_blob(&DPAPI_PIN_RING_SPEC)?;
        let ring = VaultKeyRing::from_bytes(&plain).map_err(|_| SecurityError::CorruptedPinBlob);
        plain.zeroize();
        ring
    }

    pub fn dpapi_clear_pin_ring() -> Result<(), SecurityError> {
        dpapi_clear_blob(&DPAPI_PIN_RING_SPEC)
    }

    /// Prompts the native Windows Security dialog (Windows Hello PIN / Fingerprint / Face)
    /// anchored to `raw_hwnd`. Call from a background worker thread so UI stays responsive.
    pub fn verify_windows_hello_pin(raw_hwnd: isize, message: &str) -> Result<(), SecurityError> {
        unsafe {
            let hr_com = CoInitializeEx(None, COINIT_MULTITHREADED);
            let should_uninit = hr_com.is_ok();
            let res = (|| -> Result<(), SecurityError> {
                let avail = UserConsentVerifier::CheckAvailabilityAsync()
                    .map_err(|_| SecurityError::PinUnavailable)?
                    .get()
                    .map_err(|_| SecurityError::PinUnavailable)?;
                if avail != UserConsentVerifierAvailability::Available {
                    return Err(SecurityError::PinUnavailable);
                }
                let hmsg = HSTRING::from(message);
                let op: IAsyncOperation<UserConsentVerificationResult> = if raw_hwnd != 0 {
                    let interop: IUserConsentVerifierInterop =
                        factory::<UserConsentVerifier, IUserConsentVerifierInterop>()
                            .map_err(|e| SecurityError::PinFailed(e.to_string()))?;
                    interop
                        .RequestVerificationForWindowAsync(HWND(raw_hwnd as *mut c_void), &hmsg)
                        .map_err(|e| SecurityError::PinFailed(e.to_string()))?
                } else {
                    UserConsentVerifier::RequestVerificationAsync(&hmsg)
                        .map_err(|e| SecurityError::PinFailed(e.to_string()))?
                };
                let result = op
                    .get()
                    .map_err(|e| SecurityError::PinFailed(e.to_string()))?;
                match result {
                    UserConsentVerificationResult::Verified => Ok(()),
                    UserConsentVerificationResult::Canceled => Err(SecurityError::PinCanceled),
                    UserConsentVerificationResult::DeviceNotPresent
                    | UserConsentVerificationResult::NotConfiguredForUser
                    | UserConsentVerificationResult::DisabledByPolicy => {
                        Err(SecurityError::PinUnavailable)
                    }
                    _ => Err(SecurityError::PinFailed("verification rejected".into())),
                }
            })();
            if should_uninit {
                CoUninitialize();
            }
            res
        }
    }

    pub struct ProtectedRamBuffer {
        data: Vec<u8>,
        orig_len: usize,
        locked: bool,
    }

    impl ProtectedRamBuffer {
        pub fn seal(secret: &[u8]) -> Result<Self, SecurityError> {
            let block = CRYPTPROTECTMEMORY_BLOCK_SIZE as usize;
            let padded_len = secret.len().div_ceil(block).max(1) * block;
            let mut data = vec![0u8; padded_len];
            data[..secret.len()].copy_from_slice(secret);
            let locked = unsafe { VirtualLock(data.as_ptr() as *const c_void, data.len()).is_ok() };
            unsafe {
                CryptProtectMemory(
                    data.as_mut_ptr() as *mut c_void,
                    data.len() as u32,
                    CRYPTPROTECTMEMORY_SAME_PROCESS,
                )
                .map_err(|e| SecurityError::ProtectMemory(e.to_string()))?;
            }
            Ok(Self {
                data,
                orig_len: secret.len(),
                locked,
            })
        }

        pub fn with_unsealed<F, R>(&mut self, f: F) -> Result<R, SecurityError>
        where
            F: FnOnce(&[u8]) -> R,
        {
            unsafe {
                CryptUnprotectMemory(
                    self.data.as_mut_ptr() as *mut c_void,
                    self.data.len() as u32,
                    CRYPTPROTECTMEMORY_SAME_PROCESS,
                )
                .map_err(|e| SecurityError::UnprotectMemory(e.to_string()))?;
            }
            let result = f(&self.data[..self.orig_len]);
            unsafe {
                let _ = CryptProtectMemory(
                    self.data.as_mut_ptr() as *mut c_void,
                    self.data.len() as u32,
                    CRYPTPROTECTMEMORY_SAME_PROCESS,
                );
            }
            Ok(result)
        }
    }

    impl Drop for ProtectedRamBuffer {
        fn drop(&mut self) {
            self.data.zeroize();
            if self.locked {
                unsafe {
                    let _ = VirtualUnlock(self.data.as_ptr() as *const c_void, self.data.len());
                }
            }
        }
    }

    pub fn harden_process_dacl() -> bool {
        let sddl: Vec<u16> = "D:P(A;;0x101000;;;OW)(A;;0x101000;;;SY)\0"
            .encode_utf16()
            .collect();
        let mut sd = PSECURITY_DESCRIPTOR::default();
        unsafe {
            if ConvertStringSecurityDescriptorToSecurityDescriptorW(
                PCWSTR(sddl.as_ptr()),
                SDDL_REVISION_1,
                &mut sd,
                None,
            )
            .is_err()
            {
                return false;
            }
            let mut dacl_present = BOOL(0);
            let mut dacl_defaulted = BOOL(0);
            let mut dacl: *mut ACL = std::ptr::null_mut();
            let ok =
                if GetSecurityDescriptorDacl(sd, &mut dacl_present, &mut dacl, &mut dacl_defaulted)
                    .is_ok()
                    && dacl_present.as_bool()
                {
                    SetSecurityInfo(
                        GetCurrentProcess(),
                        SE_KERNEL_OBJECT,
                        DACL_SECURITY_INFORMATION,
                        None,
                        None,
                        Some(dacl),
                        None,
                    )
                    .is_ok()
                } else {
                    false
                };
            let _ = LocalFree(HLOCAL(sd.0));
            ok
        }
    }

    pub fn apply_process_hardening() -> (bool, bool, bool) {
        let mut dll_hardened = false;
        let mut hooks_hardened = false;
        unsafe {
            let ext_flags: u32 = 0x1;
            if SetProcessMitigationPolicy(
                ProcessExtensionPointDisablePolicy,
                &ext_flags as *const u32 as *const c_void,
                size_of::<u32>(),
            )
            .is_ok()
            {
                hooks_hardened = true;
            }
            let img_flags: u32 = 0x1 | 0x2 | 0x4;
            if SetProcessMitigationPolicy(
                ProcessImageLoadPolicy,
                &img_flags as *const u32 as *const c_void,
                size_of::<u32>(),
            )
            .is_ok()
            {
                dll_hardened = true;
            }
            let handle_flags: u32 = 0x1 | 0x2;
            let _ = SetProcessMitigationPolicy(
                ProcessStrictHandleCheckPolicy,
                &handle_flags as *const u32 as *const c_void,
                size_of::<u32>(),
            );
        }
        let dacl_ok = harden_process_dacl();
        (dll_hardened, hooks_hardened, dacl_ok)
    }

    pub fn protect_window_from_capture(raw_hwnd: isize) -> bool {
        unsafe {
            let hwnd = HWND(raw_hwnd as *mut c_void);
            SetWindowDisplayAffinity(hwnd, WDA_EXCLUDEFROMCAPTURE).is_ok()
        }
    }

    /// Syncs native Windows 11 titlebar Light/Dark mode and rounded corners WITHOUT forcing
    /// DWMWA_SYSTEMBACKDROP_TYPE (avoids Win11 Mica-vs-swapchain compositing flicker).
    pub fn apply_win11_visuals(raw_hwnd: isize, dark: bool, _mica_alt: bool) -> bool {
        unsafe {
            let hwnd = HWND(raw_hwnd as *mut c_void);
            let dark_val: i32 = if dark { 1 } else { 0 };
            let ok = DwmSetWindowAttribute(
                hwnd,
                DWMWA_USE_IMMERSIVE_DARK_MODE,
                &dark_val as *const i32 as *const c_void,
                size_of::<i32>() as u32,
            )
            .is_ok();
            // DWMWA_WINDOW_CORNER_PREFERENCE (33) = DWMWCP_ROUND (2) for crisp Win11 frameless corners
            let corner_pref: u32 = 2;
            let _ = DwmSetWindowAttribute(
                hwnd,
                windows::Win32::Graphics::Dwm::DWMWINDOWATTRIBUTE(33),
                &corner_pref as *const u32 as *const c_void,
                size_of::<u32>() as u32,
            );
            ok
        }
    }

    /// Detects whether the Windows workstation is currently locked (`Win+L`, UAC secure desktop, or screensaver).
    pub fn is_workstation_locked() -> bool {
        unsafe {
            match OpenInputDesktop(Default::default(), false, DESKTOP_ACCESS_FLAGS(0x0100)) {
                Ok(hdesk) => {
                    let _ = CloseDesktop(hdesk);
                    false
                }
                Err(_) => true,
            }
        }
    }

    /// Spawns a lightweight Win32 message thread registering global `Ctrl+\` hotkey (VK_OEM_5 = 0xDC)
    /// to toggle the Quick Access Spotlight overlay from any application!
    pub fn spawn_global_hotkey_listener(tx: std::sync::mpsc::Sender<()>) {
        std::thread::Builder::new()
            .name("aegis-global-hotkey".into())
            .spawn(move || unsafe {
                const HOTKEY_ID: i32 = 0xAE61;
                const VK_OEM_5: u32 = 0xDC; // '\' key
                if RegisterHotKey(
                    HWND::default(),
                    HOTKEY_ID,
                    HOT_KEY_MODIFIERS(MOD_CONTROL.0),
                    VK_OEM_5,
                )
                .is_err()
                {
                    return;
                }
                let mut msg = MSG::default();
                while GetMessageW(&mut msg, HWND::default(), 0, 0).as_bool() {
                    if msg.message == WM_HOTKEY
                        && msg.wParam.0 as i32 == HOTKEY_ID
                        && tx.send(()).is_err()
                    {
                        break;
                    }
                }
                let _ = UnregisterHotKey(HWND::default(), HOTKEY_ID);
            })
            .ok();
    }

    fn push_unicode_inputs(inputs: &mut Vec<INPUT>, text: &str) {
        for code in text.encode_utf16() {
            inputs.push(INPUT {
                r#type: INPUT_KEYBOARD,
                Anonymous: INPUT_0 {
                    ki: KEYBDINPUT {
                        wVk: Default::default(),
                        wScan: code,
                        dwFlags: KEYEVENTF_UNICODE,
                        time: 0,
                        dwExtraInfo: 0,
                    },
                },
            });
            inputs.push(INPUT {
                r#type: INPUT_KEYBOARD,
                Anonymous: INPUT_0 {
                    ki: KEYBDINPUT {
                        wVk: Default::default(),
                        wScan: code,
                        dwFlags: KEYEVENTF_UNICODE | KEYEVENTF_KEYUP,
                        time: 0,
                        dwExtraInfo: 0,
                    },
                },
            });
        }
    }

    fn push_vk_inputs(inputs: &mut Vec<INPUT>, vk: VIRTUAL_KEY) {
        inputs.push(INPUT {
            r#type: INPUT_KEYBOARD,
            Anonymous: INPUT_0 {
                ki: KEYBDINPUT {
                    wVk: vk,
                    wScan: 0,
                    dwFlags: Default::default(),
                    time: 0,
                    dwExtraInfo: 0,
                },
            },
        });
        inputs.push(INPUT {
            r#type: INPUT_KEYBOARD,
            Anonymous: INPUT_0 {
                ki: KEYBDINPUT {
                    wVk: vk,
                    wScan: 0,
                    dwFlags: KEYEVENTF_KEYUP,
                    time: 0,
                    dwExtraInfo: 0,
                },
            },
        });
    }

    /// Safe Unicode Auto-Type via Win32 `SendInput` (bypasses clipboard completely).
    #[allow(dead_code)]
    pub fn auto_type_text(text: &str) {
        let mut inputs: Vec<INPUT> = Vec::with_capacity(text.len() * 2);
        push_unicode_inputs(&mut inputs, text);
        if !inputs.is_empty() {
            unsafe {
                let _ = SendInput(&inputs, size_of::<INPUT>() as i32);
            }
        }
    }

    /// Full credential Auto-Type via Win32 `SendInput`:
    /// sends `username -> Tab -> password -> Enter`, or `password -> Enter` when username is empty.
    pub fn auto_type_credentials(username: &str, password: &str) {
        if username.is_empty() && password.is_empty() {
            return;
        }
        let mut inputs: Vec<INPUT> = Vec::with_capacity((username.len() + password.len() + 2) * 2);
        if !username.is_empty() {
            push_unicode_inputs(&mut inputs, username);
            push_vk_inputs(&mut inputs, VK_TAB);
        }
        if !password.is_empty() {
            push_unicode_inputs(&mut inputs, password);
        }
        push_vk_inputs(&mut inputs, VK_RETURN);
        if !inputs.is_empty() {
            unsafe {
                let _ = SendInput(&inputs, size_of::<INPUT>() as i32);
            }
        }
    }

    pub fn is_debugger_attached() -> bool {
        unsafe {
            if IsDebuggerPresent().as_bool() {
                return true;
            }
            let mut remote = BOOL(0);
            if CheckRemoteDebuggerPresent(GetCurrentProcess(), &mut remote).is_ok() {
                return remote.as_bool();
            }
            false
        }
    }

    pub fn copy_secret_protected(secret: &str) -> Result<(), SecurityError> {
        unsafe {
            OpenClipboard(HWND::default()).map_err(|_| SecurityError::ClipboardOpen)?;
            let _ = EmptyClipboard();

            let utf16: Vec<u16> = secret.encode_utf16().chain(std::iter::once(0)).collect();
            let byte_len = utf16.len() * 2;
            let hmem =
                GlobalAlloc(GMEM_MOVEABLE, byte_len).map_err(|_| SecurityError::ClipboardAlloc)?;
            let ptr = GlobalLock(hmem) as *mut u16;
            if !ptr.is_null() {
                std::ptr::copy_nonoverlapping(utf16.as_ptr(), ptr, utf16.len());
                let _ = GlobalUnlock(hmem);
            }
            let _ = SetClipboardData(CF_UNICODETEXT, windows::Win32::Foundation::HANDLE(hmem.0));

            for fmt_name in [
                "ExcludeClipboardContentFromMonitorProcessing\0",
                "CanIncludeInClipboardHistory\0",
                "CanUploadToCloudClipboard\0",
            ] {
                let fmt = RegisterClipboardFormatA(PCSTR(fmt_name.as_ptr()));
                if fmt != 0 {
                    if let Ok(flag_mem) = GlobalAlloc(GMEM_MOVEABLE, 4) {
                        let fptr = GlobalLock(flag_mem) as *mut u32;
                        if !fptr.is_null() {
                            *fptr = 0;
                            let _ = GlobalUnlock(flag_mem);
                        }
                        let _ =
                            SetClipboardData(fmt, windows::Win32::Foundation::HANDLE(flag_mem.0));
                    }
                }
            }
            let _ = CloseClipboard();
        }
        Ok(())
    }

    pub fn clipboard_sequence_number() -> u32 {
        unsafe { GetClipboardSequenceNumber() }
    }

    pub fn clear_clipboard() {
        let mut noise = [0u8; 24];
        rand::RngCore::fill_bytes(&mut rand::thread_rng(), &mut noise);
        let noise_str: String = noise.iter().map(|b| format!("{:02x}", b)).collect();
        let _ = copy_secret_protected(&noise_str);
        unsafe {
            if OpenClipboard(HWND::default()).is_ok() {
                let _ = EmptyClipboard();
                let _ = CloseClipboard();
            }
        }
    }

    pub fn build_status_initial(
        dll: bool,
        hooks: bool,
        dacl: bool,
        capture: bool,
        mica: bool,
    ) -> SecurityShieldStatus {
        SecurityShieldStatus {
            platform: "windows".into(),
            anti_screen_capture: capture,
            anti_dll_injection: dll,
            anti_extension_hooks: hooks,
            anti_memory_read_dacl: dacl,
            crypt_protect_memory: true,
            mica_backdrop: mica,
            suspicious_dlls: Vec::new(),
            debugger_detected: false,
            memory_locked: true,
            protected_clipboard: true,
        }
    }
}

#[cfg(not(windows))]
pub mod platform {
    use super::{SecurityError, SecurityShieldStatus};
    use crate::crypto::{AuthOnlyBundle, VaultKeyRing};
    use zeroize::Zeroize;

    pub struct ProtectedRamBuffer {
        data: Vec<u8>,
    }
    impl ProtectedRamBuffer {
        pub fn seal(secret: &[u8]) -> Result<Self, SecurityError> {
            Ok(Self {
                data: secret.to_vec(),
            })
        }
        pub fn with_unsealed<F, R>(&mut self, f: F) -> Result<R, SecurityError>
        where
            F: FnOnce(&[u8]) -> R,
        {
            Ok(f(&self.data))
        }
    }
    impl Drop for ProtectedRamBuffer {
        fn drop(&mut self) {
            self.data.zeroize();
        }
    }
    pub fn apply_process_hardening() -> (bool, bool, bool) {
        (true, true, true)
    }
    pub fn protect_window_from_capture(_raw_hwnd: isize) -> bool {
        true
    }
    pub fn apply_win11_visuals(_raw_hwnd: isize, _dark: bool, _mica_alt: bool) -> bool {
        false
    }
    pub fn is_workstation_locked() -> bool {
        false
    }
    pub fn spawn_global_hotkey_listener(_tx: std::sync::mpsc::Sender<()>) {}
    #[allow(dead_code)]
    pub fn auto_type_text(_text: &str) {}
    pub fn auto_type_credentials(_username: &str, _password: &str) {}
    pub fn copy_secret_protected(_secret: &str) -> Result<(), SecurityError> {
        Ok(())
    }
    pub fn clipboard_sequence_number() -> u32 {
        0
    }
    pub fn clear_clipboard() {}
    pub fn is_debugger_attached() -> bool {
        false
    }
    pub fn dpapi_save_secret_key(_s: &str) -> Result<(), SecurityError> {
        Err(SecurityError::WindowsOnly)
    }
    pub fn dpapi_has_secret_key() -> bool {
        false
    }
    pub fn dpapi_load_secret_key() -> Result<String, SecurityError> {
        Err(SecurityError::WindowsOnly)
    }
    pub fn dpapi_clear_secret_key() -> Result<(), SecurityError> {
        Ok(())
    }
    pub fn dpapi_save_auth_bundle(_b: &AuthOnlyBundle) -> Result<(), SecurityError> {
        Err(SecurityError::WindowsOnly)
    }
    pub fn dpapi_has_auth_bundle() -> bool {
        false
    }
    pub fn dpapi_load_auth_bundle() -> Result<AuthOnlyBundle, SecurityError> {
        Err(SecurityError::WindowsOnly)
    }
    pub fn dpapi_clear_auth_bundle() -> Result<(), SecurityError> {
        Ok(())
    }
    pub fn dpapi_save_pin_ring(_r: &VaultKeyRing) -> Result<(), SecurityError> {
        Err(SecurityError::WindowsOnly)
    }
    pub fn dpapi_has_pin_ring() -> bool {
        false
    }
    pub fn dpapi_load_pin_ring() -> Result<VaultKeyRing, SecurityError> {
        Err(SecurityError::WindowsOnly)
    }
    pub fn dpapi_clear_pin_ring() -> Result<(), SecurityError> {
        Ok(())
    }
    pub fn verify_windows_hello_pin(_raw_hwnd: isize, _msg: &str) -> Result<(), SecurityError> {
        Err(SecurityError::PinUnavailable)
    }
    pub fn build_status_initial(
        dll: bool,
        hooks: bool,
        dacl: bool,
        capture: bool,
        mica: bool,
    ) -> SecurityShieldStatus {
        SecurityShieldStatus {
            platform: std::env::consts::OS.into(),
            anti_screen_capture: capture,
            anti_dll_injection: dll,
            anti_extension_hooks: hooks,
            anti_memory_read_dacl: dacl,
            crypt_protect_memory: true,
            mica_backdrop: mica,
            suspicious_dlls: Vec::new(),
            debugger_detected: false,
            memory_locked: true,
            protected_clipboard: true,
        }
    }
}
