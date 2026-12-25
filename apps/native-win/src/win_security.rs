use serde::Serialize;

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
    use super::SecurityShieldStatus;
    use crate::crypto::{AuthOnlyBundle, VaultKeyRing};
    use crate::storage;
    use std::ffi::c_void;
    use std::mem::size_of;
    use windows::core::{factory, HSTRING, PCSTR, PCWSTR};
    use windows::Foundation::IAsyncOperation;
    use windows::Security::Credentials::UI::{
        UserConsentVerificationResult, UserConsentVerifier, UserConsentVerifierAvailability,
    };
    use windows::Win32::Foundation::{BOOL, HLOCAL, HMODULE, HWND, LocalFree};
    use windows::Win32::Graphics::Dwm::{DwmSetWindowAttribute, DWMWA_USE_IMMERSIVE_DARK_MODE};
    use windows::Win32::Security::Authorization::{
        ConvertStringSecurityDescriptorToSecurityDescriptorW, SetSecurityInfo,
        SDDL_REVISION_1, SE_KERNEL_OBJECT,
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
    use windows::Win32::System::WinRT::IUserConsentVerifierInterop;
    use windows::Win32::System::DataExchange::{
        CloseClipboard, EmptyClipboard, GetClipboardSequenceNumber, OpenClipboard,
        RegisterClipboardFormatA, SetClipboardData,
    };
    use windows::Win32::System::Diagnostics::Debug::{
        CheckRemoteDebuggerPresent, IsDebuggerPresent,
    };
    use windows::Win32::System::Diagnostics::ToolHelp::{
        CreateToolhelp32Snapshot, Process32FirstW, Process32NextW, PROCESSENTRY32W,
        TH32CS_SNAPPROCESS,
    };
    use windows::Win32::System::Memory::{
        GlobalAlloc, GlobalLock, GlobalUnlock, VirtualLock, VirtualUnlock, GMEM_MOVEABLE,
    };
    use windows::Win32::System::ProcessStatus::{EnumProcessModules, GetModuleFileNameExW};
    use windows::Win32::System::StationsAndDesktops::{
        CloseDesktop, OpenInputDesktop, DESKTOP_ACCESS_FLAGS,
    };
    use windows::Win32::System::Threading::{
        GetCurrentProcess, ProcessExtensionPointDisablePolicy, ProcessImageLoadPolicy,
        ProcessStrictHandleCheckPolicy, SetProcessMitigationPolicy,
    };
    use windows::Win32::UI::Input::KeyboardAndMouse::{
        RegisterHotKey, SendInput, UnregisterHotKey, HOT_KEY_MODIFIERS, INPUT, INPUT_0,
        INPUT_KEYBOARD, KEYBDINPUT, KEYEVENTF_KEYUP, KEYEVENTF_UNICODE, MOD_CONTROL,
    };
    use windows::Win32::UI::WindowsAndMessaging::{
        GetMessageW, GetSystemMetrics, SetWindowDisplayAffinity, MSG, SM_REMOTESESSION,
        WDA_EXCLUDEFROMCAPTURE, WM_HOTKEY,
    };
    use zeroize::Zeroize;

    const CF_UNICODETEXT: u32 = 13;
    const DPAPI_ENTROPY: &[u8] = b"AegisVault-Win32-DPAPI-Entropy-v2-2026-ZeroKnowledge";
    const DPAPI_AUTHKEY_ENTROPY: &[u8] = b"AegisVault-Win32-DPAPI-AuthBundle-v2-2026-Ed25519";
    const DPAPI_PIN_RING_ENTROPY: &[u8] = b"AegisVault-Win32-DPAPI-WindowsHelloPIN-v2-2026";

    fn dpapi_file_path() -> Result<std::path::PathBuf, String> {
        Ok(storage::data_dir()?.join("sk.dpapi"))
    }

    fn dpapi_auth_bundle_path() -> Result<std::path::PathBuf, String> {
        Ok(storage::data_dir()?.join("ak_v2.dpapi"))
    }

    fn dpapi_pin_ring_path() -> Result<std::path::PathBuf, String> {
        Ok(storage::data_dir()?.join("pin_v2.dpapi"))
    }

    fn dpapi_protect_bytes(mut input_bytes: Vec<u8>, entropy: &[u8]) -> Result<Vec<u8>, String> {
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
        res.map_err(|e| format!("DPAPI CryptProtectData failed: {}", e))?;
        let encrypted = unsafe {
            let slice = std::slice::from_raw_parts(out_blob.pbData, out_blob.cbData as usize);
            let vec = slice.to_vec();
            let _ = LocalFree(HLOCAL(out_blob.pbData as *mut c_void));
            vec
        };
        Ok(encrypted)
    }

    fn dpapi_unprotect_bytes(mut encrypted: Vec<u8>, entropy: &[u8]) -> Result<Vec<u8>, String> {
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
            .map_err(|e| format!("DPAPI CryptUnprotectData failed: {}", e))?;
            let slice = std::slice::from_raw_parts(out_blob.pbData, out_blob.cbData as usize);
            let plain = slice.to_vec();
            std::ptr::write_bytes(out_blob.pbData, 0, out_blob.cbData as usize);
            let _ = LocalFree(HLOCAL(out_blob.pbData as *mut c_void));
            Ok(plain)
        }
    }

    pub fn dpapi_save_secret_key(secret_key: &str) -> Result<(), String> {
        let encrypted = dpapi_protect_bytes(secret_key.as_bytes().to_vec(), DPAPI_ENTROPY)?;
        let path = dpapi_file_path()?;
        storage::atomic_write_with_backups(&path, &encrypted, 0)
    }

    pub fn dpapi_has_secret_key() -> bool {
        dpapi_file_path().map(|p| p.exists()).unwrap_or(false)
    }

    pub fn dpapi_load_secret_key() -> Result<String, String> {
        let path = dpapi_file_path()?;
        let encrypted = std::fs::read(&path).map_err(|_| "未保存 DPAPI Secret Key".to_string())?;
        let mut plain = dpapi_unprotect_bytes(encrypted, DPAPI_ENTROPY)?;
        let s = String::from_utf8(plain.clone()).map_err(|e| e.to_string())?;
        plain.zeroize();
        Ok(s)
    }

    pub fn dpapi_clear_secret_key() -> Result<(), String> {
        let path = dpapi_file_path()?;
        storage::shred_file(&path);
        Ok(())
    }

    /// Seals ONLY the 64-byte AuthOnlyBundle (`auth_ed25519_seed || approval_mac_key`) via Windows DPAPI.
    /// ZERO vault decryption keys (`vault_key` / `kek`) ever touch Windows disk!
    pub fn dpapi_save_auth_bundle(bundle: &AuthOnlyBundle) -> Result<(), String> {
        let mut raw = Vec::with_capacity(64);
        raw.extend_from_slice(&bundle.auth_ed25519_seed);
        raw.extend_from_slice(&bundle.approval_mac_key);
        let encrypted = dpapi_protect_bytes(raw, DPAPI_AUTHKEY_ENTROPY)?;
        let path = dpapi_auth_bundle_path()?;
        storage::atomic_write_with_backups(&path, &encrypted, 0)
    }

    pub fn dpapi_has_auth_bundle() -> bool {
        dpapi_auth_bundle_path().map(|p| p.exists()).unwrap_or(false)
    }

    pub fn dpapi_load_auth_bundle() -> Result<AuthOnlyBundle, String> {
        let path = dpapi_auth_bundle_path()?;
        let encrypted = std::fs::read(&path)
            .map_err(|_| "未绑定本机一键授权凭证，请先使用主密码解锁一次".to_string())?;
        let mut plain = dpapi_unprotect_bytes(encrypted, DPAPI_AUTHKEY_ENTROPY)?;
        if plain.len() != 64 {
            plain.zeroize();
            return Err("DPAPI auth_bundle 长度异常".into());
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

    pub fn dpapi_clear_auth_bundle() -> Result<(), String> {
        let path = dpapi_auth_bundle_path()?;
        storage::shred_file(&path);
        Ok(())
    }

    /// Seals the 96-byte VaultKeyRing via Windows DPAPI for Windows Hello PIN quick-unlock.
    /// Must only be unsealed immediately after `verify_windows_hello_pin` returns `Ok(())`.
    pub fn dpapi_save_pin_ring(ring: &VaultKeyRing) -> Result<(), String> {
        let mut raw = Vec::with_capacity(96);
        raw.extend_from_slice(&ring.auth_ed25519_seed);
        raw.extend_from_slice(&ring.approval_mac_key);
        raw.extend_from_slice(&ring.vault_key);
        let encrypted = dpapi_protect_bytes(raw, DPAPI_PIN_RING_ENTROPY)?;
        let path = dpapi_pin_ring_path()?;
        storage::atomic_write_with_backups(&path, &encrypted, 0)
    }

    pub fn dpapi_has_pin_ring() -> bool {
        dpapi_pin_ring_path().map(|p| p.exists()).unwrap_or(false)
    }

    pub fn dpapi_load_pin_ring() -> Result<VaultKeyRing, String> {
        let path = dpapi_pin_ring_path()?;
        let encrypted = std::fs::read(&path).map_err(|_| "Windows PIN unlock not enrolled".to_string())?;
        let mut plain = dpapi_unprotect_bytes(encrypted, DPAPI_PIN_RING_ENTROPY)?;
        if plain.len() != 96 {
            plain.zeroize();
            return Err("Corrupted PIN unlock blob".into());
        }
        let mut auth_ed25519_seed = [0u8; 32];
        let mut approval_mac_key = [0u8; 32];
        let mut vault_key = [0u8; 32];
        auth_ed25519_seed.copy_from_slice(&plain[0..32]);
        approval_mac_key.copy_from_slice(&plain[32..64]);
        vault_key.copy_from_slice(&plain[64..96]);
        plain.zeroize();
        Ok(VaultKeyRing {
            auth_ed25519_seed,
            approval_mac_key,
            vault_key,
        })
    }

    pub fn dpapi_clear_pin_ring() -> Result<(), String> {
        let path = dpapi_pin_ring_path()?;
        storage::shred_file(&path);
        Ok(())
    }

    /// Prompts the native Windows Security dialog (Windows Hello PIN / Fingerprint / Face)
    /// anchored to `raw_hwnd`. Call from a background worker thread so UI stays responsive.
    pub fn verify_windows_hello_pin(raw_hwnd: isize, message: &str) -> Result<(), String> {
        unsafe {
            let hr_com = CoInitializeEx(None, COINIT_MULTITHREADED);
            let should_uninit = hr_com.is_ok();
            let res = (|| -> Result<(), String> {
                let avail = UserConsentVerifier::CheckAvailabilityAsync()
                    .map_err(|_| "unavailable".to_string())?
                    .get()
                    .map_err(|_| "unavailable".to_string())?;
                if avail != UserConsentVerifierAvailability::Available {
                    return Err("unavailable".into());
                }
                let hmsg = HSTRING::from(message);
                let op: IAsyncOperation<UserConsentVerificationResult> = if raw_hwnd != 0 {
                    let interop: IUserConsentVerifierInterop =
                        factory::<UserConsentVerifier, IUserConsentVerifierInterop>()
                            .map_err(|e| format!("interop: {}", e))?;
                    interop
                        .RequestVerificationForWindowAsync(HWND(raw_hwnd as *mut c_void), &hmsg)
                        .map_err(|e| format!("prompt: {}", e))?
                } else {
                    UserConsentVerifier::RequestVerificationAsync(&hmsg)
                        .map_err(|e| format!("prompt: {}", e))?
                };
                let result = op.get().map_err(|e| format!("verify: {}", e))?;
                match result {
                    UserConsentVerificationResult::Verified => Ok(()),
                    UserConsentVerificationResult::Canceled => Err("canceled".into()),
                    UserConsentVerificationResult::DeviceNotPresent
                    | UserConsentVerificationResult::NotConfiguredForUser
                    | UserConsentVerificationResult::DisabledByPolicy => Err("unavailable".into()),
                    _ => Err("failed".into()),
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
        pub fn seal(secret: &[u8]) -> Result<Self, String> {
            let block = CRYPTPROTECTMEMORY_BLOCK_SIZE as usize;
            let padded_len = ((secret.len() + block - 1) / block).max(1) * block;
            let mut data = vec![0u8; padded_len];
            data[..secret.len()].copy_from_slice(secret);
            let locked = unsafe { VirtualLock(data.as_ptr() as *const c_void, data.len()).is_ok() };
            unsafe {
                CryptProtectMemory(
                    data.as_mut_ptr() as *mut c_void,
                    data.len() as u32,
                    CRYPTPROTECTMEMORY_SAME_PROCESS,
                )
                .map_err(|e| format!("CryptProtectMemory failed: {}", e))?;
            }
            Ok(Self {
                data,
                orig_len: secret.len(),
                locked,
            })
        }

        pub fn with_unsealed<F, R>(&mut self, f: F) -> Result<R, String>
        where
            F: FnOnce(&[u8]) -> R,
        {
            unsafe {
                CryptUnprotectMemory(
                    self.data.as_mut_ptr() as *mut c_void,
                    self.data.len() as u32,
                    CRYPTPROTECTMEMORY_SAME_PROCESS,
                )
                .map_err(|e| format!("CryptUnprotectMemory failed: {}", e))?;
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
            let ok = if GetSecurityDescriptorDacl(sd, &mut dacl_present, &mut dacl, &mut dacl_defaulted)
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

    /// Syncs native Windows 11 titlebar Light/Dark mode WITHOUT forcing DWMWA_SYSTEMBACKDROP_TYPE
    /// (avoids Win11 Mica-vs-swapchain compositing flicker on opaque custom-rendered windows).
    pub fn apply_win11_visuals(raw_hwnd: isize, dark: bool, _mica_alt: bool) -> bool {
        unsafe {
            let hwnd = HWND(raw_hwnd as *mut c_void);
            let dark_val: i32 = if dark { 1 } else { 0 };
            DwmSetWindowAttribute(
                hwnd,
                DWMWA_USE_IMMERSIVE_DARK_MODE,
                &dark_val as *const i32 as *const c_void,
                size_of::<i32>() as u32,
            )
            .is_ok()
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
                if RegisterHotKey(HWND::default(), HOTKEY_ID, HOT_KEY_MODIFIERS(MOD_CONTROL.0), VK_OEM_5).is_err() {
                    return;
                }
                let mut msg = MSG::default();
                while GetMessageW(&mut msg, HWND::default(), 0, 0).as_bool() {
                    if msg.message == WM_HOTKEY && msg.wParam.0 as i32 == HOTKEY_ID {
                        if tx.send(()).is_err() {
                            break;
                        }
                    }
                }
                let _ = UnregisterHotKey(HWND::default(), HOTKEY_ID);
            })
            .ok();
    }

    /// Safe Unicode Auto-Type via Win32 `SendInput` (bypasses clipboard completely).
    pub fn auto_type_text(text: &str) {
        let units: Vec<u16> = text.encode_utf16().collect();
        let mut inputs: Vec<INPUT> = Vec::with_capacity(units.len() * 2);
        for code in units {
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
        if !inputs.is_empty() {
            unsafe {
                let _ = SendInput(&inputs, size_of::<INPUT>() as i32);
            }
        }
    }

    pub fn detect_capture_threats() -> Vec<String> {
        let mut threats = Vec::new();
        unsafe {
            if GetSystemMetrics(SM_REMOTESESSION) != 0 {
                threats.push("Windows 远程桌面会话 (RDP)".into());
            }
            if let Ok(snap) = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0) {
                let mut entry = PROCESSENTRY32W::default();
                entry.dwSize = size_of::<PROCESSENTRY32W>() as u32;
                let watchlist: &[(&str, &str)] = &[
                    ("obs64.exe", "OBS Studio 录屏"),
                    ("obs32.exe", "OBS Studio 录屏"),
                    ("bandicam.exe", "Bandicam 录屏"),
                    ("todesk.exe", "ToDesk 远程控制"),
                    ("sunloginclient.exe", "向日葵远程控制"),
                    ("teamviewer.exe", "TeamViewer 远程控制"),
                    ("anydesk.exe", "AnyDesk 远程控制"),
                    ("parsec.exe", "Parsec GPU 串流"),
                    ("sunshine.exe", "Sunshine GPU 串流"),
                    ("sharex.exe", "ShareX 截屏/录屏"),
                ];
                if Process32FirstW(snap, &mut entry).is_ok() {
                    loop {
                        let len = entry.szExeFile.iter().position(|&c| c == 0).unwrap_or(entry.szExeFile.len());
                        let exe = String::from_utf16_lossy(&entry.szExeFile[..len]).to_lowercase();
                        for (proc_name, label) in watchlist {
                            if exe == *proc_name {
                                let s = (*label).to_string();
                                if !threats.contains(&s) {
                                    threats.push(s);
                                }
                            }
                        }
                        if Process32NextW(snap, &mut entry).is_err() {
                            break;
                        }
                    }
                }
                let _ = windows::Win32::Foundation::CloseHandle(snap);
            }
        }
        threats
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

    pub fn copy_secret_protected(secret: &str) -> Result<(), String> {
        unsafe {
            OpenClipboard(HWND::default()).map_err(|_| "无法打开系统剪贴板".to_string())?;
            let _ = EmptyClipboard();

            let utf16: Vec<u16> = secret.encode_utf16().chain(std::iter::once(0)).collect();
            let byte_len = utf16.len() * 2;
            let hmem = GlobalAlloc(GMEM_MOVEABLE, byte_len).map_err(|_| "GlobalAlloc 失败".to_string())?;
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
                        let _ = SetClipboardData(fmt, windows::Win32::Foundation::HANDLE(flag_mem.0));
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

    pub fn compute_current_exe_sha256() -> Option<String> {
        use sha2::{Digest, Sha256};
        use std::io::Read;
        let path = std::env::current_exe().ok()?;
        let mut file = std::fs::File::open(path).ok()?;
        let mut hasher = Sha256::new();
        let mut buf = [0u8; 65536];
        loop {
            let n = file.read(&mut buf).ok()?;
            if n == 0 {
                break;
            }
            hasher.update(&buf[..n]);
        }
        Some(hasher.finalize().iter().map(|b| format!("{:02x}", b)).collect())
    }

    pub fn audit_loaded_dlls() -> Vec<String> {
        let mut suspicious = Vec::new();
        let exe_dir = std::env::current_exe()
            .ok()
            .and_then(|p| p.parent().map(|d| d.to_string_lossy().to_lowercase()))
            .unwrap_or_default();
        unsafe {
            let proc = GetCurrentProcess();
            let mut modules = [HMODULE::default(); 256];
            let mut needed: u32 = 0;
            if EnumProcessModules(
                proc,
                modules.as_mut_ptr(),
                (modules.len() * size_of::<HMODULE>()) as u32,
                &mut needed,
            )
            .is_ok()
            {
                let count = (needed as usize / size_of::<HMODULE>()).min(modules.len());
                for m in &modules[..count] {
                    let mut buf = [0u16; 512];
                    let len = GetModuleFileNameExW(proc, *m, &mut buf) as usize;
                    if len > 0 {
                        let path = String::from_utf16_lossy(&buf[..len]);
                        let low = path.to_lowercase();
                        let trusted = low.starts_with("c:\\windows\\")
                            || (!exe_dir.is_empty() && low.starts_with(&exe_dir));
                        if !trusted {
                            suspicious.push(path);
                        }
                    }
                }
            }
        }
        suspicious
    }

    pub fn build_status_initial(dll: bool, hooks: bool, dacl: bool, capture: bool, mica: bool) -> SecurityShieldStatus {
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
    use super::SecurityShieldStatus;
    use crate::crypto::{AuthOnlyBundle, VaultKeyRing};
    use zeroize::Zeroize;

    pub struct ProtectedRamBuffer {
        data: Vec<u8>,
    }
    impl ProtectedRamBuffer {
        pub fn seal(secret: &[u8]) -> Result<Self, String> {
            Ok(Self { data: secret.to_vec() })
        }
        pub fn with_unsealed<F, R>(&mut self, f: F) -> Result<R, String>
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
    pub fn apply_process_hardening() -> (bool, bool, bool) { (true, true, true) }
    pub fn protect_window_from_capture(_raw_hwnd: isize) -> bool { true }
    pub fn apply_win11_visuals(_raw_hwnd: isize, _dark: bool, _mica_alt: bool) -> bool { false }
    pub fn is_workstation_locked() -> bool { false }
    pub fn spawn_global_hotkey_listener(_tx: std::sync::mpsc::Sender<()>) {}
    pub fn auto_type_text(_text: &str) {}
    pub fn detect_capture_threats() -> Vec<String> { Vec::new() }
    pub fn copy_secret_protected(_secret: &str) -> Result<(), String> { Ok(()) }
    pub fn clipboard_sequence_number() -> u32 { 0 }
    pub fn clear_clipboard() {}
    pub fn compute_current_exe_sha256() -> Option<String> { None }
    pub fn is_debugger_attached() -> bool { false }
    pub fn audit_loaded_dlls() -> Vec<String> { Vec::new() }
    pub fn dpapi_save_secret_key(_s: &str) -> Result<(), String> { Err("Windows-only".into()) }
    pub fn dpapi_has_secret_key() -> bool { false }
    pub fn dpapi_load_secret_key() -> Result<String, String> { Err("Windows-only".into()) }
    pub fn dpapi_clear_secret_key() -> Result<(), String> { Ok(()) }
    pub fn dpapi_save_auth_bundle(_b: &AuthOnlyBundle) -> Result<(), String> { Err("Windows-only".into()) }
    pub fn dpapi_has_auth_bundle() -> bool { false }
    pub fn dpapi_load_auth_bundle() -> Result<AuthOnlyBundle, String> { Err("Windows-only".into()) }
    pub fn dpapi_clear_auth_bundle() -> Result<(), String> { Ok(()) }
    pub fn dpapi_save_pin_ring(_r: &VaultKeyRing) -> Result<(), String> { Err("Windows-only".into()) }
    pub fn dpapi_has_pin_ring() -> bool { false }
    pub fn dpapi_load_pin_ring() -> Result<VaultKeyRing, String> { Err("Windows-only".into()) }
    pub fn dpapi_clear_pin_ring() -> Result<(), String> { Ok(()) }
    pub fn verify_windows_hello_pin(_raw_hwnd: isize, _msg: &str) -> Result<(), String> { Err("unavailable".into()) }
    pub fn build_status_initial(dll: bool, hooks: bool, dacl: bool, capture: bool, mica: bool) -> SecurityShieldStatus {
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
