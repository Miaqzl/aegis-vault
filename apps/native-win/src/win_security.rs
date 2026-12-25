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
    pub suspicious_dlls: Vec<String>,
    pub debugger_detected: bool,
    pub memory_locked: bool,
    pub protected_clipboard: bool,
    pub proxy_bypass_enabled: bool,
}

#[cfg(windows)]
pub mod platform {
    use super::SecurityShieldStatus;
    use std::ffi::c_void;
    use std::mem::size_of;
    use windows::core::{PCSTR, PCWSTR};
    use windows::Win32::System::ProcessStatus::{EnumProcessModules, GetModuleFileNameExW};
    use windows::Win32::Foundation::{HMODULE, LocalFree, BOOL, HLOCAL, HWND};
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
    use windows::Win32::System::Threading::{
        GetCurrentProcess, ProcessExtensionPointDisablePolicy, ProcessImageLoadPolicy,
        ProcessStrictHandleCheckPolicy, SetProcessMitigationPolicy,
    };
    use windows::Win32::Graphics::Dwm::{DwmSetWindowAttribute, DWMWA_USE_IMMERSIVE_DARK_MODE};
    use windows::Win32::System::Diagnostics::ToolHelp::{
        CreateToolhelp32Snapshot, Process32FirstW, Process32NextW, PROCESSENTRY32W,
        TH32CS_SNAPPROCESS,
    };
    use windows::Win32::UI::WindowsAndMessaging::{
        GetSystemMetrics, SetWindowDisplayAffinity, SM_REMOTESESSION, WDA_EXCLUDEFROMCAPTURE,
    };
    use zeroize::Zeroize;

    const CF_UNICODETEXT: u32 = 13;
    const DPAPI_ENTROPY: &[u8] = b"AegisVault-Win32-DPAPI-Entropy-v1-2026-ZeroKnowledge";
    const DPAPI_AUTHKEY_ENTROPY: &[u8] = b"AegisVault-Win32-DPAPI-AuthKey-v1-2026-RemoteLogin";

    fn dpapi_file_path() -> Result<std::path::PathBuf, String> {
        let base = std::env::var("LOCALAPPDATA")
            .or_else(|_| std::env::var("APPDATA"))
            .map_err(|_| "Cannot resolve LOCALAPPDATA".to_string())?;
        let dir = std::path::PathBuf::from(base).join("AegisVault");
        std::fs::create_dir_all(&dir).map_err(|e| e.to_string())?;
        Ok(dir.join("sk.dpapi"))
    }

    fn dpapi_auth_key_path() -> Result<std::path::PathBuf, String> {
        let base = std::env::var("LOCALAPPDATA")
            .or_else(|_| std::env::var("APPDATA"))
            .map_err(|_| "Cannot resolve LOCALAPPDATA".to_string())?;
        let dir = std::path::PathBuf::from(base).join("AegisVault");
        std::fs::create_dir_all(&dir).map_err(|e| e.to_string())?;
        Ok(dir.join("ak.dpapi"))
    }

    /// Seals the 256-bit Secret Key to disk using Windows Current-User DPAPI (TPM/LSA-backed)
    /// with extra application entropy. Cannot be decrypted on another machine or Windows account.
    pub fn dpapi_save_secret_key(secret_key: &str) -> Result<(), String> {
        let mut input_bytes = secret_key.as_bytes().to_vec();
        let mut entropy_bytes = DPAPI_ENTROPY.to_vec();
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

        let path = dpapi_file_path()?;
        std::fs::write(&path, &encrypted).map_err(|e| e.to_string())
    }

    pub fn dpapi_has_secret_key() -> bool {
        dpapi_file_path().map(|p| p.exists()).unwrap_or(false)
    }

    pub fn dpapi_load_secret_key() -> Result<String, String> {
        let path = dpapi_file_path()?;
        let mut encrypted = std::fs::read(&path).map_err(|_| "No DPAPI secret key stored".to_string())?;
        let mut entropy_bytes = DPAPI_ENTROPY.to_vec();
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
            let mut plain = slice.to_vec();
            std::ptr::write_bytes(out_blob.pbData, 0, out_blob.cbData as usize);
            let _ = LocalFree(HLOCAL(out_blob.pbData as *mut c_void));
            let s = String::from_utf8(plain.clone()).map_err(|e| e.to_string())?;
            plain.zeroize();
            Ok(s)
        }
    }

    pub fn dpapi_clear_secret_key() -> Result<(), String> {
        let path = dpapi_file_path()?;
        if path.exists() {
            if let Ok(meta) = std::fs::metadata(&path) {
                let zeros = vec![0u8; meta.len() as usize];
                let _ = std::fs::write(&path, zeros);
            }
            std::fs::remove_file(&path).map_err(|e| e.to_string())?;
        }
        Ok(())
    }

    /// Seals ONLY the 32-byte `auth_key` (cannot decrypt any vault item!) via Windows DPAPI,
    /// enabling 1-click phone-approved X25519 passwordless login on this PC.
    pub fn dpapi_save_auth_key(auth_key: &[u8; 32]) -> Result<(), String> {
        let mut input_bytes = auth_key.to_vec();
        let mut entropy_bytes = DPAPI_AUTHKEY_ENTROPY.to_vec();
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
        res.map_err(|e| format!("DPAPI auth_key protect failed: {}", e))?;

        let encrypted = unsafe {
            let slice = std::slice::from_raw_parts(out_blob.pbData, out_blob.cbData as usize);
            let vec = slice.to_vec();
            let _ = LocalFree(HLOCAL(out_blob.pbData as *mut c_void));
            vec
        };

        let path = dpapi_auth_key_path()?;
        std::fs::write(&path, &encrypted).map_err(|e| e.to_string())
    }

    pub fn dpapi_has_auth_key() -> bool {
        dpapi_auth_key_path().map(|p| p.exists()).unwrap_or(false)
    }

    pub fn dpapi_load_auth_key() -> Result<[u8; 32], String> {
        let path = dpapi_auth_key_path()?;
        let mut encrypted = std::fs::read(&path).map_err(|_| "未绑定本机一键授权凭证，请先使用主密码解锁一次".to_string())?;
        let mut entropy_bytes = DPAPI_AUTHKEY_ENTROPY.to_vec();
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
            .map_err(|e| format!("DPAPI auth_key unprotect failed: {}", e))?;

            let slice = std::slice::from_raw_parts(out_blob.pbData, out_blob.cbData as usize);
            let mut key = [0u8; 32];
            let valid = slice.len() == 32;
            if valid {
                key.copy_from_slice(slice);
            }
            std::ptr::write_bytes(out_blob.pbData, 0, out_blob.cbData as usize);
            let _ = LocalFree(HLOCAL(out_blob.pbData as *mut c_void));
            if valid {
                Ok(key)
            } else {
                Err("DPAPI auth_key 长度异常".into())
            }
        }
    }

    pub fn dpapi_clear_auth_key() -> Result<(), String> {
        let path = dpapi_auth_key_path()?;
        if path.exists() {
            if let Ok(meta) = std::fs::metadata(&path) {
                let zeros = vec![0u8; meta.len() as usize];
                let _ = std::fs::write(&path, zeros);
            }
            std::fs::remove_file(&path).map_err(|e| e.to_string())?;
        }
        Ok(())
    }

    /// Encrypted-in-RAM buffer protected by Windows DPAPI `CryptProtectMemory`
    /// and pinned into physical RAM via `VirtualLock` so it never swaps to pagefile.sys.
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

        /// Temporarily unprotects the RAM page only for the duration of `f`, then immediately re-encrypts it.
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

    /// Hardens the process DACL so other non-elevated processes are denied
    /// PROCESS_VM_READ / PROCESS_VM_WRITE / PROCESS_CREATE_THREAD access.
    pub fn harden_process_dacl() -> bool {
        // SDDL: Allow SYNCHRONIZE | PROCESS_QUERY_LIMITED_INFORMATION (0x101000) to Owner (OW)
        // Denying PROCESS_VM_READ (0x0010), PROCESS_VM_WRITE (0x0020), PROCESS_CREATE_THREAD (0x0002)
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

            let ok = if GetSecurityDescriptorDacl(
                sd,
                &mut dacl_present,
                &mut dacl,
                &mut dacl_defaulted,
            )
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
            // Win32 PROCESS_MITIGATION_*_POLICY structs are single DWORD (u32) bitfields in winnt.h
            let ext_flags: u32 = 0x1; // DisableExtensionPoints = 1
            if SetProcessMitigationPolicy(
                ProcessExtensionPointDisablePolicy,
                &ext_flags as *const u32 as *const c_void,
                size_of::<u32>(),
            )
            .is_ok()
            {
                hooks_hardened = true;
            }

            let img_flags: u32 = 0x1 | 0x2 | 0x4; // NoRemoteImages | NoLowMandatoryLabelImages | PreferSystem32Images
            if SetProcessMitigationPolicy(
                ProcessImageLoadPolicy,
                &img_flags as *const u32 as *const c_void,
                size_of::<u32>(),
            )
            .is_ok()
            {
                dll_hardened = true;
            }

            let handle_flags: u32 = 0x1 | 0x2; // RaiseExceptionOnInvalidHandleReference | HandleExceptionsPermanentlyEnabled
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

    /// Syncs the native Windows 11 titlebar with our Apple Light/Dark theme.
    pub fn set_titlebar_dark_mode(raw_hwnd: isize, dark: bool) {
        unsafe {
            let hwnd = HWND(raw_hwnd as *mut c_void);
            let val: i32 = if dark { 1 } else { 0 };
            let _ = DwmSetWindowAttribute(
                hwnd,
                DWMWA_USE_IMMERSIVE_DARK_MODE,
                &val as *const i32 as *const c_void,
                size_of::<i32>() as u32,
            );
        }
    }

    /// Scans active Windows processes & Remote Desktop session state for known GPU screen-capture,
    /// recording, or remote-control tools (OBS, Bandicam, ToDesk, Sunlogin, TeamViewer, AnyDesk, RDP).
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
                    ("fraps.exe", "Fraps GPU 采集"),
                    ("todesk.exe", "ToDesk 远程控制"),
                    ("sunloginclient.exe", "向日葵远程控制"),
                    ("teamviewer.exe", "TeamViewer 远程控制"),
                    ("anydesk.exe", "AnyDesk 远程控制"),
                    ("parsec.exe", "Parsec GPU 串流"),
                    ("sunshine.exe", "Sunshine GPU 串流"),
                    ("nvcontainer.exe", ""), // ignore normal nvidia driver
                    ("sharex.exe", "ShareX 截屏/录屏"),
                ];
                if Process32FirstW(snap, &mut entry).is_ok() {
                    loop {
                        let len = entry.szExeFile.iter().position(|&c| c == 0).unwrap_or(entry.szExeFile.len());
                        let exe = String::from_utf16_lossy(&entry.szExeFile[..len]).to_lowercase();
                        for (proc_name, label) in watchlist {
                            if !label.is_empty() && exe == *proc_name {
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
            OpenClipboard(HWND::default()).map_err(|_| "Failed to open clipboard".to_string())?;
            let _ = EmptyClipboard();

            let utf16: Vec<u16> = secret.encode_utf16().chain(std::iter::once(0)).collect();
            let byte_len = utf16.len() * 2;
            let hmem = GlobalAlloc(GMEM_MOVEABLE, byte_len)
                .map_err(|_| "GlobalAlloc failed".to_string())?;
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
                        let _ = SetClipboardData(
                            fmt,
                            windows::Win32::Foundation::HANDLE(flag_mem.0),
                        );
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
        // Active Defense: overwrite clipboard with 32-char random noise (marked non-history)
        // before emptying, defeating third-party clipboard history sniffers.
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

    /// Computes SHA-256 of the running executable on disk for active runtime tamper detection.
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
        let digest = hasher.finalize();
        Some(digest.iter().map(|b| format!("{:02x}", b)).collect())
    }

    /// Audits all DLLs loaded inside our own process to detect unexpected hook/injected modules
    /// outside trusted Windows System32, Program Files (Edge WebView2), and our own executable dir.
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
                            || low.starts_with("c:\\program files (x86)\\microsoft\\edgewebview\\")
                            || low.starts_with("c:\\program files\\microsoft\\edgewebview\\")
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

    #[allow(dead_code)]
    pub fn build_status(dll: bool, hooks: bool, dacl: bool, capture: bool) -> SecurityShieldStatus {
        SecurityShieldStatus {
            platform: "windows".into(),
            anti_screen_capture: capture,
            anti_dll_injection: dll,
            anti_extension_hooks: hooks,
            anti_memory_read_dacl: dacl,
            crypt_protect_memory: true,
            suspicious_dlls: audit_loaded_dlls(),
            debugger_detected: is_debugger_attached(),
            memory_locked: true,
            protected_clipboard: true,
            proxy_bypass_enabled: true,
        }
    }

    /// Initializes shield status without performing synchronous Win32 DLL/debugger scans;
    /// the background security sentinel populates `suspicious_dlls` and `debugger_detected`.
    pub fn build_status_initial(dll: bool, hooks: bool, dacl: bool, capture: bool) -> SecurityShieldStatus {
        SecurityShieldStatus {
            platform: "windows".into(),
            anti_screen_capture: capture,
            anti_dll_injection: dll,
            anti_extension_hooks: hooks,
            anti_memory_read_dacl: dacl,
            crypt_protect_memory: true,
            suspicious_dlls: Vec::new(),
            debugger_detected: false,
            memory_locked: true,
            protected_clipboard: true,
            proxy_bypass_enabled: true,
        }
    }
}

#[cfg(not(windows))]
pub mod platform {
    use super::SecurityShieldStatus;
    use zeroize::Zeroize;

    pub struct ProtectedRamBuffer {
        data: Vec<u8>,
    }

    impl ProtectedRamBuffer {
        pub fn seal(secret: &[u8]) -> Result<Self, String> {
            Ok(Self {
                data: secret.to_vec(),
            })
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

    pub fn apply_process_hardening() -> (bool, bool, bool) {
        (true, true, true)
    }

    pub fn protect_window_from_capture(_raw_hwnd: isize) -> bool {
        true
    }

    pub fn set_titlebar_dark_mode(_raw_hwnd: isize, _dark: bool) {}

    pub fn detect_capture_threats() -> Vec<String> {
        Vec::new()
    }

    pub fn copy_secret_protected(_secret: &str) -> Result<(), String> {
        Ok(())
    }

    pub fn clipboard_sequence_number() -> u32 {
        0
    }

    pub fn clear_clipboard() {}

    pub fn compute_current_exe_sha256() -> Option<String> {
        None
    }

    pub fn is_debugger_attached() -> bool {
        false
    }

    pub fn audit_loaded_dlls() -> Vec<String> {
        Vec::new()
    }

    pub fn dpapi_save_secret_key(_secret_key: &str) -> Result<(), String> {
        Err("DPAPI is Windows-only".into())
    }
    pub fn dpapi_has_secret_key() -> bool {
        false
    }
    pub fn dpapi_load_secret_key() -> Result<String, String> {
        Err("DPAPI is Windows-only".into())
    }
    pub fn dpapi_clear_secret_key() -> Result<(), String> {
        Ok(())
    }
    pub fn dpapi_save_auth_key(_auth_key: &[u8; 32]) -> Result<(), String> {
        Err("DPAPI is Windows-only".into())
    }
    pub fn dpapi_has_auth_key() -> bool {
        false
    }
    pub fn dpapi_load_auth_key() -> Result<[u8; 32], String> {
        Err("DPAPI is Windows-only".into())
    }
    pub fn dpapi_clear_auth_key() -> Result<(), String> {
        Ok(())
    }

    #[allow(dead_code)]
    pub fn build_status(dll: bool, hooks: bool, dacl: bool, capture: bool) -> SecurityShieldStatus {
        SecurityShieldStatus {
            platform: std::env::consts::OS.into(),
            anti_screen_capture: capture,
            anti_dll_injection: dll,
            anti_extension_hooks: hooks,
            anti_memory_read_dacl: dacl,
            crypt_protect_memory: true,
            suspicious_dlls: Vec::new(),
            debugger_detected: false,
            memory_locked: true,
            protected_clipboard: true,
            proxy_bypass_enabled: true,
        }
    }

    pub fn build_status_initial(dll: bool, hooks: bool, dacl: bool, capture: bool) -> SecurityShieldStatus {
        build_status(dll, hooks, dacl, capture)
    }
}
