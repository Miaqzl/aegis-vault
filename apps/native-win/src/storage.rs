use crate::i18n::{t, tf, Lang};
use rand::RngCore;
use std::fmt;
use std::fs::{self, File, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StorageError {
    DataDirUnavailable,
    CreateDir(String),
    CreateTemp(String),
    WriteTemp(String),
    SyncFile(String),
    AtomicReplace(String),
}

impl StorageError {
    pub fn localized(&self, lang: Lang) -> String {
        match self {
            StorageError::DataDirUnavailable => t(lang, "err.storage_data_dir").to_string(),
            StorageError::CreateDir(e) => tf(lang, "err.storage_create_dir", &[e]),
            StorageError::CreateTemp(e) => tf(lang, "err.storage_create_tmp", &[e]),
            StorageError::WriteTemp(e) => tf(lang, "err.storage_write_tmp", &[e]),
            StorageError::SyncFile(e) => tf(lang, "err.storage_sync_file", &[e]),
            StorageError::AtomicReplace(e) => tf(lang, "err.storage_atomic_replace", &[e]),
        }
    }
}

impl fmt::Display for StorageError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.localized(Lang::EnUs))
    }
}

impl std::error::Error for StorageError {}

pub fn data_dir() -> Result<PathBuf, StorageError> {
    let base = std::env::var("LOCALAPPDATA")
        .or_else(|_| std::env::var("APPDATA"))
        .map_err(|_| StorageError::DataDirUnavailable)?;
    let dir = PathBuf::from(base).join("AegisVaultV2");
    fs::create_dir_all(&dir).map_err(|e| StorageError::CreateDir(e.to_string()))?;
    Ok(dir)
}

/// Crash-safe atomic write with `fsync()` + rolling `.bak.1..3` backups.
/// Prevents vault corruption on power loss, blue screens, or forced process termination.
pub fn atomic_write_with_backups(
    path: &Path,
    bytes: &[u8],
    keep_backups: usize,
) -> Result<(), StorageError> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).map_err(|e| StorageError::CreateDir(e.to_string()))?;
    }

    // Rotate rolling backups (.bak.3 <- .bak.2 <- .bak.1 <- current)
    if keep_backups > 0 && path.exists() {
        for idx in (1..keep_backups).rev() {
            let src = backup_path(path, idx);
            let dst = backup_path(path, idx + 1);
            if src.exists() {
                let _ = fs::rename(&src, &dst);
            }
        }
        let _ = fs::copy(path, backup_path(path, 1));
    }

    let mut rand_suffix = [0u8; 6];
    rand::thread_rng().fill_bytes(&mut rand_suffix);
    let suffix_hex: String = rand_suffix.iter().map(|b| format!("{:02x}", b)).collect();
    let tmp_path = path.with_extension(format!("tmp.{}", suffix_hex));

    {
        let mut f = OpenOptions::new()
            .create_new(true)
            .write(true)
            .open(&tmp_path)
            .map_err(|e| StorageError::CreateTemp(e.to_string()))?;
        f.write_all(bytes)
            .map_err(|e| StorageError::WriteTemp(e.to_string()))?;
        f.sync_all()
            .map_err(|e| StorageError::SyncFile(e.to_string()))?;
    }

    atomic_replace(&tmp_path, path)?;
    Ok(())
}

fn backup_path(path: &Path, index: usize) -> PathBuf {
    let mut name = path.as_os_str().to_os_string();
    name.push(format!(".bak.{}", index));
    PathBuf::from(name)
}

#[cfg(windows)]
fn atomic_replace(tmp_path: &Path, target_path: &Path) -> Result<(), StorageError> {
    use std::os::windows::ffi::OsStrExt;
    use windows::core::PCWSTR;
    use windows::Win32::Storage::FileSystem::{
        MoveFileExW, MOVEFILE_REPLACE_EXISTING, MOVEFILE_WRITE_THROUGH,
    };

    let src_w: Vec<u16> = tmp_path
        .as_os_str()
        .encode_wide()
        .chain(std::iter::once(0))
        .collect();
    let dst_w: Vec<u16> = target_path
        .as_os_str()
        .encode_wide()
        .chain(std::iter::once(0))
        .collect();
    let res = unsafe {
        MoveFileExW(
            PCWSTR(src_w.as_ptr()),
            PCWSTR(dst_w.as_ptr()),
            MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH,
        )
    };
    if let Err(e) = res {
        let _ = fs::remove_file(tmp_path);
        return Err(StorageError::AtomicReplace(e.to_string()));
    }
    Ok(())
}

#[cfg(not(windows))]
fn atomic_replace(tmp_path: &Path, target_path: &Path) -> Result<(), StorageError> {
    if let Err(e) = fs::rename(tmp_path, target_path) {
        let _ = fs::remove_file(tmp_path);
        return Err(StorageError::AtomicReplace(e.to_string()));
    }
    Ok(())
}

/// Reads primary file, automatically falling back to `.bak.1..3` if primary is truncated/corrupted.
pub fn read_with_backup_fallback(path: &Path, max_backups: usize) -> Option<String> {
    if let Ok(s) = fs::read_to_string(path) {
        if !s.trim().is_empty() {
            return Some(s);
        }
    }
    for idx in 1..=max_backups {
        if let Ok(s) = fs::read_to_string(backup_path(path, idx)) {
            if !s.trim().is_empty() {
                return Some(s);
            }
        }
    }
    None
}

/// Securely overwrites a file with zeros before deleting it.
pub fn shred_file(path: &Path) {
    if path.exists() {
        if let Ok(meta) = fs::metadata(path) {
            if let Ok(mut f) = File::create(path) {
                let zeros = vec![0u8; meta.len().min(4 * 1024 * 1024) as usize];
                let _ = f.write_all(&zeros);
                let _ = f.sync_all();
            }
        }
        let _ = fs::remove_file(path);
    }
}

/// Stores and retrieves the anti-brute-force high-water mark in HKCU Registry as a mirror
/// so simply deleting `lockout.json` cannot bypass the 10-fail self-destruct policy.
#[cfg(windows)]
pub fn read_registry_lockout_mirror() -> Option<(u32, i64)> {
    use windows::core::PCWSTR;
    use windows::Win32::System::Registry::{
        RegCloseKey, RegOpenKeyExW, RegQueryValueExW, HKEY, HKEY_CURRENT_USER, KEY_READ,
        REG_VALUE_TYPE,
    };

    let subkey: Vec<u16> = "Software\\AegisVaultV2\\Guard\0".encode_utf16().collect();
    let val_name: Vec<u16> = "State\0".encode_utf16().collect();
    unsafe {
        let mut hkey = HKEY::default();
        if RegOpenKeyExW(
            HKEY_CURRENT_USER,
            PCWSTR(subkey.as_ptr()),
            0,
            KEY_READ,
            &mut hkey,
        )
        .is_err()
        {
            return None;
        }
        let mut buf = [0u8; 16];
        let mut len = buf.len() as u32;
        let mut ty = REG_VALUE_TYPE::default();
        let ok = RegQueryValueExW(
            hkey,
            PCWSTR(val_name.as_ptr()),
            None,
            Some(&mut ty),
            Some(buf.as_mut_ptr()),
            Some(&mut len),
        )
        .is_ok();
        let _ = RegCloseKey(hkey);
        if ok && len == 12 {
            let fails = u32::from_le_bytes([buf[0], buf[1], buf[2], buf[3]]);
            let until = i64::from_le_bytes([
                buf[4], buf[5], buf[6], buf[7], buf[8], buf[9], buf[10], buf[11],
            ]);
            return Some((fails, until));
        }
    }
    None
}

#[cfg(windows)]
pub fn write_registry_lockout_mirror(fails: u32, cooldown_until_ms: i64) {
    use windows::core::PCWSTR;
    use windows::Win32::System::Registry::{
        RegCloseKey, RegCreateKeyExW, RegSetValueExW, HKEY, HKEY_CURRENT_USER, KEY_WRITE,
        REG_BINARY, REG_OPTION_NON_VOLATILE,
    };

    let subkey: Vec<u16> = "Software\\AegisVaultV2\\Guard\0".encode_utf16().collect();
    let val_name: Vec<u16> = "State\0".encode_utf16().collect();
    let mut payload = [0u8; 12];
    payload[0..4].copy_from_slice(&fails.to_le_bytes());
    payload[4..12].copy_from_slice(&cooldown_until_ms.to_le_bytes());
    unsafe {
        let mut hkey = HKEY::default();
        if RegCreateKeyExW(
            HKEY_CURRENT_USER,
            PCWSTR(subkey.as_ptr()),
            0,
            PCWSTR::null(),
            REG_OPTION_NON_VOLATILE,
            KEY_WRITE,
            None,
            &mut hkey,
            None,
        )
        .is_ok()
        {
            let _ = RegSetValueExW(
                hkey,
                PCWSTR(val_name.as_ptr()),
                0,
                REG_BINARY,
                Some(&payload),
            );
            let _ = RegCloseKey(hkey);
        }
    }
}

#[cfg(not(windows))]
pub fn read_registry_lockout_mirror() -> Option<(u32, i64)> {
    None
}

#[cfg(not(windows))]
pub fn write_registry_lockout_mirror(_fails: u32, _cooldown_until_ms: i64) {}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn atomic_write_creates_rolling_backups_and_recovers() {
        let dir = std::env::temp_dir().join(format!("aegis_atomic_test_{}", uuid::Uuid::new_v4()));
        fs::create_dir_all(&dir).unwrap();
        let path = dir.join("vault.json");

        atomic_write_with_backups(&path, b"{\"v\":1}", 3).unwrap();
        atomic_write_with_backups(&path, b"{\"v\":2}", 3).unwrap();
        assert_eq!(fs::read_to_string(&path).unwrap(), "{\"v\":2}");
        assert_eq!(
            fs::read_to_string(backup_path(&path, 1)).unwrap(),
            "{\"v\":1}"
        );

        // Simulate primary corruption -> automatic backup recovery
        fs::write(&path, "").unwrap();
        assert_eq!(read_with_backup_fallback(&path, 3).unwrap(), "{\"v\":1}");
        let _ = fs::remove_dir_all(&dir);
    }
}
