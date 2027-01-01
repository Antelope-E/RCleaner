//! Native Win32 per-volume Recycle Bin read-only inspection and controlled emptying
//! implemented via private `shell32.dll` FFI with zero external crate dependencies.

use serde::{Deserialize, Serialize};

use crate::error::{CoreError, CoreResult};

/// Per-volume Recycle Bin statistics.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RecycleBinDriveSummary {
    pub drive_root: String,
    pub item_count: u64,
    pub total_bytes: u64,
}

/// Aggregated Recycle Bin statistics across all accessible fixed local drives.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RecycleBinSummary {
    pub total_items: u64,
    pub total_bytes: u64,
    pub drives: Vec<RecycleBinDriveSummary>,
}

/// Result returned by `empty_recycle_bin`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RecycleBinEmptyReport {
    pub freed_bytes: u64,
    pub emptied_items: u64,
    pub drive_root: Option<String>,
    pub already_empty: bool,
}

#[cfg(any(windows, test))]
#[repr(C)]
#[allow(clippy::upper_case_acronyms)]
struct SHQUERYRBINFO {
    cb_size: u32,
    i64_size: i64,
    i64_num_items: i64,
}

#[cfg(windows)]
mod ffi {
    use core::ffi::c_void;

    use super::SHQUERYRBINFO;

    pub const SHERB_NOCONFIRMATION: u32 = 0x0000_0001;
    pub const SHERB_NOPROGRESSUI: u32 = 0x0000_0002;
    pub const SHERB_NOSOUND: u32 = 0x0000_0004;

    #[link(name = "shell32")]
    extern "system" {
        pub fn SHQueryRecycleBinW(
            psz_root_path: *const u16,
            p_sh_query_rb_info: *mut SHQUERYRBINFO,
        ) -> i32;
        pub fn SHEmptyRecycleBinW(
            hwnd: *mut c_void,
            psz_root_path: *const u16,
            dw_flags: u32,
        ) -> i32;
    }
}

#[cfg(any(windows, test))]
const E_UNEXPECTED_HRESULT: u32 = 0x8000_FFFF;

#[cfg(any(windows, test))]
fn is_benign_empty_hresult(hr: i32) -> bool {
    matches!(hr as u32, 0 | 1 | E_UNEXPECTED_HRESULT)
}

#[cfg(windows)]
fn is_fixed_drive_root(drive_root: &str) -> bool {
    use windows::core::PCWSTR;
    use windows::Win32::Storage::FileSystem::GetDriveTypeW;

    const DRIVE_FIXED: u32 = 3;
    let root_w: Vec<u16> = drive_root.encode_utf16().chain(std::iter::once(0)).collect();
    // SAFETY: `root_w` is NUL-terminated UTF-16.
    unsafe { GetDriveTypeW(PCWSTR(root_w.as_ptr())) == DRIVE_FIXED }
}

fn validate_recycle_bin_drive_root_with<F: Fn(&str) -> bool>(
    raw: &str,
    is_fixed: F,
) -> CoreResult<String> {
    let bytes = raw.as_bytes();
    if bytes.len() == 3 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' && bytes[2] == b'\\'
    {
        let normalized = format!("{}:\\", (bytes[0] as char).to_ascii_uppercase());
        if !is_fixed(&normalized) {
            return Err(CoreError::UnsafePath {
                path: raw.to_string(),
                reason: "回收站目标卷必须是本地固定磁盘（DRIVE_FIXED）".to_string(),
            });
        }
        return Ok(normalized);
    }
    Err(CoreError::UnsafePath {
        path: raw.to_string(),
        reason: "回收站目标卷根必须严格符合 `X:\\` 格式".to_string(),
    })
}

/// Strictly validates a Windows fixed-volume root in canonical `X:\` form.
pub fn validate_recycle_bin_drive_root(raw: &str) -> CoreResult<String> {
    #[cfg(windows)]
    {
        validate_recycle_bin_drive_root_with(raw, is_fixed_drive_root)
    }
    #[cfg(not(windows))]
    {
        validate_recycle_bin_drive_root_with(raw, |_| true)
    }
}

#[cfg(windows)]
fn run_in_sta<T, F>(f: F) -> CoreResult<T>
where
    T: Send + 'static,
    F: FnOnce() -> CoreResult<T> + Send + 'static,
{
    use windows::Win32::Foundation::{RPC_E_CHANGED_MODE, S_FALSE, S_OK};
    use windows::Win32::System::Com::{
        CoInitializeEx, CoUninitialize, COINIT_APARTMENTTHREADED, COINIT_DISABLE_OLE1DDE,
    };

    struct ComStaGuard {
        should_uninitialize: bool,
    }
    impl Drop for ComStaGuard {
        fn drop(&mut self) {
            if self.should_uninitialize {
                // SAFETY: matches successful `CoInitializeEx` on this exact thread.
                unsafe {
                    CoUninitialize();
                }
            }
        }
    }

    // SAFETY: probing/initializing STA on current thread.
    let hr = unsafe { CoInitializeEx(None, COINIT_APARTMENTTHREADED | COINIT_DISABLE_OLE1DDE) };
    if hr == RPC_E_CHANGED_MODE {
        let handle = std::thread::Builder::new()
            .name("rcleaner-rb-sta".to_string())
            .spawn(move || {
                let inner_hr = unsafe {
                    CoInitializeEx(None, COINIT_APARTMENTTHREADED | COINIT_DISABLE_OLE1DDE)
                };
                if inner_hr != S_OK && inner_hr != S_FALSE {
                    return Err(CoreError::Com {
                        api: "CoInitializeEx(recycle_bin STA)",
                        hresult: inner_hr.0 as u32,
                        message: inner_hr.message(),
                    });
                }
                let _guard = ComStaGuard {
                    should_uninitialize: true,
                };
                f()
            })
            .map_err(|e| CoreError::Other(format!("failed to spawn recycle_bin STA thread: {e}")))?;
        return handle
            .join()
            .unwrap_or_else(|_| Err(CoreError::Other("recycle_bin STA worker panicked".to_string())));
    }
    if hr != S_OK && hr != S_FALSE {
        return Err(CoreError::Com {
            api: "CoInitializeEx(recycle_bin)",
            hresult: hr.0 as u32,
            message: hr.message(),
        });
    }
    let _guard = ComStaGuard {
        should_uninitialize: true,
    };
    f()
}

/// Inspects item counts and byte totals across every accessible fixed local volume (read-only).
pub fn inspect_recycle_bin() -> CoreResult<RecycleBinSummary> {
    inspect_recycle_bin_platform()
}

#[cfg(windows)]
fn inspect_recycle_bin_sta_inner() -> CoreResult<RecycleBinSummary> {
    use core::mem::size_of;
    use windows::core::PCWSTR;
    use windows::Win32::Storage::FileSystem::{GetDriveTypeW, GetLogicalDrives};

    const DRIVE_FIXED: u32 = 3;

    // SAFETY: `GetLogicalDrives` takes no pointers and returns a 26-bit mask.
    let mask = unsafe { GetLogicalDrives() };
    let mut drives = Vec::new();
    let mut total_items = 0u64;
    let mut total_bytes = 0u64;

    for i in 0..26u8 {
        if (mask & (1u32 << i)) == 0 {
            continue;
        }
        let letter = (b'A' + i) as char;
        let drive_root = format!("{letter}:\\");
        let root_w: Vec<u16> = drive_root.encode_utf16().chain(std::iter::once(0)).collect();
        // SAFETY: `root_w` is NUL-terminated UTF-16.
        let dtype = unsafe { GetDriveTypeW(PCWSTR(root_w.as_ptr())) };
        if dtype != DRIVE_FIXED {
            continue;
        }

        let mut info = SHQUERYRBINFO {
            cb_size: size_of::<SHQUERYRBINFO>() as u32,
            i64_size: 0,
            i64_num_items: 0,
        };
        // SAFETY: `root_w` is NUL-terminated UTF-16 and `info.cb_size` matches struct size (24 on x64).
        let hr = unsafe { ffi::SHQueryRecycleBinW(root_w.as_ptr(), &mut info) };
        if hr != 0 {
            continue;
        }
        let item_count = u64::try_from(info.i64_num_items).unwrap_or(0);
        let bytes = u64::try_from(info.i64_size).unwrap_or(0);
        total_items = total_items.saturating_add(item_count);
        total_bytes = total_bytes.saturating_add(bytes);
        drives.push(RecycleBinDriveSummary {
            drive_root,
            item_count,
            total_bytes: bytes,
        });
    }

    Ok(RecycleBinSummary {
        total_items,
        total_bytes,
        drives,
    })
}

#[cfg(windows)]
fn inspect_recycle_bin_platform() -> CoreResult<RecycleBinSummary> {
    run_in_sta(inspect_recycle_bin_sta_inner)
}

#[cfg(not(windows))]
fn inspect_recycle_bin_platform() -> CoreResult<RecycleBinSummary> {
    Err(CoreError::UnsupportedPlatform("Windows Recycle Bin"))
}

/// Empties either a validated single fixed volume (`Some("X:\\")`) or all fixed volumes (`None`).
pub fn empty_recycle_bin(drive_root: Option<&str>) -> CoreResult<RecycleBinEmptyReport> {
    let normalized = match drive_root {
        Some(raw) => Some(validate_recycle_bin_drive_root(raw)?),
        None => None,
    };
    empty_recycle_bin_platform(normalized)
}

#[cfg(windows)]
fn empty_recycle_bin_platform(drive_root: Option<String>) -> CoreResult<RecycleBinEmptyReport> {
    use core::ptr::null_mut;

    run_in_sta(move || {
        let target_totals = |summary: &RecycleBinSummary, root: Option<&str>| -> (u64, u64) {
            match root {
                Some(target) => summary
                    .drives
                    .iter()
                    .find(|d| d.drive_root.eq_ignore_ascii_case(target))
                    .map(|d| (d.item_count, d.total_bytes))
                    .unwrap_or((0, 0)),
                None => (summary.total_items, summary.total_bytes),
            }
        };

        let before = inspect_recycle_bin_sta_inner()?;
        let (before_items, before_bytes) = target_totals(&before, drive_root.as_deref());
        let targets: Vec<String> = match drive_root.as_ref() {
            Some(root) => vec![root.clone()],
            None => before
                .drives
                .iter()
                .filter(|d| d.item_count > 0 || d.total_bytes > 0)
                .map(|d| d.drive_root.clone())
                .collect(),
        };
        if (before_items == 0 && before_bytes == 0) || targets.is_empty() {
            return Ok(RecycleBinEmptyReport {
                freed_bytes: 0,
                emptied_items: 0,
                drive_root,
                already_empty: true,
            });
        }

        let flags = ffi::SHERB_NOCONFIRMATION | ffi::SHERB_NOPROGRESSUI | ffi::SHERB_NOSOUND;
        for target_root in &targets {
            let root_w: Vec<u16> = target_root
                .encode_utf16()
                .chain(std::iter::once(0))
                .collect();
            // SAFETY: `hwnd` may be NULL; `root_w` is a NUL-terminated UTF-16 fixed drive root.
            let hr = unsafe { ffi::SHEmptyRecycleBinW(null_mut(), root_w.as_ptr(), flags) };
            if !is_benign_empty_hresult(hr) {
                return Err(CoreError::Com {
                    api: "SHEmptyRecycleBinW",
                    hresult: hr as u32,
                    message: format!("清空回收站失败（{target_root}，HRESULT 0x{:08X}）", hr as u32),
                });
            }
        }

        let (after_items, after_bytes) = match inspect_recycle_bin_sta_inner() {
            Ok(after) => target_totals(&after, drive_root.as_deref()),
            Err(_) => (0, 0),
        };
        Ok(RecycleBinEmptyReport {
            freed_bytes: before_bytes.saturating_sub(after_bytes),
            emptied_items: before_items.saturating_sub(after_items),
            drive_root,
            already_empty: false,
        })
    })
}

#[cfg(not(windows))]
fn empty_recycle_bin_platform(_drive_root: Option<String>) -> CoreResult<RecycleBinEmptyReport> {
    Err(CoreError::UnsupportedPlatform("Windows Recycle Bin"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn shqueryrbinfo_layout_matches_win64_abi() {
        #[cfg(target_pointer_width = "64")]
        assert_eq!(std::mem::size_of::<SHQUERYRBINFO>(), 24);
    }

    #[test]
    fn validates_drive_root_whitelist_strictly() {
        assert_eq!(validate_recycle_bin_drive_root(r"c:\").unwrap(), r"C:\");
        assert_eq!(
            validate_recycle_bin_drive_root_with(r"d:\", |_| true).unwrap(),
            r"D:\"
        );
        assert!(matches!(
            validate_recycle_bin_drive_root_with(r"E:\", |_| false),
            Err(CoreError::UnsafePath { .. })
        ));
        #[cfg(windows)]
        {
            if let Some(non_fixed) = ('A'..='Z')
                .rev()
                .map(|c| format!("{c}:\\"))
                .find(|r| !is_fixed_drive_root(r))
            {
                assert!(matches!(
                    validate_recycle_bin_drive_root(&non_fixed),
                    Err(CoreError::UnsafePath { .. })
                ));
            }
        }
        assert!(is_benign_empty_hresult(0));
        assert!(is_benign_empty_hresult(1));
        assert!(is_benign_empty_hresult(0x8000_FFFFu32 as i32));
        assert!(!is_benign_empty_hresult(0x8007_0005u32 as i32));
        for bad in [
            "",
            "C:",
            "C:/",
            r"C:\Windows",
            r"\\server\share",
            r"..\C:\",
            r" C:\",
            r"C:\\",
            r"1:\",
        ] {
            assert!(
                matches!(
                    validate_recycle_bin_drive_root(bad),
                    Err(CoreError::UnsafePath { .. })
                ),
                "expected UnsafePath for {bad:?}"
            );
            assert!(matches!(
                empty_recycle_bin(Some(bad)),
                Err(CoreError::UnsafePath { .. })
            ));
        }
    }

    #[cfg(windows)]
    #[test]
    fn inspects_host_recycle_bin_read_only() {
        let summary = inspect_recycle_bin().unwrap();
        let sum_items: u64 = summary.drives.iter().map(|d| d.item_count).sum();
        let sum_bytes: u64 = summary.drives.iter().map(|d| d.total_bytes).sum();
        assert_eq!(summary.total_items, sum_items);
        assert_eq!(summary.total_bytes, sum_bytes);
        for d in &summary.drives {
            assert!(validate_recycle_bin_drive_root(&d.drive_root).is_ok());
        }
    }
}
