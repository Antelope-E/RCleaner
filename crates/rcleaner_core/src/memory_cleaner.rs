//! Native Win32/NT physical memory telemetry and 8-region kernel cache cleanup engine.
//!
//! Uses minimal `extern "system"` FFI declarations against `kernel32.dll`, `advapi32.dll`,
//! and `ntdll.dll` with zero external crates. Intentionally omits virtual memory / pagefile
//! configuration.

use serde::{Deserialize, Serialize};

use crate::error::{CoreError, CoreResult};

fn default_true() -> bool {
    true
}

/// Instantaneous physical memory, Standby cache, and read-only pagefile/commit snapshot.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct MemorySnapshot {
    pub total_physical_bytes: u64,
    pub available_physical_bytes: u64,
    pub used_physical_bytes: u64,
    pub memory_load_percent: u32,
    pub standby_cache_bytes: u64,
    #[serde(default)]
    pub pagefile_total_bytes: u64,
    #[serde(default)]
    pub pagefile_used_bytes: u64,
    #[serde(default)]
    pub pagefile_configured: bool,
    #[serde(default)]
    pub commit_total_bytes: u64,
    #[serde(default)]
    pub commit_used_bytes: u64,
}

/// Region selection flags for kernel memory cleanup.
///
/// Safe anti-stutter defaults: 6 low-impact cache/standby regions enabled, while
/// `working_set` and `modified_page_list` default to `false`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MemoryCleanOptions {
    #[serde(default)]
    pub working_set: bool,
    #[serde(default = "default_true")]
    pub system_file_cache: bool,
    #[serde(default)]
    pub modified_page_list: bool,
    #[serde(default = "default_true")]
    pub standby_list: bool,
    #[serde(default = "default_true")]
    pub standby_list_low: bool,
    #[serde(default = "default_true")]
    pub modified_file_cache: bool,
    #[serde(default = "default_true")]
    pub registry_cache: bool,
    #[serde(default = "default_true")]
    pub combine_memory_lists: bool,
}

impl Default for MemoryCleanOptions {
    fn default() -> Self {
        Self {
            working_set: false,
            system_file_cache: true,
            modified_page_list: false,
            standby_list: true,
            standby_list_low: true,
            modified_file_cache: true,
            registry_cache: true,
            combine_memory_lists: true,
        }
    }
}

impl MemoryCleanOptions {
    /// Returns `true` if at least one cleanup region is selected.
    pub fn any_selected(&self) -> bool {
        self.working_set
            || self.system_file_cache
            || self.modified_page_list
            || self.standby_list
            || self.standby_list_low
            || self.modified_file_cache
            || self.registry_cache
            || self.combine_memory_lists
    }
}

/// Result returned after executing `MemoryCleanerBackend::clean_memory`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MemoryCleanReport {
    pub before: MemorySnapshot,
    pub after: MemorySnapshot,
    pub reclaimed_physical_bytes: u64,
    pub reclaimed_standby_bytes: u64,
    pub executed_regions: Vec<String>,
    pub failed_regions: Vec<(String, String)>,
    pub elapsed_ms: u64,
}

/// Parses a raw `SYSTEM_PAGEFILE_INFORMATION` linked-list buffer returned by
/// `NtQuerySystemInformation(SystemPagefileInformation = 18)` (strictly read-only).
///
/// Validates header bounds and strictly forward `NextEntryOffset` steps to prevent
/// out-of-bounds reads or cyclic loops. Returns `Some((total_bytes, used_bytes))`.
pub fn parse_system_pagefile_info(buf: &[u8], page_size: u64) -> Option<(u64, u64)> {
    if page_size == 0 {
        return None;
    }
    if buf.is_empty() {
        return Some((0, 0));
    }
    // 4 x u32 (NextEntryOffset, TotalSize, TotalInUse, PeakUsage) + UNICODE_STRING.
    let min_entry_size = 16 + 2 * core::mem::size_of::<usize>();
    const MAX_PAGEFILE_ENTRIES: usize = 64;

    let mut offset = 0usize;
    let mut total_bytes = 0u64;
    let mut used_bytes = 0u64;

    for _ in 0..MAX_PAGEFILE_ENTRIES {
        let end = offset.checked_add(min_entry_size)?;
        if end > buf.len() {
            return None;
        }
        let next_off =
            u32::from_le_bytes(buf[offset..offset + 4].try_into().ok()?) as usize;
        let total_pages =
            u32::from_le_bytes(buf[offset + 4..offset + 8].try_into().ok()?) as u64;
        let in_use_pages =
            u32::from_le_bytes(buf[offset + 8..offset + 12].try_into().ok()?) as u64;

        let entry_total = total_pages.saturating_mul(page_size);
        let entry_used = in_use_pages.saturating_mul(page_size).min(entry_total);
        total_bytes = total_bytes.saturating_add(entry_total);
        used_bytes = used_bytes.saturating_add(entry_used);

        if next_off == 0 {
            return Some((total_bytes, used_bytes));
        }
        if next_off < min_entry_size {
            return None;
        }
        offset = offset.checked_add(next_off)?;
        if offset >= buf.len() {
            return None;
        }
    }
    None
}

/// Saturating fallback when `NtQuerySystemInformation(18)` is unavailable: derives configured
/// pagefile capacity from `commit_total_bytes - total_physical_bytes` and reports `0` used.
pub fn resolve_pagefile_fallback(commit_total_bytes: u64, total_physical_bytes: u64) -> (u64, u64) {
    (commit_total_bytes.saturating_sub(total_physical_bytes), 0)
}

/// Computes saturating `(reclaimed_physical_bytes, reclaimed_standby_bytes)` so transient
/// OS allocations during cleanup never underflow.
pub fn compute_reclaimed_bytes(before: &MemorySnapshot, after: &MemorySnapshot) -> (u64, u64) {
    let reclaimed_physical = before
        .used_physical_bytes
        .saturating_sub(after.used_physical_bytes);
    let reclaimed_standby = before
        .standby_cache_bytes
        .saturating_sub(after.standby_cache_bytes);
    (reclaimed_physical, reclaimed_standby)
}

/// Backend trait isolating OS memory queries and privileged kernel cleanup calls (`Send + Sync`).
pub trait MemoryCleanerBackend: Send + Sync {
    fn query_snapshot(&self) -> CoreResult<MemorySnapshot>;
    fn clean_memory(&self, options: &MemoryCleanOptions) -> CoreResult<MemoryCleanReport>;
}

/// In-memory mock backend for deterministic unit tests without touching kernel memory.
#[derive(Debug, Clone)]
pub struct MockMemoryCleanerBackend {
    pub before: MemorySnapshot,
    pub after: MemorySnapshot,
    pub fail_all_permission_denied: bool,
    pub region_errors: Vec<(String, String)>,
    pub elapsed_ms: u64,
}

impl Default for MockMemoryCleanerBackend {
    fn default() -> Self {
        let base = MemorySnapshot {
            total_physical_bytes: 16 * 1024 * 1024 * 1024,
            available_physical_bytes: 6 * 1024 * 1024 * 1024,
            used_physical_bytes: 10 * 1024 * 1024 * 1024,
            memory_load_percent: 62,
            standby_cache_bytes: 4 * 1024 * 1024 * 1024,
            pagefile_total_bytes: 8 * 1024 * 1024 * 1024,
            pagefile_used_bytes: 1024 * 1024 * 1024,
            pagefile_configured: true,
            commit_total_bytes: 24 * 1024 * 1024 * 1024,
            commit_used_bytes: 11 * 1024 * 1024 * 1024,
        };
        Self {
            before: base.clone(),
            after: base,
            fail_all_permission_denied: false,
            region_errors: Vec::new(),
            elapsed_ms: 0,
        }
    }
}

impl MemoryCleanerBackend for MockMemoryCleanerBackend {
    fn query_snapshot(&self) -> CoreResult<MemorySnapshot> {
        Ok(self.before.clone())
    }

    fn clean_memory(&self, options: &MemoryCleanOptions) -> CoreResult<MemoryCleanReport> {
        if !options.any_selected() {
            return Ok(MemoryCleanReport {
                before: self.before.clone(),
                after: self.before.clone(),
                reclaimed_physical_bytes: 0,
                reclaimed_standby_bytes: 0,
                executed_regions: Vec::new(),
                failed_regions: Vec::new(),
                elapsed_ms: 0,
            });
        }

        if self.fail_all_permission_denied {
            return Err(CoreError::Win32 {
                api: "NtSetSystemInformation",
                code: 5,
                message: "需要管理员权限才能执行内存深度清理".to_string(),
            });
        }

        let selected: Vec<&'static str> = [
            (options.working_set, "working_set"),
            (options.system_file_cache, "system_file_cache"),
            (options.modified_page_list, "modified_page_list"),
            (options.standby_list, "standby_list"),
            (options.standby_list_low, "standby_list_low"),
            (options.modified_file_cache, "modified_file_cache"),
            (options.registry_cache, "registry_cache"),
            (options.combine_memory_lists, "combine_memory_lists"),
        ]
        .into_iter()
        .filter_map(|(enabled, name)| enabled.then_some(name))
        .collect();

        let mut executed_regions = Vec::new();
        let mut failed_regions = Vec::new();
        for region in selected {
            if let Some((_, msg)) = self.region_errors.iter().find(|(r, _)| r == region) {
                failed_regions.push((region.to_string(), msg.clone()));
            } else {
                executed_regions.push(region.to_string());
            }
        }

        let (reclaimed_physical_bytes, reclaimed_standby_bytes) =
            compute_reclaimed_bytes(&self.before, &self.after);

        Ok(MemoryCleanReport {
            before: self.before.clone(),
            after: self.after.clone(),
            reclaimed_physical_bytes,
            reclaimed_standby_bytes,
            executed_regions,
            failed_regions,
            elapsed_ms: self.elapsed_ms,
        })
    }
}

/// Real native Windows memory telemetry and cleanup backend.
#[cfg(windows)]
#[derive(Debug, Default, Clone, Copy)]
pub struct WindowsMemoryCleanerBackend;

#[cfg(windows)]
mod win_ffi {
    use core::ffi::c_void;
    use core::mem::size_of;
    use core::ptr::{null, null_mut};

    pub const SYSTEM_PAGEFILE_INFORMATION_CLASS: i32 = 18;
    pub const SYSTEM_FILE_CACHE_INFORMATION_CLASS: i32 = 21;
    pub const SYSTEM_MEMORY_LIST_INFORMATION_CLASS: i32 = 80;
    pub const SYSTEM_COMBINE_PHYSICAL_MEMORY_INFORMATION_CLASS: i32 = 130;
    pub const SYSTEM_REGISTRY_RECONCILIATION_INFORMATION_CLASS: i32 = 155;
    pub const MAX_PAGEFILE_BUF_BYTES: usize = 1024 * 1024;

    pub const MEMORY_EMPTY_WORKING_SETS: i32 = 2;
    pub const MEMORY_FLUSH_MODIFIED_LIST: i32 = 3;
    pub const MEMORY_PURGE_STANDBY_LIST: i32 = 4;
    pub const MEMORY_PURGE_LOW_PRIORITY_STANDBY_LIST: i32 = 5;

    pub const STATUS_NOT_IMPLEMENTED: i32 = -1073741822; // 0xC000_0002
    pub const STATUS_INVALID_INFO_CLASS: i32 = -1073741821; // 0xC000_0003
    pub const STATUS_INFO_LENGTH_MISMATCH: i32 = -1073741820; // 0xC000_0004
    pub const STATUS_ACCESS_DENIED: i32 = -1073741790; // 0xC000_0022
    pub const STATUS_PRIVILEGE_NOT_HELD: i32 = -1073741727; // 0xC000_0061

    pub const TOKEN_QUERY: u32 = 0x0008;
    pub const TOKEN_ADJUST_PRIVILEGES: u32 = 0x0020;
    pub const SE_PRIVILEGE_ENABLED: u32 = 0x0000_0002;
    pub const ERROR_ACCESS_DENIED: u32 = 5;
    pub const ERROR_NOT_ALL_ASSIGNED: u32 = 1300;
    pub const FILE_READ_ONLY_VOLUME: u32 = 0x0008_0000;

    pub const DRIVE_FIXED: u32 = 3;
    pub const FILE_WRITE_DATA: u32 = 0x0002;
    pub const FILE_SHARE_READ: u32 = 0x0001;
    pub const FILE_SHARE_WRITE: u32 = 0x0002;
    pub const OPEN_EXISTING: u32 = 3;
    pub const INVALID_HANDLE_VALUE: isize = -1;

    #[repr(C)]
    #[derive(Debug, Clone, Copy, Default)]
    pub struct MemoryStatusEx {
        pub dw_length: u32,
        pub dw_memory_load: u32,
        pub ull_total_phys: u64,
        pub ull_avail_phys: u64,
        pub ull_total_commit: u64,
        pub ull_avail_commit: u64,
        pub _reserved_virtual: [u64; 3],
    }

    #[cfg(test)]
    #[repr(C)]
    #[derive(Debug, Clone, Copy)]
    pub struct UnicodeString {
        pub length: u16,
        pub maximum_length: u16,
        pub buffer: *mut u16,
    }

    #[cfg(test)]
    #[repr(C)]
    #[derive(Debug, Clone, Copy)]
    pub struct SystemPagefileInformationHeader {
        pub next_entry_offset: u32,
        pub total_size_pages: u32,
        pub total_in_use_pages: u32,
        pub peak_usage_pages: u32,
        pub name: UnicodeString,
    }

    #[repr(C)]
    #[derive(Debug, Clone, Copy, Default)]
    pub struct SystemInfo {
        pub oem_id: u32,
        pub dw_page_size: u32,
        pub lp_min_app_addr: *mut c_void,
        pub lp_max_app_addr: *mut c_void,
        pub dw_active_processor_mask: usize,
        pub dw_number_of_processors: u32,
        pub dw_processor_type: u32,
        pub dw_allocation_granularity: u32,
        pub w_processor_level: u16,
        pub w_processor_revision: u16,
    }

    #[repr(C)]
    #[derive(Debug, Clone, Copy, Default)]
    pub struct Luid {
        pub low_part: u32,
        pub high_part: i32,
    }

    #[repr(C)]
    #[derive(Debug, Clone, Copy, Default)]
    pub struct LuidAndAttributes {
        pub luid: Luid,
        pub attributes: u32,
    }

    #[repr(C)]
    #[derive(Debug, Clone, Copy, Default)]
    pub struct TokenPrivileges {
        pub privilege_count: u32,
        pub privileges: [LuidAndAttributes; 1],
    }

    #[repr(C)]
    #[derive(Debug, Clone, Copy, Default)]
    pub struct SystemFileCacheInformation {
        pub current_size: usize,
        pub peak_size: usize,
        pub page_fault_count: u32,
        pub minimum_working_set: usize,
        pub maximum_working_set: usize,
        pub current_size_including_transition_in_pages: usize,
        pub peak_size_including_transition_in_pages: usize,
        pub transition_repurpose_count: u32,
        pub flags: u32,
    }

    #[repr(C)]
    #[derive(Debug, Clone, Copy, Default)]
    pub struct MemoryCombineInformation {
        pub handle: usize,
        pub pages_combined: usize,
    }

    #[repr(C)]
    #[derive(Debug, Clone, Copy, Default)]
    pub struct MemoryCombineInformationEx {
        pub handle: usize,
        pub pages_combined: usize,
        pub flags: u32,
    }

    #[link(name = "kernel32")]
    extern "system" {
        pub fn GlobalMemoryStatusEx(lp_buffer: *mut MemoryStatusEx) -> i32;
        pub fn GetSystemInfo(lp_system_info: *mut SystemInfo);
        pub fn GetCurrentProcess() -> isize;
        pub fn CloseHandle(h_object: isize) -> i32;
        pub fn GetLastError() -> u32;
        pub fn SetLastError(dw_err_code: u32);
        pub fn GetLogicalDrives() -> u32;
        pub fn GetDriveTypeW(lp_root_path_name: *const u16) -> u32;
        pub fn GetVolumeInformationW(
            lp_root_path_name: *const u16,
            lp_volume_name_buffer: *mut u16,
            n_volume_name_size: u32,
            lp_volume_serial_number: *mut u32,
            lp_maximum_component_length: *mut u32,
            lp_file_system_flags: *mut u32,
            lp_file_system_name_buffer: *mut u16,
            n_file_system_name_size: u32,
        ) -> i32;
        pub fn CreateFileW(
            lp_file_name: *const u16,
            dw_desired_access: u32,
            dw_share_mode: u32,
            lp_security_attributes: *const c_void,
            dw_creation_disposition: u32,
            dw_flags_and_attributes: u32,
            h_template_file: isize,
        ) -> isize;
        pub fn FlushFileBuffers(h_file: isize) -> i32;
    }

    #[link(name = "advapi32")]
    extern "system" {
        pub fn OpenProcessToken(
            process_handle: isize,
            desired_access: u32,
            token_handle: *mut isize,
        ) -> i32;
        pub fn LookupPrivilegeValueW(
            lp_system_name: *const u16,
            lp_name: *const u16,
            lp_luid: *mut Luid,
        ) -> i32;
        pub fn AdjustTokenPrivileges(
            token_handle: isize,
            disable_all_privileges: i32,
            new_state: *const TokenPrivileges,
            buffer_length: u32,
            previous_state: *mut c_void,
            return_length: *mut u32,
        ) -> i32;
    }

    #[link(name = "ntdll")]
    extern "system" {
        pub fn NtQuerySystemInformation(
            system_information_class: i32,
            system_information: *mut c_void,
            system_information_length: u32,
            return_length: *mut u32,
        ) -> i32;
        pub fn NtSetSystemInformation(
            system_information_class: i32,
            system_information: *mut c_void,
            system_information_length: u32,
        ) -> i32;
    }

    pub struct HandleGuard(pub isize);

    impl Drop for HandleGuard {
        fn drop(&mut self) {
            if self.0 != 0 && self.0 != INVALID_HANDLE_VALUE {
                // SAFETY: `self.0` is exclusively owned and valid until drop.
                unsafe {
                    let _ = CloseHandle(self.0);
                }
            }
        }
    }

    pub fn to_wide_nul(s: &str) -> Vec<u16> {
        s.encode_utf16().chain(core::iter::once(0)).collect()
    }

    pub fn system_page_size() -> u64 {
        let mut info = SystemInfo::default();
        // SAFETY: `info` is validly initialized writable memory.
        unsafe {
            GetSystemInfo(&mut info);
        }
        if info.dw_page_size == 0 {
            4096
        } else {
            u64::from(info.dw_page_size)
        }
    }

    pub fn query_pagefile_bytes() -> Option<(u64, u64)> {
        let page_size = system_page_size();
        // 8-byte aligned backing store grown on `STATUS_INFO_LENGTH_MISMATCH`, capped at 1 MiB.
        let mut buf: Vec<u64> = vec![0u64; 512];
        for _ in 0..6 {
            let mut returned = 0u32;
            let len_bytes = (buf.len() * size_of::<u64>()).min(MAX_PAGEFILE_BUF_BYTES) as u32;
            // SAFETY: strictly read-only query; buffer is 8-byte aligned and sized to `len_bytes`.
            let status = unsafe {
                NtQuerySystemInformation(
                    SYSTEM_PAGEFILE_INFORMATION_CLASS,
                    buf.as_mut_ptr().cast(),
                    len_bytes,
                    &mut returned,
                )
            };
            if status == STATUS_INFO_LENGTH_MISMATCH {
                let target_bytes = (returned as usize)
                    .max((len_bytes as usize).saturating_mul(2))
                    .min(MAX_PAGEFILE_BUF_BYTES);
                if target_bytes <= len_bytes as usize {
                    return None;
                }
                let next_u64s = target_bytes.div_ceil(size_of::<u64>());
                buf.resize(next_u64s, 0);
                continue;
            }
            if status < 0 {
                return None;
            }
            if returned == 0 {
                return Some((0, 0));
            }
            let valid_len = (returned as usize).min(len_bytes as usize);
            // SAFETY: `buf` is initialized valid memory covering `valid_len` bytes.
            let bytes = unsafe { core::slice::from_raw_parts(buf.as_ptr().cast::<u8>(), valid_len) };
            return super::parse_system_pagefile_info(bytes, page_size);
        }
        None
    }

    pub fn query_standby_cache_bytes() -> u64 {
        let page_size = system_page_size();
        // Aligned buffer covering SYSTEM_MEMORY_LIST_INFORMATION on x64 (18+ usize slots).
        let mut buf = [0usize; 32];
        let mut returned = 0u32;
        let len_bytes = (buf.len() * size_of::<usize>()) as u32;
        // SAFETY: buffer is aligned to `usize` and sized strictly to `len_bytes`.
        let status = unsafe {
            NtQuerySystemInformation(
                SYSTEM_MEMORY_LIST_INFORMATION_CLASS,
                buf.as_mut_ptr().cast(),
                len_bytes,
                &mut returned,
            )
        };
        let min_bytes = 13 * size_of::<usize>();
        if status < 0 || (returned as usize) < min_bytes {
            // Non-admin tokens may lack permission; degrade gracefully to 0.
            return 0;
        }
        let mut standby_pages = 0u64;
        for &count in &buf[5..13] {
            standby_pages = standby_pages.saturating_add(count as u64);
        }
        standby_pages.saturating_mul(page_size)
    }

    pub fn enable_memory_privileges() -> bool {
        let mut token = 0isize;
        // SAFETY: pseudo-handle from `GetCurrentProcess()` must not be closed; `token` is closed by guard.
        let opened = unsafe {
            OpenProcessToken(
                GetCurrentProcess(),
                TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY,
                &mut token,
            )
        };
        if opened == 0 || token == 0 {
            return false;
        }
        let guard = HandleGuard(token);
        let mut all_assigned = true;

        for name in ["SeProfileSingleProcessPrivilege", "SeIncreaseQuotaPrivilege"] {
            let wide = to_wide_nul(name);
            let mut luid = Luid::default();
            // SAFETY: NUL-terminated privilege name and initialized `luid`.
            if unsafe { LookupPrivilegeValueW(null(), wide.as_ptr(), &mut luid) } == 0 {
                all_assigned = false;
                continue;
            }
            let tp = TokenPrivileges {
                privilege_count: 1,
                privileges: [LuidAndAttributes {
                    luid,
                    attributes: SE_PRIVILEGE_ENABLED,
                }],
            };
            // SAFETY: reset last error before `AdjustTokenPrivileges` so ERROR_NOT_ALL_ASSIGNED is exact.
            unsafe {
                SetLastError(0);
                let ok = AdjustTokenPrivileges(
                    guard.0,
                    0,
                    &tp,
                    size_of::<TokenPrivileges>() as u32,
                    null_mut(),
                    null_mut(),
                );
                if ok == 0 || GetLastError() == ERROR_NOT_ALL_ASSIGNED {
                    all_assigned = false;
                }
            }
        }
        all_assigned
    }

    pub fn is_permission_ntstatus(status: i32) -> bool {
        status == STATUS_PRIVILEGE_NOT_HELD || status == STATUS_ACCESS_DENIED
    }

    pub fn is_unsupported_info_class(status: i32) -> bool {
        status == STATUS_INVALID_INFO_CLASS || status == STATUS_NOT_IMPLEMENTED
    }

    pub fn format_ntstatus(status: i32) -> String {
        if is_permission_ntstatus(status) {
            "需要以管理员身份运行才能执行深度内存清理".to_string()
        } else if is_unsupported_info_class(status) {
            "当前系统版本不支持此内存整理项".to_string()
        } else {
            "该内存区域暂不可整理，已跳过".to_string()
        }
    }

    pub fn nt_set_memory_list_cmd(cmd: i32) -> i32 {
        let mut value = cmd;
        // SAFETY: `value` is a valid 4-byte command code for class 80.
        unsafe {
            NtSetSystemInformation(
                SYSTEM_MEMORY_LIST_INFORMATION_CLASS,
                (&mut value as *mut i32).cast(),
                size_of::<i32>() as u32,
            )
        }
    }

    pub fn nt_flush_system_file_cache() -> i32 {
        let mut info = SystemFileCacheInformation {
            minimum_working_set: usize::MAX,
            maximum_working_set: usize::MAX,
            ..Default::default()
        };
        // SAFETY: `info` matches `SYSTEM_FILECACHE_INFORMATION` layout and exact byte length.
        unsafe {
            NtSetSystemInformation(
                SYSTEM_FILE_CACHE_INFORMATION_CLASS,
                (&mut info as *mut SystemFileCacheInformation).cast(),
                size_of::<SystemFileCacheInformation>() as u32,
            )
        }
    }

    pub fn nt_reconcile_registry() -> i32 {
        // SAFETY: class 155 takes a zero-length NULL payload.
        unsafe {
            NtSetSystemInformation(
                SYSTEM_REGISTRY_RECONCILIATION_INFORMATION_CLASS,
                null_mut(),
                0,
            )
        }
    }

    pub fn nt_combine_memory_lists() -> i32 {
        let mut ex = MemoryCombineInformationEx::default();
        // SAFETY: `ex` matches `MEMORY_COMBINE_INFORMATION_EX` layout and exact byte length.
        let status = unsafe {
            NtSetSystemInformation(
                SYSTEM_COMBINE_PHYSICAL_MEMORY_INFORMATION_CLASS,
                (&mut ex as *mut MemoryCombineInformationEx).cast(),
                size_of::<MemoryCombineInformationEx>() as u32,
            )
        };
        if status == STATUS_INFO_LENGTH_MISMATCH {
            let mut basic = MemoryCombineInformation::default();
            // SAFETY: fallback to legacy 16-byte struct when older kernel reports length mismatch.
            return unsafe {
                NtSetSystemInformation(
                    SYSTEM_COMBINE_PHYSICAL_MEMORY_INFORMATION_CLASS,
                    (&mut basic as *mut MemoryCombineInformation).cast(),
                    size_of::<MemoryCombineInformation>() as u32,
                )
            };
        }
        status
    }
}

#[cfg(windows)]
impl MemoryCleanerBackend for WindowsMemoryCleanerBackend {
    fn query_snapshot(&self) -> CoreResult<MemorySnapshot> {
        use core::mem::size_of;
        use win_ffi::{
            query_pagefile_bytes, query_standby_cache_bytes, GetLastError, GlobalMemoryStatusEx,
            MemoryStatusEx,
        };

        let mut status = MemoryStatusEx {
            dw_length: size_of::<MemoryStatusEx>() as u32,
            ..Default::default()
        };
        // SAFETY: `dw_length` is initialized to exact struct byte size.
        if unsafe { GlobalMemoryStatusEx(&mut status) } == 0 {
            let code = unsafe { GetLastError() };
            return Err(CoreError::Win32 {
                api: "GlobalMemoryStatusEx",
                code,
                message: "无法获取系统内存状态".to_string(),
            });
        }
        let total = status.ull_total_phys;
        let available = status.ull_avail_phys.min(total);
        let used = total.saturating_sub(available);
        let standby = query_standby_cache_bytes().min(total);
        let commit_total_bytes = status.ull_total_commit;
        let commit_used_bytes =
            commit_total_bytes.saturating_sub(status.ull_avail_commit.min(commit_total_bytes));
        let (pagefile_total_bytes, pagefile_used_bytes) = query_pagefile_bytes()
            .unwrap_or_else(|| resolve_pagefile_fallback(commit_total_bytes, total));
        let pagefile_configured = pagefile_total_bytes > 0;

        Ok(MemorySnapshot {
            total_physical_bytes: total,
            available_physical_bytes: available,
            used_physical_bytes: used,
            memory_load_percent: status.dw_memory_load,
            standby_cache_bytes: standby,
            pagefile_total_bytes,
            pagefile_used_bytes,
            pagefile_configured,
            commit_total_bytes,
            commit_used_bytes,
        })
    }

    fn clean_memory(&self, options: &MemoryCleanOptions) -> CoreResult<MemoryCleanReport> {
        use std::time::Instant;
        use win_ffi::*;

        let before = self.query_snapshot()?;
        if !options.any_selected() {
            return Ok(MemoryCleanReport {
                before: before.clone(),
                after: before,
                reclaimed_physical_bytes: 0,
                reclaimed_standby_bytes: 0,
                executed_regions: Vec::new(),
                failed_regions: Vec::new(),
                elapsed_ms: 0,
            });
        }

        let started = Instant::now();
        let _privs_ok = enable_memory_privileges();

        #[derive(Default)]
        struct RegionTracker {
            executed_regions: Vec<String>,
            failed_regions: Vec<(String, String)>,
            attempted_count: usize,
            permission_denied_count: usize,
        }
        impl RegionTracker {
            fn record_nt(&mut self, region: &str, status: i32, ignore_unsupported: bool) {
                self.attempted_count += 1;
                if status >= 0 {
                    self.executed_regions.push(region.to_string());
                } else if ignore_unsupported && is_unsupported_info_class(status) {
                    // Older Windows kernels do not implement this optional info class; skip quietly.
                } else {
                    if is_permission_ntstatus(status) {
                        self.permission_denied_count += 1;
                    }
                    self.failed_regions
                        .push((region.to_string(), format_ntstatus(status)));
                }
            }
        }

        let mut tracker = RegionTracker::default();

        if options.working_set {
            tracker.record_nt(
                "working_set",
                nt_set_memory_list_cmd(MEMORY_EMPTY_WORKING_SETS),
                false,
            );
        }
        if options.system_file_cache {
            tracker.record_nt("system_file_cache", nt_flush_system_file_cache(), false);
        }
        if options.modified_page_list {
            tracker.record_nt(
                "modified_page_list",
                nt_set_memory_list_cmd(MEMORY_FLUSH_MODIFIED_LIST),
                false,
            );
        }
        if options.standby_list {
            tracker.record_nt(
                "standby_list",
                nt_set_memory_list_cmd(MEMORY_PURGE_STANDBY_LIST),
                false,
            );
        }
        if options.standby_list_low {
            tracker.record_nt(
                "standby_list_low",
                nt_set_memory_list_cmd(MEMORY_PURGE_LOW_PRIORITY_STANDBY_LIST),
                false,
            );
        }

        if options.modified_file_cache {
            tracker.attempted_count += 1;
            let mask = unsafe { GetLogicalDrives() };
            let mut flushed_any = false;
            let mut drive_errors = Vec::new();
            let mut all_denied = true;
            let mut fixed_seen = 0usize;

            for bit in 0..26u32 {
                if (mask & (1 << bit)) == 0 {
                    continue;
                }
                let letter = (b'A' + bit as u8) as char;
                let root = to_wide_nul(&format!("{letter}:\\"));
                // SAFETY: NUL-terminated root path.
                if unsafe { GetDriveTypeW(root.as_ptr()) } != DRIVE_FIXED {
                    continue;
                }
                // Probe volume readiness and skip read-only volumes to avoid blocking flushes.
                let mut fs_flags = 0u32;
                let vol_ok = unsafe {
                    GetVolumeInformationW(
                        root.as_ptr(),
                        core::ptr::null_mut(),
                        0,
                        core::ptr::null_mut(),
                        core::ptr::null_mut(),
                        &mut fs_flags,
                        core::ptr::null_mut(),
                        0,
                    )
                };
                if vol_ok == 0 || (fs_flags & FILE_READ_ONLY_VOLUME) != 0 {
                    continue;
                }
                fixed_seen += 1;
                let vol_path = to_wide_nul(&format!(r"\\.\{letter}:"));
                // SAFETY: opening raw fixed volume with `FILE_WRITE_DATA` for `FlushFileBuffers`.
                let handle = unsafe {
                    CreateFileW(
                        vol_path.as_ptr(),
                        FILE_WRITE_DATA,
                        FILE_SHARE_READ | FILE_SHARE_WRITE,
                        core::ptr::null(),
                        OPEN_EXISTING,
                        0,
                        0,
                    )
                };
                if handle == INVALID_HANDLE_VALUE || handle == 0 {
                    let err = unsafe { GetLastError() };
                    if err != ERROR_ACCESS_DENIED {
                        all_denied = false;
                    }
                    let msg = if err == ERROR_ACCESS_DENIED {
                        format!("{letter}: 盘需要以管理员身份运行才能刷新缓存")
                    } else {
                        format!("{letter}: 盘缓存暂不可刷新，已跳过")
                    };
                    drive_errors.push(msg);
                    continue;
                }
                let guard = HandleGuard(handle);
                // SAFETY: valid owned volume handle.
                if unsafe { FlushFileBuffers(guard.0) } == 0 {
                    let err = unsafe { GetLastError() };
                    if err != ERROR_ACCESS_DENIED {
                        all_denied = false;
                    }
                    let msg = if err == ERROR_ACCESS_DENIED {
                        format!("{letter}: 盘需要以管理员身份运行才能刷新缓存")
                    } else {
                        format!("{letter}: 盘缓存暂不可刷新，已跳过")
                    };
                    drive_errors.push(msg);
                } else {
                    flushed_any = true;
                }
            }

            if flushed_any {
                tracker
                    .executed_regions
                    .push("modified_file_cache".to_string());
                if !drive_errors.is_empty() {
                    tracker.failed_regions.push((
                        "modified_file_cache_partial".to_string(),
                        "部分磁盘缓存暂不可刷新，已跳过".to_string(),
                    ));
                }
            } else if fixed_seen > 0 && !drive_errors.is_empty() {
                let reason = if all_denied {
                    tracker.permission_denied_count += 1;
                    "需要以管理员身份运行才能刷新磁盘缓存"
                } else {
                    "部分磁盘缓存暂不可刷新，已跳过"
                };
                tracker
                    .failed_regions
                    .push(("modified_file_cache".to_string(), reason.to_string()));
            }
        }

        if options.registry_cache {
            tracker.record_nt("registry_cache", nt_reconcile_registry(), true);
        }
        if options.combine_memory_lists {
            tracker.record_nt("combine_memory_lists", nt_combine_memory_lists(), true);
        }

        if tracker.executed_regions.is_empty()
            && tracker.attempted_count > 0
            && tracker.permission_denied_count > 0
        {
            return Err(CoreError::Win32 {
                api: "NtSetSystemInformation",
                code: ERROR_ACCESS_DENIED,
                message: "需要以管理员身份运行才能执行深度内存清理".to_string(),
            });
        }

        let executed_regions = tracker.executed_regions;
        let failed_regions = tracker.failed_regions;

        let after = self.query_snapshot()?;
        let (reclaimed_physical_bytes, reclaimed_standby_bytes) =
            compute_reclaimed_bytes(&before, &after);

        Ok(MemoryCleanReport {
            before,
            after,
            reclaimed_physical_bytes,
            reclaimed_standby_bytes,
            executed_regions,
            failed_regions,
            elapsed_ms: started.elapsed().as_millis() as u64,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_options_match_safe_six_on_two_off_contract() {
        let opts = MemoryCleanOptions::default();
        assert!(!opts.working_set);
        assert!(opts.system_file_cache);
        assert!(!opts.modified_page_list);
        assert!(opts.standby_list);
        assert!(opts.standby_list_low);
        assert!(opts.modified_file_cache);
        assert!(opts.registry_cache);
        assert!(opts.combine_memory_lists);
        assert!(opts.any_selected());

        let enabled_count = [
            opts.working_set,
            opts.system_file_cache,
            opts.modified_page_list,
            opts.standby_list,
            opts.standby_list_low,
            opts.modified_file_cache,
            opts.registry_cache,
            opts.combine_memory_lists,
        ]
        .into_iter()
        .filter(|&v| v)
        .count();
        assert_eq!(enabled_count, 6);
    }

    #[test]
    fn reclaimed_bytes_use_saturating_subtraction() {
        let before = MemorySnapshot {
            total_physical_bytes: 16_000,
            available_physical_bytes: 6_000,
            used_physical_bytes: 10_000,
            memory_load_percent: 62,
            standby_cache_bytes: 4_000,
            ..Default::default()
        };
        let after_freed = MemorySnapshot {
            total_physical_bytes: 16_000,
            available_physical_bytes: 9_000,
            used_physical_bytes: 7_000,
            memory_load_percent: 43,
            standby_cache_bytes: 1_500,
            ..Default::default()
        };
        assert_eq!(compute_reclaimed_bytes(&before, &after_freed), (3_000, 2_500));

        let after_grew = MemorySnapshot {
            total_physical_bytes: 16_000,
            available_physical_bytes: 5_000,
            used_physical_bytes: 11_000,
            memory_load_percent: 69,
            standby_cache_bytes: 4_500,
            ..Default::default()
        };
        assert_eq!(compute_reclaimed_bytes(&before, &after_grew), (0, 0));
    }

    #[test]
    fn mock_backend_handles_empty_partial_and_permission_denied() {
        let empty_opts = MemoryCleanOptions {
            working_set: false,
            system_file_cache: false,
            modified_page_list: false,
            standby_list: false,
            standby_list_low: false,
            modified_file_cache: false,
            registry_cache: false,
            combine_memory_lists: false,
        };
        let mock = MockMemoryCleanerBackend::default();
        let empty_rep = mock.clean_memory(&empty_opts).unwrap();
        assert!(empty_rep.executed_regions.is_empty());
        assert!(empty_rep.failed_regions.is_empty());
        assert_eq!(empty_rep.reclaimed_physical_bytes, 0);

        let partial = MockMemoryCleanerBackend {
            after: MemorySnapshot {
                used_physical_bytes: 8 * 1024 * 1024 * 1024,
                standby_cache_bytes: 2 * 1024 * 1024 * 1024,
                ..mock.before.clone()
            },
            region_errors: vec![("registry_cache".to_string(), "ignored".to_string())],
            ..mock.clone()
        };
        let rep = partial.clean_memory(&MemoryCleanOptions::default()).unwrap();
        assert_eq!(rep.executed_regions.len(), 5);
        assert_eq!(rep.failed_regions.len(), 1);
        assert_eq!(rep.reclaimed_physical_bytes, 2 * 1024 * 1024 * 1024);
        assert_eq!(rep.reclaimed_standby_bytes, 2 * 1024 * 1024 * 1024);

        let denied = MockMemoryCleanerBackend {
            fail_all_permission_denied: true,
            ..mock
        };
        let err = denied
            .clean_memory(&MemoryCleanOptions::default())
            .unwrap_err();
        assert_eq!(err.code(), "PERMISSION_DENIED");
    }

    #[test]
    fn parses_pagefile_entries_validates_bounds_and_handles_unconfigured_and_fallback() {
        let min_entry = 16 + 2 * core::mem::size_of::<usize>();
        let page_size = 4096u64;

        // Empty payload -> no pagefile configured.
        assert_eq!(parse_system_pagefile_info(&[], page_size), Some((0, 0)));
        assert_eq!(parse_system_pagefile_info(&[], 0), None);

        // Two chained synthetic pagefile entries (with trailing name padding on entry 1).
        let stride1 = min_entry + 16;
        let mut buf = vec![0u8; stride1 + min_entry];
        buf[0..4].copy_from_slice(&(stride1 as u32).to_le_bytes());
        buf[4..8].copy_from_slice(&1024u32.to_le_bytes());
        buf[8..12].copy_from_slice(&256u32.to_le_bytes());
        // Entry 2 terminates chain with NextEntryOffset == 0; in-use clamped to total.
        buf[stride1..stride1 + 4].copy_from_slice(&0u32.to_le_bytes());
        buf[stride1 + 4..stride1 + 8].copy_from_slice(&512u32.to_le_bytes());
        buf[stride1 + 8..stride1 + 12].copy_from_slice(&600u32.to_le_bytes());

        assert_eq!(
            parse_system_pagefile_info(&buf, page_size),
            Some(((1024 + 512) * page_size, (256 + 512) * page_size))
        );

        // Truncated header.
        assert_eq!(parse_system_pagefile_info(&[0u8; 8], page_size), None);
        // Non-advancing / overlapping offset.
        let mut bad_step = vec![0u8; min_entry * 2];
        bad_step[0..4].copy_from_slice(&4u32.to_le_bytes());
        assert_eq!(parse_system_pagefile_info(&bad_step, page_size), None);
        // Out-of-bounds offset.
        let mut bad_oob = vec![0u8; min_entry];
        bad_oob[0..4].copy_from_slice(&((min_entry + 64) as u32).to_le_bytes());
        assert_eq!(parse_system_pagefile_info(&bad_oob, page_size), None);

        // Fallback saturates without underflow.
        assert_eq!(resolve_pagefile_fallback(24_000, 16_000), (8_000, 0));
        assert_eq!(resolve_pagefile_fallback(12_000, 16_000), (0, 0));

        // Legacy JSON missing new fields deserializes cleanly via `#[serde(default)]`.
        let legacy: MemorySnapshot = serde_json::from_str(
            r#"{"total_physical_bytes":16,"available_physical_bytes":6,"used_physical_bytes":10,"memory_load_percent":62,"standby_cache_bytes":4}"#,
        )
        .unwrap();
        assert!(!legacy.pagefile_configured);
        assert_eq!(legacy.pagefile_total_bytes, 0);
        assert_eq!(legacy.commit_total_bytes, 0);
    }

    #[cfg(all(windows, target_arch = "x86_64"))]
    #[test]
    fn win32_ffi_struct_layouts_match_x64_abi() {
        use core::mem::size_of;
        assert_eq!(size_of::<win_ffi::MemoryStatusEx>(), 64);
        assert_eq!(size_of::<win_ffi::SystemPagefileInformationHeader>(), 32);
        assert_eq!(size_of::<win_ffi::SystemFileCacheInformation>(), 64);
        assert_eq!(size_of::<win_ffi::TokenPrivileges>(), 16);
        assert_eq!(size_of::<win_ffi::MemoryCombineInformation>(), 16);
    }
}
