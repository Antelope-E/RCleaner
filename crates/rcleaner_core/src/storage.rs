//! Storage mode detection (`Portable` vs `Standard`), application data path routing,
//! and unified collision-safe atomic file persistence.
//!
//! Portable mode stores all configuration, custom rules, snapshots, and registry backups
//! under `<exe_dir>/data` with zero registry access.

use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};

use crate::error::{CoreError, CoreResult};
use crate::safety::{self, EnvProvider, SafetyContext, SystemEnvProvider};

/// Primary JSON marker file enabling Portable mode when placed beside the executable.
pub const PORTABLE_MARKER_JSON: &str = "RCleaner.portable.json";

/// Lightweight empty marker file enabling Portable mode when placed beside the executable.
pub const PORTABLE_MARKER_DOT: &str = ".portable";

static ATOMIC_WRITE_SEQ: AtomicU64 = AtomicU64::new(0);

/// Atomically writes `data` to `path` using a unique sibling temporary file
/// (`<name>.<pid>.<counter>.tmp`), `sync_all`, RAII cleanup on failure, and atomic replace
/// (`MoveFileExW(MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH)` with backoff on Windows).
pub fn atomic_write_bytes(path: &Path, data: &[u8]) -> CoreResult<()> {
    if path.as_os_str().is_empty() {
        return Err(CoreError::UnsafePath {
            path: String::new(),
            reason: "target file path is empty".to_string(),
        });
    }
    if path.is_dir() {
        return Err(CoreError::Snapshot {
            path: path.to_path_buf(),
            reason: "target path is an existing directory".to_string(),
        });
    }
    if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
        fs::create_dir_all(safety::to_fs_path_for_long_io(parent))?;
    }

    let pid = std::process::id();
    let raw_base_name = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("rcleaner_atomic");
    let base_name = truncate_utf8_bytes(raw_base_name, 180);
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);

    let mut tmp_path = PathBuf::new();
    let mut created_file = None;
    for _ in 0..4 {
        let seq = ATOMIC_WRITE_SEQ.fetch_add(1, Ordering::Relaxed);
        let candidate = path.with_file_name(format!("{base_name}.{pid}.{seq}.{nanos:x}.tmp"));
        let candidate_io = safety::to_fs_path_for_long_io(&candidate);
        match OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&candidate_io)
        {
            Ok(file) => {
                tmp_path = candidate;
                created_file = Some(file);
                break;
            }
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(e) if matches!(e.raw_os_error(), Some(5) | Some(32) | Some(33)) => {
                let code = e.raw_os_error().unwrap_or(0) as u32;
                return Err(CoreError::Win32 {
                    api: "OpenOptions::create_new",
                    code,
                    message: e.to_string(),
                });
            }
            Err(e) => {
                return Err(CoreError::Snapshot {
                    path: candidate,
                    reason: format!("failed to create temp file: {e}"),
                });
            }
        }
    }
    let mut file = created_file.ok_or_else(|| CoreError::Snapshot {
        path: path.to_path_buf(),
        reason: "failed to allocate unique temp file after retries".to_string(),
    })?;

    struct TempCleanup {
        path: PathBuf,
        armed: bool,
    }
    impl Drop for TempCleanup {
        fn drop(&mut self) {
            if self.armed {
                let _ = fs::remove_file(safety::to_fs_path_for_long_io(&self.path));
            }
        }
    }

    let mut cleanup = TempCleanup {
        path: tmp_path.clone(),
        armed: true,
    };

    {
        file.write_all(data).map_err(|e| CoreError::Snapshot {
            path: tmp_path.clone(),
            reason: format!("failed to write temp file: {e}"),
        })?;
        file.sync_all().map_err(|e| CoreError::Snapshot {
            path: tmp_path.clone(),
            reason: format!("failed to flush temp file: {e}"),
        })?;
        drop(file);
    }

    replace_file_atomically(&tmp_path, path)?;
    cleanup.armed = false;
    Ok(())
}

fn truncate_utf8_bytes(s: &str, max_bytes: usize) -> &str {
    if s.len() <= max_bytes {
        return s;
    }
    let mut end = max_bytes;
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    &s[..end]
}

#[cfg(windows)]
fn replace_file_atomically(tmp: &Path, dest: &Path) -> CoreResult<()> {
    use std::thread;
    use windows::core::PCWSTR;
    use windows::Win32::Storage::FileSystem::{
        MoveFileExW, MOVEFILE_REPLACE_EXISTING, MOVEFILE_WRITE_THROUGH,
    };

    let tmp_w = crate::safety::to_extended_wide_path(tmp);
    let dst_w = crate::safety::to_extended_wide_path(dest);
    let flags = MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH;
    let backoffs = [10u64, 20, 40, 80, 160];

    let mut last_err: Option<CoreError> = None;
    for attempt in 0..=backoffs.len() {
        // SAFETY: both UTF-16 paths are NUL-terminated and live throughout the call.
        match unsafe { MoveFileExW(PCWSTR(tmp_w.as_ptr()), PCWSTR(dst_w.as_ptr()), flags) } {
            Ok(()) => return Ok(()),
            Err(err) => {
                let raw = err.code().0 as u32;
                let win_code = if (raw & 0xFFFF_0000) == 0x8007_0000 {
                    raw & 0xFFFF
                } else {
                    raw
                };
                last_err = Some(if matches!(win_code, 5 | 32 | 33) {
                    CoreError::Win32 {
                        api: "MoveFileExW",
                        code: win_code,
                        message: format!(
                            "atomic replace failed at '{}': {}",
                            dest.display(),
                            err.message()
                        ),
                    }
                } else {
                    CoreError::Snapshot {
                        path: dest.to_path_buf(),
                        reason: format!(
                            "atomic replace failed (code 0x{raw:08X}): {}",
                            err.message()
                        ),
                    }
                });
                if matches!(win_code, 5 | 32 | 33) && attempt < backoffs.len() {
                    thread::sleep(Duration::from_millis(backoffs[attempt]));
                    continue;
                }
                break;
            }
        }
    }
    Err(last_err.unwrap_or_else(|| CoreError::Snapshot {
        path: dest.to_path_buf(),
        reason: "atomic replace failed".to_string(),
    }))
}

#[cfg(not(windows))]
fn replace_file_atomically(tmp: &Path, dest: &Path) -> CoreResult<()> {
    fs::rename(tmp, dest).map_err(|e| CoreError::Snapshot {
        path: dest.to_path_buf(),
        reason: format!("atomic rename failed: {e}"),
    })
}

/// Active storage mode for configuration and backup data.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum StorageMode {
    Portable,
    Standard,
}

/// Resolved application data directories and config file path.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AppPaths {
    pub mode: StorageMode,
    pub root_dir: PathBuf,
    pub config_path: PathBuf,
    pub custom_rules_dir: PathBuf,
    pub optimizer_snapshots_dir: PathBuf,
    pub disk_snapshots_dir: PathBuf,
    pub reg_backups_dir: PathBuf,
    #[serde(default)]
    pub driver_backups_dir: PathBuf,
}

impl AppPaths {
    /// Builds an `AppPaths` bundle rooted at `root_dir`.
    pub fn from_root(mode: StorageMode, root_dir: PathBuf) -> Self {
        let config_path = root_dir.join("config.json");
        let custom_rules_dir = root_dir.join("rules");
        let optimizer_snapshots_dir = root_dir.join("optimizer_snapshots");
        let disk_snapshots_dir = root_dir.join("disk_snapshots");
        let reg_backups_dir = root_dir.join("reg_backups");
        let driver_backups_dir = root_dir.join("driver_backups");
        Self {
            mode,
            root_dir,
            config_path,
            custom_rules_dir,
            optimizer_snapshots_dir,
            disk_snapshots_dir,
            reg_backups_dir,
            driver_backups_dir,
        }
    }

    /// Creates all managed directories if they do not exist yet and best-effort prunes stale `.tmp` files (>1h).
    pub fn ensure_dirs(&self) -> CoreResult<()> {
        let now = SystemTime::now();
        let stale_after = Duration::from_secs(3600);
        for dir in [
            &self.root_dir,
            &self.custom_rules_dir,
            &self.optimizer_snapshots_dir,
            &self.disk_snapshots_dir,
            &self.reg_backups_dir,
            &self.driver_backups_dir,
        ] {
            fs::create_dir_all(dir)?;
            if let Ok(rd) = fs::read_dir(dir) {
                for entry in rd.flatten() {
                    let p = entry.path();
                    let is_tmp = p
                        .extension()
                        .and_then(|s| s.to_str())
                        .map(|e| e.eq_ignore_ascii_case("tmp"))
                        .unwrap_or(false);
                    if !is_tmp {
                        continue;
                    }
                    let Ok(meta) = fs::symlink_metadata(&p) else {
                        continue;
                    };
                    if meta.file_type().is_symlink() || !meta.file_type().is_file() {
                        continue;
                    }
                    let Ok(mtime) = meta.modified() else {
                        continue;
                    };
                    if now
                        .duration_since(mtime)
                        .map(|age| age > stale_after)
                        .unwrap_or(false)
                    {
                        let _ = fs::remove_file(&p);
                    }
                }
            }
        }
        Ok(())
    }
}

/// Resolves application storage paths from the executable directory and environment provider.
///
/// If `RCleaner.portable.json` or `.portable` exists in `exe_dir`, returns `StorageMode::Portable`
/// rooted at `exe_dir/data`. Otherwise returns `StorageMode::Standard` rooted at `%LOCALAPPDATA%\RCleaner`.
pub fn resolve_app_paths(exe_dir: &Path, env: &dyn EnvProvider) -> CoreResult<AppPaths> {
    let has_json_marker = exe_dir.join(PORTABLE_MARKER_JSON).is_file();
    let has_dot_marker = exe_dir.join(PORTABLE_MARKER_DOT).is_file();

    if has_json_marker || has_dot_marker {
        return Ok(AppPaths::from_root(
            StorageMode::Portable,
            exe_dir.join("data"),
        ));
    }

    let local_app_data = env.get_var("LOCALAPPDATA").ok_or_else(|| CoreError::UnsafePath {
        path: "%LOCALAPPDATA%".to_string(),
        reason: "LOCALAPPDATA environment variable is undefined".to_string(),
    })?;
    let trimmed = local_app_data.trim();
    if trimmed.is_empty() {
        return Err(CoreError::UnsafePath {
            path: "%LOCALAPPDATA%".to_string(),
            reason: "LOCALAPPDATA environment variable is empty".to_string(),
        });
    }

    Ok(AppPaths::from_root(
        StorageMode::Standard,
        PathBuf::from(trimmed).join("RCleaner"),
    ))
}

/// Resolves application storage paths for the currently running executable.
pub fn resolve_current_app_paths() -> CoreResult<AppPaths> {
    let exe = std::env::current_exe()?;
    let exe_dir = exe.parent().ok_or_else(|| {
        CoreError::Other("failed to determine parent directory of current executable".to_string())
    })?;
    resolve_app_paths(exe_dir, &SystemEnvProvider)
}

// ---------------------------------------------------------------------------
// Backup storage governance center (`reg_backups`, `driver_backups`, Search DB `.bak`)
// ---------------------------------------------------------------------------

/// Summary of disk usage for one backup category.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BackupCategorySummary {
    pub category: String,
    pub label: String,
    #[serde(serialize_with = "crate::models::serialize_path_lossy")]
    pub dir_path: PathBuf,
    pub file_count: usize,
    pub total_bytes: u64,
}

/// Aggregated read-only summary across all 3 managed backup storage areas.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BackupStorageSummary {
    pub reg_backups: BackupCategorySummary,
    pub driver_backups: BackupCategorySummary,
    pub search_db_backups: BackupCategorySummary,
    pub total_bytes: u64,
    pub total_files: usize,
}

/// Target scope for `purge_backup_storage`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BackupPurgeScope {
    RegBackups,
    DriverBackups,
    SearchDbBackups,
    All,
}

/// Result returned after purging backup files.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BackupPurgeReport {
    pub deleted_files: usize,
    pub freed_bytes: u64,
    pub failed_paths: Vec<(String, String)>,
}

/// Strict whitelist matcher equivalent to
/// `(?i)^windows(?:-(?:usn|gather))?\.(?:db|edb)(?:-wal|-shm)?\.\d+\.bak$`.
/// Never matches active `Windows.db` / `Windows.edb` or active companions.
pub fn is_search_db_backup_filename(name: &str) -> bool {
    let lower = name.trim().to_ascii_lowercase();
    let Some(rest) = lower.strip_prefix("windows") else {
        return false;
    };
    let rest = rest
        .strip_prefix("-usn")
        .or_else(|| rest.strip_prefix("-gather"))
        .unwrap_or(rest);
    let Some(rest) = rest
        .strip_prefix(".db")
        .or_else(|| rest.strip_prefix(".edb"))
    else {
        return false;
    };
    let rest = rest
        .strip_prefix("-wal")
        .or_else(|| rest.strip_prefix("-shm"))
        .unwrap_or(rest);
    let Some(rest) = rest.strip_prefix('.') else {
        return false;
    };
    let Some(digits) = rest.strip_suffix(".bak") else {
        return false;
    };
    !digits.is_empty() && digits.bytes().all(|b| b.is_ascii_digit())
}

pub(crate) fn windows_search_db_dir(env: &dyn EnvProvider) -> PathBuf {
    let base = env
        .get_var("PROGRAMDATA")
        .unwrap_or_else(|| r"C:\ProgramData".to_string());
    PathBuf::from(base)
        .join("Microsoft")
        .join("Search")
        .join("Data")
        .join("Applications")
        .join("Windows")
}

fn is_meta_reparse_or_symlink(meta: &fs::Metadata) -> bool {
    if meta.file_type().is_symlink() {
        return true;
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0000_0400;
        if (meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0 {
            return true;
        }
    }
    false
}

fn is_safe_backup_root(path: &Path) -> bool {
    let raw = path.to_string_lossy();
    if raw.trim().is_empty() || raw.split(['\\', '/']).any(|seg| seg == "..") {
        return false;
    }
    match fs::symlink_metadata(path) {
        Ok(meta) => meta.is_dir() && !is_meta_reparse_or_symlink(&meta),
        Err(_) => true,
    }
}

fn scan_dir_stats_recursive(dir: &Path) -> (usize, u64) {
    if !is_safe_backup_root(dir) {
        return (0, 0);
    }
    let mut stack = vec![dir.to_path_buf()];
    let mut count = 0usize;
    let mut bytes = 0u64;
    while let Some(cur) = stack.pop() {
        let Ok(rd) = fs::read_dir(&cur) else {
            continue;
        };
        for entry in rd.flatten() {
            let p = entry.path();
            let Ok(meta) = fs::symlink_metadata(&p) else {
                continue;
            };
            if is_meta_reparse_or_symlink(&meta) {
                continue;
            }
            if meta.is_dir() {
                stack.push(p);
            } else if meta.is_file() {
                count = count.saturating_add(1);
                bytes = bytes.saturating_add(meta.len());
            }
        }
    }
    (count, bytes)
}

fn scan_search_db_backup_stats(dir: &Path) -> (usize, u64) {
    if !is_safe_backup_root(dir) {
        return (0, 0);
    }
    let Ok(rd) = fs::read_dir(dir) else {
        return (0, 0);
    };
    let mut count = 0usize;
    let mut bytes = 0u64;
    for entry in rd.flatten() {
        let p = entry.path();
        let Some(fname) = p.file_name().and_then(|n| n.to_str()) else {
            continue;
        };
        if !is_search_db_backup_filename(fname) {
            continue;
        }
        let Ok(meta) = fs::symlink_metadata(&p) else {
            continue;
        };
        if is_meta_reparse_or_symlink(&meta) || !meta.is_file() {
            continue;
        }
        count = count.saturating_add(1);
        bytes = bytes.saturating_add(meta.len());
    }
    (count, bytes)
}

/// Purely read-only inspection of `reg_backups_dir`, `driver_backups_dir`, and stale
/// Windows Search index `.bak` files. Skips all symbolic links and reparse points.
pub fn inspect_backup_storage(paths: &AppPaths, env: &dyn EnvProvider) -> BackupStorageSummary {
    let (reg_count, reg_bytes) = scan_dir_stats_recursive(&paths.reg_backups_dir);
    let (drv_count, drv_bytes) = scan_dir_stats_recursive(&paths.driver_backups_dir);
    let search_dir = windows_search_db_dir(env);
    let (search_count, search_bytes) = scan_search_db_backup_stats(&search_dir);

    let reg_backups = BackupCategorySummary {
        category: "reg_backups".to_string(),
        label: "注册表备份".to_string(),
        dir_path: paths.reg_backups_dir.clone(),
        file_count: reg_count,
        total_bytes: reg_bytes,
    };
    let driver_backups = BackupCategorySummary {
        category: "driver_backups".to_string(),
        label: "旧驱动备份".to_string(),
        dir_path: paths.driver_backups_dir.clone(),
        file_count: drv_count,
        total_bytes: drv_bytes,
    };
    let search_db_backups = BackupCategorySummary {
        category: "search_db_backups".to_string(),
        label: "搜索索引备份".to_string(),
        dir_path: search_dir,
        file_count: search_count,
        total_bytes: search_bytes,
    };

    let total_files = reg_backups
        .file_count
        .saturating_add(driver_backups.file_count)
        .saturating_add(search_db_backups.file_count);
    let total_bytes = reg_backups
        .total_bytes
        .saturating_add(driver_backups.total_bytes)
        .saturating_add(search_db_backups.total_bytes);

    BackupStorageSummary {
        reg_backups,
        driver_backups,
        search_db_backups,
        total_bytes,
        total_files,
    }
}

fn is_older_enough(meta: &fs::Metadata, older_than_days: Option<u32>, now: SystemTime) -> bool {
    let Some(days) = older_than_days else {
        return true;
    };
    if days == 0 {
        return true;
    }
    let min_age = Duration::from_secs(u64::from(days).saturating_mul(86_400));
    let Ok(mtime) = meta.modified() else {
        return false;
    };
    now.duration_since(mtime)
        .map(|age| age >= min_age)
        .unwrap_or(false)
}

fn is_io_permission_denied(err: &std::io::Error) -> bool {
    err.kind() == std::io::ErrorKind::PermissionDenied
        || matches!(err.raw_os_error(), Some(5) | Some(740))
}

struct PurgeAcc {
    attempted_files: usize,
    deleted_files: usize,
    freed_bytes: u64,
    permission_denied_hit: bool,
    failed_paths: Vec<(String, String)>,
}

fn validate_purge_root(dir: &Path, env: &dyn EnvProvider) -> CoreResult<bool> {
    let raw = dir.to_string_lossy();
    if raw.trim().is_empty() || raw.split(['\\', '/']).any(|seg| seg == "..") {
        return Err(CoreError::UnsafePath {
            path: raw.into_owned(),
            reason: "备份目录路径为空或包含上级目录跳转".to_string(),
        });
    }
    if SafetyContext::from_env(env).is_protected_path(dir) {
        return Err(CoreError::ProtectedTarget {
            target: raw.into_owned(),
            reason: "备份清理目标属于受保护的系统或用户目录".to_string(),
        });
    }
    match fs::symlink_metadata(dir) {
        Ok(meta) => {
            if is_meta_reparse_or_symlink(&meta) {
                return Err(CoreError::ProtectedTarget {
                    target: raw.into_owned(),
                    reason: "备份根目录包含快捷链接或特殊系统映射，已安全跳过".to_string(),
                });
            }
            if !meta.is_dir() {
                return Err(CoreError::UnsafePath {
                    path: raw.into_owned(),
                    reason: "备份根路径不是目录".to_string(),
                });
            }
            if safety::has_disallowed_reparse_in_ancestor_chain(dir)? {
                return Err(CoreError::ProtectedTarget {
                    target: raw.into_owned(),
                    reason: "备份目录路径包含快捷链接或特殊系统映射，已拒绝清理".to_string(),
                });
            }
            Ok(true)
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(err) => Err(CoreError::Io(err)),
    }
}

fn describe_io_error_zh(err: &std::io::Error) -> String {
    if is_io_permission_denied(err) {
        "权限不足，请以管理员身份运行后重试"
    } else if matches!(err.raw_os_error(), Some(32) | Some(33)) {
        "文件正被其他程序占用，请关闭后重试"
    } else if err.kind() == std::io::ErrorKind::NotFound
        || matches!(err.raw_os_error(), Some(2) | Some(3))
    {
        "文件已不存在"
    } else {
        "操作失败，请稍后重试"
    }
    .to_string()
}

fn purge_dir_recursive(
    root: &Path,
    env: &dyn EnvProvider,
    older_than_days: Option<u32>,
    now: SystemTime,
    acc: &mut PurgeAcc,
) -> CoreResult<()> {
    if !validate_purge_root(root, env)? {
        return Ok(());
    }
    let mut dirs_postorder = Vec::new();
    let mut stack = vec![root.to_path_buf()];
    while let Some(cur) = stack.pop() {
        let rd = match fs::read_dir(&cur) {
            Ok(rd) => rd,
            Err(err) => {
                if is_io_permission_denied(&err) {
                    acc.permission_denied_hit = true;
                }
                acc.failed_paths
                    .push((cur.to_string_lossy().into_owned(), describe_io_error_zh(&err)));
                continue;
            }
        };
        if cur != root {
            dirs_postorder.push(cur.clone());
        }
        for entry_res in rd {
            let entry = match entry_res {
                Ok(e) => e,
                Err(err) => {
                    if is_io_permission_denied(&err) {
                        acc.permission_denied_hit = true;
                    }
                    acc.failed_paths
                        .push((cur.to_string_lossy().into_owned(), describe_io_error_zh(&err)));
                    continue;
                }
            };
            let p = entry.path();
            let meta = match fs::symlink_metadata(&p) {
                Ok(m) => m,
                Err(err) => {
                    if is_io_permission_denied(&err) {
                        acc.permission_denied_hit = true;
                    }
                    acc.failed_paths
                        .push((p.to_string_lossy().into_owned(), describe_io_error_zh(&err)));
                    continue;
                }
            };
            if is_meta_reparse_or_symlink(&meta) {
                continue;
            }
            if meta.is_dir() {
                stack.push(p);
            } else if meta.is_file() && is_older_enough(&meta, older_than_days, now) {
                let len = meta.len();
                acc.attempted_files = acc.attempted_files.saturating_add(1);
                match fs::remove_file(&p) {
                    Ok(()) => {
                        acc.deleted_files = acc.deleted_files.saturating_add(1);
                        acc.freed_bytes = acc.freed_bytes.saturating_add(len);
                    }
                    Err(err) => {
                        if is_io_permission_denied(&err) {
                            acc.permission_denied_hit = true;
                        }
                        acc.failed_paths
                            .push((p.to_string_lossy().into_owned(), describe_io_error_zh(&err)));
                    }
                }
            }
        }
    }
    // Best-effort prune of emptied non-reparse subdirectories (never removes `root`).
    for subdir in dirs_postorder.into_iter().rev() {
        if let Ok(meta) = fs::symlink_metadata(&subdir) {
            if !is_meta_reparse_or_symlink(&meta) && meta.is_dir() {
                let _ = fs::remove_dir(&subdir);
            }
        }
    }
    Ok(())
}

fn purge_search_db_backups_dir(
    dir: &Path,
    env: &dyn EnvProvider,
    older_than_days: Option<u32>,
    now: SystemTime,
    acc: &mut PurgeAcc,
) -> CoreResult<()> {
    match validate_purge_root(dir, env) {
        Ok(true) => {}
        Ok(false) => return Ok(()),
        Err(CoreError::Io(ref err)) if is_io_permission_denied(err) => {
            acc.permission_denied_hit = true;
            acc.failed_paths
                .push((dir.to_string_lossy().into_owned(), describe_io_error_zh(err)));
            return Ok(());
        }
        Err(e) => return Err(e),
    }

    let rd = match fs::read_dir(dir) {
        Ok(rd) => rd,
        Err(err) => {
            if is_io_permission_denied(&err) {
                acc.permission_denied_hit = true;
            }
            acc.failed_paths
                .push((dir.to_string_lossy().into_owned(), describe_io_error_zh(&err)));
            return Ok(());
        }
    };

    for entry_res in rd {
        let entry = match entry_res {
            Ok(e) => e,
            Err(err) => {
                if is_io_permission_denied(&err) {
                    acc.permission_denied_hit = true;
                }
                acc.failed_paths
                    .push((dir.to_string_lossy().into_owned(), describe_io_error_zh(&err)));
                continue;
            }
        };
        let p = entry.path();
        let Some(fname) = p.file_name().and_then(|n| n.to_str()) else {
            continue;
        };
        if !is_search_db_backup_filename(fname) {
            continue;
        }
        let meta = match fs::symlink_metadata(&p) {
            Ok(m) => m,
            Err(err) => {
                if is_io_permission_denied(&err) {
                    acc.permission_denied_hit = true;
                }
                acc.failed_paths
                    .push((p.to_string_lossy().into_owned(), describe_io_error_zh(&err)));
                continue;
            }
        };
        if is_meta_reparse_or_symlink(&meta) || !meta.is_file() {
            continue;
        }
        if !is_older_enough(&meta, older_than_days, now) {
            continue;
        }
        let len = meta.len();
        acc.attempted_files = acc.attempted_files.saturating_add(1);
        match fs::remove_file(&p) {
            Ok(()) => {
                acc.deleted_files = acc.deleted_files.saturating_add(1);
                acc.freed_bytes = acc.freed_bytes.saturating_add(len);
            }
            Err(err) => {
                if is_io_permission_denied(&err) {
                    acc.permission_denied_hit = true;
                }
                acc.failed_paths
                    .push((p.to_string_lossy().into_owned(), describe_io_error_zh(&err)));
            }
        }
    }
    Ok(())
}

/// Safely purges selected backup categories restricted strictly to the 3 whitelisted locations.
/// Rejects reparse-point roots/files and never touches active `Windows.db` / `Windows.edb`.
pub fn purge_backup_storage(
    paths: &AppPaths,
    env: &dyn EnvProvider,
    scope: BackupPurgeScope,
    older_than_days: Option<u32>,
) -> CoreResult<BackupPurgeReport> {
    let now = SystemTime::now();
    let mut acc = PurgeAcc {
        attempted_files: 0,
        deleted_files: 0,
        freed_bytes: 0,
        permission_denied_hit: false,
        failed_paths: Vec::new(),
    };

    if matches!(scope, BackupPurgeScope::RegBackups | BackupPurgeScope::All) {
        purge_dir_recursive(&paths.reg_backups_dir, env, older_than_days, now, &mut acc)?;
    }
    if matches!(scope, BackupPurgeScope::DriverBackups | BackupPurgeScope::All) {
        purge_dir_recursive(&paths.driver_backups_dir, env, older_than_days, now, &mut acc)?;
    }
    if matches!(scope, BackupPurgeScope::SearchDbBackups | BackupPurgeScope::All) {
        let search_dir = windows_search_db_dir(env);
        purge_search_db_backups_dir(&search_dir, env, older_than_days, now, &mut acc)?;
    }

    if (acc.attempted_files > 0 || !acc.failed_paths.is_empty())
        && acc.deleted_files == 0
        && acc.permission_denied_hit
    {
        return Err(CoreError::Win32 {
            api: "purge_backup_storage",
            code: 5,
            message: "权限不足，无法清理备份文件，请以管理员身份重试".to_string(),
        });
    }

    Ok(BackupPurgeReport {
        deleted_files: acc.deleted_files,
        freed_bytes: acc.freed_bytes,
        failed_paths: acc.failed_paths,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::safety::MapEnvProvider;

    #[test]
    fn selects_portable_mode_for_both_marker_files() {
        let dir_json = tempfile::tempdir().unwrap();
        fs::write(dir_json.path().join(PORTABLE_MARKER_JSON), "{}").unwrap();
        let env = MapEnvProvider::new();

        let paths = resolve_app_paths(dir_json.path(), &env).unwrap();
        assert_eq!(paths.mode, StorageMode::Portable);
        assert_eq!(paths.root_dir, dir_json.path().join("data"));
        assert_eq!(paths.config_path, dir_json.path().join("data").join("config.json"));
        assert_eq!(
            paths.reg_backups_dir,
            dir_json.path().join("data").join("reg_backups")
        );

        let dir_dot = tempfile::tempdir().unwrap();
        fs::write(dir_dot.path().join(PORTABLE_MARKER_DOT), "").unwrap();
        let paths_dot = resolve_app_paths(dir_dot.path(), &env).unwrap();
        assert_eq!(paths_dot.mode, StorageMode::Portable);
        assert_eq!(paths_dot.root_dir, dir_dot.path().join("data"));
    }

    #[test]
    fn selects_standard_mode_when_no_portable_marker_exists() {
        let dir = tempfile::tempdir().unwrap();
        let local_root = dir.path().join("LocalAppData");
        let mut env = MapEnvProvider::new();
        env.insert("LOCALAPPDATA", local_root.to_string_lossy().into_owned());

        let paths = resolve_app_paths(dir.path(), &env).unwrap();
        assert_eq!(paths.mode, StorageMode::Standard);
        assert_eq!(paths.root_dir, local_root.join("RCleaner"));
    }

    #[test]
    fn errors_when_standard_mode_lacks_localappdata() {
        let dir = tempfile::tempdir().unwrap();
        let env = MapEnvProvider::new();
        assert!(matches!(
            resolve_app_paths(dir.path(), &env),
            Err(CoreError::UnsafePath { .. })
        ));
    }

    #[test]
    fn atomic_write_overwrites_cleanly_and_leaves_no_temp_files() {
        let dir = tempfile::tempdir().unwrap();
        let target = dir.path().join("state.json");
        atomic_write_bytes(&target, b"{\"v\":1}").unwrap();
        atomic_write_bytes(&target, b"{\"v\":2}").unwrap();
        assert_eq!(fs::read_to_string(&target).unwrap(), "{\"v\":2}");

        let remaining: Vec<_> = fs::read_dir(dir.path())
            .unwrap()
            .flatten()
            .map(|e| e.file_name().to_string_lossy().into_owned())
            .collect();
        assert_eq!(remaining, vec!["state.json"]);

        let dir_target = dir.path().join("existing_dir");
        fs::create_dir_all(&dir_target).unwrap();
        assert!(matches!(
            atomic_write_bytes(&dir_target, b"nope"),
            Err(CoreError::Snapshot { .. })
        ));
    }

    #[test]
    fn ensure_dirs_prunes_stale_tmp_only() {
        let dir = tempfile::tempdir().unwrap();
        let paths = AppPaths::from_root(StorageMode::Portable, dir.path().join("data"));
        paths.ensure_dirs().unwrap();
        let keep = paths.root_dir.join("config.json");
        let fresh_tmp = paths.root_dir.join("fresh.tmp");
        let stale_tmp = paths.root_dir.join("stale.tmp");
        fs::write(&keep, b"{}").unwrap();
        fs::write(&fresh_tmp, b"fresh").unwrap();
        fs::write(&stale_tmp, b"stale").unwrap();
        // Set mtime > 1h ago via `File::set_modified`.
        let old_time = SystemTime::now() - Duration::from_secs(7200);
        fs::OpenOptions::new()
            .write(true)
            .open(&stale_tmp)
            .unwrap()
            .set_modified(old_time)
            .unwrap();

        paths.ensure_dirs().unwrap();
        assert!(keep.is_file());
        assert!(fresh_tmp.is_file());
        assert!(!stale_tmp.exists());
        assert!(paths.driver_backups_dir.is_dir());
    }

    #[test]
    fn matches_only_timestamped_search_db_backup_filenames() {
        assert!(is_search_db_backup_filename("Windows.db.1700000000.bak"));
        assert!(is_search_db_backup_filename("windows.edb.99999.bak"));
        assert!(is_search_db_backup_filename("Windows-usn.db-wal.1700000000.bak"));
        assert!(is_search_db_backup_filename("Windows-gather.db-shm.123.BAK"));
        assert!(is_search_db_backup_filename("Windows.edb-wal.42.bak"));

        // Must strictly refuse active databases and non-matching files.
        assert!(!is_search_db_backup_filename("Windows.db"));
        assert!(!is_search_db_backup_filename("Windows.edb"));
        assert!(!is_search_db_backup_filename("Windows.db-wal"));
        assert!(!is_search_db_backup_filename("Windows-usn.db"));
        assert!(!is_search_db_backup_filename("Windows.db.bak"));
        assert!(!is_search_db_backup_filename("Windows.db.abc.bak"));
        assert!(!is_search_db_backup_filename("other.db.123.bak"));
    }

    #[test]
    fn inspects_and_purges_backups_preserving_active_windows_db() {
        let dir = tempfile::tempdir().unwrap();
        let paths = AppPaths::from_root(StorageMode::Portable, dir.path().join("data"));
        paths.ensure_dirs().unwrap();

        let reg_old = paths.reg_backups_dir.join("old.reg");
        let reg_new = paths.reg_backups_dir.join("new.reg");
        let drv_sub = paths.driver_backups_dir.join("oem1");
        fs::create_dir_all(&drv_sub).unwrap();
        let drv_file = drv_sub.join("oem1.inf");
        fs::write(&reg_old, vec![1u8; 100]).unwrap();
        fs::write(&reg_new, vec![2u8; 50]).unwrap();
        fs::write(&drv_file, vec![3u8; 200]).unwrap();
        let old_time = SystemTime::now() - Duration::from_secs(10 * 86_400);
        fs::OpenOptions::new()
            .write(true)
            .open(&reg_old)
            .unwrap()
            .set_modified(old_time)
            .unwrap();

        let search_dir = dir
            .path()
            .join("Microsoft")
            .join("Search")
            .join("Data")
            .join("Applications")
            .join("Windows");
        fs::create_dir_all(&search_dir).unwrap();
        let active_db = search_dir.join("Windows.db");
        let stale_bak = search_dir.join("Windows.db.1700000000.bak");
        let stale_wal = search_dir.join("Windows-usn.db-wal.1700000000.bak");
        let unrelated = search_dir.join("unrelated.bak");
        fs::write(&active_db, vec![9u8; 500]).unwrap();
        fs::write(&stale_bak, vec![4u8; 300]).unwrap();
        fs::write(&stale_wal, vec![5u8; 120]).unwrap();
        fs::write(&unrelated, vec![6u8; 70]).unwrap();

        let mut env = MapEnvProvider::new();
        env.insert("PROGRAMDATA", dir.path().to_string_lossy().into_owned());

        let summary = inspect_backup_storage(&paths, &env);
        assert_eq!(summary.reg_backups.file_count, 2);
        assert_eq!(summary.reg_backups.total_bytes, 150);
        assert_eq!(summary.driver_backups.file_count, 1);
        assert_eq!(summary.driver_backups.total_bytes, 200);
        assert_eq!(summary.search_db_backups.file_count, 2);
        assert_eq!(summary.search_db_backups.total_bytes, 420);
        assert_eq!(summary.total_files, 5);
        assert_eq!(summary.total_bytes, 770);

        // Age filter deletes only old.reg.
        let reg_purge =
            purge_backup_storage(&paths, &env, BackupPurgeScope::RegBackups, Some(7)).unwrap();
        assert_eq!(reg_purge.deleted_files, 1);
        assert_eq!(reg_purge.freed_bytes, 100);
        assert!(!reg_old.exists());
        assert!(reg_new.is_file());

        // SearchDbBackups deletes ONLY matching timestamped .bak files; active Windows.db untouched.
        let search_purge =
            purge_backup_storage(&paths, &env, BackupPurgeScope::SearchDbBackups, None).unwrap();
        assert_eq!(search_purge.deleted_files, 2);
        assert_eq!(search_purge.freed_bytes, 420);
        assert!(active_db.is_file());
        assert!(unrelated.is_file());
        assert!(!stale_bak.exists());
        assert!(!stale_wal.exists());

        // Out-of-whitelist traversal root is rejected.
        let mut bad_paths = paths.clone();
        bad_paths.reg_backups_dir = dir.path().join("..").join("escape");
        assert!(matches!(
            purge_backup_storage(&bad_paths, &env, BackupPurgeScope::RegBackups, None),
            Err(CoreError::UnsafePath { .. })
        ));

        // Protected system root is rejected.
        let mut sys_paths = paths.clone();
        sys_paths.reg_backups_dir = PathBuf::from(r"C:\Windows\System32");
        assert!(matches!(
            purge_backup_storage(&sys_paths, &env, BackupPurgeScope::RegBackups, None),
            Err(CoreError::ProtectedTarget { .. })
        ));

        // Overlong filename truncates cleanly while preserving atomic write.
        let long_target = dir.path().join(format!("{}.json", "x".repeat(200)));
        if long_target.to_string_lossy().len() < 320 {
            let _ = atomic_write_bytes(&long_target, b"{}");
            assert!(long_target.is_file());
        }
    }

    #[cfg(windows)]
    #[test]
    fn purge_rejects_ancestor_junction_escape() {
        use std::os::windows::process::CommandExt;
        let dir = tempfile::tempdir().unwrap();
        let real_target = dir.path().join("real_target");
        let child_dir = real_target.join("reg_backups");
        fs::create_dir_all(&child_dir).unwrap();
        fs::write(child_dir.join("keep.reg"), b"keep").unwrap();

        let junction = dir.path().join("junction_parent");
        let status = std::process::Command::new("cmd.exe")
            .args([
                "/c",
                "mklink",
                "/J",
                &junction.to_string_lossy(),
                &real_target.to_string_lossy(),
            ])
            .creation_flags(0x0800_0000)
            .status()
            .unwrap();
        assert!(status.success());

        let mut paths = AppPaths::from_root(StorageMode::Portable, junction.clone());
        paths.reg_backups_dir = junction.join("reg_backups");
        let res = purge_backup_storage(&paths, &MapEnvProvider::new(), BackupPurgeScope::RegBackups, None);
        let _ = fs::remove_dir(&junction);
        assert!(matches!(res, Err(CoreError::ProtectedTarget { .. })));
        assert!(child_dir.join("keep.reg").is_file());
    }
}
