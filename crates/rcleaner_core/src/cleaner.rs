use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime};

use rayon::prelude::*;
use serde::{Deserialize, Serialize};
use walkdir::WalkDir;

use crate::error::{CoreError, CoreResult};
use crate::models::{
    serialize_path_lossy, DeleteStrategy, RegistryHive, RegistryView, RiskLevel, RiskTier,
    RuleCategory, SkipReason,
};
use crate::progress::{CancelToken, NoopProgressReporter, ProgressEvent, ProgressReporter, ProgressStage};
use crate::rules::{matches_glob, CleanRule};
use crate::safety::{
    has_disallowed_reparse_in_ancestor_chain, is_allowlisted_system_cache_root,
    is_disallowed_reparse_point, normalize_windows_like_path, EnvProvider, SafetyContext,
    SystemEnvProvider,
};
use crate::storage::atomic_write_bytes;

/// A single matched file discovered during Dry-Run scanning.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MatchedFile {
    pub rule_id: String,
    #[serde(serialize_with = "serialize_path_lossy")]
    pub path: PathBuf,
    pub size_bytes: u64,
    pub modified_unix_secs: Option<u64>,
}

/// Entry skipped during rule scanning or deletion.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SkippedEntry {
    pub rule_id: String,
    pub path: String,
    pub reason: SkipReason,
    pub detail: String,
}

/// Per-rule Dry-Run scan outcome.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RuleScanReport {
    pub rule_id: String,
    pub rule_name: String,
    pub category: RuleCategory,
    pub risk: RiskLevel,
    pub risk_tier: RiskTier,
    pub risk_note: String,
    pub allow_select_all: bool,
    #[serde(default)]
    pub default_selected: bool,
    pub matched_files: Vec<MatchedFile>,
    pub skipped: Vec<SkippedEntry>,
    pub total_bytes: u64,
}

/// Aggregated Dry-Run scan report across all evaluated cleanup rules.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CleanScanSummary {
    pub reports: Vec<RuleScanReport>,
    pub total_files: usize,
    pub total_bytes: u64,
    pub total_skipped: usize,
}

/// Options controlling cleanup execution. Defaults to `DeleteStrategy::DryRun` and `allow_caution: false`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct CleanerOptions {
    pub strategy: DeleteStrategy,
    pub include_disabled_rules: bool,
    #[serde(default)]
    pub allow_caution: bool,
}

impl Default for CleanerOptions {
    fn default() -> Self {
        Self {
            strategy: DeleteStrategy::DryRun,
            include_disabled_rules: false,
            allow_caution: false,
        }
    }
}

/// Explicit terminal outcome state for each attempted file cleanup item.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FileCleanOutcomeKind {
    Deleted,
    NotImmediatelyCompleted,
    SkippedProtected,
    Failed,
}

/// Detailed per-file outcome recorded during cleanup execution.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FileCleanOutcome {
    #[serde(default)]
    pub rule_id: String,
    #[serde(serialize_with = "serialize_path_lossy")]
    pub path: PathBuf,
    pub size_bytes: u64,
    pub kind: FileCleanOutcomeKind,
    pub reason: Option<SkipReason>,
    pub detail: String,
}

/// Result of executing a cleanup plan via a `FileDeleter`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CleanExecutionReport {
    pub strategy: DeleteStrategy,
    pub planned_files: usize,
    pub planned_bytes: u64,
    pub deleted_files: usize,
    pub not_immediately_completed_files: usize,
    pub skipped_protected_files: usize,
    pub failed_files: usize,
    pub freed_bytes: u64,
    pub outcomes: Vec<FileCleanOutcome>,
    pub skipped: Vec<SkippedEntry>,
}

/// Internal reusable delete session keeping one COM STA worker alive for an entire clean task.
#[doc(hidden)]
pub trait BatchDeleteSession {
    fn delete_prevalidated_batch(&mut self, canonical_paths: &[PathBuf]) -> Vec<CoreResult<()>>;
    fn delete_prevalidated_single(&mut self, canonical_path: &Path) -> CoreResult<()>;
}

struct DefaultBatchSession<'a, T: ?Sized>(&'a T);

impl<T: FileDeleter + ?Sized> BatchDeleteSession for DefaultBatchSession<'_, T> {
    fn delete_prevalidated_batch(&mut self, canonical_paths: &[PathBuf]) -> Vec<CoreResult<()>> {
        self.0.delete_prevalidated_batch(canonical_paths)
    }

    fn delete_prevalidated_single(&mut self, canonical_path: &Path) -> CoreResult<()> {
        self.0.delete_file(canonical_path)
    }
}

/// Abstraction over file deletion backends (`Send + Sync`). Default implementation is `NoopDryRunDeleter`.
pub trait FileDeleter: Send + Sync {
    fn strategy(&self) -> DeleteStrategy;
    fn delete_file(&self, path: &Path) -> CoreResult<()>;

    /// Optional batch deletion hook (overridden by `RecycleBinDeleter` to reuse one `IFileOperation` session).
    fn delete_files_batch(&self, paths: &[PathBuf]) -> Vec<CoreResult<()>> {
        paths.iter().map(|p| self.delete_file(p)).collect()
    }

    /// Internal batch hook invoked after `execute_clean_with_options` has already validated
    /// canonical regular file paths against `SafetyContext` and reparse-point checks.
    #[doc(hidden)]
    fn delete_prevalidated_batch(&self, canonical_paths: &[PathBuf]) -> Vec<CoreResult<()>> {
        self.delete_files_batch(canonical_paths)
    }

    /// Opens a task-scoped delete session allowing stateful resource reuse across batches.
    #[doc(hidden)]
    fn open_batch_session<'a>(&'a self) -> Box<dyn BatchDeleteSession + 'a> {
        Box::new(DefaultBatchSession(self))
    }
}

/// Safe default deleter that performs zero filesystem modifications.
#[derive(Debug, Default, Clone, Copy)]
pub struct NoopDryRunDeleter;

impl FileDeleter for NoopDryRunDeleter {
    fn strategy(&self) -> DeleteStrategy {
        DeleteStrategy::DryRun
    }

    fn delete_file(&self, _path: &Path) -> CoreResult<()> {
        Ok(())
    }
}

/// Permanent deleter strictly confined inside an explicit `allowed_root` (intended for TempDir tests
/// or user-confirmed scoped operations).
#[derive(Debug, Clone)]
pub struct ScopedPermanentDeleter {
    allowed_root: PathBuf,
}

impl ScopedPermanentDeleter {
    pub fn new(allowed_root: PathBuf) -> CoreResult<Self> {
        let canonical = fs::canonicalize(&allowed_root)?;
        Ok(Self {
            allowed_root: PathBuf::from(normalize_windows_like_path(&canonical.to_string_lossy())),
        })
    }

    fn check_within_scope(&self, canonical: &Path) -> CoreResult<()> {
        let norm_str = normalize_windows_like_path(&canonical.to_string_lossy());
        let root_str = normalize_windows_like_path(&self.allowed_root.to_string_lossy());
        let (target_cmp, root_cmp) = if cfg!(windows) {
            (norm_str.to_ascii_lowercase(), root_str.to_ascii_lowercase())
        } else {
            (norm_str, root_str)
        };
        let within = target_cmp == root_cmp
            || target_cmp
                .strip_prefix(&root_cmp)
                .is_some_and(|rest| rest.starts_with('\\') || rest.starts_with('/'));
        if !within {
            return Err(CoreError::ProtectedTarget {
                target: canonical.to_string_lossy().into_owned(),
                reason: "目标路径超出允许清理的范围".to_string(),
            });
        }
        Ok(())
    }
}

impl FileDeleter for ScopedPermanentDeleter {
    fn strategy(&self) -> DeleteStrategy {
        DeleteStrategy::Permanent
    }

    fn delete_file(&self, path: &Path) -> CoreResult<()> {
        let safety = SafetyContext::from_system();
        let canonical = safety.validate_existing_file_for_deletion(path)?;
        self.check_within_scope(&canonical)?;
        fs::remove_file(canonical)?;
        Ok(())
    }

    fn delete_files_batch(&self, paths: &[PathBuf]) -> Vec<CoreResult<()>> {
        let safety = SafetyContext::from_system();
        paths
            .iter()
            .map(|p| {
                let canonical = safety.validate_existing_file_for_deletion(p)?;
                self.check_within_scope(&canonical)?;
                fs::remove_file(canonical)?;
                Ok(())
            })
            .collect()
    }

    fn delete_prevalidated_batch(&self, canonical_paths: &[PathBuf]) -> Vec<CoreResult<()>> {
        canonical_paths
            .iter()
            .map(|canonical| {
                self.check_within_scope(canonical)?;
                let meta = fs::symlink_metadata(canonical)?;
                if meta.file_type().is_symlink() || is_disallowed_reparse_point(canonical)? {
                    return Err(CoreError::ProtectedTarget {
                        target: canonical.to_string_lossy().into_owned(),
                        reason: "检测到符号链接或重解析点，拒绝删除".to_string(),
                    });
                }
                fs::remove_file(canonical)?;
                Ok(())
            })
            .collect()
    }
}

/// Windows Recycle Bin deleter backed by modern COM `IFileOperation` (no 260-char `MAX_PATH` limit).
/// Reuses a single dedicated STA worker thread across all batches within a cleanup task.
#[derive(Debug, Default, Clone, Copy)]
pub struct RecycleBinDeleter;

impl FileDeleter for RecycleBinDeleter {
    fn strategy(&self) -> DeleteStrategy {
        DeleteStrategy::RecycleBin
    }

    fn delete_file(&self, path: &Path) -> CoreResult<()> {
        let safety = SafetyContext::from_system();
        let canonical = safety.validate_existing_file_for_deletion(path)?;
        move_to_recycle_bin_impl(&canonical)
    }

    fn delete_files_batch(&self, paths: &[PathBuf]) -> Vec<CoreResult<()>> {
        let safety = SafetyContext::from_system();
        let mut validated = Vec::with_capacity(paths.len());
        let mut results: Vec<Option<CoreResult<()>>> = Vec::with_capacity(paths.len());
        let mut indices = Vec::new();
        for (idx, p) in paths.iter().enumerate() {
            match safety.validate_existing_file_for_deletion(p) {
                Ok(c) => {
                    indices.push(idx);
                    validated.push(c);
                    results.push(None);
                }
                Err(e) => results.push(Some(Err(e))),
            }
        }
        if !validated.is_empty() {
            let batch_res = move_batch_to_recycle_bin_impl(&validated);
            for (slot, r) in indices.into_iter().zip(batch_res) {
                results[slot] = Some(r);
            }
        }
        results
            .into_iter()
            .map(|o| o.unwrap_or_else(|| Err(CoreError::Other("missing batch result".to_string()))))
            .collect()
    }

    fn delete_prevalidated_batch(&self, canonical_paths: &[PathBuf]) -> Vec<CoreResult<()>> {
        move_batch_to_recycle_bin_impl(canonical_paths)
    }

    fn open_batch_session<'a>(&'a self) -> Box<dyn BatchDeleteSession + 'a> {
        #[cfg(windows)]
        {
            Box::new(StaRecycleSession::new())
        }
        #[cfg(not(windows))]
        {
            Box::new(DefaultBatchSession(self))
        }
    }
}

#[cfg(windows)]
enum StaRecycleRequest {
    Batch {
        paths: Vec<PathBuf>,
        reply: std::sync::mpsc::SyncSender<Vec<CoreResult<()>>>,
    },
}

#[cfg(windows)]
struct StaRecycleSession {
    tx: Option<std::sync::mpsc::Sender<StaRecycleRequest>>,
    join: Option<std::thread::JoinHandle<()>>,
}

#[cfg(windows)]
impl StaRecycleSession {
    fn new() -> Self {
        Self {
            tx: None,
            join: None,
        }
    }

    fn ensure_worker(&mut self) -> CoreResult<&std::sync::mpsc::Sender<StaRecycleRequest>> {
        if self.tx.is_none() {
            let (tx, rx) = std::sync::mpsc::channel::<StaRecycleRequest>();
            let handle = std::thread::Builder::new()
                .name("rcleaner-sta-recycle".to_string())
                .spawn(move || {
                    use windows::Win32::Foundation::{S_FALSE, S_OK};
                    use windows::Win32::System::Com::{
                        CoInitializeEx, CoUninitialize, COINIT_APARTMENTTHREADED,
                        COINIT_DISABLE_OLE1DDE,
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

                    let init_hr = unsafe {
                        CoInitializeEx(None, COINIT_APARTMENTTHREADED | COINIT_DISABLE_OLE1DDE)
                    };
                    let init_ok = init_hr == S_OK || init_hr == S_FALSE;
                    let _guard = ComStaGuard {
                        should_uninitialize: init_ok,
                    };

                    while let Ok(req) = rx.recv() {
                        match req {
                            StaRecycleRequest::Batch { paths, reply } => {
                                let res = if init_ok {
                                    perform_ifileoperation_recycle_batch(&paths)
                                } else {
                                    (0..paths.len())
                                        .map(|_| {
                                            Err(CoreError::Com {
                                                api: "CoInitializeEx(STA session)",
                                                hresult: init_hr.0 as u32,
                                                message: init_hr.message(),
                                            })
                                        })
                                        .collect()
                                };
                                let _ = reply.send(res);
                            }
                        }
                    }
                })
                .map_err(|e| CoreError::Other(format!("failed to spawn STA recycle thread: {e}")))?;
            self.tx = Some(tx);
            self.join = Some(handle);
        }
        self.tx
            .as_ref()
            .ok_or_else(|| CoreError::Other("STA recycle worker channel unavailable".to_string()))
    }
}

#[cfg(windows)]
impl Drop for StaRecycleSession {
    fn drop(&mut self) {
        self.tx.take();
        if let Some(handle) = self.join.take() {
            let _ = handle.join();
        }
    }
}

#[cfg(windows)]
impl BatchDeleteSession for StaRecycleSession {
    fn delete_prevalidated_batch(&mut self, canonical_paths: &[PathBuf]) -> Vec<CoreResult<()>> {
        if canonical_paths.is_empty() {
            return Vec::new();
        }
        let tx = match self.ensure_worker() {
            Ok(tx) => tx,
            Err(e) => {
                let msg = e.to_string();
                return (0..canonical_paths.len())
                    .map(|_| Err(CoreError::Other(msg.clone())))
                    .collect();
            }
        };
        let (reply_tx, reply_rx) = std::sync::mpsc::sync_channel(1);
        if tx
            .send(StaRecycleRequest::Batch {
                paths: canonical_paths.to_vec(),
                reply: reply_tx,
            })
            .is_err()
        {
            return (0..canonical_paths.len())
                .map(|_| Err(CoreError::Other("STA recycle worker disconnected".to_string())))
                .collect();
        }
        reply_rx.recv().unwrap_or_else(|_| {
            (0..canonical_paths.len())
                .map(|_| Err(CoreError::Other("STA recycle worker terminated".to_string())))
                .collect()
        })
    }

    fn delete_prevalidated_single(&mut self, canonical_path: &Path) -> CoreResult<()> {
        self.delete_prevalidated_batch(&[canonical_path.to_path_buf()])
            .pop()
            .unwrap_or_else(|| Err(CoreError::Other("empty STA recycle response".to_string())))
    }
}

#[cfg(windows)]
fn move_to_recycle_bin_impl(path: &Path) -> CoreResult<()> {
    let mut results = move_batch_to_recycle_bin_impl(std::slice::from_ref(&path.to_path_buf()));
    results
        .pop()
        .unwrap_or_else(|| Err(CoreError::Other("empty recycle bin batch result".to_string())))
}

#[cfg(windows)]
fn move_batch_to_recycle_bin_impl(paths: &[PathBuf]) -> Vec<CoreResult<()>> {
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
        // Caller is on an MTA thread; dispatch `IFileOperation` to a short-lived dedicated STA thread.
        let owned: Vec<PathBuf> = paths.to_vec();
        let handle = std::thread::spawn(move || {
            let inner_hr =
                unsafe { CoInitializeEx(None, COINIT_APARTMENTTHREADED | COINIT_DISABLE_OLE1DDE) };
            if inner_hr != S_OK && inner_hr != S_FALSE {
                return (0..owned.len())
                    .map(|_| {
                        Err(CoreError::Com {
                            api: "CoInitializeEx(STA worker)",
                            hresult: inner_hr.0 as u32,
                            message: inner_hr.message(),
                        })
                    })
                    .collect::<Vec<_>>();
            }
            let _guard = ComStaGuard {
                should_uninitialize: true,
            };
            perform_ifileoperation_recycle_batch(&owned)
        });
        return match handle.join() {
            Ok(res) => res,
            Err(_) => (0..paths.len())
                .map(|_| Err(CoreError::Other("STA recycle worker panicked".to_string())))
                .collect(),
        };
    }

    if hr != S_OK && hr != S_FALSE {
        return (0..paths.len())
            .map(|_| {
                Err(CoreError::Com {
                    api: "CoInitializeEx",
                    hresult: hr.0 as u32,
                    message: hr.message(),
                })
            })
            .collect();
    }
    let _guard = ComStaGuard {
        should_uninitialize: true,
    };
    perform_ifileoperation_recycle_batch(paths)
}

#[cfg(windows)]
fn perform_ifileoperation_recycle_batch(paths: &[PathBuf]) -> Vec<CoreResult<()>> {
    use windows::core::PCWSTR;
    use windows::Win32::System::Com::{CoCreateInstance, IBindCtx, CLSCTX_ALL};
    use windows::Win32::UI::Shell::{
        FileOperation, IFileOperation, IShellItem, SHCreateItemFromParsingName,
        FOFX_RECYCLEONDELETE, FOF_ALLOWUNDO, FOF_NO_UI,
    };

    let make_all_err = |api: &'static str, hresult: u32, message: String| -> Vec<CoreResult<()>> {
        (0..paths.len())
            .map(|_| {
                Err(CoreError::Com {
                    api,
                    hresult,
                    message: message.clone(),
                })
            })
            .collect()
    };

    // Inner scope guarantees all COM pointers drop before caller's `CoUninitialize`.
    let file_op: IFileOperation = match unsafe { CoCreateInstance(&FileOperation, None, CLSCTX_ALL) }
    {
        Ok(op) => op,
        Err(e) => return make_all_err("CoCreateInstance(FileOperation)", e.code().0 as u32, e.message()),
    };

    if let Err(e) =
        unsafe { file_op.SetOperationFlags(FOF_ALLOWUNDO | FOFX_RECYCLEONDELETE | FOF_NO_UI) }
    {
        return make_all_err(
            "IFileOperation::SetOperationFlags",
            e.code().0 as u32,
            e.message(),
        );
    }

    let mut per_item: Vec<Option<CoreResult<()>>> = vec![];
    let mut queued = 0usize;
    for path in paths {
        // Strip extended `\\?\` prefix for Shell COM `SHCreateItemFromParsingName`.
        let parsing_name = normalize_windows_like_path(&path.to_string_lossy());
        let wide: Vec<u16> = parsing_name
            .encode_utf16()
            .chain(std::iter::once(0))
            .collect();
        match unsafe {
            SHCreateItemFromParsingName::<_, Option<&IBindCtx>, IShellItem>(
                PCWSTR(wide.as_ptr()),
                None,
            )
        } {
            Ok(item) => match unsafe { file_op.DeleteItem(&item, None) } {
                Ok(()) => {
                    queued += 1;
                    per_item.push(None);
                }
                Err(e) => per_item.push(Some(Err(CoreError::Com {
                    api: "IFileOperation::DeleteItem",
                    hresult: e.code().0 as u32,
                    message: e.message(),
                }))),
            },
            Err(e) => per_item.push(Some(Err(CoreError::Com {
                api: "SHCreateItemFromParsingName",
                hresult: e.code().0 as u32,
                message: format!("failed to bind '{}' ({})", path.display(), e.message()),
            }))),
        }
    }

    if queued > 0 {
        if let Err(e) = unsafe { file_op.PerformOperations() } {
            let msg = e.message();
            let code = e.code().0 as u32;
            return per_item
                .into_iter()
                .map(|slot| {
                    slot.unwrap_or_else(|| {
                        Err(CoreError::Com {
                            api: "IFileOperation::PerformOperations",
                            hresult: code,
                            message: msg.clone(),
                        })
                    })
                })
                .collect();
        }
        let aborted = unsafe { file_op.GetAnyOperationsAborted() }
            .map(|b| b.as_bool())
            .unwrap_or(false);
        return per_item
            .into_iter()
            .enumerate()
            .map(|(idx, slot)| {
                slot.unwrap_or_else(|| match fs::symlink_metadata(&paths[idx]) {
                    Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
                    Err(e) => Err(CoreError::Io(e)),
                    Ok(_) => {
                        if aborted {
                            Err(CoreError::Other(format!(
                                "IFileOperation Recycle Bin move aborted for '{}'",
                                paths[idx].display()
                            )))
                        } else if is_file_locked(&paths[idx]) {
                            Err(CoreError::Win32 {
                                api: "IFileOperation::PerformOperations",
                                code: 32,
                                message: format!(
                                    "file remained locked after Recycle Bin move: '{}'",
                                    paths[idx].display()
                                ),
                            })
                        } else {
                            Err(CoreError::Other(format!(
                                "file still exists after IFileOperation Recycle Bin move: '{}'",
                                paths[idx].display()
                            )))
                        }
                    }
                })
            })
            .collect();
    }

    per_item
        .into_iter()
        .map(|s| s.unwrap_or(Ok(())))
        .collect()
}

#[cfg(not(windows))]
fn move_to_recycle_bin_impl(_path: &Path) -> CoreResult<()> {
    Err(CoreError::UnsupportedPlatform("Windows Recycle Bin"))
}

#[cfg(not(windows))]
fn move_batch_to_recycle_bin_impl(paths: &[PathBuf]) -> Vec<CoreResult<()>> {
    paths
        .iter()
        .map(|_| Err(CoreError::UnsupportedPlatform("Windows Recycle Bin")))
        .collect()
}

/// Scans cleanup rules in parallel using the process environment (strictly Dry-Run / read-only).
pub fn scan_rules(rules: &[CleanRule], include_disabled: bool) -> CleanScanSummary {
    scan_rules_with_env(rules, include_disabled, &SystemEnvProvider)
}

/// Scans cleanup rules in parallel with a caller-supplied environment provider.
pub fn scan_rules_with_env(
    rules: &[CleanRule],
    include_disabled: bool,
    env: &dyn EnvProvider,
) -> CleanScanSummary {
    let cancel = CancelToken::new();
    scan_rules_with_progress(
        rules,
        include_disabled,
        env,
        &cancel,
        &NoopProgressReporter,
    )
    .unwrap_or(CleanScanSummary {
        reports: Vec::new(),
        total_files: 0,
        total_bytes: 0,
        total_skipped: 0,
    })
}

/// Scans cleanup rules in parallel with cooperative cancellation and progress callbacks.
pub fn scan_rules_with_progress(
    rules: &[CleanRule],
    include_disabled: bool,
    env: &dyn EnvProvider,
    cancel: &CancelToken,
    reporter: &dyn ProgressReporter,
) -> CoreResult<CleanScanSummary> {
    scan_rules_filtered_with_progress(rules, include_disabled, None, env, cancel, reporter)
}

// Windows Update safety guard uses three independent signals to avoid racing servicing:
// 1. SCM state probe for `TrustedInstaller`, `wuauserv`, `DoSvc`, and `UsoSvc`.
// 2. Presence of any of the 3 HKLM pending-reboot registry keys (`WindowsUpdate\Auto Update\RebootRequired`,
//    `Component Based Servicing\RebootPending`, `Component Based Servicing\RebootInProgress`).
// 3. Recent-write check with fail-closed handling for future `mtime` values relative to `now`.
const WINDOWS_UPDATE_ACTIVE_SKIP_MSG: &str = "检测到 Windows 更新正在进行，已自动跳过";
const WINDOWS_UPDATE_RECENT_WINDOW: Duration = Duration::from_secs(600);

fn is_windows_update_guarded_rule(rule_id: &str) -> bool {
    let base = rule_id.strip_prefix("clean:").unwrap_or(rule_id);
    matches!(
        base,
        "system.windows_update_cache" | "system.delivery_optimization"
    )
}

fn is_windows_update_guarded_path_str(raw: &str) -> bool {
    let norm = normalize_windows_like_path(raw).to_ascii_lowercase();
    for pat in [
        "\\softwaredistribution\\download",
        "\\softwaredistribution\\deliveryoptimization",
        "\\windows\\deliveryoptimization",
    ] {
        if let Some(idx) = norm.find(pat) {
            let after = &norm[idx + pat.len()..];
            if after.is_empty() || after.starts_with('\\') {
                return true;
            }
        }
    }
    false
}

fn rule_touches_windows_update(rule: &CleanRule, safety: &SafetyContext) -> bool {
    if is_windows_update_guarded_rule(&rule.id) {
        return true;
    }
    rule.paths.iter().any(|raw| {
        is_windows_update_guarded_path_str(raw)
            || safety
                .expand_env_path(raw)
                .is_ok_and(|p| is_windows_update_guarded_path_str(&p.to_string_lossy()))
    })
}

fn is_recent_or_future_mtime(mtime: SystemTime, now: SystemTime, max_age: Duration) -> bool {
    match now.duration_since(mtime) {
        Ok(age) => age <= max_age,
        // Fail closed when mtime is in the future relative to `now`.
        Err(_) => true,
    }
}

fn has_recent_top_level_write(dir: &Path, now: SystemTime, max_age: Duration) -> bool {
    if !dir.is_dir() || is_disallowed_reparse_point(dir).unwrap_or(true) {
        return false;
    }
    let Ok(rd) = fs::read_dir(dir) else {
        return false;
    };
    for entry in rd.flatten().take(512) {
        let path = entry.path();
        if is_disallowed_reparse_point(&path).unwrap_or(true) {
            continue;
        }
        let Ok(meta) = fs::symlink_metadata(&path) else {
            continue;
        };
        if let Ok(mtime) = meta.modified() {
            if is_recent_or_future_mtime(mtime, now, max_age) {
                return true;
            }
        }
        if meta.file_type().is_dir() {
            if let Ok(sub_rd) = fs::read_dir(&path) {
                for sub_entry in sub_rd.flatten().take(256) {
                    let sub_path = sub_entry.path();
                    if is_disallowed_reparse_point(&sub_path).unwrap_or(true) {
                        continue;
                    }
                    let Ok(sub_meta) = fs::symlink_metadata(&sub_path) else {
                        continue;
                    };
                    if let Ok(sub_mtime) = sub_meta.modified() {
                        if is_recent_or_future_mtime(sub_mtime, now, max_age) {
                            return true;
                        }
                    }
                }
            }
        }
    }
    false
}

fn is_windows_update_active_with_flags(
    service_active: bool,
    reboot_required: bool,
    windir: Option<&Path>,
    now: SystemTime,
) -> bool {
    if service_active || reboot_required {
        return true;
    }
    let Some(win) = windir else {
        return false;
    };
    let sd = win.join("SoftwareDistribution");
    has_recent_top_level_write(&sd.join("Download"), now, WINDOWS_UPDATE_RECENT_WINDOW)
        || has_recent_top_level_write(
            &sd.join("DeliveryOptimization"),
            now,
            WINDOWS_UPDATE_RECENT_WINDOW,
        )
}

#[cfg(test)]
fn is_windows_update_active_with(
    trusted_installer_active: bool,
    windir: Option<&Path>,
    now: SystemTime,
) -> bool {
    is_windows_update_active_with_flags(trusted_installer_active, false, windir, now)
}

#[cfg(windows)]
fn is_any_windows_update_service_running() -> bool {
    use core::mem::size_of;
    use windows::core::PCWSTR;
    use windows::Win32::System::Services::{
        CloseServiceHandle, OpenSCManagerW, OpenServiceW, QueryServiceStatusEx, SC_HANDLE,
        SC_MANAGER_CONNECT, SC_STATUS_PROCESS_INFO, SERVICE_QUERY_STATUS, SERVICE_RUNNING,
        SERVICE_START_PENDING, SERVICE_STATUS_PROCESS,
    };

    struct ScGuard(SC_HANDLE);
    impl Drop for ScGuard {
        fn drop(&mut self) {
            if !self.0.is_invalid() {
                // SAFETY: sole owner of valid SCM/service handle.
                unsafe {
                    let _ = CloseServiceHandle(self.0);
                }
            }
        }
    }

    // SAFETY: read-only SCM status probe; returns false cleanly when access is denied.
    let Ok(scm_raw) = (unsafe { OpenSCManagerW(PCWSTR::null(), PCWSTR::null(), SC_MANAGER_CONNECT) })
    else {
        return false;
    };
    let scm = ScGuard(scm_raw);
    for svc_label in ["TrustedInstaller", "wuauserv", "DoSvc", "UsoSvc"] {
        let svc_name: Vec<u16> = svc_label
            .encode_utf16()
            .chain(std::iter::once(0))
            .collect();
        let Ok(svc_raw) =
            (unsafe { OpenServiceW(scm.0, PCWSTR(svc_name.as_ptr()), SERVICE_QUERY_STATUS) })
        else {
            continue;
        };
        let svc = ScGuard(svc_raw);
        let mut ssp = SERVICE_STATUS_PROCESS::default();
        let mut bytes_needed = 0u32;
        // SAFETY: `ssp` is writable and sized to `SERVICE_STATUS_PROCESS`.
        let buf = unsafe {
            core::slice::from_raw_parts_mut(
                (&mut ssp as *mut SERVICE_STATUS_PROCESS).cast::<u8>(),
                size_of::<SERVICE_STATUS_PROCESS>(),
            )
        };
        let ok = unsafe {
            QueryServiceStatusEx(
                svc.0,
                SC_STATUS_PROCESS_INFO,
                Some(buf),
                &mut bytes_needed,
            )
        }
        .is_ok();
        if ok && (ssp.dwCurrentState == SERVICE_RUNNING || ssp.dwCurrentState == SERVICE_START_PENDING)
        {
            return true;
        }
    }
    false
}

#[cfg(not(windows))]
fn is_any_windows_update_service_running() -> bool {
    false
}

#[cfg(windows)]
fn is_windows_update_reboot_required() -> bool {
    use windows::core::PCWSTR;
    use windows::Win32::Foundation::ERROR_SUCCESS;
    use windows::Win32::System::Registry::{
        RegCloseKey, RegOpenKeyExW, HKEY, HKEY_LOCAL_MACHINE, KEY_READ, KEY_WOW64_64KEY,
    };

    struct KeyGuard(HKEY);
    impl Drop for KeyGuard {
        fn drop(&mut self) {
            if !self.0.is_invalid() {
                unsafe {
                    let _ = RegCloseKey(self.0);
                }
            }
        }
    }

    for subkey in [
        r"SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired",
        r"SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending",
        r"SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootInProgress",
    ] {
        let wide: Vec<u16> = subkey.encode_utf16().chain(std::iter::once(0)).collect();
        let mut hkey = HKEY::default();
        let rc = unsafe {
            RegOpenKeyExW(
                HKEY_LOCAL_MACHINE,
                PCWSTR(wide.as_ptr()),
                Some(0),
                KEY_READ | KEY_WOW64_64KEY,
                &mut hkey,
            )
        };
        if rc == ERROR_SUCCESS {
            let _guard = KeyGuard(hkey);
            return true;
        }
    }
    false
}

#[cfg(not(windows))]
fn is_windows_update_reboot_required() -> bool {
    false
}

/// Returns `true` when Windows Update servicing (`TrustedInstaller`/`wuauserv`/`DoSvc`/`UsoSvc`)
/// is active, a servicing reboot is pending, or `SoftwareDistribution\{Download,DeliveryOptimization}`
/// received top-level or first-level subdirectory writes within 10 min (or future timestamps).
pub fn is_windows_update_active() -> bool {
    let windir = std::env::var_os("WINDIR")
        .or_else(|| std::env::var_os("SystemRoot"))
        .map(PathBuf::from);
    is_windows_update_active_with_flags(
        is_any_windows_update_service_running(),
        is_windows_update_reboot_required(),
        windir.as_deref(),
        SystemTime::now(),
    )
}

fn expand_controlled_wildcard_path(expanded: &Path) -> CoreResult<Vec<PathBuf>> {
    expand_controlled_wildcard_path_with_limit(expanded, 1024)
}

fn expand_controlled_wildcard_path_with_limit(
    expanded: &Path,
    max_matches: usize,
) -> CoreResult<Vec<PathBuf>> {
    let raw = normalize_windows_like_path(&expanded.to_string_lossy());
    if !raw.contains('*') && !raw.contains('?') {
        return Ok(vec![PathBuf::from(raw)]);
    }
    if raw.contains("**") {
        return Err(CoreError::UnsafePath {
            path: raw,
            reason: "recursive '**' wildcard is disallowed".to_string(),
        });
    }
    if raw.contains('?') {
        return Err(CoreError::UnsafePath {
            path: raw,
            reason: "'?' directory wildcard is disallowed".to_string(),
        });
    }

    let bytes = raw.as_bytes();
    let (prefix, tail) = if bytes.len() >= 3
        && bytes[0].is_ascii_alphabetic()
        && bytes[1] == b':'
        && bytes[2] == b'\\'
    {
        (&raw[..3], &raw[3..])
    } else if let Some(rest) = raw.strip_prefix('\\') {
        ("\\", rest)
    } else {
        return Err(CoreError::UnsafePath {
            path: raw,
            reason: "wildcard path must be absolute".to_string(),
        });
    };

    let segs: Vec<&str> = tail.split('\\').filter(|s| !s.is_empty()).collect();
    let wild_positions: Vec<usize> = segs
        .iter()
        .enumerate()
        .filter_map(|(idx, seg)| seg.contains('*').then_some(idx))
        .collect();
    if wild_positions.len() != 1 {
        return Err(CoreError::UnsafePath {
            path: raw,
            reason: "only a single directory wildcard segment is permitted".to_string(),
        });
    }
    let wild_idx = wild_positions[0];
    let wild_pat = segs[wild_idx];
    if wild_pat == "*" {
        return Err(CoreError::UnsafePath {
            path: raw,
            reason: "bare '*' directory wildcard segment is disallowed".to_string(),
        });
    }

    let mut parent = PathBuf::from(prefix);
    for seg in &segs[..wild_idx] {
        parent.push(seg);
    }
    if !parent.is_dir() {
        return Ok(Vec::new());
    }
    if has_disallowed_reparse_in_ancestor_chain(&parent).unwrap_or(true) {
        return Err(CoreError::ProtectedTarget {
            target: parent.to_string_lossy().into_owned(),
            reason: "wildcard parent directory contains a symlink or junction".to_string(),
        });
    }

    let suffix = &segs[wild_idx + 1..];
    let mut matched_children: Vec<(String, PathBuf)> = Vec::new();
    let Ok(rd) = fs::read_dir(&parent) else {
        return Ok(Vec::new());
    };
    for entry in rd.flatten() {
        let child_path = entry.path();
        let Ok(ft) = entry.file_type() else {
            continue;
        };
        if ft.is_symlink() || !ft.is_dir() {
            continue;
        }
        if is_disallowed_reparse_point(&child_path).unwrap_or(true) {
            continue;
        }
        let child_name = entry.file_name().to_string_lossy().into_owned();
        if !matches_glob(wild_pat, &child_name) {
            continue;
        }
        matched_children.push((child_name, child_path));
    }
    matched_children.sort_by(|(name_a, path_a), (name_b, path_b)| {
        name_a
            .to_ascii_lowercase()
            .cmp(&name_b.to_ascii_lowercase())
            .then_with(|| name_a.cmp(name_b))
            .then_with(|| path_a.cmp(path_b))
    });
    matched_children.truncate(max_matches);

    let expanded_paths = matched_children
        .into_iter()
        .map(|(_, mut child_path)| {
            for seg in suffix {
                child_path.push(seg);
            }
            child_path
        })
        .collect();
    Ok(expanded_paths)
}

/// Scans cleanup rules filtered by optional `RuleCategory` slice, reusing one `SafetyContext`,
/// skipping per-file `is_file_locked` opens and per-file reparse syscalls, and emitting progress
/// every 256 scanned files as well as after each rule completes.
pub fn scan_rules_filtered_with_progress<R: AsRef<[CleanRule]>>(
    rules: R,
    include_disabled: bool,
    categories: Option<&[RuleCategory]>,
    env: &dyn EnvProvider,
    cancel: &CancelToken,
    reporter: &dyn ProgressReporter,
) -> CoreResult<CleanScanSummary> {
    cancel.check()?;
    let safety = SafetyContext::from_env(env);
    let selected: Vec<&CleanRule> = rules
        .as_ref()
        .iter()
        .filter(|r| include_disabled || r.enabled)
        .filter(|r| {
            categories
                .map(|cats| cats.contains(&r.category))
                .unwrap_or(true)
        })
        .collect();
    let total_rules = selected.len() as u64;
    let wu_active = selected
        .iter()
        .any(|r| rule_touches_windows_update(r, &safety))
        && is_windows_update_active();
    let processed_rules = AtomicU64::new(0);
    let processed_files = AtomicU64::new(0);
    let scanned_bytes = AtomicU64::new(0);

    let results: Vec<CoreResult<RuleScanReport>> = selected
        .par_iter()
        .map(|rule| {
            let report = scan_single_rule(
                rule,
                &safety,
                wu_active,
                cancel,
                &processed_files,
                &scanned_bytes,
                reporter,
            )?;
            let done = processed_rules.fetch_add(1, Ordering::SeqCst) + 1;
            reporter.report(ProgressEvent {
                stage: ProgressStage::CleanerScan,
                processed_items: processed_files.load(Ordering::Relaxed).max(done),
                estimated_total_items: Some(total_rules.max(processed_files.load(Ordering::Relaxed))),
                scanned_bytes: scanned_bytes.load(Ordering::Relaxed),
                current_path_summary: Some(rule.id.clone()),
            });
            Ok(report)
        })
        .collect();

    let mut reports = Vec::with_capacity(results.len());
    for res in results {
        reports.push(res?);
    }

    reports.sort_by(|a, b| a.rule_id.cmp(&b.rule_id));

    // Cross-rule case-insensitive path dedup (higher risk tier keeps ownership on overlap).
    let mut priority_order: Vec<usize> = (0..reports.len()).collect();
    priority_order.sort_by(|&a, &b| {
        reports[b]
            .risk_tier
            .cmp(&reports[a].risk_tier)
            .then_with(|| reports[a].rule_id.cmp(&reports[b].rule_id))
    });
    let mut seen_cross_rule = std::collections::HashSet::new();
    for idx in priority_order {
        let rep = &mut reports[idx];
        rep.matched_files.retain(|f| {
            let key =
                normalize_windows_like_path(&f.path.to_string_lossy()).to_ascii_lowercase();
            seen_cross_rule.insert(key)
        });
        rep.total_bytes = rep.matched_files.iter().map(|f| f.size_bytes).sum();
    }

    let total_files = reports.iter().map(|r| r.matched_files.len()).sum();
    let total_bytes = reports.iter().map(|r| r.total_bytes).sum();
    let total_skipped = reports.iter().map(|r| r.skipped.len()).sum();

    Ok(CleanScanSummary {
        reports,
        total_files,
        total_bytes,
        total_skipped,
    })
}

fn scan_single_rule(
    rule: &CleanRule,
    safety: &SafetyContext,
    wu_active: bool,
    cancel: &CancelToken,
    processed_files: &AtomicU64,
    scanned_bytes: &AtomicU64,
    reporter: &dyn ProgressReporter,
) -> CoreResult<RuleScanReport> {
    cancel.check()?;
    let mut matched_files = Vec::new();
    let mut skipped = Vec::new();
    if wu_active && rule_touches_windows_update(rule, safety) {
        skipped.push(SkippedEntry {
            rule_id: rule.id.clone(),
            path: rule.paths.join("; "),
            reason: SkipReason::Locked,
            detail: WINDOWS_UPDATE_ACTIVE_SKIP_MSG.to_string(),
        });
        return Ok(RuleScanReport {
            rule_id: rule.id.clone(),
            rule_name: rule.name.clone(),
            category: rule.category,
            risk: rule.risk,
            risk_tier: rule.risk_tier,
            risk_note: rule.risk_note.clone(),
            allow_select_all: rule.allow_select_all(),
            default_selected: rule.effective_default_selected(),
            matched_files,
            skipped,
            total_bytes: 0,
        });
    }
    let now = SystemTime::now();
    let min_age = Duration::from_secs(u64::from(rule.min_age_days) * 86_400);
    let mut local_seen = 0u64;

    for raw_path in &rule.paths {
        cancel.check()?;
        let expanded = match safety.expand_env_path(raw_path) {
            Ok(p) => p,
            Err(err) => {
                skipped.push(SkippedEntry {
                    rule_id: rule.id.clone(),
                    path: raw_path.clone(),
                    reason: SkipReason::UnsafePath,
                    detail: err.to_string(),
                });
                continue;
            }
        };

        let candidate_roots = match expand_controlled_wildcard_path(&expanded) {
            Ok(list) => list,
            Err(err) => {
                let reason = match err {
                    CoreError::ProtectedTarget { .. } => SkipReason::SymlinkOrReparsePoint,
                    _ => SkipReason::UnsafePath,
                };
                skipped.push(SkippedEntry {
                    rule_id: rule.id.clone(),
                    path: expanded.to_string_lossy().into_owned(),
                    reason,
                    detail: err.to_string(),
                });
                continue;
            }
        };

        for candidate in candidate_roots {
            cancel.check()?;
            if wu_active && is_windows_update_guarded_path_str(&candidate.to_string_lossy()) {
                skipped.push(SkippedEntry {
                    rule_id: rule.id.clone(),
                    path: candidate.to_string_lossy().into_owned(),
                    reason: SkipReason::Locked,
                    detail: WINDOWS_UPDATE_ACTIVE_SKIP_MSG.to_string(),
                });
                continue;
            }
            let validated = match safety.validate_deletable_target(&candidate) {
                Ok(p) => p,
                Err(CoreError::ProtectedTarget { .. })
                    if is_allowlisted_system_cache_root(&candidate) =>
                {
                    candidate.clone()
                }
                Err(err) => {
                    let reason = match err {
                        CoreError::ProtectedTarget { .. } => SkipReason::ProtectedPath,
                        _ => SkipReason::UnsafePath,
                    };
                    skipped.push(SkippedEntry {
                        rule_id: rule.id.clone(),
                        path: candidate.to_string_lossy().into_owned(),
                        reason,
                        detail: err.to_string(),
                    });
                    continue;
                }
            };

            if !validated.exists() {
                skipped.push(SkippedEntry {
                    rule_id: rule.id.clone(),
                    path: validated.to_string_lossy().into_owned(),
                    reason: SkipReason::MissingTarget,
                    detail: "target path does not exist".to_string(),
                });
                continue;
            }
            if has_disallowed_reparse_in_ancestor_chain(&validated).unwrap_or(true) {
                skipped.push(SkippedEntry {
                    rule_id: rule.id.clone(),
                    path: validated.to_string_lossy().into_owned(),
                    reason: SkipReason::SymlinkOrReparsePoint,
                    detail: "skipped rule root or ancestor that is a symlink or junction"
                        .to_string(),
                });
                continue;
            }

            let max_depth = if rule.recursive { usize::MAX } else { 1 };
            let walker = WalkDir::new(&validated)
                .follow_links(false)
                .max_depth(max_depth)
                .into_iter()
                .filter_entry(|e| {
                    // Only invoke Win32 reparse checks for directories/symlinks; regular files skip this syscall.
                    if e.depth() == 0 {
                        true
                    } else if e.file_type().is_dir() || e.file_type().is_symlink() {
                        !is_disallowed_reparse_point(e.path()).unwrap_or(true)
                    } else {
                        true
                    }
                });

            for entry_res in walker {
                let entry = match entry_res {
                    Ok(e) => e,
                    Err(err) => {
                        let path_str = err
                            .path()
                            .map(|p| p.to_string_lossy().into_owned())
                            .unwrap_or_else(|| validated.to_string_lossy().into_owned());
                        let reason = err
                            .io_error()
                            .map(classify_io_error)
                            .unwrap_or_else(|| SkipReason::IoError(err.to_string()));
                        skipped.push(SkippedEntry {
                            rule_id: rule.id.clone(),
                            path: path_str,
                            reason,
                            detail: err.to_string(),
                        });
                        continue;
                    }
                };

                let file_type = entry.file_type();
                if file_type.is_symlink() {
                    skipped.push(SkippedEntry {
                        rule_id: rule.id.clone(),
                        path: entry.path().to_string_lossy().into_owned(),
                        reason: SkipReason::SymlinkOrReparsePoint,
                        detail: "skipped symlink".to_string(),
                    });
                    continue;
                }
                if !file_type.is_file() {
                    continue;
                }

                local_seen += 1;
                let total_seen = processed_files.fetch_add(1, Ordering::Relaxed) + 1;
                if local_seen.is_multiple_of(256) {
                    cancel.check()?;
                    reporter.report(ProgressEvent {
                        stage: ProgressStage::CleanerScan,
                        processed_items: total_seen,
                        estimated_total_items: None,
                        scanned_bytes: scanned_bytes.load(Ordering::Relaxed),
                        current_path_summary: Some(rule.id.clone()),
                    });
                }

                if safety.is_protected_path(entry.path()) {
                    skipped.push(SkippedEntry {
                        rule_id: rule.id.clone(),
                        path: entry.path().to_string_lossy().into_owned(),
                        reason: SkipReason::ProtectedPath,
                        detail: "protected system path or IM chat database".to_string(),
                    });
                    continue;
                }

                let rel = entry
                    .path()
                    .strip_prefix(&validated)
                    .unwrap_or(entry.path())
                    .to_string_lossy()
                    .replace('\\', "/");
                let file_name = entry.file_name().to_string_lossy();

                if !matches_any_pattern(&rule.include_patterns, &file_name, &rel) {
                    continue;
                }
                if matches_any_pattern(&rule.exclude_patterns, &file_name, &rel) {
                    continue;
                }

                let metadata = match entry.metadata() {
                    Ok(m) => m,
                    Err(err) => {
                        let io_err = err
                            .io_error()
                            .map(classify_io_error)
                            .unwrap_or_else(|| SkipReason::IoError(err.to_string()));
                        skipped.push(SkippedEntry {
                            rule_id: rule.id.clone(),
                            path: entry.path().to_string_lossy().into_owned(),
                            reason: io_err,
                            detail: err.to_string(),
                        });
                        continue;
                    }
                };

                #[cfg(windows)]
                {
                    use std::os::windows::fs::MetadataExt;
                    let attrs = metadata.file_attributes();
                    if (attrs & (0x0000_1000 | 0x0004_0000 | 0x0040_0000)) != 0 {
                        skipped.push(SkippedEntry {
                            rule_id: rule.id.clone(),
                            path: entry.path().to_string_lossy().into_owned(),
                            reason: SkipReason::CloudPlaceholder,
                            detail: format!(
                                "skipped offline/cloud placeholder (attrs=0x{attrs:08X})"
                            ),
                        });
                        continue;
                    }
                    if (attrs & 0x0000_0400) != 0
                        && is_disallowed_reparse_point(entry.path()).unwrap_or(true)
                    {
                        skipped.push(SkippedEntry {
                            rule_id: rule.id.clone(),
                            path: entry.path().to_string_lossy().into_owned(),
                            reason: SkipReason::SymlinkOrReparsePoint,
                            detail: "skipped disallowed reparse point file".to_string(),
                        });
                        continue;
                    }
                }

                let modified = metadata.modified().ok();
                if rule.min_age_days > 0 {
                    // Fail closed when mtime is missing or in the future relative to `now`.
                    let Some(mtime) = modified else {
                        continue;
                    };
                    match now.duration_since(mtime) {
                        Ok(age) if age >= min_age => {}
                        _ => continue,
                    }
                }

                // NOTE: Intentionally skip exclusive `is_file_locked` pre-open during Dry-Run scan
                // to avoid Defender filter-driver stalls. Actual locks are classified during execution.
                let size = metadata.len();
                scanned_bytes.fetch_add(size, Ordering::Relaxed);
                let modified_unix_secs = modified
                    .and_then(|t| t.duration_since(SystemTime::UNIX_EPOCH).ok())
                    .map(|d| d.as_secs());

                matched_files.push(MatchedFile {
                    rule_id: rule.id.clone(),
                    path: entry.path().to_path_buf(),
                    size_bytes: size,
                    modified_unix_secs,
                });
            }
        }
    }

    matched_files.sort_by(|a, b| {
        let ka = normalize_windows_like_path(&a.path.to_string_lossy()).to_ascii_lowercase();
        let kb = normalize_windows_like_path(&b.path.to_string_lossy()).to_ascii_lowercase();
        ka.cmp(&kb).then_with(|| a.path.cmp(&b.path))
    });
    matched_files.dedup_by(|a, b| {
        let ka = normalize_windows_like_path(&a.path.to_string_lossy()).to_ascii_lowercase();
        let kb = normalize_windows_like_path(&b.path.to_string_lossy()).to_ascii_lowercase();
        ka == kb
    });
    skipped.sort_by(|a, b| a.path.cmp(&b.path).then_with(|| a.detail.cmp(&b.detail)));

    let total_bytes = matched_files.iter().map(|f| f.size_bytes).sum();

    Ok(RuleScanReport {
        rule_id: rule.id.clone(),
        rule_name: rule.name.clone(),
        category: rule.category,
        risk: rule.risk,
        risk_tier: rule.risk_tier,
        risk_note: rule.risk_note.clone(),
        allow_select_all: rule.allow_select_all(),
        default_selected: rule.effective_default_selected(),
        matched_files,
        skipped,
        total_bytes,
    })
}

/// Executes a scanned cleanup summary through `deleter`. `DeleteStrategy::DryRun` never deletes.
pub fn execute_clean_with_deleter(
    summary: &CleanScanSummary,
    deleter: &dyn FileDeleter,
) -> CleanExecutionReport {
    let cancel = CancelToken::new();
    execute_clean_with_progress(
        summary,
        deleter,
        &SystemEnvProvider,
        &cancel,
        &NoopProgressReporter,
    )
    .unwrap_or(CleanExecutionReport {
        strategy: deleter.strategy(),
        planned_files: summary.total_files,
        planned_bytes: summary.total_bytes,
        deleted_files: 0,
        not_immediately_completed_files: 0,
        skipped_protected_files: 0,
        failed_files: 0,
        freed_bytes: 0,
        outcomes: Vec::new(),
        skipped: summary.reports.iter().flat_map(|r| r.skipped.clone()).collect(),
    })
}

/// Executes a cleanup summary with cooperative cancellation, progress updates, and explicit
/// four-state per-file outcomes (`Deleted`, `NotImmediatelyCompleted`, `SkippedProtected`, `Failed`).
/// `Caution`-tier items are refused unless `options.allow_caution` is explicitly `true`.
pub fn execute_clean_with_progress(
    summary: &CleanScanSummary,
    deleter: &dyn FileDeleter,
    env: &dyn EnvProvider,
    cancel: &CancelToken,
    reporter: &dyn ProgressReporter,
) -> CoreResult<CleanExecutionReport> {
    let opts = CleanerOptions {
        strategy: deleter.strategy(),
        include_disabled_rules: false,
        allow_caution: false,
    };
    execute_clean_with_options(summary, deleter, &opts, env, cancel, reporter)
}

/// Executes a cleanup summary honoring `CleanerOptions::allow_caution` safety gating.
pub fn execute_clean_with_options(
    summary: &CleanScanSummary,
    deleter: &dyn FileDeleter,
    options: &CleanerOptions,
    env: &dyn EnvProvider,
    cancel: &CancelToken,
    reporter: &dyn ProgressReporter,
) -> CoreResult<CleanExecutionReport> {
    cancel.check()?;
    let planned_files = summary.total_files;
    let planned_bytes = summary.total_bytes;

    if options.strategy == DeleteStrategy::DryRun {
        return Ok(CleanExecutionReport {
            strategy: DeleteStrategy::DryRun,
            planned_files,
            planned_bytes,
            deleted_files: 0,
            not_immediately_completed_files: 0,
            skipped_protected_files: 0,
            failed_files: 0,
            freed_bytes: 0,
            outcomes: Vec::new(),
            skipped: summary.reports.iter().flat_map(|r| r.skipped.clone()).collect(),
        });
    }
    let strategy = deleter.strategy();
    if options.strategy != strategy {
        return Err(CoreError::Other(format!(
            "清理策略与执行器不一致（请求 {:?}，执行器 {:?}）",
            options.strategy, strategy
        )));
    }

    let mut acc = CleanExecState {
        deleted_files: 0,
        not_immediately_completed_files: 0,
        skipped_protected_files: 0,
        failed_files: 0,
        freed_bytes: 0,
        processed: 0,
        outcomes: Vec::with_capacity(planned_files),
        skipped: summary.reports.iter().flat_map(|r| r.skipped.clone()).collect(),
    };

    const CLEAN_BATCH_SIZE: usize = 256;
    let safety = SafetyContext::from_env(env);
    let wu_active = summary.reports.iter().any(|r| {
        is_windows_update_guarded_rule(&r.rule_id)
            || r.matched_files.iter().any(|f| {
                is_windows_update_guarded_rule(&f.rule_id)
                    || is_windows_update_guarded_path_str(&f.path.to_string_lossy())
            })
    }) && is_windows_update_active();
    let mut session = deleter.open_batch_session();
    let mut chunk: Vec<(&str, &MatchedFile, PathBuf)> = Vec::with_capacity(CLEAN_BATCH_SIZE);

    for report in &summary.reports {
        let protected_blocked = report.risk == RiskLevel::Protected;
        let caution_blocked = (report.risk_tier == RiskTier::Caution
            || report.risk == RiskLevel::High)
            && !options.allow_caution;
        let report_rule_id = report.rule_id.as_str();
        for item in &report.matched_files {
            cancel.check()?;
            let eff_rule_id = if item.rule_id.is_empty() {
                report_rule_id.to_string()
            } else {
                item.rule_id.clone()
            };

            if protected_blocked {
                acc.skipped_protected_files += 1;
                let detail = "Protected-risk item can never be bypassed or deleted".to_string();
                acc.skipped.push(SkippedEntry {
                    rule_id: eff_rule_id.clone(),
                    path: item.path.to_string_lossy().into_owned(),
                    reason: SkipReason::ProtectedPath,
                    detail: detail.clone(),
                });
                acc.outcomes.push(FileCleanOutcome {
                    rule_id: eff_rule_id,
                    path: item.path.clone(),
                    size_bytes: item.size_bytes,
                    kind: FileCleanOutcomeKind::SkippedProtected,
                    reason: Some(SkipReason::ProtectedPath),
                    detail,
                });
                acc.processed += 1;
                continue;
            }

            if wu_active
                && (is_windows_update_guarded_rule(&eff_rule_id)
                    || is_windows_update_guarded_path_str(&item.path.to_string_lossy()))
            {
                acc.not_immediately_completed_files += 1;
                let detail = WINDOWS_UPDATE_ACTIVE_SKIP_MSG.to_string();
                acc.skipped.push(SkippedEntry {
                    rule_id: eff_rule_id.clone(),
                    path: item.path.to_string_lossy().into_owned(),
                    reason: SkipReason::Locked,
                    detail: detail.clone(),
                });
                acc.outcomes.push(FileCleanOutcome {
                    rule_id: eff_rule_id,
                    path: item.path.clone(),
                    size_bytes: item.size_bytes,
                    kind: FileCleanOutcomeKind::NotImmediatelyCompleted,
                    reason: Some(SkipReason::Locked),
                    detail,
                });
                acc.processed += 1;
                continue;
            }

            if caution_blocked {
                acc.skipped_protected_files += 1;
                let detail =
                    "Caution-tier item requires explicit allow_caution confirmation".to_string();
                acc.skipped.push(SkippedEntry {
                    rule_id: eff_rule_id.clone(),
                    path: item.path.to_string_lossy().into_owned(),
                    reason: SkipReason::ProtectedPath,
                    detail: detail.clone(),
                });
                acc.outcomes.push(FileCleanOutcome {
                    rule_id: eff_rule_id,
                    path: item.path.clone(),
                    size_bytes: item.size_bytes,
                    kind: FileCleanOutcomeKind::SkippedProtected,
                    reason: Some(SkipReason::ProtectedPath),
                    detail,
                });
                acc.processed += 1;
                continue;
            }

            match safety.validate_existing_file_for_deletion(&item.path) {
                Ok(canonical) => {
                    if wu_active
                        && is_windows_update_guarded_path_str(&canonical.to_string_lossy())
                    {
                        acc.not_immediately_completed_files += 1;
                        let detail = WINDOWS_UPDATE_ACTIVE_SKIP_MSG.to_string();
                        acc.skipped.push(SkippedEntry {
                            rule_id: eff_rule_id.clone(),
                            path: item.path.to_string_lossy().into_owned(),
                            reason: SkipReason::Locked,
                            detail: detail.clone(),
                        });
                        acc.outcomes.push(FileCleanOutcome {
                            rule_id: eff_rule_id,
                            path: item.path.clone(),
                            size_bytes: item.size_bytes,
                            kind: FileCleanOutcomeKind::NotImmediatelyCompleted,
                            reason: Some(SkipReason::Locked),
                            detail,
                        });
                        acc.processed += 1;
                        continue;
                    }
                    chunk.push((report_rule_id, item, canonical));
                    if chunk.len() >= CLEAN_BATCH_SIZE {
                        flush_clean_batch(
                            &mut chunk,
                            session.as_mut(),
                            &mut acc,
                            planned_files,
                            cancel,
                            reporter,
                        )?;
                    }
                }
                Err(err) => {
                    acc.skipped_protected_files += 1;
                    let reason = match err {
                        CoreError::ProtectedTarget { .. } => SkipReason::ProtectedPath,
                        _ => SkipReason::UnsafePath,
                    };
                    let detail = err.to_string();
                    acc.skipped.push(SkippedEntry {
                        rule_id: eff_rule_id.clone(),
                        path: item.path.to_string_lossy().into_owned(),
                        reason: reason.clone(),
                        detail: detail.clone(),
                    });
                    acc.outcomes.push(FileCleanOutcome {
                        rule_id: eff_rule_id,
                        path: item.path.clone(),
                        size_bytes: item.size_bytes,
                        kind: FileCleanOutcomeKind::SkippedProtected,
                        reason: Some(reason),
                        detail,
                    });
                    acc.processed += 1;
                }
            }
        }
    }
    flush_clean_batch(
        &mut chunk,
        session.as_mut(),
        &mut acc,
        planned_files,
        cancel,
        reporter,
    )?;

    Ok(CleanExecutionReport {
        strategy,
        planned_files,
        planned_bytes,
        deleted_files: acc.deleted_files,
        not_immediately_completed_files: acc.not_immediately_completed_files,
        skipped_protected_files: acc.skipped_protected_files,
        failed_files: acc.failed_files,
        freed_bytes: acc.freed_bytes,
        outcomes: acc.outcomes,
        skipped: acc.skipped,
    })
}

struct CleanExecState {
    deleted_files: usize,
    not_immediately_completed_files: usize,
    skipped_protected_files: usize,
    failed_files: usize,
    freed_bytes: u64,
    processed: u64,
    outcomes: Vec<FileCleanOutcome>,
    skipped: Vec<SkippedEntry>,
}

fn flush_clean_batch(
    batch: &mut Vec<(&str, &MatchedFile, PathBuf)>,
    session: &mut dyn BatchDeleteSession,
    acc: &mut CleanExecState,
    planned_files: usize,
    cancel: &CancelToken,
    reporter: &dyn ProgressReporter,
) -> CoreResult<()> {
    if batch.is_empty() {
        return Ok(());
    }
    cancel.check()?;
    let batch_paths: Vec<PathBuf> = batch.iter().map(|(_, _, c)| c.clone()).collect();
    let batch_results = session.delete_prevalidated_batch(&batch_paths);
    let batch_len = batch.len();

    for ((report_rule_id, item, canonical), res) in batch.drain(..).zip(batch_results) {
        let eff_rule_id = if item.rule_id.is_empty() {
            report_rule_id.to_string()
        } else {
            item.rule_id.clone()
        };
        let mut final_res = match res {
            Ok(()) => verify_file_absent(&canonical),
            Err(err) => match verify_file_absent(&canonical) {
                Ok(()) => Ok(()),
                Err(_) => Err(err),
            },
        };

        if batch_len > 1 {
            if let Err(first_err) = final_res {
                cancel.check()?;
                // Isolate locked/denied/remaining files via single-item retry on the same STA session.
                final_res = match session.delete_prevalidated_single(&canonical) {
                    Ok(()) => verify_file_absent(&canonical),
                    Err(item_err) => match verify_file_absent(&canonical) {
                        Ok(()) => Ok(()),
                        Err(_) => Err(if matches!(item_err, CoreError::Other(_)) {
                            first_err
                        } else {
                            item_err
                        }),
                    },
                };
            }
        }

        match final_res {
            Ok(()) => {
                acc.deleted_files += 1;
                acc.freed_bytes += item.size_bytes;
                acc.outcomes.push(FileCleanOutcome {
                    rule_id: eff_rule_id,
                    path: item.path.clone(),
                    size_bytes: item.size_bytes,
                    kind: FileCleanOutcomeKind::Deleted,
                    reason: None,
                    detail: "deleted".to_string(),
                });
            }
            Err(err) => {
                let (kind, reason) = classify_delete_error_with_path(&err, &canonical);
                match kind {
                    FileCleanOutcomeKind::NotImmediatelyCompleted => {
                        acc.not_immediately_completed_files += 1;
                    }
                    FileCleanOutcomeKind::SkippedProtected => {
                        acc.skipped_protected_files += 1;
                    }
                    FileCleanOutcomeKind::Failed | FileCleanOutcomeKind::Deleted => {
                        acc.failed_files += 1;
                    }
                }
                let detail = err.to_string();
                acc.skipped.push(SkippedEntry {
                    rule_id: eff_rule_id.clone(),
                    path: item.path.to_string_lossy().into_owned(),
                    reason: reason.clone(),
                    detail: detail.clone(),
                });
                acc.outcomes.push(FileCleanOutcome {
                    rule_id: eff_rule_id,
                    path: item.path.clone(),
                    size_bytes: item.size_bytes,
                    kind,
                    reason: Some(reason),
                    detail,
                });
            }
        }
        acc.processed += 1;
    }

    let last_name = acc
        .outcomes
        .last()
        .and_then(|o| o.path.file_name())
        .map(|n| n.to_string_lossy().into_owned());
    reporter.report(ProgressEvent {
        stage: ProgressStage::CleanerExecute,
        processed_items: acc.processed,
        estimated_total_items: Some(planned_files as u64),
        scanned_bytes: acc.freed_bytes,
        current_path_summary: last_name,
    });
    Ok(())
}

fn verify_file_absent(path: &Path) -> CoreResult<()> {
    match fs::symlink_metadata(path) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(CoreError::Io(e)),
        Ok(_) => {
            if is_file_locked(path) {
                Err(CoreError::Win32 {
                    api: "verify_file_absent",
                    code: 32,
                    message: format!("file is still present and locked: '{}'", path.display()),
                })
            } else {
                Err(CoreError::Other(format!(
                    "file still exists after delete call: '{}'",
                    path.display()
                )))
            }
        }
    }
}

fn classify_delete_error_with_path(err: &CoreError, path: &Path) -> (FileCleanOutcomeKind, SkipReason) {
    match err {
        CoreError::ProtectedTarget { .. } => {
            (FileCleanOutcomeKind::SkippedProtected, SkipReason::ProtectedPath)
        }
        CoreError::UnsafePath { .. } => {
            (FileCleanOutcomeKind::SkippedProtected, SkipReason::UnsafePath)
        }
        CoreError::Io(io_err) => {
            let reason = classify_io_error(io_err);
            let kind = match reason {
                SkipReason::Locked | SkipReason::PermissionDenied => {
                    FileCleanOutcomeKind::NotImmediatelyCompleted
                }
                _ => FileCleanOutcomeKind::Failed,
            };
            (kind, reason)
        }
        CoreError::Win32 { code: 5 | 740 | 0x8007_0005 | 0x8007_02E4, .. } => (
            FileCleanOutcomeKind::NotImmediatelyCompleted,
            SkipReason::PermissionDenied,
        ),
        CoreError::Win32 { code: 32 | 33 | 0x8007_0020 | 0x8007_0021, .. } => (
            FileCleanOutcomeKind::NotImmediatelyCompleted,
            SkipReason::Locked,
        ),
        CoreError::Com { hresult, .. } => match *hresult {
            0x8007_0005 | 0x8007_02E4 => (
                FileCleanOutcomeKind::NotImmediatelyCompleted,
                SkipReason::PermissionDenied,
            ),
            0x8007_0020 | 0x8007_0021 | 0x8027_000A | 0x8027_000B => (
                FileCleanOutcomeKind::NotImmediatelyCompleted,
                SkipReason::Locked,
            ),
            _ if is_file_locked(path) => (
                FileCleanOutcomeKind::NotImmediatelyCompleted,
                SkipReason::Locked,
            ),
            _ => (
                FileCleanOutcomeKind::Failed,
                SkipReason::IoError(err.to_string()),
            ),
        },
        _ if is_file_locked(path) => (
            FileCleanOutcomeKind::NotImmediatelyCompleted,
            SkipReason::Locked,
        ),
        _ => (
            FileCleanOutcomeKind::Failed,
            SkipReason::IoError(err.to_string()),
        ),
    }
}

/// Checks whether a file is currently exclusively locked by another handle/process.
#[cfg(windows)]
pub fn is_file_locked(path: &Path) -> bool {
    use std::os::windows::fs::OpenOptionsExt;
    use windows::Win32::Storage::FileSystem::{
        FILE_FLAG_OPEN_NO_RECALL, FILE_FLAG_OPEN_REPARSE_POINT,
    };

    match fs::OpenOptions::new()
        .read(true)
        .share_mode(0)
        .custom_flags(FILE_FLAG_OPEN_NO_RECALL.0 | FILE_FLAG_OPEN_REPARSE_POINT.0)
        .open(path)
    {
        Ok(_) => false,
        Err(err) => matches!(err.raw_os_error(), Some(32) | Some(33)),
    }
}

#[cfg(not(windows))]
pub fn is_file_locked(_path: &Path) -> bool {
    false
}

fn matches_any_pattern(patterns: &[String], file_name: &str, rel_path: &str) -> bool {
    patterns.iter().any(|pat| {
        if pat.contains('/') || pat.contains('\\') {
            matches_glob(pat, rel_path)
        } else {
            matches_glob(pat, file_name)
        }
    })
}

fn classify_io_error(err: &std::io::Error) -> SkipReason {
    if matches!(err.raw_os_error(), Some(32) | Some(33)) {
        return SkipReason::Locked;
    }
    if err.raw_os_error() == Some(5) {
        return SkipReason::PermissionDenied;
    }
    match err.kind() {
        std::io::ErrorKind::PermissionDenied => SkipReason::PermissionDenied,
        std::io::ErrorKind::NotFound => SkipReason::MissingTarget,
        _ => SkipReason::IoError(err.to_string()),
    }
}

// ---------------------------------------------------------------------------
// Conservative whitelist registry orphan model + transactional `.reg` backup
// ---------------------------------------------------------------------------

/// Conservative whitelist of registry locations eligible for orphan inspection and backed-up cleanup.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RegistryScanScope {
    MuiCache,
    AppPaths,
    SharedDlls,
}

/// Typed registry value preserved inside a `.reg` snapshot backup.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", content = "value", rename_all = "snake_case")]
pub enum RegistryBackupValue {
    String(String),
    ExpandString(String),
    MultiString(Vec<String>),
    Dword(u32),
    Qword(u64),
    Binary(Vec<u8>),
}

fn default_orphan_risk_tier() -> RiskTier {
    RiskTier::Moderate
}

/// Returns `(source_label_zh, reason_zh, risk_tier)` for a conservative registry orphan scope.
pub fn default_orphan_metadata(scope: RegistryScanScope) -> (&'static str, &'static str, RiskTier) {
    match scope {
        RegistryScanScope::MuiCache => (
            "应用显示名缓存",
            "关联程序主文件已卸载或移动，残留的界面名称缓存可按需清理",
            RiskTier::Safe,
        ),
        RegistryScanScope::AppPaths => (
            "程序快捷路径",
            "关联程序主文件已卸载或移动，快捷运行路径已失效",
            RiskTier::Moderate,
        ),
        RegistryScanScope::SharedDlls => (
            "共享组件引用",
            "指向的共享组件文件已不存在，建议确认后再清理",
            RiskTier::Caution,
        ),
    }
}

/// Representation of a candidate orphaned registry entry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RegistryOrphanEntry {
    pub scope: RegistryScanScope,
    pub hive: RegistryHive,
    pub view: RegistryView,
    pub subkey: String,
    pub value_name: Option<String>,
    pub referenced_path: String,
    pub backup_value: RegistryBackupValue,
    pub reason: String,
    #[serde(default)]
    pub source_label_zh: String,
    #[serde(default)]
    pub reason_zh: String,
    #[serde(default = "default_orphan_risk_tier")]
    pub risk_tier: RiskTier,
    #[serde(default)]
    pub companion_values: Vec<(String, RegistryBackupValue)>,
}

/// Backend for inspecting and (only via `clean_registry_orphans_with_backup`) deleting whitelist orphans.
pub trait RegistryOrphanBackend: Send + Sync {
    fn read_scope_entries(&self, scope: RegistryScanScope) -> CoreResult<Vec<RegistryOrphanEntry>>;
    fn delete_orphan_entry(&self, entry: &RegistryOrphanEntry) -> CoreResult<()>;
}

/// In-memory mock registry orphan backend tracking deletions for transactional tests.
#[derive(Debug, Default, Clone)]
pub struct MockRegistryOrphanBackend {
    pub entries: Vec<RegistryOrphanEntry>,
    pub deleted_entries: Arc<Mutex<Vec<RegistryOrphanEntry>>>,
    pub fail_delete_subkey: Option<String>,
}

impl MockRegistryOrphanBackend {
    pub fn deleted_count(&self) -> usize {
        self.deleted_entries
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .len()
    }
}

impl RegistryOrphanBackend for MockRegistryOrphanBackend {
    fn read_scope_entries(&self, scope: RegistryScanScope) -> CoreResult<Vec<RegistryOrphanEntry>> {
        Ok(self
            .entries
            .iter()
            .filter(|e| e.scope == scope)
            .cloned()
            .collect())
    }

    fn delete_orphan_entry(&self, entry: &RegistryOrphanEntry) -> CoreResult<()> {
        if let Some(ref target) = self.fail_delete_subkey {
            if entry.subkey == *target {
                return Err(CoreError::Other(format!(
                    "injected mock delete failure for '{}'",
                    entry.subkey
                )));
            }
        }
        self.deleted_entries
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .push(entry.clone());
        Ok(())
    }
}

/// Report returned by `clean_registry_orphans_with_backup`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RegistryCleanReport {
    #[serde(serialize_with = "serialize_path_lossy")]
    pub backup_path: PathBuf,
    pub backup_bytes: u64,
    pub attempted_count: usize,
    pub deleted_count: usize,
    pub failed_count: usize,
    pub errors: Vec<String>,
}

/// Checks whether the drive letter for `path` is currently mounted/ready (avoids flagging
/// apps installed on disconnected removable/network drives as orphaned).
fn is_drive_ready_for_orphan_check(path: &Path) -> bool {
    let raw = path.to_string_lossy();
    let bytes = raw.as_bytes();
    if bytes.len() < 2 || !bytes[0].is_ascii_alphabetic() || bytes[1] != b':' {
        return false;
    }
    let root = format!("{}:\\", (bytes[0] as char).to_ascii_uppercase());
    #[cfg(windows)]
    {
        use windows::core::PCWSTR;
        use windows::Win32::Storage::FileSystem::GetDriveTypeW;
        let wide: Vec<u16> = root.encode_utf16().chain(std::iter::once(0)).collect();
        // Strict allowlist: only `DRIVE_FIXED` (3).
        let dtype = unsafe { GetDriveTypeW(PCWSTR(wide.as_ptr())) };
        if dtype != 3 {
            return false;
        }
    }
    Path::new(&root).exists()
}

/// Expands `%WINDIR%`/`%SYSTEMROOT%` prefixes and builds WOW64 equivalent path swapping
/// `system32` <-> `syswow64` so 32-bit `SharedDLLs` entries are not falsely flagged as orphans.
fn shared_dll_wow64_alternate(path: &Path, env: &dyn EnvProvider) -> Option<PathBuf> {
    let raw = path.to_string_lossy();
    let expanded = if raw.contains('%') {
        SafetyContext::from_env(env).expand_env_path(&raw).ok()?
    } else {
        PathBuf::from(normalize_windows_like_path(&raw))
    };
    let s = expanded.to_string_lossy();
    let lower = s.to_ascii_lowercase();

    for var in ["WINDIR", "SYSTEMROOT"] {
        if let Some(win_root) = env.get_var(var) {
            let wr = normalize_windows_like_path(&win_root);
            let wr_low = wr.to_ascii_lowercase();
            let sys32_prefix = format!("{wr_low}\\system32\\");
            let syswow_prefix = format!("{wr_low}\\syswow64\\");
            if let Some(tail) = lower.strip_prefix(&sys32_prefix) {
                let offset = s.len() - tail.len();
                return Some(PathBuf::from(format!("{wr}\\SysWOW64\\{}", &s[offset..])));
            }
            if let Some(tail) = lower.strip_prefix(&syswow_prefix) {
                let offset = s.len() - tail.len();
                return Some(PathBuf::from(format!("{wr}\\System32\\{}", &s[offset..])));
            }
        }
    }

    if let Some(idx) = lower.find("\\windows\\system32\\") {
        let mut alt = String::with_capacity(s.len());
        alt.push_str(&s[..idx]);
        alt.push_str("\\Windows\\SysWOW64\\");
        alt.push_str(&s[idx + "\\windows\\system32\\".len()..]);
        return Some(PathBuf::from(alt));
    }
    if let Some(idx) = lower.find("\\windows\\syswow64\\") {
        let mut alt = String::with_capacity(s.len());
        alt.push_str(&s[..idx]);
        alt.push_str("\\Windows\\System32\\");
        alt.push_str(&s[idx + "\\windows\\syswow64\\".len()..]);
        return Some(PathBuf::from(alt));
    }
    None
}

/// Scans conservative registry whitelist scopes without mutating the registry.
pub fn scan_registry_orphans(
    backend: &dyn RegistryOrphanBackend,
    scopes: &[RegistryScanScope],
) -> CoreResult<Vec<RegistryOrphanEntry>> {
    scan_registry_orphans_with_env(backend, scopes, &SystemEnvProvider)
}

/// Environment-injectable variant of `scan_registry_orphans` with WOW64 `SharedDLLs` redirect checks
/// and Chinese source/reason/risk metadata population.
pub fn scan_registry_orphans_with_env(
    backend: &dyn RegistryOrphanBackend,
    scopes: &[RegistryScanScope],
    env: &dyn EnvProvider,
) -> CoreResult<Vec<RegistryOrphanEntry>> {
    let safety = SafetyContext::from_env(env);
    let mut results = Vec::new();
    let mut seen_keys = std::collections::HashSet::new();
    for &scope in scopes {
        let (default_label, default_reason_zh, default_tier) = default_orphan_metadata(scope);
        let candidates = backend.read_scope_entries(scope)?;
        for mut entry in candidates {
            let dedup_key = (
                entry.hive,
                entry.subkey.trim_matches('\\').to_ascii_lowercase(),
                entry
                    .value_name
                    .as_deref()
                    .map(|v| v.to_ascii_lowercase()),
            );
            if !seen_keys.insert(dedup_key) {
                continue;
            }
            if entry.referenced_path.trim().is_empty() {
                continue;
            }
            let target = if entry.referenced_path.contains('%') {
                match safety.expand_env_path(&entry.referenced_path) {
                    Ok(p) => p,
                    Err(_) => continue,
                }
            } else {
                PathBuf::from(&entry.referenced_path)
            };
            if !is_drive_ready_for_orphan_check(&target) {
                continue;
            }
            match fs::symlink_metadata(&target) {
                Ok(_) => continue,
                Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                    if scope == RegistryScanScope::SharedDlls {
                        if let Some(alt) = shared_dll_wow64_alternate(&target, env) {
                            match fs::symlink_metadata(&alt) {
                                Ok(_) => continue,
                                Err(ae) if ae.kind() != std::io::ErrorKind::NotFound => continue,
                                Err(_) => {}
                            }
                        }
                    }
                    if entry.source_label_zh.is_empty() {
                        entry.source_label_zh = default_label.to_string();
                    }
                    if entry.reason_zh.is_empty() {
                        entry.reason_zh = default_reason_zh.to_string();
                    }
                    if entry.reason.is_empty()
                        || entry.reason == "referenced file path does not exist"
                        || entry.reason == "App Paths default target executable does not exist"
                    {
                        entry.reason = entry.reason_zh.clone();
                    }
                    entry.risk_tier = default_tier;
                    results.push(entry);
                }
                // PermissionDenied or transient I/O error: conservatively do NOT mark as orphan.
                Err(_) => {}
            }
        }
    }
    results.sort_by(|a, b| {
        a.subkey
            .cmp(&b.subkey)
            .then_with(|| a.value_name.cmp(&b.value_name))
    });
    Ok(results)
}

fn error_indicates_permission_denied(err: &CoreError) -> bool {
    if err.is_permission_denied() {
        return true;
    }
    let low = err.to_string().to_ascii_lowercase();
    low.contains("permission_denied")
        || low.contains("access is denied")
        || low.contains("拒绝访问")
        || low.contains("0x80070005")
        || low.contains("0x800702e4")
        || low.contains("code 5:")
        || low.contains("code 740:")
        || low.contains("win32 5")
        || low.contains("win32 740")
}

/// Transactional cleanup: ALWAYS atomically writes and validates a non-empty `.reg` backup file
/// BEFORE invoking `backend.delete_orphan_entry`. If backup fails, zero delete callbacks occur.
pub fn clean_registry_orphans_with_backup(
    backend: &dyn RegistryOrphanBackend,
    entries: &[RegistryOrphanEntry],
    backup_path: &Path,
) -> CoreResult<RegistryCleanReport> {
    if entries.is_empty() {
        return Err(CoreError::Snapshot {
            path: backup_path.to_path_buf(),
            reason: "no registry orphan entries provided for backup/cleanup".to_string(),
        });
    }
    for entry in entries {
        if entry
            .value_name
            .as_deref()
            .is_some_and(|v| v.chars().any(|c| matches!(c, '\r' | '\n' | '\0')))
        {
            return Err(CoreError::ProtectedTarget {
                target: entry.subkey.clone(),
                reason: "注册表值名包含换行或空字符，无法安全导出备份，已中止清理".to_string(),
            });
        }
    }

    let reg_text = export_reg_backup(entries);
    if !reg_text.starts_with("Windows Registry Editor Version 5.00\r\n")
        || !reg_text.contains("[HKEY_")
    {
        return Err(CoreError::Snapshot {
            path: backup_path.to_path_buf(),
            reason: "generated .reg backup content failed validation".to_string(),
        });
    }

    let payload = encode_reg_backup_utf16le_bom(&reg_text);
    if payload.len() <= 2 {
        return Err(CoreError::Snapshot {
            path: backup_path.to_path_buf(),
            reason: "generated .reg backup is empty".to_string(),
        });
    }

    atomic_write_bytes(backup_path, &payload)?;

    let meta = fs::metadata(backup_path).map_err(|e| CoreError::Snapshot {
        path: backup_path.to_path_buf(),
        reason: format!("failed to verify written .reg backup: {e}"),
    })?;
    if meta.len() == 0 {
        return Err(CoreError::Snapshot {
            path: backup_path.to_path_buf(),
            reason: "verified .reg backup file is empty".to_string(),
        });
    }

    // Backup is durably persisted and verified; now execute whitelist deletes.
    let mut deleted_count = 0usize;
    let mut failed_count = 0usize;
    let mut permission_denied_count = 0usize;
    let mut errors = Vec::new();
    for entry in entries {
        match backend.delete_orphan_entry(entry) {
            Ok(()) => deleted_count += 1,
            Err(err) => {
                if error_indicates_permission_denied(&err) {
                    permission_denied_count += 1;
                }
                failed_count += 1;
                let item_label = match entry.value_name.as_deref() {
                    Some(v) if !v.is_empty() => format!("{}\\{v}", entry.subkey),
                    _ => entry.subkey.clone(),
                };
                errors.push(format!("{item_label}: {err}"));
            }
        }
    }

    if deleted_count == 0 && failed_count > 0 && permission_denied_count > 0 {
        return Err(CoreError::Win32 {
            api: "clean_registry_orphans_with_backup",
            code: 5,
            message: format!(
                "需要管理员权限才能清理选中的 {failed_count} 项注册表残留"
            ),
        });
    }

    Ok(RegistryCleanReport {
        backup_path: backup_path.to_path_buf(),
        backup_bytes: meta.len(),
        attempted_count: entries.len(),
        deleted_count,
        failed_count,
        errors,
    })
}

/// Escapes backslashes and double quotes for Windows Registry Editor Version 5.00 `.reg` files.
pub fn escape_reg_text(input: &str) -> String {
    let mut out = String::with_capacity(input.len() + 8);
    for ch in input.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            other => out.push(other),
        }
    }
    out
}

/// Encodes `.reg` backup text into Windows Registry Editor 5.00 UTF-16LE bytes with BOM
/// (`0xFF, 0xFE`) and normalized CRLF line endings.
pub fn encode_reg_backup_utf16le_bom(reg_text: &str) -> Vec<u8> {
    let stripped = reg_text.strip_prefix('\u{feff}').unwrap_or(reg_text);
    let normalized = stripped.replace("\r\n", "\n").replace('\n', "\r\n");
    let mut bytes = Vec::with_capacity(2 + normalized.len() * 2);
    bytes.push(0xFF);
    bytes.push(0xFE);
    for unit in normalized.encode_utf16() {
        bytes.extend_from_slice(&unit.to_le_bytes());
    }
    bytes
}

/// Formats a registry key export header path, injecting `WOW6432Node\` for 32-bit `HKLM\SOFTWARE\...` views.
pub(crate) fn format_reg_export_key_path(
    hive: RegistryHive,
    view: RegistryView,
    subkey: &str,
) -> String {
    let trimmed = subkey.trim_matches('\\');
    let adjusted = if hive == RegistryHive::Hklm && view == RegistryView::Wow64_32 {
        let lower = trimmed.to_ascii_lowercase();
        if let Some(tail) = lower.strip_prefix("software\\") {
            if !tail.starts_with("wow6432node\\") && tail != "wow6432node" {
                format!("SOFTWARE\\WOW6432Node\\{}", &trimmed["software\\".len()..])
            } else {
                trimmed.to_string()
            }
        } else if lower == "software" {
            "SOFTWARE\\WOW6432Node".to_string()
        } else {
            trimmed.to_string()
        }
    } else {
        trimmed.to_string()
    };
    format!("{}\\{}", hive.as_reg_export_prefix(), adjusted)
}

/// Formats a single `.reg` value assignment line preserving value types (`SZ`, `EXPAND_SZ`, `MULTI_SZ`, `DWORD`, `QWORD`, `BINARY`).
pub(crate) fn format_reg_backup_value_line(vname: Option<&str>, val: &RegistryBackupValue) -> String {
    let name_prefix = match vname {
        Some(name) if !name.is_empty() => format!("\"{}\"", escape_reg_text(name)),
        _ => "@".to_string(),
    };
    match val {
        RegistryBackupValue::String(s) => {
            if s.chars().any(|c| matches!(c, '\r' | '\n' | '\0')) {
                let bytes: Vec<u8> = s
                    .encode_utf16()
                    .chain(std::iter::once(0))
                    .flat_map(u16::to_le_bytes)
                    .collect();
                let hex = bytes
                    .iter()
                    .map(|b| format!("{b:02x}"))
                    .collect::<Vec<_>>()
                    .join(",");
                format!("{name_prefix}=hex(1):{hex}\r\n")
            } else {
                format!("{name_prefix}=\"{}\"\r\n", escape_reg_text(s))
            }
        }
        RegistryBackupValue::ExpandString(s) => {
            let bytes: Vec<u8> = s
                .encode_utf16()
                .chain(std::iter::once(0))
                .flat_map(u16::to_le_bytes)
                .collect();
            let hex = bytes
                .iter()
                .map(|b| format!("{b:02x}"))
                .collect::<Vec<_>>()
                .join(",");
            format!("{name_prefix}=hex(2):{hex}\r\n")
        }
        RegistryBackupValue::MultiString(items) => {
            let mut bytes = Vec::new();
            for item in items {
                for unit in item.encode_utf16() {
                    bytes.extend_from_slice(&unit.to_le_bytes());
                }
                bytes.extend_from_slice(&0u16.to_le_bytes());
            }
            // REG_MULTI_SZ terminates with a double NUL.
            bytes.extend_from_slice(&0u16.to_le_bytes());
            let hex = bytes
                .iter()
                .map(|b| format!("{b:02x}"))
                .collect::<Vec<_>>()
                .join(",");
            format!("{name_prefix}=hex(7):{hex}\r\n")
        }
        RegistryBackupValue::Dword(v) => {
            format!("{name_prefix}=dword:{v:08x}\r\n")
        }
        RegistryBackupValue::Qword(v) => {
            let hex = v
                .to_le_bytes()
                .iter()
                .map(|b| format!("{b:02x}"))
                .collect::<Vec<_>>()
                .join(",");
            format!("{name_prefix}=hex(b):{hex}\r\n")
        }
        RegistryBackupValue::Binary(bytes) => {
            let hex = bytes
                .iter()
                .map(|b| format!("{b:02x}"))
                .collect::<Vec<_>>()
                .join(",");
            format!("{name_prefix}=hex:{hex}\r\n")
        }
    }
}

/// Exports registry orphan entries as valid `.reg` backup text (CRLF, Regedit 5.00).
pub fn export_reg_backup(entries: &[RegistryOrphanEntry]) -> String {
    let mut out = String::from("Windows Registry Editor Version 5.00\r\n");
    let mut grouped: Vec<(String, Vec<&RegistryOrphanEntry>)> = Vec::new();

    for entry in entries {
        let full_key = format_reg_export_key_path(entry.hive, entry.view, &entry.subkey);
        if let Some((_, list)) = grouped.iter_mut().find(|(k, _)| k == &full_key) {
            list.push(entry);
        } else {
            grouped.push((full_key, vec![entry]));
        }
    }

    for (key_path, items) in grouped {
        out.push_str("\r\n[");
        out.push_str(&key_path);
        out.push_str("]\r\n");
        for item in items {
            out.push_str(&format_reg_backup_value_line(
                item.value_name.as_deref(),
                &item.backup_value,
            ));
            for (cname, cval) in &item.companion_values {
                out.push_str(&format_reg_backup_value_line(Some(cname.as_str()), cval));
            }
        }
    }

    out
}

/// Validates that a registry orphan entry belongs strictly to the conservative whitelist prefixes
/// and matching hive, and that `App Paths` allows only a single child segment without traversal.
fn is_whitelisted_orphan_subkey(
    scope: RegistryScanScope,
    hive: RegistryHive,
    subkey: &str,
) -> bool {
    if subkey
        .chars()
        .any(|c| matches!(c, ']' | '\r' | '\n' | '\0') || c.is_control())
    {
        return false;
    }
    let lower = subkey.trim_matches('\\').to_ascii_lowercase();
    match scope {
        RegistryScanScope::MuiCache => {
            hive == RegistryHive::Hkcu
                && lower
                    == r"software\classes\local settings\software\microsoft\windows\shell\muicache"
        }
        RegistryScanScope::AppPaths => {
            if hive != RegistryHive::Hklm {
                return false;
            }
            let prefix = r"software\microsoft\windows\currentversion\app paths\";
            let Some(child) = lower.strip_prefix(prefix) else {
                return false;
            };
            !child.is_empty()
                && child != ".."
                && child != "."
                && !child.contains('\\')
                && !child.contains('/')
        }
        RegistryScanScope::SharedDlls => {
            hive == RegistryHive::Hklm
                && lower == r"software\microsoft\windows\currentversion\shareddlls"
        }
    }
}

/// Windows backend for conservative whitelist registry orphan scanning (`MuiCache`, `AppPaths`,
/// `SharedDLLs`) and backed-up deletion.
#[cfg(windows)]
#[derive(Debug, Default, Clone, Copy)]
pub struct WindowsRegistryOrphanBackend;

#[cfg(windows)]
impl RegistryOrphanBackend for WindowsRegistryOrphanBackend {
    fn read_scope_entries(&self, scope: RegistryScanScope) -> CoreResult<Vec<RegistryOrphanEntry>> {
        use windows::core::{PCWSTR, PWSTR};
        use windows::Win32::Foundation::{ERROR_MORE_DATA, ERROR_NO_MORE_ITEMS, ERROR_SUCCESS};
        use windows::Win32::System::Registry::{
            RegCloseKey, RegEnumKeyExW, RegEnumValueW, RegOpenKeyExW, RegQueryValueExW, HKEY,
            HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE, KEY_READ, KEY_WOW64_32KEY, KEY_WOW64_64KEY,
            REG_DWORD, REG_EXPAND_SZ, REG_MULTI_SZ, REG_QWORD, REG_SAM_FLAGS, REG_SZ,
            REG_VALUE_TYPE,
        };

        const MAX_REG_VALUE_BYTES: usize = 4 * 1024 * 1024;

        struct KeyGuard(HKEY);
        impl Drop for KeyGuard {
            fn drop(&mut self) {
                if !self.0.is_invalid() {
                    // SAFETY: valid handle owned solely by `KeyGuard`.
                    unsafe {
                        let _ = RegCloseKey(self.0);
                    }
                }
            }
        }

        fn to_wide(s: &str) -> Vec<u16> {
            s.encode_utf16().chain(std::iter::once(0)).collect()
        }

        fn utf16_bytes_to_string(data: &[u8]) -> String {
            let units: Vec<u16> = data
                .as_chunks::<2>()
                .0
                .iter()
                .map(|c| u16::from_le_bytes(*c))
                .take_while(|&u| u != 0)
                .collect();
            String::from_utf16_lossy(&units)
        }

        fn utf16_bytes_to_multi_string(data: &[u8]) -> Vec<String> {
            let units: Vec<u16> = data
                .as_chunks::<2>()
                .0
                .iter()
                .map(|c| u16::from_le_bytes(*c))
                .collect();
            let mut items = Vec::new();
            let mut cur = Vec::new();
            for u in units {
                if u == 0 {
                    if cur.is_empty() {
                        break;
                    }
                    items.push(String::from_utf16_lossy(&cur));
                    cur.clear();
                } else {
                    cur.push(u);
                }
            }
            if !cur.is_empty() {
                items.push(String::from_utf16_lossy(&cur));
            }
            items
        }

        fn decode_reg_backup_value(vt: u32, slice: &[u8]) -> RegistryBackupValue {
            match REG_VALUE_TYPE(vt) {
                REG_SZ => RegistryBackupValue::String(utf16_bytes_to_string(slice)),
                REG_EXPAND_SZ => RegistryBackupValue::ExpandString(utf16_bytes_to_string(slice)),
                REG_MULTI_SZ => {
                    RegistryBackupValue::MultiString(utf16_bytes_to_multi_string(slice))
                }
                REG_DWORD if slice.len() >= 4 => RegistryBackupValue::Dword(u32::from_le_bytes([
                    slice[0], slice[1], slice[2], slice[3],
                ])),
                REG_QWORD if slice.len() >= 8 => RegistryBackupValue::Qword(u64::from_le_bytes([
                    slice[0], slice[1], slice[2], slice[3], slice[4], slice[5], slice[6],
                    slice[7],
                ])),
                _ => RegistryBackupValue::Binary(slice.to_vec()),
            }
        }

        fn query_default_value_dynamic(hkey: HKEY) -> Option<(REG_VALUE_TYPE, Vec<u8>)> {
            let mut data_buf = vec![0u8; 2048];
            for _ in 0..8 {
                let mut data_len = data_buf.len() as u32;
                let mut vtype = REG_VALUE_TYPE::default();
                let rc = unsafe {
                    RegQueryValueExW(
                        hkey,
                        PCWSTR::null(),
                        None,
                        Some(&mut vtype),
                        Some(data_buf.as_mut_ptr()),
                        Some(&mut data_len),
                    )
                };
                if rc == ERROR_SUCCESS {
                    data_buf.truncate(data_len as usize);
                    return Some((vtype, data_buf));
                }
                if rc == ERROR_MORE_DATA {
                    let needed = (data_len as usize).max(data_buf.len().saturating_mul(2));
                    if needed > MAX_REG_VALUE_BYTES {
                        return None;
                    }
                    data_buf.resize(needed, 0);
                    continue;
                }
                return None;
            }
            None
        }

        fn enum_value_dynamic(
            hkey: HKEY,
            index: u32,
        ) -> Result<Option<(String, u32, Vec<u8>)>, ()> {
            let mut name_buf = vec![0u16; 512];
            let mut data_buf = vec![0u8; 2048];
            for _ in 0..8 {
                let mut name_len = name_buf.len() as u32;
                let mut data_len = data_buf.len() as u32;
                let mut vt = 0u32;
                let rc = unsafe {
                    RegEnumValueW(
                        hkey,
                        index,
                        Some(PWSTR(name_buf.as_mut_ptr())),
                        &mut name_len,
                        None,
                        Some(&mut vt),
                        Some(data_buf.as_mut_ptr()),
                        Some(&mut data_len),
                    )
                };
                if rc == ERROR_NO_MORE_ITEMS {
                    return Ok(None);
                }
                if rc == ERROR_SUCCESS {
                    let name = String::from_utf16_lossy(&name_buf[..name_len as usize]);
                    data_buf.truncate(data_len as usize);
                    return Ok(Some((name, vt, data_buf)));
                }
                if rc == ERROR_MORE_DATA {
                    let needed_data = (data_len as usize).max(data_buf.len().saturating_mul(2));
                    let needed_name = (name_len as usize + 1).max(name_buf.len());
                    if needed_data > MAX_REG_VALUE_BYTES || needed_name > 32_768 {
                        return Err(());
                    }
                    data_buf.resize(needed_data, 0);
                    if needed_name > name_buf.len() {
                        name_buf.resize(needed_name, 0);
                    }
                    continue;
                }
                return Err(());
            }
            Err(())
        }

        // Shared keys (`App Paths`, `SharedDLLs`) are shared across WOW64 views; enumerate `Wow64_64` once.
        let targets: Vec<(RegistryHive, HKEY, RegistryView, u32, &str)> = match scope {
            RegistryScanScope::MuiCache => vec![(
                RegistryHive::Hkcu,
                HKEY_CURRENT_USER,
                RegistryView::Wow64_64,
                KEY_WOW64_64KEY.0,
                r"Software\Classes\Local Settings\Software\Microsoft\Windows\Shell\MuiCache",
            )],
            RegistryScanScope::AppPaths => vec![(
                RegistryHive::Hklm,
                HKEY_LOCAL_MACHINE,
                RegistryView::Wow64_64,
                KEY_WOW64_64KEY.0,
                r"SOFTWARE\Microsoft\Windows\CurrentVersion\App Paths",
            )],
            RegistryScanScope::SharedDlls => vec![
                (
                    RegistryHive::Hklm,
                    HKEY_LOCAL_MACHINE,
                    RegistryView::Wow64_64,
                    KEY_WOW64_64KEY.0,
                    r"SOFTWARE\Microsoft\Windows\CurrentVersion\SharedDLLs",
                ),
                (
                    RegistryHive::Hklm,
                    HKEY_LOCAL_MACHINE,
                    RegistryView::Wow64_32,
                    KEY_WOW64_32KEY.0,
                    r"SOFTWARE\Microsoft\Windows\CurrentVersion\SharedDLLs",
                ),
            ],
        };

        let mut out = Vec::new();
        for (hive, root, view, wow_flag, subkey) in targets {
            let subkey_w = to_wide(subkey);
            let mut hkey = HKEY::default();
            // SAFETY: read-only open with `KEY_READ`.
            let rc = unsafe {
                RegOpenKeyExW(
                    root,
                    PCWSTR(subkey_w.as_ptr()),
                    Some(0),
                    KEY_READ | REG_SAM_FLAGS(wow_flag),
                    &mut hkey,
                )
            };
            if rc != ERROR_SUCCESS {
                continue;
            }
            let guard = KeyGuard(hkey);

            if scope == RegistryScanScope::AppPaths {
                let mut index = 0u32;
                loop {
                    let mut name_buf = vec![0u16; 256];
                    let mut name_len = name_buf.len() as u32;
                    // SAFETY: valid buffer and length pointer.
                    let erc = unsafe {
                        RegEnumKeyExW(
                            guard.0,
                            index,
                            Some(PWSTR(name_buf.as_mut_ptr())),
                            &mut name_len,
                            None,
                            None,
                            None,
                            None,
                        )
                    };
                    if erc == ERROR_NO_MORE_ITEMS || erc != ERROR_SUCCESS {
                        break;
                    }
                    index += 1;
                    let child_name = String::from_utf16_lossy(&name_buf[..name_len as usize]);
                    let child_subkey = format!("{subkey}\\{child_name}");
                    let child_w = to_wide(&child_subkey);
                    let mut child_hkey = HKEY::default();
                    let crc = unsafe {
                        RegOpenKeyExW(
                            root,
                            PCWSTR(child_w.as_ptr()),
                            Some(0),
                            KEY_READ | REG_SAM_FLAGS(wow_flag),
                            &mut child_hkey,
                        )
                    };
                    if crc != ERROR_SUCCESS {
                        continue;
                    }
                    let child_guard = KeyGuard(child_hkey);

                    let Some((vtype, data_buf)) = query_default_value_dynamic(child_guard.0) else {
                        continue;
                    };
                    if vtype != REG_SZ && vtype != REG_EXPAND_SZ {
                        continue;
                    }
                    let raw_target = utf16_bytes_to_string(&data_buf);
                    let cleaned = raw_target.trim().trim_matches('"').to_string();
                    if cleaned.is_empty() || cleaned.contains('%') || !cleaned.contains(':') {
                        continue;
                    }
                    let backup_value = if vtype == REG_EXPAND_SZ {
                        RegistryBackupValue::ExpandString(raw_target)
                    } else {
                        RegistryBackupValue::String(raw_target)
                    };
                    // Collect all companion named values under the SAME App Paths entry with dynamic buffer resizing.
                    let mut companion_values = Vec::new();
                    let mut vidx = 0u32;
                    while let Ok(Some((vname, vt, dbuf))) = enum_value_dynamic(child_guard.0, vidx)
                    {
                        vidx += 1;
                        if vname.is_empty() {
                            continue;
                        }
                        companion_values.push((vname, decode_reg_backup_value(vt, &dbuf)));
                    }
                    let (label_zh, reason_zh, tier) = default_orphan_metadata(scope);
                    out.push(RegistryOrphanEntry {
                        scope,
                        hive,
                        view,
                        subkey: child_subkey,
                        value_name: None,
                        referenced_path: cleaned,
                        backup_value,
                        reason: reason_zh.to_string(),
                        source_label_zh: label_zh.to_string(),
                        reason_zh: reason_zh.to_string(),
                        risk_tier: tier,
                        companion_values,
                    });
                }
                continue;
            }

            let mut index = 0u32;
            while let Ok(Some((name, val_type, data_buf))) = enum_value_dynamic(guard.0, index) {
                index += 1;
                let backup_value = decode_reg_backup_value(val_type, &data_buf);
                let ref_path = match scope {
                    RegistryScanScope::MuiCache => strip_muicache_suffix_ci(&name).to_string(),
                    RegistryScanScope::SharedDlls => name.clone(),
                    RegistryScanScope::AppPaths => continue,
                };
                if ref_path.contains(':') {
                    let (label_zh, reason_zh, tier) = default_orphan_metadata(scope);
                    out.push(RegistryOrphanEntry {
                        scope,
                        hive,
                        view,
                        subkey: subkey.to_string(),
                        value_name: Some(name),
                        referenced_path: ref_path,
                        backup_value,
                        reason: reason_zh.to_string(),
                        source_label_zh: label_zh.to_string(),
                        reason_zh: reason_zh.to_string(),
                        risk_tier: tier,
                        companion_values: Vec::new(),
                    });
                }
            }
        }

        Ok(out)
    }

    fn delete_orphan_entry(&self, entry: &RegistryOrphanEntry) -> CoreResult<()> {
        use windows::core::PCWSTR;
        use windows::Win32::Foundation::ERROR_SUCCESS;
        use windows::Win32::System::Registry::{
            RegCloseKey, RegDeleteKeyExW, RegDeleteValueW, RegOpenKeyExW, RegQueryInfoKeyW, HKEY,
            HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE, KEY_READ, KEY_SET_VALUE, KEY_WOW64_32KEY,
            KEY_WOW64_64KEY, REG_SAM_FLAGS,
        };

        if !is_whitelisted_orphan_subkey(entry.scope, entry.hive, &entry.subkey) {
            return Err(CoreError::ProtectedTarget {
                target: entry.subkey.clone(),
                reason: "该注册表键不在允许的残留清理范围内".to_string(),
            });
        }

        struct KeyGuard(HKEY);
        impl Drop for KeyGuard {
            fn drop(&mut self) {
                if !self.0.is_invalid() {
                    unsafe {
                        let _ = RegCloseKey(self.0);
                    }
                }
            }
        }

        fn to_wide(s: &str) -> Vec<u16> {
            s.encode_utf16().chain(std::iter::once(0)).collect()
        }

        let root = match entry.hive {
            RegistryHive::Hkcu => HKEY_CURRENT_USER,
            RegistryHive::Hklm => HKEY_LOCAL_MACHINE,
            RegistryHive::Hkcr => {
                return Err(CoreError::ProtectedTarget {
                    target: entry.subkey.clone(),
                    reason: "禁止修改该根键下的注册表项".to_string(),
                });
            }
        };
        let wow_flag = match entry.view {
            RegistryView::Wow64_64 => KEY_WOW64_64KEY.0,
            RegistryView::Wow64_32 => KEY_WOW64_32KEY.0,
        };

        if entry.scope == RegistryScanScope::AppPaths {
            let trimmed = entry.subkey.trim_matches('\\');
            let (parent_key, child_name) = trimmed.rsplit_once('\\').ok_or_else(|| {
                CoreError::ProtectedTarget {
                    target: entry.subkey.clone(),
                    reason: "程序快捷路径子键格式无效".to_string(),
                }
            })?;
            let parent_w = to_wide(parent_key);
            let mut hparent = HKEY::default();
            let rc = unsafe {
                RegOpenKeyExW(
                    root,
                    PCWSTR(parent_w.as_ptr()),
                    Some(0),
                    KEY_SET_VALUE | REG_SAM_FLAGS(wow_flag),
                    &mut hparent,
                )
            };
            if rc != ERROR_SUCCESS {
                return Err(CoreError::Win32 {
                    api: "RegOpenKeyExW",
                    code: rc.0,
                    message: format!("打开父键「{parent_key}」失败"),
                });
            }
            let guard = KeyGuard(hparent);
            let child_w = to_wide(child_name);
            // Fail-closed: verify nested subkey count before deleting App Paths key.
            let mut hchild = HKEY::default();
            let crc = unsafe {
                RegOpenKeyExW(
                    guard.0,
                    PCWSTR(child_w.as_ptr()),
                    Some(0),
                    KEY_READ | REG_SAM_FLAGS(wow_flag),
                    &mut hchild,
                )
            };
            if crc != ERROR_SUCCESS {
                return Err(CoreError::Win32 {
                    api: "RegOpenKeyExW",
                    code: crc.0,
                    message: format!("无法复核程序快捷路径子键「{child_name}」，已中止删除"),
                });
            }
            let child_guard = KeyGuard(hchild);
            let mut subkey_count = 0u32;
            let qrc = unsafe {
                RegQueryInfoKeyW(
                    child_guard.0,
                    None,
                    None,
                    None,
                    Some(&mut subkey_count),
                    None,
                    None,
                    None,
                    None,
                    None,
                    None,
                    None,
                )
            };
            if qrc != ERROR_SUCCESS {
                return Err(CoreError::Win32 {
                    api: "RegQueryInfoKeyW",
                    code: qrc.0,
                    message: format!("无法查询程序快捷路径子键「{child_name}」，已中止删除"),
                });
            }
            if subkey_count > 0 {
                return Err(CoreError::ProtectedTarget {
                    target: entry.subkey.clone(),
                    reason: format!(
                        "程序快捷路径包含 {subkey_count} 个嵌套子键，为防数据丢失已跳过"
                    ),
                });
            }
            drop(child_guard);
            let drc = unsafe { RegDeleteKeyExW(guard.0, PCWSTR(child_w.as_ptr()), wow_flag, Some(0)) };
            if drc != ERROR_SUCCESS {
                return Err(CoreError::Win32 {
                    api: "RegDeleteKeyExW",
                    code: drc.0,
                    message: format!("删除程序快捷路径「{child_name}」失败"),
                });
            }
            return Ok(());
        }

        let Some(ref val_name) = entry.value_name else {
            return Err(CoreError::ProtectedTarget {
                target: entry.subkey.clone(),
                reason: "refusing to delete key without explicit value_name".to_string(),
            });
        };
        let subkey_w = to_wide(&entry.subkey);
        let mut hkey = HKEY::default();
        let rc = unsafe {
            RegOpenKeyExW(
                root,
                PCWSTR(subkey_w.as_ptr()),
                Some(0),
                KEY_SET_VALUE | REG_SAM_FLAGS(wow_flag),
                &mut hkey,
            )
        };
        if rc != ERROR_SUCCESS {
            return Err(CoreError::Win32 {
                api: "RegOpenKeyExW",
                code: rc.0,
                message: format!("failed to open '{}'", entry.subkey),
            });
        }
        let guard = KeyGuard(hkey);
        let val_w = to_wide(val_name);
        let drc = unsafe { RegDeleteValueW(guard.0, PCWSTR(val_w.as_ptr())) };
        if drc != ERROR_SUCCESS {
            return Err(CoreError::Win32 {
                api: "RegDeleteValueW",
                code: drc.0,
                message: format!("failed to delete registry value '{val_name}'"),
            });
        }
        Ok(())
    }
}

pub(crate) fn strip_muicache_suffix_ci(name: &str) -> &str {
    let lower = name.to_ascii_lowercase();
    for suffix in [".friendlyappname", ".applicationcompany"] {
        if lower.ends_with(suffix) && name.len() >= suffix.len() {
            return &name[..name.len() - suffix.len()];
        }
    }
    name
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::safety::MapEnvProvider;

    #[test]
    fn dry_run_scan_matches_exact_counts_and_bytes() {
        let dir = tempfile::tempdir().unwrap();
        let temp_root = dir.path().join("sandbox_temp");
        fs::create_dir_all(&temp_root).unwrap();
        let f1 = temp_root.join("a.tmp");
        let f2 = temp_root.join("b.log");
        fs::write(&f1, vec![1u8; 120]).unwrap();
        fs::write(&f2, vec![2u8; 340]).unwrap();

        let mut env = MapEnvProvider::new();
        env.insert("TEMP", temp_root.to_string_lossy().into_owned());

        let rules = vec![
            CleanRule {
                id: "test.temp".to_string(),
                name: "Test Temp".to_string(),
                description: String::new(),
                category: RuleCategory::SystemTemp,
                risk: RiskLevel::Low,
                risk_tier: RiskTier::Safe,
                risk_note: "测试临时目录".to_string(),
                default_selected: true,
                enabled: true,
                paths: vec!["%TEMP%".to_string()],
                include_patterns: vec!["*".to_string()],
                exclude_patterns: vec![],
                min_age_days: 0,
                recursive: true,
            },
            CleanRule {
                id: "test.blocked".to_string(),
                name: "Blocked System".to_string(),
                description: String::new(),
                category: RuleCategory::SystemTemp,
                risk: RiskLevel::High,
                risk_tier: RiskTier::Caution,
                risk_note: "禁止清理系统目录".to_string(),
                default_selected: false,
                enabled: true,
                paths: vec![r"C:\Windows\System32".to_string()],
                include_patterns: vec!["*".to_string()],
                exclude_patterns: vec![],
                min_age_days: 0,
                recursive: false,
            },
        ];

        let summary = scan_rules_with_env(&rules, false, &env);
        assert_eq!(summary.total_files, 2);
        assert_eq!(summary.total_bytes, 460);

        let blocked = summary
            .reports
            .iter()
            .find(|r| r.rule_id == "test.blocked")
            .unwrap();
        assert!(blocked.matched_files.is_empty());
        assert!(!blocked.allow_select_all);
        assert_eq!(blocked.skipped[0].reason, SkipReason::ProtectedPath);

        let dry = execute_clean_with_deleter(&summary, &NoopDryRunDeleter);
        assert_eq!(dry.deleted_files, 0);
        assert_eq!(dry.planned_files, 2);
        assert!(f1.exists() && f2.exists());

        let deleter = ScopedPermanentDeleter::new(temp_root).unwrap();
        let exec = execute_clean_with_deleter(&summary, &deleter);
        assert_eq!(exec.deleted_files, 2);
        assert_eq!(exec.freed_bytes, 460);
        assert!(!f1.exists() && !f2.exists());
    }

    #[test]
    fn precancelled_token_returns_cancelled_immediately() {
        let cancel = CancelToken::new();
        cancel.cancel();
        let env = MapEnvProvider::new();
        let res = scan_rules_with_progress(&[], false, &env, &cancel, &NoopProgressReporter);
        assert!(matches!(res, Err(CoreError::Cancelled)));

        let empty = CleanScanSummary {
            reports: Vec::new(),
            total_files: 0,
            total_bytes: 0,
            total_skipped: 0,
        };
        let exec_res = execute_clean_with_progress(
            &empty,
            &NoopDryRunDeleter,
            &env,
            &cancel,
            &NoopProgressReporter,
        );
        assert!(matches!(exec_res, Err(CoreError::Cancelled)));
    }

    #[cfg(windows)]
    #[test]
    fn locked_file_maps_to_not_immediately_completed_outcome() {
        use std::os::windows::fs::OpenOptionsExt;

        let dir = tempfile::tempdir().unwrap();
        let file_path = dir.path().join("locked.tmp");
        fs::write(&file_path, b"in use").unwrap();
        let _lock = fs::OpenOptions::new()
            .read(true)
            .write(true)
            .share_mode(0)
            .open(&file_path)
            .unwrap();

        assert!(is_file_locked(&file_path));

        let summary = CleanScanSummary {
            reports: vec![RuleScanReport {
                rule_id: "test.lock".to_string(),
                rule_name: "Lock Test".to_string(),
                category: RuleCategory::SystemTemp,
                risk: RiskLevel::Low,
                risk_tier: RiskTier::Safe,
                risk_note: "test".to_string(),
                allow_select_all: true,
                default_selected: true,
                matched_files: vec![MatchedFile {
                    rule_id: "test.lock".to_string(),
                    path: file_path.clone(),
                    size_bytes: 6,
                    modified_unix_secs: None,
                }],
                skipped: Vec::new(),
                total_bytes: 6,
            }],
            total_files: 1,
            total_bytes: 6,
            total_skipped: 0,
        };

        let deleter = ScopedPermanentDeleter::new(dir.path().to_path_buf()).unwrap();
        let exec = execute_clean_with_deleter(&summary, &deleter);
        assert_eq!(exec.deleted_files, 0);
        assert_eq!(exec.not_immediately_completed_files, 1);
        assert_eq!(
            exec.outcomes[0].kind,
            FileCleanOutcomeKind::NotImmediatelyCompleted
        );
    }

    #[test]
    fn exports_valid_reg_backup_with_escaping() {
        let entries = vec![
            RegistryOrphanEntry {
                scope: RegistryScanScope::MuiCache,
                hive: RegistryHive::Hkcu,
                view: RegistryView::Wow64_64,
                subkey: r"Software\Classes\Local Settings\MuiCache".to_string(),
                value_name: Some(r"C:\Apps\Demo\app.exe.FriendlyAppName".to_string()),
                referenced_path: r"C:\Apps\Demo\app.exe".to_string(),
                backup_value: RegistryBackupValue::String(r#"Demo "App" Path C:\Apps"#.to_string()),
                reason: "missing target".to_string(),
                source_label_zh: String::new(),
                reason_zh: String::new(),
                risk_tier: RiskTier::Safe,
                companion_values: Vec::new(),
            },
            RegistryOrphanEntry {
                scope: RegistryScanScope::SharedDlls,
                hive: RegistryHive::Hklm,
                view: RegistryView::Wow64_64,
                subkey: r"SOFTWARE\Microsoft\Windows\CurrentVersion\SharedDLLs".to_string(),
                value_name: Some(r"C:\Apps\Demo\lib.dll".to_string()),
                referenced_path: r"C:\Apps\Demo\lib.dll".to_string(),
                backup_value: RegistryBackupValue::Dword(1),
                reason: "missing dll".to_string(),
                source_label_zh: String::new(),
                reason_zh: String::new(),
                risk_tier: RiskTier::Caution,
                companion_values: Vec::new(),
            },
        ];

        let reg = export_reg_backup(&entries);
        assert!(reg.starts_with("Windows Registry Editor Version 5.00\r\n"));
        assert!(reg.contains(r#"[HKEY_CURRENT_USER\Software\Classes\Local Settings\MuiCache]"#));
        assert!(reg.contains(r#""C:\\Apps\\Demo\\app.exe.FriendlyAppName"="Demo \"App\" Path C:\\Apps""#));
        assert!(reg.contains(r#""C:\\Apps\\Demo\\lib.dll"=dword:00000001"#));
    }

    #[test]
    fn registry_cleanup_aborts_with_zero_deletes_when_backup_fails() {
        let dir = tempfile::tempdir().unwrap();
        // Passing an existing directory path forces atomic rename/write failure.
        let blocking_dir = dir.path().join("cannot_overwrite_dir.reg");
        fs::create_dir_all(&blocking_dir).unwrap();

        let entry = RegistryOrphanEntry {
            scope: RegistryScanScope::MuiCache,
            hive: RegistryHive::Hkcu,
            view: RegistryView::Wow64_64,
            subkey: r"Software\MuiCache".to_string(),
            value_name: Some("orphan".to_string()),
            referenced_path: r"C:\Missing\app.exe".to_string(),
            backup_value: RegistryBackupValue::String("Orphan".to_string()),
            reason: "test".to_string(),
            source_label_zh: String::new(),
            reason_zh: String::new(),
            risk_tier: RiskTier::Safe,
            companion_values: Vec::new(),
        };
        let backend = MockRegistryOrphanBackend {
            entries: vec![entry.clone()],
            ..Default::default()
        };

        let res = clean_registry_orphans_with_backup(
            &backend,
            std::slice::from_ref(&entry),
            &blocking_dir,
        );
        assert!(matches!(res, Err(CoreError::Snapshot { .. })));
        assert_eq!(backend.deleted_count(), 0);

        // With a valid backup file path, backup persists first and delete succeeds.
        let valid_backup = dir.path().join("backup.reg");
        let report = clean_registry_orphans_with_backup(&backend, &[entry], &valid_backup).unwrap();
        assert_eq!(report.deleted_count, 1);
        assert!(report.backup_bytes > 0);
        assert!(valid_backup.is_file());
        assert_eq!(backend.deleted_count(), 1);
    }

    #[test]
    fn scans_mock_registry_orphans_read_only() {
        let dir = tempfile::tempdir().unwrap();
        let existing = dir.path().join("exists.exe");
        fs::write(&existing, b"ok").unwrap();
        let missing = dir.path().join("missing.exe");

        let backend = MockRegistryOrphanBackend {
            entries: vec![
                RegistryOrphanEntry {
                    scope: RegistryScanScope::MuiCache,
                    hive: RegistryHive::Hkcu,
                    view: RegistryView::Wow64_64,
                    subkey: r"Software\MuiCache".to_string(),
                    value_name: Some("exists".to_string()),
                    referenced_path: existing.to_string_lossy().into_owned(),
                    backup_value: RegistryBackupValue::String("Exists".to_string()),
                    reason: "test".to_string(),
                    source_label_zh: String::new(),
                    reason_zh: String::new(),
                    risk_tier: RiskTier::Safe,
                    companion_values: Vec::new(),
                },
                RegistryOrphanEntry {
                    scope: RegistryScanScope::MuiCache,
                    hive: RegistryHive::Hkcu,
                    view: RegistryView::Wow64_64,
                    subkey: r"Software\MuiCache".to_string(),
                    value_name: Some("missing".to_string()),
                    referenced_path: missing.to_string_lossy().into_owned(),
                    backup_value: RegistryBackupValue::String("Missing".to_string()),
                    reason: "test".to_string(),
                    source_label_zh: String::new(),
                    reason_zh: String::new(),
                    risk_tier: RiskTier::Safe,
                    companion_values: Vec::new(),
                },
            ],
            ..Default::default()
        };

        let found = scan_registry_orphans(&backend, &[RegistryScanScope::MuiCache]).unwrap();
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].value_name.as_deref(), Some("missing"));
        assert_eq!(found[0].risk_tier, RiskTier::Safe);
        assert!(!found[0].source_label_zh.is_empty());
        assert!(!found[0].reason_zh.is_empty());
    }

    #[test]
    fn filtered_scan_returns_only_requested_categories() {
        let dir = tempfile::tempdir().unwrap();
        let sys_dir = dir.path().join("sys");
        let br_dir = dir.path().join("browser");
        fs::create_dir_all(&sys_dir).unwrap();
        fs::create_dir_all(&br_dir).unwrap();
        fs::write(sys_dir.join("a.tmp"), b"123").unwrap();
        fs::write(br_dir.join("b.cache"), b"12345").unwrap();

        let mut env = MapEnvProvider::new();
        env.insert("TEMP", dir.path().to_string_lossy().into_owned());

        let rules = vec![
            CleanRule {
                id: "sys.temp".to_string(),
                name: "Sys".to_string(),
                description: String::new(),
                category: RuleCategory::SystemTemp,
                risk: RiskLevel::Low,
                risk_tier: RiskTier::Safe,
                risk_note: "ok".to_string(),
                default_selected: true,
                enabled: true,
                paths: vec![r"%TEMP%\sys".to_string()],
                include_patterns: vec!["*".to_string()],
                exclude_patterns: vec![],
                min_age_days: 0,
                recursive: true,
            },
            CleanRule {
                id: "br.cache".to_string(),
                name: "Browser".to_string(),
                description: String::new(),
                category: RuleCategory::BrowserCache,
                risk: RiskLevel::Low,
                risk_tier: RiskTier::Safe,
                risk_note: "ok".to_string(),
                default_selected: true,
                enabled: true,
                paths: vec![r"%TEMP%\browser".to_string()],
                include_patterns: vec!["*".to_string()],
                exclude_patterns: vec![],
                min_age_days: 0,
                recursive: true,
            },
        ];

        let summary = scan_rules_filtered_with_progress(
            &rules,
            false,
            Some(&[RuleCategory::BrowserCache]),
            &env,
            &CancelToken::new(),
            &NoopProgressReporter,
        )
        .unwrap();
        assert_eq!(summary.reports.len(), 1);
        assert_eq!(summary.reports[0].rule_id, "br.cache");
        assert_eq!(summary.total_files, 1);
        assert_eq!(summary.total_bytes, 5);
    }

    #[test]
    fn batch_execution_groups_300_files_and_isolates_failures() {
        struct CountingBatchDeleter {
            batch_calls: Arc<Mutex<Vec<usize>>>,
            fail_name: String,
        }
        impl FileDeleter for CountingBatchDeleter {
            fn strategy(&self) -> DeleteStrategy {
                DeleteStrategy::Permanent
            }
            fn delete_file(&self, path: &Path) -> CoreResult<()> {
                if path.file_name().and_then(|n| n.to_str()) == Some(&self.fail_name) {
                    return Err(CoreError::Io(std::io::Error::from_raw_os_error(32)));
                }
                fs::remove_file(path)?;
                Ok(())
            }
            fn delete_files_batch(&self, paths: &[PathBuf]) -> Vec<CoreResult<()>> {
                self.batch_calls.lock().unwrap().push(paths.len());
                paths.iter().map(|p| self.delete_file(p)).collect()
            }
        }

        let dir = tempfile::tempdir().unwrap();
        let mut matched = Vec::new();
        for i in 0..305 {
            let p = dir.path().join(format!("f_{i:03}.tmp"));
            fs::write(&p, b"xy").unwrap();
            matched.push(MatchedFile {
                rule_id: "batch.safe".to_string(),
                path: p,
                size_bytes: 2,
                modified_unix_secs: None,
            });
        }
        let caution_file = dir.path().join("caution.tmp");
        fs::write(&caution_file, b"zz").unwrap();

        let summary = CleanScanSummary {
            reports: vec![
                RuleScanReport {
                    rule_id: "batch.safe".to_string(),
                    rule_name: "Safe".to_string(),
                    category: RuleCategory::SystemTemp,
                    risk: RiskLevel::Low,
                    risk_tier: RiskTier::Safe,
                    risk_note: "ok".to_string(),
                    allow_select_all: true,
                    default_selected: true,
                    matched_files: matched,
                    skipped: Vec::new(),
                    total_bytes: 610,
                },
                RuleScanReport {
                    rule_id: "batch.caution".to_string(),
                    rule_name: "Caution".to_string(),
                    category: RuleCategory::Custom,
                    risk: RiskLevel::High,
                    risk_tier: RiskTier::Caution,
                    risk_note: "warn".to_string(),
                    allow_select_all: false,
                    default_selected: false,
                    matched_files: vec![MatchedFile {
                        rule_id: "batch.caution".to_string(),
                        path: caution_file,
                        size_bytes: 2,
                        modified_unix_secs: None,
                    }],
                    skipped: Vec::new(),
                    total_bytes: 2,
                },
            ],
            total_files: 306,
            total_bytes: 612,
            total_skipped: 0,
        };

        let calls = Arc::new(Mutex::new(Vec::new()));
        let deleter = CountingBatchDeleter {
            batch_calls: Arc::clone(&calls),
            fail_name: "f_010.tmp".to_string(),
        };
        let opts = CleanerOptions {
            strategy: DeleteStrategy::Permanent,
            include_disabled_rules: false,
            allow_caution: false,
        };
        let exec = execute_clean_with_options(
            &summary,
            &deleter,
            &opts,
            &MapEnvProvider::new(),
            &CancelToken::new(),
            &NoopProgressReporter,
        )
        .unwrap();

        assert_eq!(*calls.lock().unwrap(), vec![256, 49]);
        assert_eq!(exec.deleted_files, 304);
        assert_eq!(exec.not_immediately_completed_files, 1);
        assert_eq!(exec.skipped_protected_files, 1);
        assert_eq!(exec.failed_files, 0);
        assert_eq!(exec.freed_bytes, 608);
    }

    #[test]
    fn shared_dlls_wow64_redirect_and_app_paths_companions_backup() {
        let dir = tempfile::tempdir().unwrap();
        let sys32 = dir.path().join("Windows").join("System32");
        let syswow = dir.path().join("Windows").join("SysWOW64");
        fs::create_dir_all(&sys32).unwrap();
        fs::create_dir_all(&syswow).unwrap();
        fs::write(syswow.join("demo32.dll"), b"dll").unwrap();

        let ref_sys32 = sys32.join("demo32.dll");
        assert!(!ref_sys32.exists());

        let app_entry = RegistryOrphanEntry {
            scope: RegistryScanScope::AppPaths,
            hive: RegistryHive::Hklm,
            view: RegistryView::Wow64_64,
            subkey: r"SOFTWARE\Microsoft\Windows\CurrentVersion\App Paths\demo.exe".to_string(),
            value_name: None,
            referenced_path: dir.path().join("missing_demo.exe").to_string_lossy().into_owned(),
            backup_value: RegistryBackupValue::String(r"C:\Missing\demo.exe".to_string()),
            reason: String::new(),
            source_label_zh: String::new(),
            reason_zh: String::new(),
            risk_tier: RiskTier::Moderate,
            companion_values: vec![
                ("Path".to_string(), RegistryBackupValue::String(r"C:\Missing".to_string())),
                ("UseUrl".to_string(), RegistryBackupValue::Dword(0)),
                ("Note".to_string(), RegistryBackupValue::String("v1".to_string())),
            ],
        };
        let dll_entry = RegistryOrphanEntry {
            scope: RegistryScanScope::SharedDlls,
            hive: RegistryHive::Hklm,
            view: RegistryView::Wow64_32,
            subkey: r"SOFTWARE\Microsoft\Windows\CurrentVersion\SharedDLLs".to_string(),
            value_name: Some(ref_sys32.to_string_lossy().into_owned()),
            referenced_path: ref_sys32.to_string_lossy().into_owned(),
            backup_value: RegistryBackupValue::Dword(1),
            reason: String::new(),
            source_label_zh: String::new(),
            reason_zh: String::new(),
            risk_tier: RiskTier::Caution,
            companion_values: Vec::new(),
        };
        let backend = MockRegistryOrphanBackend {
            entries: vec![dll_entry, app_entry],
            ..Default::default()
        };

        let found = scan_registry_orphans_with_env(
            &backend,
            &[RegistryScanScope::SharedDlls, RegistryScanScope::AppPaths],
            &MapEnvProvider::new(),
        )
        .unwrap();
        // `demo32.dll` exists under SysWOW64 -> NOT flagged; only the single consolidated AppPaths entry remains.
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].scope, RegistryScanScope::AppPaths);
        assert_eq!(found[0].companion_values.len(), 3);
        assert_eq!(found[0].risk_tier, RiskTier::Moderate);
        assert!(found[0].source_label_zh.contains("程序快捷路径"));

        let reg = export_reg_backup(&found);
        assert!(reg.contains(r#""Path"="C:\\Missing""#));
        assert!(reg.contains(r#""UseUrl"=dword:00000000"#));
        assert!(reg.contains(r#""Note"="v1""#));
    }

    #[test]
    fn utf16le_bom_reg_backup_wow64_injection_and_types() {
        let entry = RegistryOrphanEntry {
            scope: RegistryScanScope::AppPaths,
            hive: RegistryHive::Hklm,
            view: RegistryView::Wow64_32,
            subkey: r"SOFTWARE\Microsoft\Windows\CurrentVersion\App Paths\中文工具.exe".to_string(),
            value_name: None,
            referenced_path: r"C:\Missing\中文工具.exe".to_string(),
            backup_value: RegistryBackupValue::String(r"C:\Missing\中文工具.exe".to_string()),
            reason: String::new(),
            source_label_zh: String::new(),
            reason_zh: String::new(),
            risk_tier: RiskTier::Moderate,
            companion_values: vec![
                ("Size".to_string(), RegistryBackupValue::Qword(0x0102_0304_0506_0708)),
                (
                    "List".to_string(),
                    RegistryBackupValue::MultiString(vec!["a".to_string(), "b".to_string()]),
                ),
            ],
        };
        let reg = export_reg_backup(&[entry]);
        assert!(reg.contains(
            r"[HKEY_LOCAL_MACHINE\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\App Paths\中文工具.exe]"
        ));
        assert!(reg.contains(r#""Size"=hex(b):08,07,06,05,04,03,02,01"#));
        assert!(reg.contains(r#""List"=hex(7):61,00,00,00,62,00,00,00,00,00"#));

        let bytes = encode_reg_backup_utf16le_bom(&reg);
        assert!(bytes.starts_with(&[0xFF, 0xFE]));
        let units: Vec<u16> = bytes[2..]
            .as_chunks::<2>()
            .0
            .iter()
            .map(|c| u16::from_le_bytes(*c))
            .collect();
        let decoded = String::from_utf16_lossy(&units);
        assert!(decoded.contains("中文工具.exe"));
        assert!(decoded.contains("\r\n"));
        assert!(is_whitelisted_orphan_subkey(
            RegistryScanScope::AppPaths,
            RegistryHive::Hklm,
            r"SOFTWARE\Microsoft\Windows\CurrentVersion\App Paths\demo.exe"
        ));
        assert!(!is_whitelisted_orphan_subkey(
            RegistryScanScope::AppPaths,
            RegistryHive::Hkcu,
            r"SOFTWARE\Microsoft\Windows\CurrentVersion\App Paths\demo.exe"
        ));
        assert!(!is_whitelisted_orphan_subkey(
            RegistryScanScope::AppPaths,
            RegistryHive::Hklm,
            r"SOFTWARE\Microsoft\Windows\CurrentVersion\App Paths\a\b.exe"
        ));
    }

    #[test]
    fn batch_clean_does_not_report_deleted_when_file_remains_on_disk() {
        struct NoopFakeOkDeleter;
        impl FileDeleter for NoopFakeOkDeleter {
            fn strategy(&self) -> DeleteStrategy {
                DeleteStrategy::Permanent
            }
            fn delete_file(&self, _path: &Path) -> CoreResult<()> {
                Ok(())
            }
        }

        let dir = tempfile::tempdir().unwrap();
        let f = dir.path().join("still_here.tmp");
        fs::write(&f, b"data").unwrap();
        let summary = CleanScanSummary {
            reports: vec![RuleScanReport {
                rule_id: "test.ghost".to_string(),
                rule_name: "Ghost".to_string(),
                category: RuleCategory::SystemTemp,
                risk: RiskLevel::Low,
                risk_tier: RiskTier::Safe,
                risk_note: "test".to_string(),
                allow_select_all: true,
                default_selected: true,
                matched_files: vec![MatchedFile {
                    rule_id: "test.ghost".to_string(),
                    path: f.clone(),
                    size_bytes: 4,
                    modified_unix_secs: None,
                }],
                skipped: Vec::new(),
                total_bytes: 4,
            }],
            total_files: 1,
            total_bytes: 4,
            total_skipped: 0,
        };
        let rep = execute_clean_with_deleter(&summary, &NoopFakeOkDeleter);
        assert_eq!(rep.deleted_files, 0);
        assert_eq!(rep.freed_bytes, 0);
        assert_eq!(rep.failed_files, 1);
        assert!(f.is_file());
    }

    #[test]
    fn min_age_skips_future_mtime_and_bare_glob_matches_filename_only() {
        let dir = tempfile::tempdir().unwrap();
        let sub = dir.path().join("subdir");
        fs::create_dir_all(&sub).unwrap();
        let keep = sub.join("keep.txt");
        fs::write(&keep, b"abc").unwrap();
        let future = dir.path().join("future.tmp");
        fs::write(&future, b"xyz").unwrap();
        let future_time = SystemTime::now() + Duration::from_secs(3600);
        fs::OpenOptions::new()
            .write(true)
            .open(&future)
            .unwrap()
            .set_modified(future_time)
            .unwrap();

        let mut env = MapEnvProvider::new();
        env.insert("TEMP", dir.path().to_string_lossy().into_owned());
        let rules = vec![
            CleanRule {
                id: "test.glob".to_string(),
                name: "Glob".to_string(),
                description: String::new(),
                category: RuleCategory::SystemTemp,
                risk: RiskLevel::Low,
                risk_tier: RiskTier::Safe,
                risk_note: "test".to_string(),
                default_selected: true,
                enabled: true,
                paths: vec!["%TEMP%".to_string()],
                include_patterns: vec!["sub*".to_string()],
                exclude_patterns: vec![],
                min_age_days: 0,
                recursive: true,
            },
            CleanRule {
                id: "test.age".to_string(),
                name: "Age".to_string(),
                description: String::new(),
                category: RuleCategory::SystemTemp,
                risk: RiskLevel::Low,
                risk_tier: RiskTier::Safe,
                risk_note: "test".to_string(),
                default_selected: true,
                enabled: true,
                paths: vec!["%TEMP%".to_string()],
                include_patterns: vec!["*.tmp".to_string()],
                exclude_patterns: vec![],
                min_age_days: 1,
                recursive: false,
            },
        ];
        let summary = scan_rules_with_env(&rules, false, &env);
        assert_eq!(summary.total_files, 0);
        assert!(!matches_any_pattern(&["sub*".to_string()], "keep.txt", "subdir/keep.txt"));
        assert!(matches_any_pattern(&["sub*/*".to_string()], "keep.txt", "subdir/keep.txt"));
    }

    #[test]
    fn clean_registry_orphans_surfaces_permission_denied_when_all_fail() {
        struct DeniedOrphanBackend {
            allow_subkey: Option<String>,
        }
        impl RegistryOrphanBackend for DeniedOrphanBackend {
            fn read_scope_entries(&self, _scope: RegistryScanScope) -> CoreResult<Vec<RegistryOrphanEntry>> {
                Ok(Vec::new())
            }
            fn delete_orphan_entry(&self, entry: &RegistryOrphanEntry) -> CoreResult<()> {
                if self.allow_subkey.as_deref() == Some(entry.subkey.as_str()) {
                    return Ok(());
                }
                Err(CoreError::Win32 {
                    api: "RegDeleteValueW",
                    code: 5,
                    message: "Access is denied".to_string(),
                })
            }
        }

        let dir = tempfile::tempdir().unwrap();
        let entry1 = RegistryOrphanEntry {
            scope: RegistryScanScope::AppPaths,
            hive: RegistryHive::Hklm,
            view: RegistryView::Wow64_64,
            subkey: r"SOFTWARE\Microsoft\Windows\CurrentVersion\App Paths\a.exe".to_string(),
            value_name: None,
            referenced_path: r"C:\Missing\a.exe".to_string(),
            backup_value: RegistryBackupValue::String(r"C:\Missing\a.exe".to_string()),
            reason: "missing".to_string(),
            source_label_zh: String::new(),
            reason_zh: String::new(),
            risk_tier: RiskTier::Moderate,
            companion_values: Vec::new(),
        };
        let entry2 = RegistryOrphanEntry {
            subkey: r"SOFTWARE\Microsoft\Windows\CurrentVersion\App Paths\b.exe".to_string(),
            ..entry1.clone()
        };

        let all_denied = DeniedOrphanBackend { allow_subkey: None };
        let err = clean_registry_orphans_with_backup(
            &all_denied,
            std::slice::from_ref(&entry1),
            &dir.path().join("all_denied.reg"),
        )
        .unwrap_err();
        assert_eq!(err.code(), "PERMISSION_DENIED");

        let partial = DeniedOrphanBackend {
            allow_subkey: Some(entry1.subkey.clone()),
        };
        let rep = clean_registry_orphans_with_backup(
            &partial,
            &[entry1, entry2],
            &dir.path().join("partial.reg"),
        )
        .unwrap();
        assert_eq!(rep.deleted_count, 1);
        assert_eq!(rep.failed_count, 1);
    }

    #[test]
    fn execute_clean_backfills_rule_id_on_all_outcomes() {
        let dir = tempfile::tempdir().unwrap();
        let f_ok = dir.path().join("ok.tmp");
        let f_caution = dir.path().join("caution.tmp");
        fs::write(&f_ok, b"abc").unwrap();
        fs::write(&f_caution, b"def").unwrap();

        let summary = CleanScanSummary {
            reports: vec![
                RuleScanReport {
                    rule_id: "rule.safe".to_string(),
                    rule_name: "Safe".to_string(),
                    category: RuleCategory::SystemTemp,
                    risk: RiskLevel::Low,
                    risk_tier: RiskTier::Safe,
                    risk_note: String::new(),
                    allow_select_all: true,
                    default_selected: true,
                    matched_files: vec![MatchedFile {
                        rule_id: String::new(),
                        path: f_ok,
                        size_bytes: 3,
                        modified_unix_secs: None,
                    }],
                    skipped: Vec::new(),
                    total_bytes: 3,
                },
                RuleScanReport {
                    rule_id: "rule.caution".to_string(),
                    rule_name: "Caution".to_string(),
                    category: RuleCategory::Custom,
                    risk: RiskLevel::High,
                    risk_tier: RiskTier::Caution,
                    risk_note: String::new(),
                    allow_select_all: false,
                    default_selected: false,
                    matched_files: vec![MatchedFile {
                        rule_id: String::new(),
                        path: f_caution,
                        size_bytes: 3,
                        modified_unix_secs: None,
                    }],
                    skipped: Vec::new(),
                    total_bytes: 3,
                },
            ],
            total_files: 2,
            total_bytes: 6,
            total_skipped: 0,
        };

        let deleter = ScopedPermanentDeleter::new(dir.path().to_path_buf()).unwrap();
        let report = execute_clean_with_options(
            &summary,
            &deleter,
            &CleanerOptions {
                strategy: DeleteStrategy::Permanent,
                include_disabled_rules: false,
                allow_caution: false,
            },
            &crate::safety::MapEnvProvider::new(),
            &CancelToken::new(),
            &NoopProgressReporter,
        )
        .unwrap();
        assert_eq!(report.outcomes.len(), 2);
        let safe_out = report
            .outcomes
            .iter()
            .find(|o| o.rule_id == "rule.safe")
            .expect("rule.safe outcome missing");
        let caution_out = report
            .outcomes
            .iter()
            .find(|o| o.rule_id == "rule.caution")
            .expect("rule.caution outcome missing");
        assert_eq!(safe_out.kind, FileCleanOutcomeKind::Deleted);
        assert_eq!(caution_out.kind, FileCleanOutcomeKind::SkippedProtected);
    }

    #[test]
    fn dry_run_strategy_overrides_deleter_and_mismatch_errors() {
        let dir = tempfile::tempdir().unwrap();
        let f = dir.path().join("stay.tmp");
        fs::write(&f, b"keep").unwrap();
        let summary = CleanScanSummary {
            reports: vec![RuleScanReport {
                rule_id: "r.dry".to_string(),
                rule_name: "Dry".to_string(),
                category: RuleCategory::SystemTemp,
                risk: RiskLevel::Low,
                risk_tier: RiskTier::Safe,
                risk_note: String::new(),
                allow_select_all: true,
                default_selected: true,
                matched_files: vec![MatchedFile {
                    rule_id: "r.dry".to_string(),
                    path: f.clone(),
                    size_bytes: 4,
                    modified_unix_secs: None,
                }],
                skipped: Vec::new(),
                total_bytes: 4,
            }],
            total_files: 1,
            total_bytes: 4,
            total_skipped: 0,
        };
        let deleter = ScopedPermanentDeleter::new(dir.path().to_path_buf()).unwrap();
        let rep = execute_clean_with_options(
            &summary,
            &deleter,
            &CleanerOptions {
                strategy: DeleteStrategy::DryRun,
                include_disabled_rules: false,
                allow_caution: false,
            },
            &MapEnvProvider::new(),
            &CancelToken::new(),
            &NoopProgressReporter,
        )
        .unwrap();
        assert_eq!(rep.strategy, DeleteStrategy::DryRun);
        assert_eq!(rep.deleted_files, 0);
        assert!(f.is_file());

        let mismatch = execute_clean_with_options(
            &summary,
            &deleter,
            &CleanerOptions {
                strategy: DeleteStrategy::RecycleBin,
                include_disabled_rules: false,
                allow_caution: false,
            },
            &MapEnvProvider::new(),
            &CancelToken::new(),
            &NoopProgressReporter,
        );
        assert!(mismatch.is_err());

        // `REG_SZ` with CR/LF exports losslessly as `hex(1):`.
        let line = format_reg_backup_value_line(
            Some("Note"),
            &RegistryBackupValue::String("a\nb".to_string()),
        );
        assert!(line.starts_with("\"Note\"=hex(1):"));
        assert!(!is_whitelisted_orphan_subkey(
            RegistryScanScope::AppPaths,
            RegistryHive::Hklm,
            r"SOFTWARE\Microsoft\Windows\CurrentVersion\App Paths\bad]key"
        ));
    }

    #[test]
    fn controlled_single_level_wildcard_expands_and_skips_junctions_and_globstar() {
        let dir = tempfile::tempdir().unwrap();
        let ud = dir.path().join("User Data");
        let p1 = ud.join("Profile 1").join("Cache");
        let p2 = ud.join("Profile 2").join("Cache");
        let outside = dir.path().join("Outside").join("Cache");
        fs::create_dir_all(&p1).unwrap();
        fs::create_dir_all(&p2).unwrap();
        fs::create_dir_all(&outside).unwrap();
        fs::write(p1.join("a.bin"), b"123").unwrap();
        fs::write(p2.join("b.bin"), b"4567").unwrap();
        fs::write(outside.join("secret.bin"), b"99999").unwrap();

        let junction = ud.join("Profile 99");
        #[cfg(windows)]
        {
            let _ = std::process::Command::new("cmd")
                .args([
                    "/c",
                    "mklink",
                    "/J",
                    &junction.to_string_lossy(),
                    &dir.path().join("Outside").to_string_lossy(),
                ])
                .output();
        }
        let _ = &junction;

        assert!(expand_controlled_wildcard_path(&ud.join("**").join("Cache")).is_err());
        assert!(expand_controlled_wildcard_path(&ud.join("*").join("Cache")).is_err());
        assert!(expand_controlled_wildcard_path(&ud.join("Profile ?").join("Cache")).is_err());

        let mut env = MapEnvProvider::new();
        env.insert("LOCALAPPDATA", dir.path().to_string_lossy().into_owned());
        let rule = CleanRule {
            id: "test.wildcard".to_string(),
            name: "Wildcard".to_string(),
            description: String::new(),
            category: RuleCategory::BrowserCache,
            risk: RiskLevel::Low,
            risk_tier: RiskTier::Safe,
            risk_note: "test".to_string(),
            default_selected: true,
            enabled: true,
            paths: vec![r"%LOCALAPPDATA%\User Data\Profile *\Cache".to_string()],
            include_patterns: vec!["*".to_string()],
            exclude_patterns: vec![],
            min_age_days: 0,
            recursive: true,
        };
        let summary = scan_rules_with_env(&[rule], false, &env);
        assert_eq!(summary.total_files, 2);
        assert_eq!(summary.total_bytes, 7);
        assert!(summary.reports[0]
            .matched_files
            .iter()
            .all(|f| !f.path.to_string_lossy().contains("secret.bin")));
    }

    #[test]
    fn windows_update_activity_guard_detects_active_service_or_recent_write() {
        let dir = tempfile::tempdir().unwrap();
        let dl = dir.path().join("SoftwareDistribution").join("Download");
        fs::create_dir_all(&dl).unwrap();
        let now = SystemTime::now();

        assert!(is_windows_update_active_with(true, Some(dir.path()), now));
        assert!(!is_windows_update_active_with(false, Some(dir.path()), now));

        fs::write(dl.join("fresh.cab"), b"cab").unwrap();
        let now_after = SystemTime::now();
        assert!(is_windows_update_active_with(false, Some(dir.path()), now_after));

        // Guarded rule skips with explicit Chinese message when `wu_active == true`.
        let rule = CleanRule {
            id: "system.windows_update_cache".to_string(),
            name: "WU Cache".to_string(),
            description: String::new(),
            category: RuleCategory::SystemTemp,
            risk: RiskLevel::Low,
            risk_tier: RiskTier::Safe,
            risk_note: "test".to_string(),
            default_selected: true,
            enabled: true,
            paths: vec![r"%WINDIR%\SoftwareDistribution\Download".to_string()],
            include_patterns: vec!["*".to_string()],
            exclude_patterns: vec![],
            min_age_days: 1,
            recursive: true,
        };
        let mut env = MapEnvProvider::new();
        env.insert("WINDIR", dir.path().to_string_lossy().into_owned());
        let safety = SafetyContext::from_env(&env);
        let rep = scan_single_rule(
            &rule,
            &safety,
            true,
            &CancelToken::new(),
            &AtomicU64::new(0),
            &AtomicU64::new(0),
            &NoopProgressReporter,
        )
        .unwrap();
        assert!(rep.matched_files.is_empty());
        assert_eq!(rep.skipped.len(), 1);
        assert_eq!(rep.skipped[0].reason, SkipReason::Locked);
        assert!(rep.skipped[0].detail.contains("检测到 Windows 更新正在进行"));
    }

    #[test]
    fn wildcard_expansion_sorts_case_insensitively_before_truncating() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().join("Profiles");
        for name in [
            "unrelated_01",
            "unrelated_02",
            "profile_b",
            "Profile_A",
            "PROFILE_c",
        ] {
            fs::create_dir_all(root.join(name).join("Cache")).unwrap();
        }
        let pattern = root.join("profile_*").join("Cache");
        let all = expand_controlled_wildcard_path_with_limit(&pattern, 10).unwrap();
        let all_parents: Vec<String> = all
            .iter()
            .map(|p| {
                p.parent()
                    .unwrap()
                    .file_name()
                    .unwrap()
                    .to_string_lossy()
                    .into_owned()
            })
            .collect();
        assert_eq!(all_parents, vec!["Profile_A", "profile_b", "PROFILE_c"]);

        let capped = expand_controlled_wildcard_path_with_limit(&pattern, 2).unwrap();
        let capped_parents: Vec<String> = capped
            .iter()
            .map(|p| {
                p.parent()
                    .unwrap()
                    .file_name()
                    .unwrap()
                    .to_string_lossy()
                    .into_owned()
            })
            .collect();
        assert_eq!(capped_parents, vec!["Profile_A", "profile_b"]);
    }

    #[test]
    fn protected_risk_is_never_bypassed_by_allow_caution() {
        let dir = tempfile::tempdir().unwrap();
        let target = dir.path().join("protected.tmp");
        fs::write(&target, b"keep").unwrap();

        let summary = CleanScanSummary {
            reports: vec![RuleScanReport {
                rule_id: "rule.protected".to_string(),
                rule_name: "Protected".to_string(),
                category: RuleCategory::Custom,
                risk: RiskLevel::Protected,
                risk_tier: RiskTier::Caution,
                risk_note: "never delete".to_string(),
                allow_select_all: false,
                default_selected: false,
                matched_files: vec![MatchedFile {
                    rule_id: "rule.protected".to_string(),
                    path: target.clone(),
                    size_bytes: 4,
                    modified_unix_secs: None,
                }],
                skipped: Vec::new(),
                total_bytes: 4,
            }],
            total_files: 1,
            total_bytes: 4,
            total_skipped: 0,
        };
        let deleter = ScopedPermanentDeleter::new(dir.path().to_path_buf()).unwrap();
        let report = execute_clean_with_options(
            &summary,
            &deleter,
            &CleanerOptions {
                strategy: DeleteStrategy::Permanent,
                include_disabled_rules: false,
                allow_caution: true,
            },
            &MapEnvProvider::new(),
            &CancelToken::new(),
            &NoopProgressReporter,
        )
        .unwrap();
        assert_eq!(report.deleted_files, 0);
        assert_eq!(report.skipped_protected_files, 1);
        assert_eq!(
            report.outcomes[0].kind,
            FileCleanOutcomeKind::SkippedProtected
        );
        assert!(target.is_file());
    }

    #[test]
    fn cross_rule_dedup_prevents_double_counting_temp_and_windir_temp() {
        let dir = tempfile::tempdir().unwrap();
        let shared_tmp = dir.path().join("SharedTemp");
        fs::create_dir_all(&shared_tmp).unwrap();
        fs::write(shared_tmp.join("dup.tmp"), vec![1u8; 100]).unwrap();

        let mut env = MapEnvProvider::new();
        env.insert("TEMP", shared_tmp.to_string_lossy().into_owned())
            .insert("WINDIR", dir.path().to_string_lossy().into_owned());
        let rules = vec![
            CleanRule {
                id: "system.user_temp".to_string(),
                name: "User Temp".to_string(),
                description: String::new(),
                category: RuleCategory::SystemTemp,
                risk: RiskLevel::Low,
                risk_tier: RiskTier::Safe,
                risk_note: "ok".to_string(),
                default_selected: true,
                enabled: true,
                paths: vec!["%TEMP%".to_string()],
                include_patterns: vec!["*".to_string()],
                exclude_patterns: vec![],
                min_age_days: 0,
                recursive: true,
            },
            CleanRule {
                id: "system.windir_temp".to_string(),
                name: "Windir Temp".to_string(),
                description: String::new(),
                category: RuleCategory::SystemTemp,
                risk: RiskLevel::Low,
                risk_tier: RiskTier::Safe,
                risk_note: "ok".to_string(),
                default_selected: true,
                enabled: true,
                paths: vec![r"%WINDIR%\SharedTemp".to_string()],
                include_patterns: vec!["*".to_string()],
                exclude_patterns: vec![],
                min_age_days: 0,
                recursive: true,
            },
        ];
        let summary = scan_rules_with_env(&rules, false, &env);
        assert_eq!(summary.total_files, 1);
        assert_eq!(summary.total_bytes, 100);
    }

    #[test]
    fn wu_guard_handles_path_match_reboot_required_subdir_write_and_future_mtime() {
        let dir = tempfile::tempdir().unwrap();
        let dl_sub = dir
            .path()
            .join("SoftwareDistribution")
            .join("Download")
            .join("pkg_dir");
        fs::create_dir_all(&dl_sub).unwrap();
        let now = SystemTime::now();

        assert!(is_windows_update_guarded_path_str(
            r"C:\Windows\SoftwareDistribution\Download\item.cab"
        ));
        assert!(is_windows_update_guarded_path_str(
            r"C:\Windows\SoftwareDistribution\DeliveryOptimization\item.bin"
        ));
        assert!(is_windows_update_active_with_flags(
            false,
            true,
            Some(dir.path()),
            now
        ));

        let nested = dl_sub.join("fresh.esd");
        fs::write(&nested, b"esd").unwrap();
        assert!(is_windows_update_active_with_flags(
            false,
            false,
            Some(dir.path()),
            SystemTime::now()
        ));

        let future = SystemTime::now() + Duration::from_secs(7200);
        assert!(is_recent_or_future_mtime(
            future,
            SystemTime::now(),
            WINDOWS_UPDATE_RECENT_WINDOW
        ));

        let custom_rule = CleanRule {
            id: "custom.wu_alias".to_string(),
            name: "Custom WU".to_string(),
            description: String::new(),
            category: RuleCategory::Custom,
            risk: RiskLevel::Low,
            risk_tier: RiskTier::Safe,
            risk_note: "test".to_string(),
            default_selected: true,
            enabled: true,
            paths: vec![r"%WINDIR%\SoftwareDistribution\Download".to_string()],
            include_patterns: vec!["*".to_string()],
            exclude_patterns: vec![],
            min_age_days: 0,
            recursive: true,
        };
        let mut env = MapEnvProvider::new();
        env.insert("WINDIR", dir.path().to_string_lossy().into_owned());
        let safety = SafetyContext::from_env(&env);
        assert!(rule_touches_windows_update(&custom_rule, &safety));
        let rep = scan_single_rule(
            &custom_rule,
            &safety,
            true,
            &CancelToken::new(),
            &AtomicU64::new(0),
            &AtomicU64::new(0),
            &NoopProgressReporter,
        )
        .unwrap();
        assert!(rep.matched_files.is_empty());
        assert_eq!(rep.skipped[0].reason, SkipReason::Locked);
    }

    #[test]
    fn batch_single_item_retry_checks_cancel_token() {
        struct CancelDuringBatchSession {
            cancel: CancelToken,
            single_calls: usize,
        }
        impl BatchDeleteSession for CancelDuringBatchSession {
            fn delete_prevalidated_batch(&mut self, paths: &[PathBuf]) -> Vec<CoreResult<()>> {
                self.cancel.cancel();
                paths
                    .iter()
                    .map(|_| Err(CoreError::Other("transient batch fail".to_string())))
                    .collect()
            }
            fn delete_prevalidated_single(&mut self, _path: &Path) -> CoreResult<()> {
                self.single_calls += 1;
                Ok(())
            }
        }

        let dir = tempfile::tempdir().unwrap();
        let f1 = dir.path().join("a.tmp");
        let f2 = dir.path().join("b.tmp");
        fs::write(&f1, b"1").unwrap();
        fs::write(&f2, b"2").unwrap();
        let m1 = MatchedFile {
            rule_id: "r".to_string(),
            path: f1.clone(),
            size_bytes: 1,
            modified_unix_secs: None,
        };
        let m2 = MatchedFile {
            rule_id: "r".to_string(),
            path: f2.clone(),
            size_bytes: 1,
            modified_unix_secs: None,
        };
        let mut batch = vec![("r", &m1, f1), ("r", &m2, f2)];
        let cancel = CancelToken::new();
        let mut session = CancelDuringBatchSession {
            cancel: cancel.clone(),
            single_calls: 0,
        };
        let mut acc = CleanExecState {
            deleted_files: 0,
            not_immediately_completed_files: 0,
            skipped_protected_files: 0,
            failed_files: 0,
            freed_bytes: 0,
            processed: 0,
            outcomes: Vec::new(),
            skipped: Vec::new(),
        };
        let res = flush_clean_batch(&mut batch, &mut session, &mut acc, 2, &cancel, &NoopProgressReporter);
        assert!(matches!(res, Err(CoreError::Cancelled)));
        assert_eq!(session.single_calls, 0);
    }
}
