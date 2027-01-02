//! All 90 Tauri IPC commands bridging `rcleaner_core` to the React UI.
//!
//! Long-running scans and mutations always execute inside `tokio::task::spawn_blocking`
//! and cooperate with `AppState`'s `CancelToken` registry, caches, allowlists, and
//! throttled progress emitter.

use std::collections::HashMap;
use std::fs;
use std::path::{Component, Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Duration;

use rcleaner_core::{
    analyze_ai_model_space as core_analyze_ai_model_space,
    analyze_disk_with_tree as core_analyze_disk_with_tree,
    analyze_old_drivers as core_analyze_old_drivers,
    analyze_winsxs_component_store as core_analyze_winsxs_component_store,
    apply_profile as core_apply_profile,
    atomic_write_bytes, beautify_uwp_display_name, build_driver_delete_command,
    build_driver_export_command, build_optimizer_app_cards, build_uninstall_invocation,
    clean_post_uninstall_leftovers_with_backup as core_clean_post_uninstall_leftovers,
    clean_registry_orphans_with_backup as core_clean_registry_orphans,
    clean_winsxs_component_store as core_clean_winsxs_component_store,
    compute_disk_deltas as core_compute_disk_deltas,
    decode_windows_console_output,
    disable_this_pc_entries_with_backup as core_disable_this_pc_entries,
    disk_analyzer::try_diff_disk_snapshots as core_try_diff_disk_snapshots,
    empty_recycle_bin as core_empty_recycle_bin,
    execute_clean_with_options, execute_uninstall_and_wait as core_execute_uninstall_and_wait,
    execute_uninstall_invocation_and_wait as core_execute_uninstall_invocation_and_wait,
    find_duplicates_with_progress as core_find_duplicates,
    format_disk_health_text_report as core_format_disk_health_text_report,
    group_startup_items,
    inspect_backup_storage as core_inspect_backup_storage,
    inspect_disks_health as core_inspect_disks_health,
    inspect_hibernation_status as core_inspect_hibernation_status,
    inspect_legacy_windows_installations as core_inspect_legacy_windows_installations,
    inspect_recycle_bin as core_inspect_recycle_bin,
    inspect_windows_search_db as core_inspect_windows_search_db,
    invalidate_cached_winsxs_analysis as core_invalidate_cached_winsxs_analysis,
    is_uwp_startup_item,
    list_available_upgrades_cancellable, list_local_drives as core_list_local_drives,
    load_active_sleep_snapshots,
    load_cached_winsxs_analysis as core_load_cached_winsxs_analysis,
    load_disk_health_ledger as core_load_disk_health_ledger,
    load_disk_snapshot, load_optimizer_exclusions, load_snapshot,
    normalize_windows_like_path, optimizer_exclusions_path, parse_uwp_startup_id,
    preview_leftovers_with_env, purge_backup_storage as core_purge_backup_storage,
    rebuild_windows_search_index_with_options as core_rebuild_windows_search_index_with_options,
    reconcile_winget_upgrade_versions,
    record_disk_health_snapshots as core_record_disk_health_snapshots,
    remove_broken_uninstall_entry_with_backup as core_remove_broken_uninstall_entry,
    restore_backed_up_driver as core_restore_backed_up_driver,
    rollback_snapshot, run_batch_upgrades_cancellable, run_health_check_owned,
    sample_processes_once_cancellable,
    save_cached_winsxs_analysis as core_save_cached_winsxs_analysis,
    save_disk_snapshot_atomic,
    save_optimizer_exclusions_atomic, scan_ai_caches as core_scan_ai_caches,
    scan_post_uninstall_leftovers as core_scan_post_uninstall_leftovers,
    scan_registry_orphans_with_env, scan_rules_filtered_with_progress, scan_rules_with_progress,
    scan_social_data as core_scan_social_data,
    set_disk_tbw_budget as core_set_disk_tbw_budget,
    set_hibernation_enabled as core_set_hibernation_enabled,
    sleep_optimizer_app as core_sleep_optimizer_app,
    unix_timestamp_secs, validate_existing_file_for_deletion_with,
    wake_optimizer_app as core_wake_optimizer_app,
    wake_optimizer_app_card as core_wake_optimizer_app_card, AiCacheReport, AiModelSpaceReport,
    AiStorageScanOptions, AppGroup, AppPaths, AppSleepReport, ApplyProfileReport,
    BackupPurgeReport, BackupPurgeScope, BackupStorageSummary, BatchUpgradeReport, BrowserKind,
    BrowserRunningStatus, CleanExecutionReport, CleanScanSummary, CleanerOptions,
    ContextMenuClassicItem, CoreError, CoreResult, DeepFileLeftover, DeepLeftoverCleanReport,
    DeepLeftoverScanReport, DeepRegistryLeftover, DeleteStrategy, DiskDeltaInterval,
    DiskDiffReport, DiskHealthLedger, DiskHealthReport, DiskHealthSnapshot, DiskScanOptions,
    DiskScanReport, DiskSnapshot, DiskTreeChildrenPage, DriverAnalysisReport, DuplicateScanOptions,
    DuplicateScanReport, EnvProvider, ExtensionInfo, FileCleanOutcomeKind, FileDeleter,
    HealthCheckConfig, HealthCheckReport, HibernationStatus, HibernationToggleReport,
    InstalledApp, InstalledAppHint, LeftoverCandidate, LegacyWindowsReport,
    LocalDriveInfo, MatchedFile, MemoryCleanOptions, MemoryCleanReport, MemorySnapshot,
    NoopDryRunDeleter, NoopProgressReporter, OptimizerAppCard, OptimizerAppStatus,
    OptimizerExclusions, PhysicalDiskHealth, ProcessMetric,
    ProgressEvent, ProgressReporter, ProgressStage, RecycleBinDeleter, RecycleBinEmptyReport,
    RecycleBinSummary, RegistryCleanReport,
    RegistryHive, RegistryOrphanEntry, RegistryScanScope, RiskLevel, RiskTier, RollbackReport,
    RuleCategory, RuleEngine, RuleScanReport, SafetyContext, SceneProfile, SearchDbStatus,
    SearchIndexRebuildOptions, SearchIndexRebuildReport, ShellNewItem, SocialScanReport,
    StartupItem, StartupSourceKind, StateSnapshot, SystemCommandSpec, ThisPcDisableReport,
    ThisPcNamespaceEntry, UninstallExecOptions, UninstallInvocation, Win11ClassicMenuStatus,
    WinGetUpgradeItem, WinSxSAnalysisReport, WinSxSCleanReport,
    DEFAULT_SEARCH_DB_BLOAT_THRESHOLD_BYTES,
};
use serde::{Deserialize, Serialize};
use tauri::{AppHandle, Manager, State};

use crate::app_prefs::{
    app_preferences_path, save_app_preferences_atomic, AppPreferences,
};
use crate::browser_ops::{close_browsers_gracefully, CloseBrowserReport};
use crate::icon_util::{
    beautify_optimizer_display_name, resolve_installed_app_icon_source,
    resolve_startup_icon_source,
};
use crate::memory_worker::{
    memory_settings_path, parse_hotkey, save_memory_settings_atomic, MemoryCleanerSettings,
};
use crate::privilege::{
    is_current_process_elevated, query_privilege_status, relaunch_as_admin_impl, PrivilegeStatus,
};
use crate::skip_uac::{query_skip_uac_status, set_skip_uac_enabled as apply_skip_uac, SkipUacStatus};
use crate::state::{
    normalize_app_match_key, AppState, CacheInvalidationMask, TauriProgressReporter,
};
use crate::updater::{
    check_github_latest_release, validate_github_release_url, AppUpdateCheckResult,
};

static UNIQUE_SEQ: AtomicU64 = AtomicU64::new(1);

pub(crate) const MAX_BATCH_VEC_LEN: usize = 50_000;
const MAX_SNAPSHOT_LABEL_CHARS: usize = 120;
const MAX_SNAPSHOT_DIR_SIZES: usize = 200_000;
const MAX_PICK_DIRECTORY_TITLE_CHARS: usize = 120;
const MAX_CLSID_DISPLAY_LABEL_CHARS: usize = 160;
const MAX_TASK_ID_LEN: usize = 128;

fn ensure_batch_len(len: usize, label: &str) -> CoreResult<()> {
    if len > MAX_BATCH_VEC_LEN {
        return Err(CoreError::Other(format!(
            "{label}数量超出上限（{len} > {MAX_BATCH_VEC_LEN}）"
        )));
    }
    Ok(())
}

fn next_unique_seq() -> u64 {
    UNIQUE_SEQ.fetch_add(1, Ordering::Relaxed)
}

/// Complete list of all 90 registered IPC command names (verified by unit test).
#[cfg(test)]
pub const REGISTERED_COMMAND_NAMES: [&str; 90] = [
    // Task, storage & privilege (4)
    "cancel_task",
    "get_app_paths",
    "get_privilege_status",
    "relaunch_as_admin",
    // Health check (2)
    "run_health_check",
    "execute_health_check_clean",
    // Cleaner & registry (6)
    "scan_custom_clean",
    "scan_system_and_ai",
    "scan_browser_caches",
    "execute_custom_clean",
    "scan_registry_orphans",
    "clean_registry_orphans_with_backup",
    // Browsers read-only inspection + safe graceful close (2)
    "inspect_browsers",
    "close_browser_processes",
    // Social & AI (3)
    "scan_social_data",
    "scan_ai_caches",
    "analyze_ai_model_space",
    // Startup & optimizer (12)
    "list_startup_items",
    "set_startup_item_enabled",
    "scan_optimizer_groups",
    "sample_processes_once",
    "list_optimizer_snapshots",
    "apply_scene_profile",
    "rollback_optimizer_snapshot",
    "list_optimizer_apps",
    "sleep_optimizer_app",
    "wake_optimizer_app",
    "wake_all_optimizer_apps",
    "set_optimizer_app_excluded",
    // Disk analyzer, health, ledger, tree drill-down & shell reveal (14)
    "list_local_drives",
    "analyze_disk",
    "get_disk_tree_children",
    "open_in_explorer",
    "pick_directory",
    "list_disk_snapshots",
    "save_disk_snapshot",
    "diff_disk_snapshots",
    "inspect_disks_health",
    "load_disk_health_ledger",
    "record_disk_health_snapshot",
    "set_disk_tbw_budget",
    "format_disk_health_text_report",
    "recycle_disk_top_files",
    // Duplicates, uninstaller, post-uninstall leftovers & WinGet (11)
    "find_duplicates",
    "clean_duplicates",
    "list_installed_apps",
    "preview_app_leftovers",
    "run_uninstall_app",
    "run_uninstall_and_wait",
    "remove_broken_uninstall_entry",
    "scan_post_uninstall_leftovers",
    "clean_post_uninstall_leftovers",
    "list_winget_upgrades",
    "run_winget_batch_upgrades",
    // Offline system slimming (15)
    "analyze_old_drivers",
    "backup_and_delete_old_driver",
    "list_driver_backups",
    "restore_backed_up_driver",
    "inspect_windows_search_db",
    "rebuild_windows_search_index",
    "list_this_pc_namespaces",
    "disable_this_pc_entries_with_backup",
    "inspect_hibernation_status",
    "set_hibernation_enabled",
    "get_cached_winsxs_analysis",
    "analyze_winsxs_component_store",
    "clean_winsxs_component_store",
    "inspect_legacy_windows_installations",
    "open_disk_cleanup",
    // Memory cleaner & on-demand skip-UAC (6)
    "get_memory_snapshot",
    "clean_memory_now",
    "get_memory_cleaner_settings",
    "save_memory_cleaner_settings",
    "get_skip_uac_status",
    "set_skip_uac_enabled",
    // Context menu, Explorer restart, backup management, prefs, close action & updater (13)
    "list_context_menu_items",
    "set_context_menu_classic_enabled",
    "set_context_menu_shell_new_enabled",
    "set_context_menu_clsid_blocked",
    "set_win11_classic_menu_enabled",
    "restart_explorer",
    "get_backup_storage_summary",
    "purge_backup_storage",
    "get_app_preferences",
    "save_app_preferences",
    "perform_window_close_action",
    "check_app_update",
    "open_external_url",
    // Recycle Bin (2)
    "inspect_recycle_bin",
    "empty_recycle_bin",
];

// ---------------------------------------------------------------------------
// Desktop-side IPC DTOs matching `ui/src/api/types.ts`
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BrowserInspectionReport {
    pub running_statuses: Vec<BrowserRunningStatus>,
    pub extensions: Vec<ExtensionInfo>,
    pub warnings: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SystemAndAiScanResult {
    pub clean_summary: CleanScanSummary,
    pub ai_cache_report: AiCacheReport,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BrowserCachesScanResult {
    pub clean_summary: CleanScanSummary,
    pub browser_report: BrowserInspectionReport,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OptimizerBackgroundItem {
    pub id: String,
    pub name: String,
    pub source: StartupSourceKind,
    pub enabled: bool,
    pub location: String,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct OptimizerAppViewCard {
    #[serde(flatten)]
    pub card: OptimizerAppCard,
    pub icon_data_url: Option<String>,
    pub background_items: Vec<OptimizerBackgroundItem>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct OptimizerAppsView {
    pub active: Vec<OptimizerAppViewCard>,
    pub sleeping: Vec<OptimizerAppViewCard>,
    pub excluded: Vec<OptimizerAppViewCard>,
    pub total_third_party: usize,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct DiskAnalyzeResult {
    pub scan_id: String,
    pub report: DiskScanReport,
    pub root_children: DiskTreeChildrenPage,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiskSnapshotRecord {
    pub id: String,
    pub label: String,
    pub file_path: String,
    pub snapshot: DiskSnapshot,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct DiskSnapshotMeta {
    id: String,
    label: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UninstallExecutionReport {
    pub app_id: String,
    pub invocation: UninstallInvocation,
    pub exit_code: Option<i32>,
    pub succeeded: bool,
    pub detail: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StartupItemView {
    #[serde(flatten)]
    pub item: StartupItem,
    pub icon_data_url: Option<String>,
    pub friendly_name: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InstalledAppView {
    #[serde(flatten)]
    pub app: InstalledApp,
    pub icon_data_url: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WinGetUpgradeItemView {
    #[serde(flatten)]
    pub item: WinGetUpgradeItem,
    pub icon_data_url: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WinGetUpgradeReportView {
    pub items: Vec<WinGetUpgradeItemView>,
    pub raw_line_count: usize,
    pub exit_code: i32,
    #[serde(default)]
    pub suppressed_up_to_date_count: usize,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UninstallWaitReport {
    pub launched: bool,
    pub exited: bool,
    pub exit_code: Option<i32>,
    pub used_job_object: bool,
    pub used_elevated_runas: bool,
    pub msi_busy_retries: u32,
    pub cancelled: bool,
    pub terminated_on_cancel: bool,
    pub app: InstalledApp,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DriverCleanupOutcome {
    pub published_name: String,
    pub backup_dir: String,
    pub export_command: SystemCommandSpec,
    pub delete_command: SystemCommandSpec,
    pub exported: bool,
    pub deleted: bool,
    pub detail: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DriverBackupEntry {
    pub name: String,
    pub inf_path: String,
    pub backup_dir: String,
    pub total_bytes: u64,
    pub modified_unix_secs: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ContextMenuClassicViewItem {
    #[serde(flatten)]
    pub item: ContextMenuClassicItem,
    pub icon_data_url: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ShellNewViewItem {
    #[serde(flatten)]
    pub item: ShellNewItem,
    pub icon_data_url: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ContextMenuInventoryView {
    pub classic_items: Vec<ContextMenuClassicViewItem>,
    pub shell_new_items: Vec<ShellNewViewItem>,
    pub blocked_clsids: Vec<rcleaner_core::BlockedClsidEntry>,
    pub win11_classic_status: Win11ClassicMenuStatus,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiskLedgerViewRecord {
    pub disk_uid: String,
    pub model: String,
    pub tbw_budget_gb: Option<u64>,
    pub snapshots: Vec<DiskHealthSnapshot>,
    pub deltas: Vec<DiskDeltaInterval>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiskHealthLedgerView {
    pub schema_version: u32,
    pub disks: Vec<DiskLedgerViewRecord>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiskHealthSyncResult {
    pub report: DiskHealthReport,
    pub ledger: DiskHealthLedgerView,
}

pub(crate) fn winsxs_cache_path(app_paths: &AppPaths) -> PathBuf {
    app_paths.root_dir.join("winsxs_analysis_cache.json")
}

pub(crate) fn disk_health_ledger_path(app_paths: &AppPaths) -> PathBuf {
    app_paths.root_dir.join("disk_health_ledger.json")
}

pub(crate) fn sanitize_disk_health_note(note: Option<&str>) -> Option<String> {
    let raw = note?;
    let cleaned: String = raw
        .chars()
        .filter(|c| !c.is_control() && *c != '\r' && *c != '\n')
        .collect::<String>()
        .trim()
        .chars()
        .take(60)
        .collect();
    let trimmed = cleaned.trim();
    (!trimmed.is_empty()).then(|| trimmed.to_string())
}

pub(crate) fn build_ledger_view(ledger: DiskHealthLedger) -> DiskHealthLedgerView {
    let disks = ledger
        .disks
        .into_iter()
        .map(|rec| {
            let deltas = core_compute_disk_deltas(&rec.snapshots);
            DiskLedgerViewRecord {
                disk_uid: rec.disk_uid,
                model: rec.model,
                tbw_budget_gb: rec.tbw_budget_gb,
                snapshots: rec.snapshots,
                deltas,
            }
        })
        .collect();
    DiskHealthLedgerView {
        schema_version: ledger.schema_version,
        disks,
    }
}

fn empty_disk_health_ledger_view() -> DiskHealthLedgerView {
    DiskHealthLedgerView {
        schema_version: 1,
        disks: Vec::new(),
    }
}

/// Permanent deleter enforcing `rcleaner_core` safety validation on every file before removal.
struct ValidatedPermanentDeleter {
    env: Arc<dyn EnvProvider>,
}

impl FileDeleter for ValidatedPermanentDeleter {
    fn strategy(&self) -> DeleteStrategy {
        DeleteStrategy::Permanent
    }

    fn delete_file(&self, path: &Path) -> CoreResult<()> {
        let canonical = validate_existing_file_for_deletion_with(path, self.env.as_ref())?;
        fs::remove_file(canonical)?;
        Ok(())
    }
}

fn select_deleter(strategy: DeleteStrategy, env: Arc<dyn EnvProvider>) -> Box<dyn FileDeleter> {
    match strategy {
        DeleteStrategy::DryRun => Box::new(NoopDryRunDeleter),
        DeleteStrategy::RecycleBin => Box::new(RecycleBinDeleter),
        DeleteStrategy::Permanent => Box::new(ValidatedPermanentDeleter { env }),
    }
}

fn prune_after_clean(state: &AppState, report: &CleanExecutionReport) {
    if report.strategy == DeleteStrategy::DryRun {
        return;
    }
    let deleted: Vec<PathBuf> = report
        .outcomes
        .iter()
        .filter(|o| o.kind == FileCleanOutcomeKind::Deleted)
        .map(|o| o.path.clone())
        .collect();
    if !deleted.is_empty() {
        state.prune_scanned_cache(&deleted);
        state.prune_duplicate_groups_cache(&deleted);
        state.prune_health_check_files(&deleted);
        state.invalidate_disk_tree_sessions();
    }
}

async fn run_blocking<T, F>(work: F) -> CoreResult<T>
where
    T: Send + 'static,
    F: FnOnce() -> CoreResult<T> + Send + 'static,
{
    tokio::task::spawn_blocking(work)
        .await
        .map_err(|_| CoreError::Other("后台任务执行中断，请重试".to_string()))?
}

fn is_safe_identifier(id: &str) -> bool {
    !id.is_empty()
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
}

fn sanitize_filename_stem(raw: &str, fallback: &str) -> String {
    let cleaned: String = raw
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '-' || c == '_' {
                c
            } else {
                '-'
            }
        })
        .collect();
    let trimmed = cleaned.trim_matches('-');
    if trimmed.is_empty() {
        fallback.to_string()
    } else {
        trimmed.chars().take(64).collect()
    }
}

fn resolve_backup_reg_path(
    reg_backups_dir: &Path,
    requested: Option<&str>,
    default_prefix: &str,
) -> CoreResult<PathBuf> {
    fs::create_dir_all(reg_backups_dir)?;
    let seq = next_unique_seq();
    let file_name = if let Some(raw) = requested {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            format!("{default_prefix}-{}-{seq}.reg", unix_timestamp_secs())
        } else {
            let candidate_name = Path::new(trimmed)
                .file_name()
                .and_then(|n| n.to_str())
                .ok_or_else(|| CoreError::UnsafePath {
                    path: trimmed.to_string(),
                    reason: "注册表备份文件名无效".to_string(),
                })?;
            let stem = candidate_name
                .strip_suffix(".reg")
                .or_else(|| candidate_name.strip_suffix(".REG"))
                .unwrap_or(candidate_name);
            format!("{}-{seq}.reg", sanitize_filename_stem(stem, default_prefix))
        }
    } else {
        format!("{default_prefix}-{}-{seq}.reg", unix_timestamp_secs())
    };
    Ok(reg_backups_dir.join(file_name))
}

fn load_rules_with_custom_dir(custom_rules_dir: &Path) -> CoreResult<RuleEngine> {
    let mut engine = RuleEngine::load_builtin()?;
    if custom_rules_dir.is_dir() {
        let mut files: Vec<PathBuf> = fs::read_dir(custom_rules_dir)?
            .flatten()
            .map(|e| e.path())
            .filter(|p| {
                p.is_file()
                    && p.extension()
                        .and_then(|e| e.to_str())
                        .map(|e| e.eq_ignore_ascii_case("json"))
                        .unwrap_or(false)
            })
            .collect();
        files.sort();
        for file in files {
            let _ = engine.merge_from_file(&file);
        }
    }
    Ok(engine)
}

fn discover_browser_profiles(env: &dyn rcleaner_core::EnvProvider) -> Vec<(BrowserKind, PathBuf)> {
    let Some(local_app_data) = env.get_var("LOCALAPPDATA") else {
        return Vec::new();
    };
    let base = PathBuf::from(local_app_data);
    let specs: [(BrowserKind, &str); 3] = [
        (BrowserKind::Chrome, r"Google\Chrome\User Data"),
        (BrowserKind::Edge, r"Microsoft\Edge\User Data"),
        (BrowserKind::Brave, r"BraveSoftware\Brave-Browser\User Data"),
    ];
    let mut profiles = Vec::new();
    for (kind, rel) in specs {
        let user_data = base.join(rel);
        if !user_data.is_dir() {
            continue;
        }
        let default_dir = user_data.join("Default");
        if default_dir.is_dir() {
            profiles.push((kind.clone(), default_dir));
        }
        if let Ok(entries) = fs::read_dir(&user_data) {
            for entry in entries.flatten() {
                let path = entry.path();
                if path.is_dir() {
                    let name = entry.file_name().to_string_lossy().into_owned();
                    if name.starts_with("Profile ") {
                        profiles.push((kind.clone(), path));
                    }
                }
            }
        }
    }
    profiles
}

fn inspect_browsers_inner(app_state: &AppState) -> BrowserInspectionReport {
    let kinds = vec![BrowserKind::Chrome, BrowserKind::Edge, BrowserKind::Brave];
    let mut warnings = Vec::new();
    let running_statuses = match app_state.browsers.running_status(&kinds) {
        Ok(list) => list,
        Err(_) => {
            warnings.push("浏览器运行状态检测失败，已跳过".to_string());
            Vec::new()
        }
    };
    let mut extensions = Vec::new();
    for (browser, profile_dir) in discover_browser_profiles(app_state.env.as_ref()) {
        match app_state
            .browsers
            .inspect_profile(browser.clone(), &profile_dir)
        {
            Ok(mut list) => extensions.append(&mut list),
            Err(_) => warnings.push(format!(
                "读取 {} 扩展信息失败，已跳过",
                browser.display_name()
            )),
        }
    }
    BrowserInspectionReport {
        running_statuses,
        extensions,
        warnings,
    }
}

fn is_caution_path_fallback(path: &Path) -> bool {
    let low = normalize_windows_like_path(&path.to_string_lossy()).to_ascii_lowercase();
    const CAUTION_MARKERS: &[&str] = &[
        r"\.cache\huggingface",
        r"\.cache\torch",
        r"\filestorage\video",
        r"\filestorage\image",
        r"\filestorage\file",
        r"\msg\video",
        r"\msg\file",
        r"\msg\attach",
        r"\nt_data\video",
        r"\nt_data\pic",
        r"\nt_data\file",
        r"\filerecv",
        r"\media_cache",
    ];
    CAUTION_MARKERS.iter().any(|m| low.contains(m))
}

pub(crate) struct ExecutePathsRequest<'a> {
    pub selected_paths: &'a [String],
    pub strategy: DeleteStrategy,
    pub allow_caution: bool,
    pub default_rule_id: &'a str,
}

fn push_tier_bucket(
    reports: &mut Vec<RuleScanReport>,
    files: Vec<MatchedFile>,
    default_rule_id: &str,
    id_suffix: &str,
    name: &str,
    tier: RiskTier,
) {
    if files.is_empty() {
        return;
    }
    let total_bytes = files.iter().map(|f| f.size_bytes).sum();
    reports.push(RuleScanReport {
        rule_id: format!("{default_rule_id}.{id_suffix}"),
        rule_name: name.to_string(),
        category: RuleCategory::Custom,
        risk: match tier {
            RiskTier::Safe => RiskLevel::Low,
            RiskTier::Moderate => RiskLevel::Medium,
            RiskTier::Caution => RiskLevel::High,
        },
        risk_tier: tier,
        risk_note: tier.label_zh().to_string(),
        allow_select_all: tier.allow_select_all(),
        default_selected: tier.default_selected(),
        matched_files: files,
        skipped: Vec::new(),
        total_bytes,
    });
}

pub(crate) fn execute_selected_paths_core(
    state: &AppState,
    req: &ExecutePathsRequest<'_>,
    deleter: &dyn FileDeleter,
    cancel: &rcleaner_core::CancelToken,
    reporter: &dyn ProgressReporter,
) -> CoreResult<CleanExecutionReport> {
    ensure_batch_len(req.selected_paths.len(), "清理路径")?;
    let mut safe_files = Vec::new();
    let mut moderate_files = Vec::new();
    let mut caution_files = Vec::new();

    // Verify allowlist membership and resolve risk tier atomically under a single lock.
    // Missing tier records on allowlisted paths fail closed to RiskTier::Caution.
    for raw in req.selected_paths {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            continue;
        }
        let pb = PathBuf::from(trimmed);
        let Some((rule_id, mut tier)) = state.lookup_allowed_scanned_tier(&pb) else {
            return Err(CoreError::UnsafePath {
                path: trimmed.to_string(),
                reason: "目标路径不在当前扫描会话结果中，已拒绝清理".to_string(),
            });
        };
        if is_caution_path_fallback(&pb) {
            tier = RiskTier::Caution;
        }
        let size_bytes = fs::metadata(&pb).map(|m| m.len()).unwrap_or(0);
        let matched = MatchedFile {
            rule_id,
            path: pb,
            size_bytes,
            modified_unix_secs: None,
        };
        match tier {
            RiskTier::Safe => safe_files.push(matched),
            RiskTier::Moderate => moderate_files.push(matched),
            RiskTier::Caution => caution_files.push(matched),
        }
    }

    let mut reports = Vec::new();
    push_tier_bucket(
        &mut reports,
        safe_files,
        req.default_rule_id,
        "safe",
        "低风险项",
        RiskTier::Safe,
    );
    push_tier_bucket(
        &mut reports,
        moderate_files,
        req.default_rule_id,
        "moderate",
        "可清理项",
        RiskTier::Moderate,
    );
    push_tier_bucket(
        &mut reports,
        caution_files,
        req.default_rule_id,
        "caution",
        "谨慎清理项",
        RiskTier::Caution,
    );
    let total_files = reports.iter().map(|r| r.matched_files.len()).sum();
    let total_bytes = reports.iter().map(|r| r.total_bytes).sum();
    let summary = CleanScanSummary {
        reports,
        total_files,
        total_bytes,
        total_skipped: 0,
    };
    let options = CleanerOptions {
        strategy: req.strategy,
        include_disabled_rules: false,
        allow_caution: req.allow_caution,
    };
    execute_clean_with_options(
        &summary,
        deleter,
        &options,
        state.env.as_ref(),
        cancel,
        reporter,
    )
}

pub(crate) fn execute_clean_duplicates_core(
    state: &AppState,
    req: &ExecutePathsRequest<'_>,
    deleter: &dyn FileDeleter,
    cancel: &rcleaner_core::CancelToken,
    reporter: &dyn ProgressReporter,
) -> CoreResult<CleanExecutionReport> {
    ensure_batch_len(req.selected_paths.len(), "重复文件路径")?;
    state.validate_duplicate_clean_targets(req.selected_paths)?;
    let report = execute_selected_paths_core(state, req, deleter, cancel, reporter)?;
    prune_after_clean(state, &report);
    Ok(report)
}

fn apply_no_window(cmd: &mut Command) {
    use std::os::windows::process::CommandExt;
    const CREATE_NO_WINDOW: u32 = 0x0800_0000;
    cmd.creation_flags(CREATE_NO_WINDOW);
}

fn locate_pnputil_exe() -> PathBuf {
    if let Some(sys_root) = std::env::var_os("SystemRoot").or_else(|| std::env::var_os("WINDIR")) {
        let candidate = PathBuf::from(sys_root).join("System32").join("pnputil.exe");
        if candidate.is_file() {
            return candidate;
        }
    }
    PathBuf::from("pnputil")
}

fn is_valid_oem_inf_name(name: &str) -> bool {
    let low = name.trim().to_ascii_lowercase();
    low.strip_prefix("oem")
        .and_then(|s| s.strip_suffix(".inf"))
        .map(|digits| !digits.is_empty() && digits.bytes().all(|b| b.is_ascii_digit()))
        .unwrap_or(false)
}

fn is_valid_search_db_path(env: &dyn rcleaner_core::EnvProvider, raw: &str) -> bool {
    let base = env
        .get_var("PROGRAMDATA")
        .unwrap_or_else(|| r"C:\ProgramData".to_string());
    let expected_dir = PathBuf::from(base)
        .join("Microsoft")
        .join("Search")
        .join("Data")
        .join("Applications")
        .join("Windows");
    let norm_input = normalize_windows_like_path(raw.trim()).to_ascii_lowercase();
    let expected_db =
        normalize_windows_like_path(&expected_dir.join("Windows.db").to_string_lossy())
            .to_ascii_lowercase();
    let expected_edb =
        normalize_windows_like_path(&expected_dir.join("Windows.edb").to_string_lossy())
            .to_ascii_lowercase();
    norm_input == expected_db || norm_input == expected_edb
}

fn collect_installed_app_hints(app_state: &AppState) -> Vec<InstalledAppHint> {
    app_state
        .uninstall
        .enumerate_installed_apps()
        .unwrap_or_default()
        .into_iter()
        .map(|a| InstalledAppHint {
            display_name: a.display_name,
            publisher: a.publisher,
            install_location: a.install_location,
        })
        .collect()
}

fn build_optimizer_view_inner(
    app_state: &AppState,
    metrics: &[ProcessMetric],
) -> CoreResult<OptimizerAppsView> {
    let items = app_state.startup.enumerate_all()?;
    app_state.replace_startup_cache(&items);
    let item_by_id: HashMap<&str, &StartupItem> =
        items.iter().map(|i| (i.id.as_str(), i)).collect();

    let hints = collect_installed_app_hints(app_state);
    let snaps: Vec<StateSnapshot> =
        load_active_sleep_snapshots(&app_state.app_paths.optimizer_snapshots_dir)
            .into_iter()
            .map(|(_, s)| s)
            .collect();
    let excl_path = optimizer_exclusions_path(&app_state.app_paths);
    let exclusions = load_optimizer_exclusions(&excl_path)?;

    let cards = build_optimizer_app_cards(
        &items,
        &hints,
        metrics,
        &snaps,
        &exclusions.excluded_app_ids,
    );
    app_state.replace_optimizer_cards_cache(&cards);

    let mut active = Vec::new();
    let mut sleeping = Vec::new();
    let mut excluded = Vec::new();

    for mut card in cards {
        let icon_src = card
            .item_ids
            .iter()
            .filter_map(|id| item_by_id.get(id.as_str()).copied())
            .find_map(resolve_startup_icon_source)
            .or_else(|| card.executable_path.clone());
        let pe_name = icon_src
            .as_deref()
            .and_then(|p| app_state.get_or_extract_pe_name(p));
        let icon_data_url = icon_src
            .as_deref()
            .and_then(|p| app_state.get_or_extract_icon(p));
        card.display_name = beautify_optimizer_display_name(
            &card.display_name,
            icon_src.as_deref().or(card.executable_path.as_deref()),
            pe_name.as_deref(),
        );

        let background_items: Vec<OptimizerBackgroundItem> = card
            .item_ids
            .iter()
            .filter_map(|id| item_by_id.get(id.as_str()))
            .map(|item| OptimizerBackgroundItem {
                id: item.id.clone(),
                name: item.name.clone(),
                source: item.source,
                enabled: item.enabled,
                location: item.location.clone(),
            })
            .collect();

        let status = card.status;
        let view_card = OptimizerAppViewCard {
            card,
            icon_data_url,
            background_items,
        };
        match status {
            OptimizerAppStatus::Active => active.push(view_card),
            OptimizerAppStatus::Sleeping => sleeping.push(view_card),
            OptimizerAppStatus::Excluded => excluded.push(view_card),
        }
    }

    let total_third_party = active.len() + sleeping.len() + excluded.len();
    Ok(OptimizerAppsView {
        active,
        sleeping,
        excluded,
        total_third_party,
    })
}

// ---------------------------------------------------------------------------
// 1. Task, Storage & Privilege Commands (4)
// ---------------------------------------------------------------------------

#[tauri::command]
pub async fn cancel_task(state: State<'_, AppState>, task_id: String) -> CoreResult<()> {
    let trimmed = task_id.trim();
    if trimmed.is_empty()
        || trimmed.len() > MAX_TASK_ID_LEN
        || trimmed.chars().any(|c| c.is_control())
    {
        return Err(CoreError::Other(format!(
            "任务标识无效，长度需在 1 至 {MAX_TASK_ID_LEN} 个字符之间且不能包含控制字符"
        )));
    }
    let _ = state.cancel_task(trimmed);
    Ok(())
}

#[tauri::command]
pub async fn get_app_paths(state: State<'_, AppState>) -> CoreResult<AppPaths> {
    Ok(state.app_paths.clone())
}

#[tauri::command]
pub async fn get_privilege_status() -> CoreResult<PrivilegeStatus> {
    run_blocking(query_privilege_status).await
}

#[tauri::command]
pub async fn relaunch_as_admin(
    app: AppHandle,
    state: State<'_, AppState>,
    pending_action: Option<String>,
) -> CoreResult<()> {
    let app_state = state.inner().clone();
    run_blocking(move || relaunch_as_admin_impl(&app, &app_state, pending_action.as_deref())).await
}

// ---------------------------------------------------------------------------
// 2. Unified Read-Only Health Check & Real Cleanup (2)
// ---------------------------------------------------------------------------

#[tauri::command]
pub async fn run_health_check(
    app: AppHandle,
    state: State<'_, AppState>,
    task_id: String,
    check_winget_updates: Option<bool>,
) -> CoreResult<HealthCheckReport> {
    let app_state = state.inner().clone();
    let check_winget = check_winget_updates.unwrap_or(false);
    run_blocking(move || {
        let (cancel, _guard) = app_state.register_task(task_id.clone());
        let reporter = TauriProgressReporter::new(app, task_id);

        let rules = load_rules_with_custom_dir(&app_state.app_paths.custom_rules_dir)?
            .rules()
            .to_vec();
        let browser_profiles = discover_browser_profiles(app_state.env.as_ref());
        let installed_app_hints = collect_installed_app_hints(&app_state);

        let config = HealthCheckConfig {
            rules,
            browser_profiles,
            installed_app_hints,
            check_winget_updates: check_winget,
            ..HealthCheckConfig::default()
        };
        let mut report = run_health_check_owned(&config, &app_state.health_deps, &cancel, &reporter)?;
        // Zero-copy transfer keeps IPC JSON tiny (<20 KB instead of ~35 MB).
        let files_map = std::mem::take(&mut report.cleanable_rule_files);
        let mut item_tiers = HashMap::with_capacity(report.items.len());
        for item in &report.items {
            item_tiers.insert(item.id.clone(), item.risk_tier);
        }
        app_state.record_scanned_tiers_batch(report.items.iter().flat_map(|item| {
            let id = &item.id;
            let tier = item.risk_tier;
            files_map
                .get(id)
                .into_iter()
                .flat_map(move |paths| paths.iter().map(move |p| (p.as_path(), id.clone(), tier)))
        }));
        app_state.set_health_check_snapshot(files_map, item_tiers);
        Ok(report)
    })
    .await
}

#[tauri::command]
pub async fn execute_health_check_clean(
    app: AppHandle,
    state: State<'_, AppState>,
    task_id: String,
    item_ids: Vec<String>,
    strategy: DeleteStrategy,
    allow_caution: Option<bool>,
) -> CoreResult<CleanExecutionReport> {
    let app_state = state.inner().clone();
    let allow_caution = allow_caution.unwrap_or(false);
    run_blocking(move || {
        ensure_batch_len(item_ids.len(), "体检清理项")?;
        let (cancel, _guard) = app_state.register_task(task_id.clone());
        let reporter = TauriProgressReporter::new(app, task_id);
        let entries = app_state.get_health_check_entries_for_items(&item_ids);
        if entries.is_empty() {
            return Err(CoreError::NotFound(
                "未找到本次体检缓存的真实待清理文件，请先重新执行一键体检".to_string(),
            ));
        }

        // Preserve each entry's owning HealthCheckItem ID as `rule_id` so UI aggregates in O(N),
        // and apply the strictest tier between scanned cache, item metadata, and path fallback.
        let mut safe_files = Vec::new();
        let mut moderate_files = Vec::new();
        let mut caution_files = Vec::new();
        for (item_id, item_tier_opt, pb) in entries {
            let size_bytes = fs::metadata(&pb).map(|m| m.len()).unwrap_or(0);
            let scanned_tier = app_state.lookup_scanned_tier(&pb).map(|(_, t)| t);
            let mut tier = item_tier_opt
                .or(scanned_tier)
                .unwrap_or(RiskTier::Caution);
            if let Some(st) = scanned_tier {
                if st > tier {
                    tier = st;
                }
            }
            if is_caution_path_fallback(&pb) {
                tier = RiskTier::Caution;
            }
            let matched = MatchedFile {
                rule_id: item_id,
                path: pb,
                size_bytes,
                modified_unix_secs: None,
            };
            match tier {
                RiskTier::Safe => safe_files.push(matched),
                RiskTier::Moderate => moderate_files.push(matched),
                RiskTier::Caution => caution_files.push(matched),
            }
        }

        let mut reports = Vec::new();
        let push_bucket = |reports: &mut Vec<RuleScanReport>,
                           files: Vec<MatchedFile>,
                           id_suffix: &str,
                           name: &str,
                           tier: RiskTier| {
            if files.is_empty() {
                return;
            }
            let total_bytes = files.iter().map(|f| f.size_bytes).sum();
            reports.push(RuleScanReport {
                rule_id: format!("health.{id_suffix}"),
                rule_name: name.to_string(),
                category: RuleCategory::Custom,
                risk: match tier {
                    RiskTier::Safe => RiskLevel::Low,
                    RiskTier::Moderate => RiskLevel::Medium,
                    RiskTier::Caution => RiskLevel::High,
                },
                risk_tier: tier,
                risk_note: tier.label_zh().to_string(),
                allow_select_all: tier.allow_select_all(),
                default_selected: tier.default_selected(),
                matched_files: files,
                skipped: Vec::new(),
                total_bytes,
            });
        };
        push_bucket(&mut reports, safe_files, "safe", "低风险项", RiskTier::Safe);
        push_bucket(
            &mut reports,
            moderate_files,
            "moderate",
            "可清理项",
            RiskTier::Moderate,
        );
        push_bucket(
            &mut reports,
            caution_files,
            "caution",
            "谨慎清理项",
            RiskTier::Caution,
        );
        let summary = CleanScanSummary {
            total_files: reports.iter().map(|r| r.matched_files.len()).sum(),
            total_bytes: reports.iter().map(|r| r.total_bytes).sum(),
            total_skipped: 0,
            reports,
        };
        let options = CleanerOptions {
            strategy,
            include_disabled_rules: false,
            allow_caution,
        };
        let deleter = select_deleter(strategy, Arc::clone(&app_state.env));
        let report = execute_clean_with_options(
            &summary,
            deleter.as_ref(),
            &options,
            app_state.env.as_ref(),
            &cancel,
            &reporter,
        )?;
        prune_after_clean(&app_state, &report);
        Ok(report)
    })
    .await
}

// ---------------------------------------------------------------------------
// 3. Cleaner & Registry Orphans (6)
// ---------------------------------------------------------------------------

#[tauri::command]
pub async fn scan_custom_clean(
    app: AppHandle,
    state: State<'_, AppState>,
    task_id: String,
    include_disabled_rules: bool,
) -> CoreResult<CleanScanSummary> {
    let app_state = state.inner().clone();
    run_blocking(move || {
        let (cancel, _guard) = app_state.register_task(task_id.clone());
        let reporter = TauriProgressReporter::new(app, task_id);
        let engine = load_rules_with_custom_dir(&app_state.app_paths.custom_rules_dir)?;
        let summary = scan_rules_with_progress(
            engine.rules(),
            include_disabled_rules,
            app_state.env.as_ref(),
            &cancel,
            &reporter,
        )?;
        app_state.record_scanned_tiers_batch(summary.reports.iter().flat_map(|report| {
            let rule_id = &report.rule_id;
            let tier = report.risk_tier;
            report
                .matched_files
                .iter()
                .map(move |f| (f.path.as_path(), rule_id.clone(), tier))
        }));
        Ok(summary)
    })
    .await
}

#[tauri::command]
pub async fn scan_system_and_ai(
    app: AppHandle,
    state: State<'_, AppState>,
    task_id: String,
    include_disabled: bool,
) -> CoreResult<SystemAndAiScanResult> {
    let app_state = state.inner().clone();
    run_blocking(move || {
        let (cancel, _guard) = app_state.register_task(task_id.clone());
        let reporter = TauriProgressReporter::new(app, task_id);
        let engine = load_rules_with_custom_dir(&app_state.app_paths.custom_rules_dir)?;
        const NON_BROWSER_CATS: [RuleCategory; 5] = [
            RuleCategory::SystemTemp,
            RuleCategory::SystemLogs,
            RuleCategory::MemoryDumps,
            RuleCategory::AiToolCache,
            RuleCategory::Custom,
        ];
        let clean_summary = scan_rules_filtered_with_progress(
            engine.rules(),
            include_disabled,
            Some(&NON_BROWSER_CATS),
            app_state.env.as_ref(),
            &cancel,
            &reporter,
        )?;
        app_state.record_scanned_tiers_batch(clean_summary.reports.iter().flat_map(|report| {
            let rule_id = &report.rule_id;
            let tier = report.risk_tier;
            report
                .matched_files
                .iter()
                .map(move |f| (f.path.as_path(), rule_id.clone(), tier))
        }));

        let ai_cache_report = core_scan_ai_caches(
            app_state.env.as_ref(),
            &AiStorageScanOptions::default(),
            &cancel,
            &reporter,
        )?;
        app_state.record_scanned_tiers_batch(ai_cache_report.entries.iter().map(|entry| {
            (
                entry.path.as_path(),
                format!("ai.{}", entry.tool.display_name()).to_ascii_lowercase(),
                entry.risk_tier,
            )
        }));

        Ok(SystemAndAiScanResult {
            clean_summary,
            ai_cache_report,
        })
    })
    .await
}

#[tauri::command]
pub async fn scan_browser_caches(
    app: AppHandle,
    state: State<'_, AppState>,
    task_id: String,
    include_disabled: bool,
) -> CoreResult<BrowserCachesScanResult> {
    let app_state = state.inner().clone();
    run_blocking(move || {
        let (cancel, _guard) = app_state.register_task(task_id.clone());
        let reporter = TauriProgressReporter::new(app, task_id);
        let engine = load_rules_with_custom_dir(&app_state.app_paths.custom_rules_dir)?;
        const BROWSER_CATS: [RuleCategory; 1] = [RuleCategory::BrowserCache];
        let clean_summary = scan_rules_filtered_with_progress(
            engine.rules(),
            include_disabled,
            Some(&BROWSER_CATS),
            app_state.env.as_ref(),
            &cancel,
            &reporter,
        )?;
        app_state.record_scanned_tiers_batch(clean_summary.reports.iter().flat_map(|report| {
            let rule_id = &report.rule_id;
            let tier = report.risk_tier;
            report
                .matched_files
                .iter()
                .map(move |f| (f.path.as_path(), rule_id.clone(), tier))
        }));
        let browser_report = inspect_browsers_inner(&app_state);
        Ok(BrowserCachesScanResult {
            clean_summary,
            browser_report,
        })
    })
    .await
}

#[tauri::command]
pub async fn execute_custom_clean(
    app: AppHandle,
    state: State<'_, AppState>,
    task_id: String,
    selected_paths: Vec<String>,
    strategy: DeleteStrategy,
    allow_caution: Option<bool>,
) -> CoreResult<CleanExecutionReport> {
    let app_state = state.inner().clone();
    let allow_caution = allow_caution.unwrap_or(false);
    run_blocking(move || {
        ensure_batch_len(selected_paths.len(), "清理路径")?;
        let (cancel, _guard) = app_state.register_task(task_id.clone());
        let reporter = TauriProgressReporter::new(app, task_id);
        let deleter = select_deleter(strategy, Arc::clone(&app_state.env));
        let report = execute_selected_paths_core(
            &app_state,
            &ExecutePathsRequest {
                selected_paths: &selected_paths,
                strategy,
                allow_caution,
                default_rule_id: "custom",
            },
            deleter.as_ref(),
            &cancel,
            &reporter,
        )?;
        prune_after_clean(&app_state, &report);
        Ok(report)
    })
    .await
}

#[tauri::command]
pub async fn scan_registry_orphans(
    app: AppHandle,
    state: State<'_, AppState>,
    task_id: String,
    scopes: Vec<RegistryScanScope>,
) -> CoreResult<Vec<RegistryOrphanEntry>> {
    let app_state = state.inner().clone();
    run_blocking(move || {
        ensure_batch_len(scopes.len(), "注册表扫描范围")?;
        let (cancel, _guard) = app_state.register_task(task_id.clone());
        let reporter = TauriProgressReporter::new(app, task_id);
        let total = scopes.len() as u64;
        let mut results = Vec::new();
        for (idx, scope) in scopes.iter().enumerate() {
            cancel.check()?;
            let mut batch = scan_registry_orphans_with_env(
                app_state.registry_orphans.as_ref(),
                &[*scope],
                app_state.env.as_ref(),
            )?;
            results.append(&mut batch);
            let scope_label = match *scope {
                RegistryScanScope::MuiCache => "应用显示名缓存",
                RegistryScanScope::AppPaths => "程序快捷路径",
                RegistryScanScope::SharedDlls => "共享组件引用",
            };
            reporter.report(ProgressEvent {
                stage: ProgressStage::RegistryOrphanScan,
                processed_items: (idx + 1) as u64,
                estimated_total_items: Some(total),
                scanned_bytes: 0,
                current_path_summary: Some(scope_label.to_string()),
            });
        }
        results.sort_by(|a, b| {
            a.subkey
                .cmp(&b.subkey)
                .then_with(|| a.value_name.cmp(&b.value_name))
        });
        app_state.set_registry_orphans_snapshot(&results);
        Ok(results)
    })
    .await
}

#[tauri::command]
pub async fn clean_registry_orphans_with_backup(
    state: State<'_, AppState>,
    entries: Vec<RegistryOrphanEntry>,
    backup_path: Option<String>,
) -> CoreResult<RegistryCleanReport> {
    let app_state = state.inner().clone();
    run_blocking(move || {
        ensure_batch_len(entries.len(), "注册表残留条目")?;
        let target_path = resolve_backup_reg_path(
            &app_state.app_paths.reg_backups_dir,
            backup_path.as_deref(),
            "registry-backup",
        )?;
        if entries.is_empty() {
            return core_clean_registry_orphans(
                app_state.registry_orphans.as_ref(),
                &entries,
                &target_path,
            );
        }
        let trusted_entries = app_state
            .resolve_registry_orphan_targets(&entries)
            .map_err(|reason| CoreError::UnsafePath {
                path: "registry_orphans".to_string(),
                reason,
            })?;
        let report = core_clean_registry_orphans(
            app_state.registry_orphans.as_ref(),
            &trusted_entries,
            &target_path,
        )?;
        if report.failed_count == 0 {
            app_state.prune_registry_orphans_snapshot(&trusted_entries);
        }
        Ok(report)
    })
    .await
}

// ---------------------------------------------------------------------------
// 4. Browsers — Strictly Read-Only Inspection & Whitelisted Close (2)
// ---------------------------------------------------------------------------

#[tauri::command]
pub async fn inspect_browsers(state: State<'_, AppState>) -> CoreResult<BrowserInspectionReport> {
    let app_state = state.inner().clone();
    run_blocking(move || Ok(inspect_browsers_inner(&app_state))).await
}

#[tauri::command]
pub async fn close_browser_processes(
    browser_names: Vec<String>,
    force: bool,
) -> CoreResult<CloseBrowserReport> {
    run_blocking(move || {
        ensure_batch_len(browser_names.len(), "浏览器目标")?;
        close_browsers_gracefully(&browser_names, force)
    })
    .await
}

// ---------------------------------------------------------------------------
// 5. Social & AI Storage (3)
// ---------------------------------------------------------------------------

#[tauri::command]
pub async fn scan_social_data(
    app: AppHandle,
    state: State<'_, AppState>,
    task_id: String,
) -> CoreResult<SocialScanReport> {
    let app_state = state.inner().clone();
    run_blocking(move || {
        let (cancel, _guard) = app_state.register_task(task_id.clone());
        let reporter = TauriProgressReporter::new(app, task_id);
        let report = core_scan_social_data(
            app_state.social_locator.as_ref(),
            app_state.env.as_ref(),
            &cancel,
            &reporter,
        )?;
        app_state.record_scanned_tiers_batch(report.cleanable_files.iter().filter_map(|entry| {
            if let rcleaner_core::SocialItemDisposition::Cleanable(tier) = entry.disposition {
                Some((
                    entry.path.as_path(),
                    format!("social.{:?}", entry.category).to_ascii_lowercase(),
                    tier,
                ))
            } else {
                None
            }
        }));
        Ok(report)
    })
    .await
}

#[tauri::command]
pub async fn scan_ai_caches(
    app: AppHandle,
    state: State<'_, AppState>,
    task_id: String,
) -> CoreResult<AiCacheReport> {
    let app_state = state.inner().clone();
    run_blocking(move || {
        let (cancel, _guard) = app_state.register_task(task_id.clone());
        let reporter = TauriProgressReporter::new(app, task_id);
        let opts = AiStorageScanOptions::default();
        let report = core_scan_ai_caches(app_state.env.as_ref(), &opts, &cancel, &reporter)?;
        app_state.record_scanned_tiers_batch(report.entries.iter().map(|entry| {
            (
                entry.path.as_path(),
                format!("ai.{}", entry.tool.display_name()).to_ascii_lowercase(),
                entry.risk_tier,
            )
        }));
        Ok(report)
    })
    .await
}

#[tauri::command]
pub async fn analyze_ai_model_space(
    app: AppHandle,
    state: State<'_, AppState>,
    task_id: String,
) -> CoreResult<AiModelSpaceReport> {
    let app_state = state.inner().clone();
    run_blocking(move || {
        let (cancel, _guard) = app_state.register_task(task_id.clone());
        let reporter = TauriProgressReporter::new(app, task_id);
        let opts = AiStorageScanOptions::default();
        core_analyze_ai_model_space(app_state.env.as_ref(), &opts, &cancel, &reporter)
    })
    .await
}

// ---------------------------------------------------------------------------
// 6. Startup & Minimalist 3-Tab Optimizer (12)
// ---------------------------------------------------------------------------

pub(crate) fn build_startup_item_view(app_state: &AppState, item: StartupItem) -> StartupItemView {
    let icon_src = resolve_startup_icon_source(&item);
    let icon_data_url = icon_src
        .as_deref()
        .and_then(|p| app_state.get_or_extract_icon(p));
    let friendly_name = if is_uwp_startup_item(&item) {
        if let Some((pkg, task_id)) = parse_uwp_startup_id(&item.id) {
            beautify_uwp_display_name(pkg, task_id)
        } else {
            beautify_uwp_display_name(&item.name, "")
        }
    } else {
        let pe_name = icon_src
            .as_deref()
            .and_then(|p| app_state.get_or_extract_pe_name(p));
        beautify_optimizer_display_name(
            &item.name,
            icon_src.as_deref().or(item.executable_path.as_deref()),
            pe_name.as_deref(),
        )
    };
    StartupItemView {
        item,
        icon_data_url,
        friendly_name,
    }
}

fn outcome_error_indicates_permission_denied(msg: &str) -> bool {
    let low = msg.to_ascii_lowercase();
    low.contains("permission_denied")
        || low.contains("access is denied")
        || low.contains("拒绝访问")
        || low.contains("0x80070005")
        || low.contains("0x800702e4")
        || low.contains("code 5")
        || low.contains("code 740")
}

fn disambiguate_duplicate_startup_names(views: &mut [StartupItemView]) {
    let mut counts: HashMap<(StartupSourceKind, String), usize> = HashMap::new();
    for v in views.iter() {
        let key = (v.item.source, v.friendly_name.trim().to_ascii_lowercase());
        *counts.entry(key).or_insert(0) += 1;
    }
    for v in views.iter_mut() {
        let key = (v.item.source, v.friendly_name.trim().to_ascii_lowercase());
        if counts.get(&key).copied().unwrap_or(0) > 1
            && !v.item.name.trim().is_empty()
            && !v.item.name.eq_ignore_ascii_case(&v.friendly_name)
        {
            v.friendly_name = format!("{} ({})", v.friendly_name, v.item.name.trim());
        }
    }
}

#[tauri::command]
pub async fn list_startup_items(state: State<'_, AppState>) -> CoreResult<Vec<StartupItemView>> {
    let app_state = state.inner().clone();
    run_blocking(move || {
        let items = app_state.startup.enumerate_all()?;
        app_state.replace_startup_cache(&items);
        let mut views: Vec<StartupItemView> = items
            .into_iter()
            .map(|item| build_startup_item_view(&app_state, item))
            .collect();
        disambiguate_duplicate_startup_names(&mut views);
        let name_map: HashMap<String, String> = views
            .iter()
            .map(|v| (v.item.id.clone(), v.friendly_name.clone()))
            .collect();
        app_state.replace_startup_friendly_names(name_map);
        Ok(views)
    })
    .await
}

#[tauri::command]
pub async fn set_startup_item_enabled(
    state: State<'_, AppState>,
    item_id: String,
    enabled: bool,
) -> CoreResult<StartupItemView> {
    let app_state = state.inner().clone();
    run_blocking(move || {
        let _io_guard = app_state.lock_optimizer_io();
        let target = match app_state.get_cached_startup_item(&item_id) {
            Some(cached) => cached,
            None => {
                let items = app_state.startup.enumerate_all()?;
                app_state.replace_startup_cache(&items);
                let mut views: Vec<StartupItemView> = items
                    .iter()
                    .cloned()
                    .map(|item| build_startup_item_view(&app_state, item))
                    .collect();
                disambiguate_duplicate_startup_names(&mut views);
                let name_map: HashMap<String, String> = views
                    .into_iter()
                    .map(|v| (v.item.id.clone(), v.friendly_name))
                    .collect();
                app_state.replace_startup_friendly_names(name_map);
                items
                    .into_iter()
                    .find(|i| i.id == item_id)
                    .ok_or_else(|| CoreError::NotFound(format!("未找到启动项: {item_id}")))?
            }
        };
        let preserved_friendly = app_state.get_cached_startup_friendly_name(&target.id);
        let updated = app_state
            .startup
            .set_enabled_returning_item(&target, enabled)?;
        app_state.upsert_startup_cache(updated.clone());
        app_state.clear_optimizer_cards_cache();
        let mut view = build_startup_item_view(&app_state, updated);
        if let Some(name) = preserved_friendly {
            view.friendly_name = name;
        }
        Ok(view)
    })
    .await
}

#[tauri::command]
pub async fn scan_optimizer_groups(state: State<'_, AppState>) -> CoreResult<Vec<AppGroup>> {
    let app_state = state.inner().clone();
    run_blocking(move || {
        let items = app_state.startup.enumerate_all()?;
        let hints = collect_installed_app_hints(&app_state);
        Ok(group_startup_items(&items, &hints))
    })
    .await
}

#[tauri::command]
pub async fn sample_processes_once(
    state: State<'_, AppState>,
    interval_ms: u64,
    task_id: Option<String>,
) -> CoreResult<Vec<ProcessMetric>> {
    let app_state = state.inner().clone();
    let bounded_ms = interval_ms.clamp(100, 5_000);
    run_blocking(move || {
        let id = task_id
            .unwrap_or_else(|| format!("proc-sample-{}-{}", unix_timestamp_secs(), next_unique_seq()));
        let (cancel, _guard) = app_state.register_task(id);
        sample_processes_once_cancellable(
            app_state.sampler.as_ref(),
            Duration::from_millis(bounded_ms),
            &cancel,
        )
    })
    .await
}

#[tauri::command]
pub async fn list_optimizer_snapshots(state: State<'_, AppState>) -> CoreResult<Vec<StateSnapshot>> {
    let app_state = state.inner().clone();
    run_blocking(move || {
        let dir = &app_state.app_paths.optimizer_snapshots_dir;
        if !dir.is_dir() {
            return Ok(Vec::new());
        }
        let mut snaps = Vec::new();
        for entry in fs::read_dir(dir)?.flatten() {
            let p = entry.path();
            if p.is_file()
                && p.extension()
                    .and_then(|e| e.to_str())
                    .map(|e| e.eq_ignore_ascii_case("json"))
                    .unwrap_or(false)
            {
                if let Ok(snap) = load_snapshot(&p) {
                    snaps.push(snap);
                }
            }
        }
        snaps.sort_by_key(|a| std::cmp::Reverse(a.created_at_unix_secs));
        Ok(snaps)
    })
    .await
}

#[tauri::command]
pub async fn apply_scene_profile(
    state: State<'_, AppState>,
    profile: SceneProfile,
) -> CoreResult<ApplyProfileReport> {
    let app_state = state.inner().clone();
    run_blocking(move || {
        ensure_batch_len(profile.rules.len(), "场景规则")?;
        let _io_guard = app_state.lock_optimizer_io();
        let _inv_guard = app_state
            .invalidate_on_drop(CacheInvalidationMask::STARTUP | CacheInvalidationMask::OPTIMIZER);
        let dir = &app_state.app_paths.optimizer_snapshots_dir;
        fs::create_dir_all(dir)?;
        let ts = unix_timestamp_secs();
        let seq = next_unique_seq();
        let kind_tag = format!("{:?}", profile.kind).to_ascii_lowercase();
        let snap_path = dir.join(format!("snap-{kind_tag}-{ts}-{seq}.json"));
        core_apply_profile(app_state.startup.as_ref(), &profile, &snap_path)
    })
    .await
}

#[tauri::command]
pub async fn rollback_optimizer_snapshot(
    state: State<'_, AppState>,
    snapshot_id: String,
) -> CoreResult<RollbackReport> {
    let app_state = state.inner().clone();
    run_blocking(move || {
        let dir = &app_state.app_paths.optimizer_snapshots_dir;
        if !dir.is_dir() {
            return Err(CoreError::NotFound(format!(
                "未找到快照: {snapshot_id}"
            )));
        }
        let mut target_snap: Option<StateSnapshot> = None;
        for entry in fs::read_dir(dir)?.flatten() {
            let p = entry.path();
            if p.is_file()
                && p.extension()
                    .and_then(|e| e.to_str())
                    .map(|e| e.eq_ignore_ascii_case("json"))
                    .unwrap_or(false)
            {
                if let Ok(snap) = load_snapshot(&p) {
                    if snap.snapshot_id == snapshot_id {
                        target_snap = Some(snap);
                        break;
                    }
                }
            }
        }
        let snapshot =
            target_snap.ok_or_else(|| CoreError::NotFound(format!("未找到快照: {snapshot_id}")))?;
        let _io_guard = app_state.lock_optimizer_io();
        let _inv_guard = app_state
            .invalidate_on_drop(CacheInvalidationMask::STARTUP | CacheInvalidationMask::OPTIMIZER);
        let report = rollback_snapshot(app_state.startup.as_ref(), &snapshot)?;
        report.into_result()
    })
    .await
}

#[tauri::command]
pub async fn list_optimizer_apps(
    state: State<'_, AppState>,
    task_id: Option<String>,
    sample_processes: Option<bool>,
) -> CoreResult<OptimizerAppsView> {
    let app_state = state.inner().clone();
    let should_sample = sample_processes.unwrap_or(true);
    run_blocking(move || {
        let metrics = if should_sample {
            let sample_res = if let Some(id) = task_id {
                let (cancel, _guard) = app_state.register_task(id);
                sample_processes_once_cancellable(
                    app_state.sampler.as_ref(),
                    Duration::from_millis(400),
                    &cancel,
                )
            } else {
                let cancel = rcleaner_core::CancelToken::new();
                sample_processes_once_cancellable(
                    app_state.sampler.as_ref(),
                    Duration::from_millis(400),
                    &cancel,
                )
            };
            match sample_res {
                Ok(m) => m,
                Err(CoreError::Cancelled) => return Err(CoreError::Cancelled),
                Err(_) => Vec::new(),
            }
        } else {
            Vec::new()
        };
        build_optimizer_view_inner(&app_state, &metrics)
    })
    .await
}

#[tauri::command]
pub async fn sleep_optimizer_app(
    state: State<'_, AppState>,
    app_id: String,
) -> CoreResult<AppSleepReport> {
    let app_state = state.inner().clone();
    run_blocking(move || {
        let _io_guard = app_state.lock_optimizer_io();
        let _inv_guard = app_state
            .invalidate_on_drop(CacheInvalidationMask::STARTUP | CacheInvalidationMask::OPTIMIZER);
        let all_items = app_state.startup.enumerate_all()?;
        let card = match app_state.get_cached_optimizer_card(&app_id) {
            Some(c) => c,
            None => {
                let hints = collect_installed_app_hints(&app_state);
                let snaps: Vec<StateSnapshot> =
                    load_active_sleep_snapshots(&app_state.app_paths.optimizer_snapshots_dir)
                        .into_iter()
                        .map(|(_, s)| s)
                        .collect();
                let exclusions =
                    load_optimizer_exclusions(&optimizer_exclusions_path(&app_state.app_paths))?;
                let cards = build_optimizer_app_cards(
                    &all_items,
                    &hints,
                    &[],
                    &snaps,
                    &exclusions.excluded_app_ids,
                );
                app_state.replace_optimizer_cards_cache(&cards);
                cards
                    .into_iter()
                    .find(|c| c.app_id == app_id)
                    .ok_or_else(|| CoreError::NotFound(format!("未找到应用: {app_id}")))?
            }
        };
        core_sleep_optimizer_app(
            app_state.startup.as_ref(),
            &card,
            &all_items,
            &app_state.app_paths.optimizer_snapshots_dir,
        )
    })
    .await
}

#[tauri::command]
pub async fn wake_optimizer_app(
    state: State<'_, AppState>,
    app_id: Option<String>,
    snapshot_id: Option<String>,
) -> CoreResult<RollbackReport> {
    let app_state = state.inner().clone();
    run_blocking(move || {
        let _io_guard = app_state.lock_optimizer_io();
        let _inv_guard = app_state
            .invalidate_on_drop(CacheInvalidationMask::STARTUP | CacheInvalidationMask::OPTIMIZER);
        let all_items = app_state.startup.enumerate_all()?;
        let hints = collect_installed_app_hints(&app_state);
        let active_snaps =
            load_active_sleep_snapshots(&app_state.app_paths.optimizer_snapshots_dir);
        let snaps_only: Vec<StateSnapshot> =
            active_snaps.iter().map(|(_, s)| s.clone()).collect();
        let exclusions =
            load_optimizer_exclusions(&optimizer_exclusions_path(&app_state.app_paths))?;
        let cards = build_optimizer_app_cards(
            &all_items,
            &hints,
            &[],
            &snaps_only,
            &exclusions.excluded_app_ids,
        );
        app_state.replace_optimizer_cards_cache(&cards);

        let req_app = app_id.as_deref().map(str::trim).filter(|s| !s.is_empty());
        let req_snap = snapshot_id
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty());

        let matched_card = if let Some(aid) = req_app {
            cards.into_iter().find(|c| c.app_id == aid)
        } else if let Some(sid) = req_snap {
            cards
                .into_iter()
                .find(|c| c.active_snapshot_id.as_deref() == Some(sid))
        } else {
            None
        };

        let report = if let Some(card) = matched_card {
            core_wake_optimizer_app_card(
                app_state.startup.as_ref(),
                &card,
                &all_items,
                &app_state.app_paths.optimizer_snapshots_dir,
            )?
        } else if let Some(sid) = req_snap {
            let (snap_path, _) = active_snaps
                .into_iter()
                .find(|(_, s)| s.snapshot_id == sid)
                .ok_or_else(|| CoreError::NotFound(format!("未找到睡眠记录: {sid}")))?;
            let rep = core_wake_optimizer_app(app_state.startup.as_ref(), &snap_path)?;
            if rep.failed_count > 0
                && rep.outcomes.iter().any(|o| {
                    !o.succeeded
                        && o.error
                            .as_deref()
                            .is_some_and(outcome_error_indicates_permission_denied)
                })
            {
                return Err(CoreError::Win32 {
                    api: "wake_optimizer_app",
                    code: 5,
                    message: "需要管理员权限才能唤醒目标应用的高权限服务或计划任务".to_string(),
                });
            }
            rep
        } else {
            return Err(CoreError::NotFound(
                "未找到需要唤醒的目标应用或睡眠记录".to_string(),
            ));
        };
        report.into_result()
    })
    .await
}

#[tauri::command]
pub async fn wake_all_optimizer_apps(state: State<'_, AppState>) -> CoreResult<Vec<RollbackReport>> {
    let app_state = state.inner().clone();
    run_blocking(move || {
        let _io_guard = app_state.lock_optimizer_io();
        let _inv_guard = app_state
            .invalidate_on_drop(CacheInvalidationMask::STARTUP | CacheInvalidationMask::OPTIMIZER);
        let all_items = app_state.startup.enumerate_all()?;
        let hints = collect_installed_app_hints(&app_state);
        let active_snaps =
            load_active_sleep_snapshots(&app_state.app_paths.optimizer_snapshots_dir);
        let snaps_only: Vec<StateSnapshot> =
            active_snaps.iter().map(|(_, s)| s.clone()).collect();
        let exclusions =
            load_optimizer_exclusions(&optimizer_exclusions_path(&app_state.app_paths))?;
        let cards = build_optimizer_app_cards(
            &all_items,
            &hints,
            &[],
            &snaps_only,
            &exclusions.excluded_app_ids,
        );
        let mut reports = Vec::new();
        let mut handled_snaps = std::collections::HashSet::new();
        let mut perm_denied_err: Option<CoreError> = None;
        for card in cards
            .into_iter()
            .filter(|c| c.status == OptimizerAppStatus::Sleeping)
        {
            if let Some(ref sid) = card.active_snapshot_id {
                handled_snaps.insert(sid.clone());
            }
            match core_wake_optimizer_app_card(
                app_state.startup.as_ref(),
                &card,
                &all_items,
                &app_state.app_paths.optimizer_snapshots_dir,
            ) {
                Ok(rep) => {
                    if rep.failed_count > 0
                        && rep.outcomes.iter().any(|o| {
                            !o.succeeded
                                && o.error
                                    .as_deref()
                                    .is_some_and(outcome_error_indicates_permission_denied)
                        })
                        && perm_denied_err.is_none()
                    {
                        perm_denied_err = Some(CoreError::Win32 {
                            api: "wake_all_optimizer_apps",
                            code: 5,
                            message: "需要管理员权限才能唤醒部分应用的高权限服务或计划任务"
                                .to_string(),
                        });
                    }
                    reports.push(rep);
                }
                Err(err) => {
                    if err.is_permission_denied() && perm_denied_err.is_none() {
                        perm_denied_err = Some(err);
                        continue;
                    }
                    reports.push(RollbackReport {
                        snapshot_id: card
                            .active_snapshot_id
                            .unwrap_or_else(|| card.app_id.clone()),
                        outcomes: vec![rcleaner_core::RollbackItemOutcome {
                            item_id: card.display_name,
                            succeeded: false,
                            error: Some(err.to_string()),
                        }],
                        restored_count: 0,
                        failed_count: 1,
                    });
                }
            }
        }
        for (path, snap) in active_snaps {
            if !handled_snaps.contains(&snap.snapshot_id) {
                let sid = snap.snapshot_id;
                match core_wake_optimizer_app(app_state.startup.as_ref(), &path) {
                    Ok(rep) => {
                        if rep.failed_count > 0
                            && rep.outcomes.iter().any(|o| {
                                !o.succeeded
                                    && o.error
                                        .as_deref()
                                        .is_some_and(outcome_error_indicates_permission_denied)
                            })
                            && perm_denied_err.is_none()
                        {
                            perm_denied_err = Some(CoreError::Win32 {
                                api: "wake_all_optimizer_apps",
                                code: 5,
                                message: "需要管理员权限才能唤醒部分应用的高权限服务或计划任务"
                                    .to_string(),
                            });
                        }
                        reports.push(rep);
                    }
                    Err(err) => {
                        if err.is_permission_denied() && perm_denied_err.is_none() {
                            perm_denied_err = Some(err);
                            continue;
                        }
                        reports.push(RollbackReport {
                            snapshot_id: sid.clone(),
                            outcomes: vec![rcleaner_core::RollbackItemOutcome {
                                item_id: sid,
                                succeeded: false,
                                error: Some(err.to_string()),
                            }],
                            restored_count: 0,
                            failed_count: 1,
                        });
                    }
                }
            }
        }
        if let Some(err) = perm_denied_err {
            return Err(err);
        }
        Ok(reports)
    })
    .await
}

#[tauri::command]
pub async fn set_optimizer_app_excluded(
    state: State<'_, AppState>,
    app_id: String,
    excluded: bool,
) -> CoreResult<OptimizerExclusions> {
    let app_state = state.inner().clone();
    run_blocking(move || {
        let _io_guard = app_state.lock_optimizer_io();
        let excl_path = optimizer_exclusions_path(&app_state.app_paths);
        let mut exclusions = load_optimizer_exclusions(&excl_path)?;
        if excluded {
            if !exclusions.excluded_app_ids.iter().any(|id| id == &app_id) {
                exclusions.excluded_app_ids.push(app_id);
            }
        } else {
            exclusions.excluded_app_ids.retain(|id| id != &app_id);
        }
        save_optimizer_exclusions_atomic(&excl_path, &exclusions)?;
        app_state.clear_optimizer_cards_cache();
        Ok(exclusions)
    })
    .await
}

// ---------------------------------------------------------------------------
// 7. Disk Analyzer, Interactive Tree & Snapshots (7)
// ---------------------------------------------------------------------------

#[tauri::command]
pub async fn list_local_drives() -> CoreResult<Vec<LocalDriveInfo>> {
    run_blocking(core_list_local_drives).await
}

#[tauri::command]
pub async fn analyze_disk(
    app: AppHandle,
    state: State<'_, AppState>,
    task_id: String,
    options: DiskScanOptions,
) -> CoreResult<DiskAnalyzeResult> {
    let app_state = state.inner().clone();
    run_blocking(move || {
        let (cancel, _guard) = app_state.register_task(task_id.clone());
        let reporter = TauriProgressReporter::new(app, task_id);
        let (report, tree) = core_analyze_disk_with_tree(&options, &cancel, &reporter)?;
        app_state.replace_disk_top_files_allowlist_for_drive(
            Path::new(&report.root),
            report
                .top_files
                .iter()
                .filter(|f| f.deletable)
                .map(|f| f.path.as_path()),
        );
        let root_children = tree.get_children("", 0, 100)?;
        let scan_id = app_state.insert_disk_tree_session(Arc::new(tree));
        Ok(DiskAnalyzeResult {
            scan_id,
            report,
            root_children,
        })
    })
    .await
}

#[tauri::command]
pub async fn get_disk_tree_children(
    state: State<'_, AppState>,
    scan_id: String,
    dir_path: String,
    offset: Option<usize>,
    limit: Option<usize>,
) -> CoreResult<DiskTreeChildrenPage> {
    let app_state = state.inner().clone();
    run_blocking(move || {
        let session = app_state
            .get_disk_tree_session(&scan_id)
            .ok_or_else(|| CoreError::NotFound("当前磁盘扫描会话已过期，请重新分析".to_string()))?;
        session.get_children(&dir_path, offset.unwrap_or(0), limit.unwrap_or(100))
    })
    .await
}

fn is_local_drive_path(s: &str) -> bool {
    let bytes = s.as_bytes();
    bytes.len() >= 3
        && bytes[0].is_ascii_alphabetic()
        && bytes[1] == b':'
        && (bytes[2] == b'\\' || bytes[2] == b'/')
}

pub(crate) fn validate_explorer_target_syntax(raw: &str) -> CoreResult<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed
            .bytes()
            .any(|b| b < 0x20 || b == 0x7F || b == b'"')
    {
        return Err(CoreError::UnsafePath {
            path: trimmed.to_string(),
            reason: "路径为空或包含非法字符".to_string(),
        });
    }
    if trimmed.starts_with(r"\\") || trimmed.starts_with("//") {
        return Err(CoreError::UnsafePath {
            path: trimmed.to_string(),
            reason: "出于安全考虑，不允许直接打开网络共享路径".to_string(),
        });
    }
    if !is_local_drive_path(trimmed) {
        return Err(CoreError::UnsafePath {
            path: trimmed.to_string(),
            reason: "仅允许打开本地磁盘分区路径".to_string(),
        });
    }
    Ok(trimmed.to_string())
}

pub(crate) fn quote_explorer_arg(arg: &str) -> String {
    let trimmed = arg.trim();
    let normalized = if is_local_drive_path(trimmed) && trimmed.len() > 3 {
        let stripped = trimmed.trim_end_matches(['\\', '/']);
        if stripped.len() == 2 && stripped.as_bytes()[1] == b':' {
            format!("{stripped}\\")
        } else {
            stripped.to_string()
        }
    } else {
        trimmed.to_string()
    };
    if !normalized.is_empty()
        && !normalized
            .chars()
            .any(|c| c.is_whitespace() || matches!(c, '"' | ',' | ';'))
    {
        return normalized;
    }
    let mut out = String::with_capacity(normalized.len() + 2);
    out.push('"');
    let mut backslashes = 0usize;
    for ch in normalized.chars() {
        if ch == '\\' {
            backslashes += 1;
        } else if ch == '"' {
            for _ in 0..(backslashes * 2 + 1) {
                out.push('\\');
            }
            out.push('"');
            backslashes = 0;
        } else {
            for _ in 0..backslashes {
                out.push('\\');
            }
            backslashes = 0;
            out.push(ch);
        }
    }
    for _ in 0..(backslashes * 2) {
        out.push('\\');
    }
    out.push('"');
    out
}

pub(crate) fn build_explorer_select_arg(clean_path: &str) -> String {
    format!("/select,{}", quote_explorer_arg(clean_path))
}

fn locate_explorer_exe() -> PathBuf {
    if let Some(sys_root) = std::env::var_os("SystemRoot").or_else(|| std::env::var_os("WINDIR")) {
        let candidate = PathBuf::from(sys_root).join("explorer.exe");
        if candidate.is_file() {
            return candidate;
        }
    }
    PathBuf::from(r"C:\Windows\explorer.exe")
}

mod shell_token_ffi {
    use core::ffi::c_void;

    pub const SECURITY_IMPERSONATION: u32 = 2;
    pub const TOKEN_PRIMARY: u32 = 1;
    pub const TOKEN_DUPLICATE: u32 = 0x0002;
    pub const TOKEN_QUERY: u32 = 0x0008;
    pub const TOKEN_ASSIGN_PRIMARY: u32 = 0x0001;
    pub const TOKEN_ADJUST_DEFAULT: u32 = 0x0080;
    pub const TOKEN_ADJUST_SESSIONID: u32 = 0x0100;
    pub const LOGON_WITH_PROFILE: u32 = 0x0000_0001;
    pub const CREATE_UNICODE_ENVIRONMENT: u32 = 0x0000_0400;

    #[repr(C)]
    #[derive(Default)]
    pub struct StartupInfoW {
        pub cb: u32,
        pub lp_reserved: *mut u16,
        pub lp_desktop: *mut u16,
        pub lp_title: *mut u16,
        pub dw_x: u32,
        pub dw_y: u32,
        pub dw_x_size: u32,
        pub dw_y_size: u32,
        pub dw_x_count_chars: u32,
        pub dw_y_count_chars: u32,
        pub dw_fill_attribute: u32,
        pub dw_flags: u32,
        pub w_show_window: u16,
        pub cb_reserved2: u16,
        pub lp_reserved2: *mut u8,
        pub h_std_input: isize,
        pub h_std_output: isize,
        pub h_std_error: isize,
    }

    #[repr(C)]
    #[derive(Default)]
    pub struct ProcessInformation {
        pub h_process: isize,
        pub h_thread: isize,
        pub dw_process_id: u32,
        pub dw_thread_id: u32,
    }

    #[link(name = "user32")]
    extern "system" {
        pub fn GetShellWindow() -> *mut c_void;
    }

    #[link(name = "advapi32")]
    extern "system" {
        pub fn DuplicateTokenEx(
            h_existing_token: isize,
            dw_desired_access: u32,
            lp_token_attributes: *const c_void,
            impersonation_level: u32,
            token_type: u32,
            ph_new_token: *mut isize,
        ) -> i32;
        pub fn CreateProcessWithTokenW(
            h_token: isize,
            dw_logon_flags: u32,
            lp_application_name: *const u16,
            lp_command_line: *mut u16,
            dw_creation_flags: u32,
            lp_environment: *const c_void,
            lp_current_directory: *const u16,
            lp_startup_info: *const StartupInfoW,
            lp_process_information: *mut ProcessInformation,
        ) -> i32;
    }
}

struct RawTokenGuard(windows::Win32::Foundation::HANDLE);

impl Drop for RawTokenGuard {
    fn drop(&mut self) {
        if !self.0.is_invalid() {
            unsafe {
                let _ = windows::Win32::Foundation::CloseHandle(self.0);
            }
        }
    }
}

/// Captures a primary medium-integrity token from the current desktop shell window (`explorer.exe`).
/// Returns `None` when no shell window is available or duplication fails.
fn acquire_shell_medium_token() -> Option<RawTokenGuard> {
    use windows::Win32::Foundation::HANDLE;
    use windows::Win32::Security::TOKEN_ACCESS_MASK;
    use windows::Win32::System::Threading::{
        OpenProcess, OpenProcessToken, PROCESS_QUERY_LIMITED_INFORMATION,
    };
    use windows::Win32::UI::WindowsAndMessaging::GetWindowThreadProcessId;

    let hwnd_raw = unsafe { shell_token_ffi::GetShellWindow() };
    if hwnd_raw.is_null() {
        return None;
    }
    let hwnd = windows::Win32::Foundation::HWND(hwnd_raw);
    let mut shell_pid = 0u32;
    unsafe {
        let _ = GetWindowThreadProcessId(hwnd, Some(&mut shell_pid));
    }
    if shell_pid == 0 {
        return None;
    }

    let proc_handle =
        unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, shell_pid) }.ok()?;
    let _proc_guard = RawTokenGuard(proc_handle);

    let mut shell_token = HANDLE::default();
    unsafe {
        OpenProcessToken(
            proc_handle,
            TOKEN_ACCESS_MASK(shell_token_ffi::TOKEN_DUPLICATE | shell_token_ffi::TOKEN_QUERY),
            &mut shell_token,
        )
    }
    .ok()?;
    let _shell_token_guard = RawTokenGuard(shell_token);

    let mut primary_raw = 0isize;
    let desired = shell_token_ffi::TOKEN_ASSIGN_PRIMARY
        | shell_token_ffi::TOKEN_DUPLICATE
        | shell_token_ffi::TOKEN_QUERY
        | shell_token_ffi::TOKEN_ADJUST_DEFAULT
        | shell_token_ffi::TOKEN_ADJUST_SESSIONID;
    let ok = unsafe {
        shell_token_ffi::DuplicateTokenEx(
            shell_token.0 as isize,
            desired,
            std::ptr::null(),
            shell_token_ffi::SECURITY_IMPERSONATION,
            shell_token_ffi::TOKEN_PRIMARY,
            &mut primary_raw,
        )
    };
    if ok == 0 || primary_raw == 0 || primary_raw == -1 {
        return None;
    }
    Some(RawTokenGuard(HANDLE(primary_raw as *mut core::ffi::c_void)))
}

fn spawn_with_token(token: &RawTokenGuard, app_exe: &Path, command_line: &str) -> bool {
    use std::os::windows::ffi::OsStrExt;
    use windows::Win32::Foundation::{CloseHandle, HANDLE};

    let app_w: Vec<u16> = app_exe
        .as_os_str()
        .encode_wide()
        .chain(std::iter::once(0))
        .collect();
    let mut cmd_w: Vec<u16> = command_line
        .encode_utf16()
        .chain(std::iter::once(0))
        .collect();
    let si = shell_token_ffi::StartupInfoW {
        cb: std::mem::size_of::<shell_token_ffi::StartupInfoW>() as u32,
        ..Default::default()
    };
    let mut pi = shell_token_ffi::ProcessInformation::default();

    let ok = unsafe {
        shell_token_ffi::CreateProcessWithTokenW(
            token.0 .0 as isize,
            shell_token_ffi::LOGON_WITH_PROFILE,
            app_w.as_ptr(),
            cmd_w.as_mut_ptr(),
            shell_token_ffi::CREATE_UNICODE_ENVIRONMENT,
            std::ptr::null(),
            std::ptr::null(),
            &si,
            &mut pi,
        )
    };
    if ok == 0 {
        return false;
    }
    if pi.h_thread != 0 && pi.h_thread != -1 {
        unsafe {
            let _ = CloseHandle(HANDLE(pi.h_thread as *mut core::ffi::c_void));
        }
    }
    if pi.h_process != 0 && pi.h_process != -1 {
        unsafe {
            let _ = CloseHandle(HANDLE(pi.h_process as *mut core::ffi::c_void));
        }
    }
    true
}

#[tauri::command]
pub async fn open_in_explorer(path: String) -> CoreResult<()> {
    use core::ffi::c_void;
    use std::os::windows::ffi::OsStrExt;
    use std::os::windows::process::CommandExt;
    use windows::core::PCWSTR;
    use windows::Win32::Foundation::GetLastError;
    use windows::Win32::UI::Shell::{ShellExecuteExW, SEE_MASK_FLAG_NO_UI, SHELLEXECUTEINFOW};
    use windows::Win32::UI::WindowsAndMessaging::{
        AllowSetForegroundWindow, ASFW_ANY, SW_SHOWNORMAL,
    };

    #[link(name = "shell32")]
    extern "system" {
        fn ILCreateFromPathW(psz_path: *const u16) -> *mut c_void;
        fn ILFree(pidl: *mut c_void);
        fn SHOpenFolderAndSelectItems(
            pidl_folder: *const c_void,
            cidl: u32,
            apidl: *const *const c_void,
            dw_flags: u32,
        ) -> i32;
    }

    struct PidlGuard(*mut c_void);
    impl Drop for PidlGuard {
        fn drop(&mut self) {
            if !self.0.is_null() {
                unsafe {
                    ILFree(self.0);
                }
            }
        }
    }

    run_blocking(move || {
        let validated = validate_explorer_target_syntax(&path)?;
        let pb = PathBuf::from(&validated);
        let canonical = fs::canonicalize(&pb).map_err(|_| {
            CoreError::NotFound(format!("目标路径不存在或无法访问: {validated}"))
        })?;
        let canon_str = canonical.to_string_lossy();
        let stripped = canon_str
            .strip_prefix(r"\\?\")
            .unwrap_or(canon_str.as_ref());
        if stripped.to_ascii_uppercase().starts_with(r"UNC\")
            || !is_local_drive_path(stripped)
            || stripped.contains('"')
            || stripped.bytes().any(|b| b < 0x20 || b == 0x7F)
        {
            return Err(CoreError::UnsafePath {
                path: validated,
                reason: "规范化后的目标路径不在本地磁盘范围内".to_string(),
            });
        }
        let clean = stripped.replace('/', "\\");
        let meta = fs::metadata(&canonical)?;

        unsafe {
            let _ = AllowSetForegroundWindow(ASFW_ANY);
        }

        // When running elevated, de-elevate Explorer launch to the desktop medium-IL token.
        if is_current_process_elevated() {
            if let Some(token) = acquire_shell_medium_token() {
                let explorer = locate_explorer_exe();
                let explorer_q = quote_explorer_arg(&explorer.to_string_lossy());
                let cmd_line = if meta.is_dir() {
                    format!("{explorer_q} {}", quote_explorer_arg(&clean))
                } else if meta.is_file() {
                    format!("{explorer_q} {}", build_explorer_select_arg(&clean))
                } else {
                    return Err(CoreError::UnsafePath {
                        path: validated,
                        reason: "目标既不是常规文件也不是目录".to_string(),
                    });
                };
                if spawn_with_token(&token, &explorer, &cmd_line) {
                    return Ok(());
                }
            }
        }

        if meta.is_dir() {
            let _com = crate::icon_util::ComGuard::new();
            let verb_w: Vec<u16> = "open".encode_utf16().chain(std::iter::once(0)).collect();
            let file_w: Vec<u16> = std::ffi::OsStr::new(&clean)
                .encode_wide()
                .chain(std::iter::once(0))
                .collect();
            let mut sei = SHELLEXECUTEINFOW {
                cbSize: std::mem::size_of::<SHELLEXECUTEINFOW>() as u32,
                fMask: SEE_MASK_FLAG_NO_UI,
                lpVerb: PCWSTR(verb_w.as_ptr()),
                lpFile: PCWSTR(file_w.as_ptr()),
                lpParameters: PCWSTR::null(),
                nShow: SW_SHOWNORMAL.0,
                ..Default::default()
            };
            // SAFETY: all wide strings outlive `ShellExecuteExW`, and target is verified as a dir.
            if unsafe { ShellExecuteExW(&mut sei) }.is_err() {
                let code = unsafe { GetLastError().0 };
                return Err(CoreError::Win32 {
                    api: "ShellExecuteExW(open_dir)",
                    code,
                    message: "无法打开该文件夹，请检查路径是否存在或权限设置".to_string(),
                });
            }
            return Ok(());
        }

        if meta.is_file() {
            // Never pass "open" on a file path to prevent accidental execution.
            let _com = crate::icon_util::ComGuard::new();
            let file_w: Vec<u16> = std::ffi::OsStr::new(&clean)
                .encode_wide()
                .chain(std::iter::once(0))
                .collect();
            let pidl = unsafe { ILCreateFromPathW(file_w.as_ptr()) };
            if !pidl.is_null() {
                let guard = PidlGuard(pidl);
                let hr = unsafe {
                    SHOpenFolderAndSelectItems(guard.0.cast_const(), 0, std::ptr::null(), 0)
                };
                if hr >= 0 {
                    return Ok(());
                }
            }
            let explorer = locate_explorer_exe();
            let mut cmd = Command::new(explorer);
            cmd.raw_arg(build_explorer_select_arg(&clean));
            cmd.spawn()?;
            return Ok(());
        }

        Err(CoreError::UnsafePath {
            path: validated,
            reason: "目标既不是常规文件也不是目录".to_string(),
        })
    })
    .await
}

#[tauri::command]
pub async fn pick_directory(app: AppHandle, title: Option<String>) -> CoreResult<Option<String>> {
    use core::ffi::c_void;
    use windows::core::{PCWSTR, PWSTR};
    use windows::Win32::Foundation::HWND;
    use windows::Win32::System::Com::{CoCreateInstance, CoTaskMemFree, CLSCTX_INPROC_SERVER};
    use windows::Win32::UI::Shell::{
        FileOpenDialog, IFileOpenDialog, FOS_FORCEFILESYSTEM, FOS_PATHMUSTEXIST, FOS_PICKFOLDERS,
        SIGDN_FILESYSPATH,
    };

    struct CoMemGuard(*mut c_void);
    impl Drop for CoMemGuard {
        fn drop(&mut self) {
            if !self.0.is_null() {
                unsafe {
                    CoTaskMemFree(Some(self.0.cast_const()));
                }
            }
        }
    }

    let parent_raw: Option<isize> = app
        .get_webview_window("main")
        .and_then(|w| w.hwnd().ok())
        .map(|h| h.0 as isize);

    run_blocking(move || {
        const HRESULT_CANCELLED: u32 = 0x8007_04C7;
        let _com = crate::icon_util::ComGuard::new();
        let dialog: IFileOpenDialog =
            unsafe { CoCreateInstance(&FileOpenDialog, None, CLSCTX_INPROC_SERVER) }.map_err(
                |e| CoreError::Com {
                    api: "CoCreateInstance(FileOpenDialog)",
                    hresult: e.code().0 as u32,
                    message: e.message(),
                },
            )?;

        let current_opts = unsafe { dialog.GetOptions() }.map_err(|e| CoreError::Com {
            api: "IFileOpenDialog::GetOptions",
            hresult: e.code().0 as u32,
            message: e.message(),
        })?;
        unsafe {
            dialog.SetOptions(
                current_opts | FOS_PICKFOLDERS | FOS_FORCEFILESYSTEM | FOS_PATHMUSTEXIST,
            )
        }
        .map_err(|e| CoreError::Com {
            api: "IFileOpenDialog::SetOptions",
            hresult: e.code().0 as u32,
            message: e.message(),
        })?;

        if let Some(t) = title.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
            if t.chars().any(|c| c.is_control())
                || t.chars().count() > MAX_PICK_DIRECTORY_TITLE_CHARS
            {
                return Err(CoreError::Other(format!(
                    "目录选择对话框标题长度超出上限（最多 {MAX_PICK_DIRECTORY_TITLE_CHARS} 个字符）或包含控制字符"
                )));
            }
            let title_w: Vec<u16> = t.encode_utf16().chain(std::iter::once(0)).collect();
            let _ = unsafe { dialog.SetTitle(PCWSTR(title_w.as_ptr())) };
        }

        let owner = parent_raw.map(|raw| HWND(raw as *mut c_void));
        if let Err(err) = unsafe { dialog.Show(owner) } {
            let code = err.code().0 as u32;
            if code == HRESULT_CANCELLED {
                return Ok(None);
            }
            return Err(CoreError::Com {
                api: "IFileOpenDialog::Show",
                hresult: code,
                message: err.message(),
            });
        }

        let item = unsafe { dialog.GetResult() }.map_err(|e| CoreError::Com {
            api: "IFileOpenDialog::GetResult",
            hresult: e.code().0 as u32,
            message: e.message(),
        })?;
        let display: PWSTR =
            unsafe { item.GetDisplayName(SIGDN_FILESYSPATH) }.map_err(|e| CoreError::Com {
                api: "IShellItem::GetDisplayName",
                hresult: e.code().0 as u32,
                message: e.message(),
            })?;
        let _mem_guard = CoMemGuard(display.0.cast());
        let raw_path = unsafe { display.to_string() }.map_err(|_| {
            CoreError::Other("解析所选目录路径失败，请重新选择".to_string())
        })?;
        let stripped = raw_path
            .strip_prefix(r"\\?\")
            .filter(|rest| !rest.to_ascii_uppercase().starts_with(r"UNC\"))
            .unwrap_or(&raw_path);
        Ok(Some(stripped.replace('/', "\\")))
    })
    .await
}

#[tauri::command]
pub async fn list_disk_snapshots(state: State<'_, AppState>) -> CoreResult<Vec<DiskSnapshotRecord>> {
    let app_state = state.inner().clone();
    run_blocking(move || {
        let dir = &app_state.app_paths.disk_snapshots_dir;
        if !dir.is_dir() {
            return Ok(Vec::new());
        }
        let mut records = Vec::new();
        for entry in fs::read_dir(dir)?.flatten() {
            let p = entry.path();
            if !p.is_file() {
                continue;
            }
            let file_name = entry.file_name().to_string_lossy().into_owned();
            if !file_name.to_ascii_lowercase().ends_with(".json")
                || file_name.to_ascii_lowercase().ends_with(".meta.json")
            {
                continue;
            }
            let id = file_name
                .strip_suffix(".json")
                .or_else(|| file_name.strip_suffix(".JSON"))
                .unwrap_or(&file_name)
                .to_string();
            let Ok(snapshot) = load_disk_snapshot(&p) else {
                continue;
            };
            let meta_path = dir.join(format!("{id}.meta.json"));
            let label = fs::read_to_string(&meta_path)
                .ok()
                .and_then(|s| serde_json::from_str::<DiskSnapshotMeta>(&s).ok())
                .map(|m| m.label)
                .unwrap_or_else(|| format!("{} ({})", snapshot.volume_root, snapshot.captured_at_utc));
            records.push(DiskSnapshotRecord {
                id,
                label,
                file_path: p.to_string_lossy().into_owned(),
                snapshot,
            });
        }
        records.sort_by_key(|a| std::cmp::Reverse(a.snapshot.captured_at_unix_secs));
        Ok(records)
    })
    .await
}

#[tauri::command]
pub async fn save_disk_snapshot(
    state: State<'_, AppState>,
    label: String,
    snapshot: DiskSnapshot,
) -> CoreResult<DiskSnapshotRecord> {
    let app_state = state.inner().clone();
    run_blocking(move || {
        if snapshot.dir_sizes.len() > MAX_SNAPSHOT_DIR_SIZES {
            return Err(CoreError::Other(format!(
                "磁盘快照目录条目数超出上限（{} > {MAX_SNAPSHOT_DIR_SIZES}）",
                snapshot.dir_sizes.len()
            )));
        }
        if label.chars().any(|c| c.is_control()) {
            return Err(CoreError::Other("快照名称不能包含控制字符".to_string()));
        }
        let trimmed_label = label.trim();
        if trimmed_label.chars().count() > MAX_SNAPSHOT_LABEL_CHARS {
            return Err(CoreError::Other(format!(
                "快照名称长度超出上限（最多 {MAX_SNAPSHOT_LABEL_CHARS} 个字符）"
            )));
        }
        let dir = &app_state.app_paths.disk_snapshots_dir;
        fs::create_dir_all(dir)?;
        let id = format!(
            "disk-snap-{}-{}",
            unix_timestamp_secs(),
            next_unique_seq()
        );
        let file_path = dir.join(format!("{id}.json"));
        let meta_path = dir.join(format!("{id}.meta.json"));
        let display_label = if trimmed_label.is_empty() {
            format!("{} {}", snapshot.volume_root, snapshot.captured_at_utc)
        } else {
            trimmed_label.to_string()
        };
        save_disk_snapshot_atomic(&file_path, &snapshot)?;
        let meta_bytes = serde_json::to_vec_pretty(&DiskSnapshotMeta {
            id: id.clone(),
            label: display_label.clone(),
        })?;
        atomic_write_bytes(&meta_path, &meta_bytes)?;
        Ok(DiskSnapshotRecord {
            id,
            label: display_label,
            file_path: file_path.to_string_lossy().into_owned(),
            snapshot,
        })
    })
    .await
}

#[tauri::command]
pub async fn diff_disk_snapshots(
    state: State<'_, AppState>,
    baseline_id: String,
    target_id: String,
) -> CoreResult<DiskDiffReport> {
    let app_state = state.inner().clone();
    run_blocking(move || {
        if !is_safe_identifier(&baseline_id) || !is_safe_identifier(&target_id) {
            return Err(CoreError::UnsafePath {
                path: format!("{baseline_id} / {target_id}"),
                reason: "快照标识仅允许字母、数字、下划线或连字符".to_string(),
            });
        }
        let dir = &app_state.app_paths.disk_snapshots_dir;
        let base = load_disk_snapshot(&dir.join(format!("{baseline_id}.json")))?;
        let target = load_disk_snapshot(&dir.join(format!("{target_id}.json")))?;
        core_try_diff_disk_snapshots(&base, &target, 20)
    })
    .await
}

// ---------------------------------------------------------------------------
// 8. Duplicates, Uninstaller & WinGet (7)
// ---------------------------------------------------------------------------

#[tauri::command]
pub async fn find_duplicates(
    app: AppHandle,
    state: State<'_, AppState>,
    task_id: String,
    options: DuplicateScanOptions,
) -> CoreResult<DuplicateScanReport> {
    let app_state = state.inner().clone();
    run_blocking(move || {
        ensure_batch_len(options.roots.len(), "重复扫描目录")?;
        let (cancel, _guard) = app_state.register_task(task_id.clone());
        let reporter = TauriProgressReporter::new(app, task_id);
        let report = core_find_duplicates(&options, &cancel, &reporter)?;
        let groups: Vec<Vec<PathBuf>> = report
            .groups
            .iter()
            .map(|g| g.files.iter().map(|f| f.path.clone()).collect())
            .collect();
        app_state.set_duplicate_groups_cache(&groups);
        app_state.record_scanned_tiers_batch(report.groups.iter().flat_map(|g| {
            g.files
                .iter()
                .map(|f| (f.path.as_path(), "duplicates".to_string(), RiskTier::Moderate))
        }));
        Ok(report)
    })
    .await
}

#[tauri::command]
pub async fn clean_duplicates(
    app: AppHandle,
    state: State<'_, AppState>,
    task_id: String,
    paths: Vec<String>,
    strategy: DeleteStrategy,
    allow_caution: Option<bool>,
) -> CoreResult<CleanExecutionReport> {
    let app_state = state.inner().clone();
    let allow_caution = allow_caution.unwrap_or(false);
    run_blocking(move || {
        let (cancel, _guard) = app_state.register_task(task_id.clone());
        let reporter = TauriProgressReporter::new(app, task_id);
        let deleter = select_deleter(strategy, Arc::clone(&app_state.env));
        execute_clean_duplicates_core(
            &app_state,
            &ExecutePathsRequest {
                selected_paths: &paths,
                strategy,
                allow_caution,
                default_rule_id: "duplicates",
            },
            deleter.as_ref(),
            &cancel,
            &reporter,
        )
    })
    .await
}

fn rebuild_installed_apps_icon_index_from_list(app_state: &AppState, apps: &[InstalledApp]) {
    let mut index: HashMap<String, (PathBuf, Option<i32>)> = HashMap::new();
    for app in apps {
        let key = normalize_app_match_key(&app.display_name);
        if key.is_empty() || index.contains_key(&key) {
            continue;
        }
        if let Some(src) = resolve_installed_app_icon_source(app) {
            index.insert(key, src);
        }
    }
    app_state.replace_installed_apps_icon_index(index);
}

#[tauri::command]
pub async fn list_installed_apps(state: State<'_, AppState>) -> CoreResult<Vec<InstalledAppView>> {
    let app_state = state.inner().clone();
    run_blocking(move || {
        let apps = app_state.uninstall.enumerate_installed_apps()?;
        app_state.replace_installed_apps_snapshot(&apps);
        let mut index: HashMap<String, (PathBuf, Option<i32>)> = HashMap::new();
        let views: Vec<InstalledAppView> = apps
            .into_iter()
            .map(|app| {
                let src = resolve_installed_app_icon_source(&app);
                let icon_data_url = src
                    .as_ref()
                    .and_then(|(path, idx)| app_state.get_or_extract_icon_with_index(path, *idx));
                if let Some(pair) = src {
                    let key = normalize_app_match_key(&app.display_name);
                    if !key.is_empty() {
                        index.entry(key).or_insert(pair);
                    }
                }
                InstalledAppView { app, icon_data_url }
            })
            .collect();
        app_state.replace_installed_apps_icon_index(index);
        Ok(views)
    })
    .await
}

#[tauri::command]
pub async fn run_uninstall_and_wait(
    app_handle: AppHandle,
    state: State<'_, AppState>,
    task_id: String,
    app_id: String,
    prefer_quiet: bool,
) -> CoreResult<UninstallWaitReport> {
    let app_state = state.inner().clone();
    run_blocking(move || {
        let _op_guard = app_state.lock_uninstall_upgrade();
        let (cancel, _guard) = app_state.register_task(task_id.clone());
        let reporter = TauriProgressReporter::new(app_handle, task_id);
        cancel.check()?;
        let apps = app_state.uninstall.enumerate_installed_apps()?;
        let app = apps
            .into_iter()
            .find(|a| a.id == app_id)
            .ok_or_else(|| CoreError::NotFound(format!("未找到已安装程序: {app_id}")))?;
        app_state.set_last_uninstalled_app(app.clone());

        let _inv_guard = app_state.invalidate_on_drop(
            CacheInvalidationMask::STARTUP
                | CacheInvalidationMask::OPTIMIZER
                | CacheInvalidationMask::DISK_TREE
                | CacheInvalidationMask::ICON_PE
                | CacheInvalidationMask::HEALTH_FILES
                | CacheInvalidationMask::CONTEXT_MENU
                | CacheInvalidationMask::INSTALLED_APPS
                | CacheInvalidationMask::WINGET,
        );

        let options = UninstallExecOptions {
            prefer_quiet,
            ..UninstallExecOptions::default()
        };
        let outcome =
            core_execute_uninstall_and_wait(&app, &options, &cancel, &reporter).map_err(|err| {
                if matches!(err, CoreError::Win32 { code: 740, .. }) {
                    CoreError::Win32 {
                        api: "execute_uninstall_and_wait",
                        code: 5,
                        message: "卸载程序需要管理员权限，请以管理员身份运行后重试".to_string(),
                    }
                } else {
                    err
                }
            })?;

        Ok(UninstallWaitReport {
            launched: true,
            exited: outcome.exited,
            exit_code: outcome.exit_code,
            used_job_object: outcome.used_job_object,
            used_elevated_runas: outcome.used_elevated_runas,
            msi_busy_retries: outcome.msi_busy_retries,
            cancelled: outcome.cancelled,
            terminated_on_cancel: outcome.terminated_on_cancel,
            app,
        })
    })
    .await
}

#[tauri::command]
pub async fn remove_broken_uninstall_entry(
    state: State<'_, AppState>,
    app_id: String,
) -> CoreResult<String> {
    let app_state = state.inner().clone();
    run_blocking(move || {
        let _op_guard = app_state.lock_uninstall_upgrade();
        let app = match app_state.get_cached_installed_app(&app_id) {
            Some(cached) => cached,
            None => app_state
                .uninstall
                .enumerate_installed_apps()?
                .into_iter()
                .find(|a| a.id == app_id)
                .ok_or_else(|| CoreError::NotFound(format!("未找到失效卸载条目: {app_id}")))?,
        };
        app_state.set_last_uninstalled_app(app.clone());
        let backup_path = resolve_backup_reg_path(
            &app_state.app_paths.reg_backups_dir,
            None,
            "broken-uninstall-entry",
        )?;
        let _inv_guard = app_state.invalidate_on_drop(
            CacheInvalidationMask::INSTALLED_APPS
                | CacheInvalidationMask::STARTUP
                | CacheInvalidationMask::OPTIMIZER
                | CacheInvalidationMask::WINGET
                | CacheInvalidationMask::CONTEXT_MENU,
        );
        let saved = core_remove_broken_uninstall_entry(&app, &backup_path)?;
        Ok(saved.to_string_lossy().into_owned())
    })
    .await
}

#[tauri::command]
pub async fn scan_post_uninstall_leftovers(
    app_handle: AppHandle,
    state: State<'_, AppState>,
    task_id: String,
    app: InstalledApp,
) -> CoreResult<DeepLeftoverScanReport> {
    let app_state = state.inner().clone();
    run_blocking(move || {
        let (cancel, _guard) = app_state.register_task(task_id.clone());
        let reporter = TauriProgressReporter::new(app_handle, task_id);
        let all_apps = app_state.uninstall.enumerate_installed_apps()?;
        // Resolve strictly from backend-trusted snapshots by ID rather than trusting client metadata.
        let trusted_app = app_state
            .get_cached_installed_app(&app.id)
            .or_else(|| app_state.get_last_uninstalled_app(&app.id))
            .or_else(|| all_apps.iter().find(|a| a.id == app.id).cloned())
            .ok_or_else(|| {
                CoreError::NotFound(
                    "未找到该软件的卸载记录，请先刷新列表后再试".to_string(),
                )
            })?;
        let other_apps: Vec<InstalledApp> = all_apps
            .into_iter()
            .filter(|a| a.id != trusted_app.id)
            .collect();
        let report = core_scan_post_uninstall_leftovers(
            &trusted_app,
            &other_apps,
            app_state.env.as_ref(),
            app_state.post_uninstall_reg.as_ref(),
            &cancel,
            &reporter,
        )?;
        app_state.set_last_leftover_scan(&report.file_items, &report.registry_items);
        Ok(report)
    })
    .await
}

#[tauri::command]
pub async fn clean_post_uninstall_leftovers(
    state: State<'_, AppState>,
    task_id: String,
    file_items: Vec<DeepFileLeftover>,
    reg_items: Vec<DeepRegistryLeftover>,
    allow_low_confidence: Option<bool>,
) -> CoreResult<DeepLeftoverCleanReport> {
    let app_state = state.inner().clone();
    let allow_low = allow_low_confidence.unwrap_or(false);
    run_blocking(move || {
        ensure_batch_len(file_items.len(), "文件残留项")?;
        ensure_batch_len(reg_items.len(), "注册表残留项")?;
        let (cancel, _guard) = app_state.register_task(task_id);
        let (trusted_files, trusted_regs) = app_state
            .resolve_leftover_clean_targets(&file_items, &reg_items)
            .map_err(|reason| CoreError::UnsafePath {
                path: "post_uninstall_leftovers".to_string(),
                reason,
            })?;
        let _inv_guard = app_state.invalidate_on_drop(
            CacheInvalidationMask::STARTUP
                | CacheInvalidationMask::OPTIMIZER
                | CacheInvalidationMask::DISK_TREE
                | CacheInvalidationMask::ICON_PE
                | CacheInvalidationMask::HEALTH_FILES
                | CacheInvalidationMask::CONTEXT_MENU
                | CacheInvalidationMask::INSTALLED_APPS
                | CacheInvalidationMask::WINGET,
        );
        let reg_backup_path = if !trusted_regs.is_empty() {
            Some(resolve_backup_reg_path(
                &app_state.app_paths.reg_backups_dir,
                None,
                "post-uninstall-leftover",
            )?)
        } else {
            None
        };
        let report = core_clean_post_uninstall_leftovers(
            &trusted_files,
            &trusted_regs,
            allow_low,
            reg_backup_path.as_deref(),
            &RecycleBinDeleter,
            app_state.post_uninstall_reg.as_ref(),
            app_state.env.as_ref(),
            &cancel,
        )?;
        let failed_files_set: std::collections::HashSet<String> = report
            .failed_files
            .iter()
            .map(|(p, _)| normalize_windows_like_path(p).to_ascii_lowercase())
            .collect();
        let removed_files: Vec<PathBuf> = trusted_files
            .iter()
            .filter(|f| {
                !failed_files_set
                    .contains(&normalize_windows_like_path(&f.path.to_string_lossy()).to_ascii_lowercase())
            })
            .map(|f| f.path.clone())
            .collect();
        // `failed_registry_keys` stores `(subkey, reason)` rather than item ID.
        let failed_reg_subkeys: std::collections::HashSet<String> = report
            .failed_registry_keys
            .iter()
            .map(|(k, _)| k.to_ascii_lowercase())
            .collect();
        let removed_regs: Vec<String> = trusted_regs
            .iter()
            .filter(|r| !failed_reg_subkeys.contains(&r.subkey.to_ascii_lowercase()))
            .map(|r| r.id.clone())
            .collect();
        app_state.prune_last_leftover_scan(&removed_files, &removed_regs);
        Ok(report)
    })
    .await
}

#[tauri::command]
pub async fn preview_app_leftovers(
    state: State<'_, AppState>,
    app_id: String,
) -> CoreResult<Vec<LeftoverCandidate>> {
    let app_state = state.inner().clone();
    run_blocking(move || {
        let apps = app_state.uninstall.enumerate_installed_apps()?;
        let app = apps
            .into_iter()
            .find(|a| a.id == app_id)
            .ok_or_else(|| CoreError::NotFound(format!("未找到已安装程序: {app_id}")))?;
        Ok(preview_leftovers_with_env(&app, app_state.env.as_ref()))
    })
    .await
}

#[tauri::command]
pub async fn run_uninstall_app(
    state: State<'_, AppState>,
    app_id: String,
    prefer_quiet: bool,
    task_id: Option<String>,
) -> CoreResult<UninstallExecutionReport> {
    let app_state = state.inner().clone();
    run_blocking(move || {
        let _op_guard = app_state.lock_uninstall_upgrade();
        let tid = task_id.unwrap_or_else(|| {
            format!("uninstall-app-{}-{}", unix_timestamp_secs(), next_unique_seq())
        });
        let (cancel, _guard) = app_state.register_task(tid);
        cancel.check()?;
        let apps = app_state.uninstall.enumerate_installed_apps()?;
        let app = apps
            .into_iter()
            .find(|a| a.id == app_id)
            .ok_or_else(|| CoreError::NotFound(format!("未找到已安装程序: {app_id}")))?;
        app_state.set_last_uninstalled_app(app.clone());
        let invocation = build_uninstall_invocation(&app, prefer_quiet)?;
        let _inv_guard = app_state.invalidate_on_drop(
            CacheInvalidationMask::STARTUP
                | CacheInvalidationMask::OPTIMIZER
                | CacheInvalidationMask::DISK_TREE
                | CacheInvalidationMask::ICON_PE
                | CacheInvalidationMask::HEALTH_FILES
                | CacheInvalidationMask::CONTEXT_MENU
                | CacheInvalidationMask::INSTALLED_APPS
                | CacheInvalidationMask::WINGET,
        );
        let options = UninstallExecOptions {
            prefer_quiet,
            terminate_tree_on_cancel: true,
            ..UninstallExecOptions::default()
        };
        let outcome = core_execute_uninstall_invocation_and_wait(
            &invocation,
            &options,
            &cancel,
            &NoopProgressReporter,
        )
        .map_err(|err| {
            if matches!(err, CoreError::Win32 { code: 740, .. }) {
                CoreError::Win32 {
                    api: "execute_uninstall_invocation_and_wait",
                    code: 5,
                    message: "卸载程序需要管理员权限，请以管理员身份运行后重试".to_string(),
                }
            } else {
                err
            }
        })?;
        if outcome.cancelled {
            return Err(CoreError::Cancelled);
        }
        let exit_code = outcome.exit_code;
        let succeeded = outcome.exited && matches!(exit_code, Some(0) | Some(3010));
        let detail = if succeeded {
            if invocation.is_quiet {
                "静默卸载已完成".to_string()
            } else {
                "卸载程序已正常退出".to_string()
            }
        } else {
            match exit_code {
                Some(code) => format!("卸载程序异常退出（返回码 {code}），请先关闭该软件后重试"),
                None => "卸载程序异常退出，请先关闭该软件后重试".to_string(),
            }
        };
        Ok(UninstallExecutionReport {
            app_id,
            invocation,
            exit_code,
            succeeded,
            detail,
        })
    })
    .await
}

#[tauri::command]
pub async fn list_winget_upgrades(
    state: State<'_, AppState>,
    task_id: Option<String>,
) -> CoreResult<WinGetUpgradeReportView> {
    let app_state = state.inner().clone();
    run_blocking(move || {
        let tid = task_id.unwrap_or_else(|| {
            format!("winget-list-{}-{}", unix_timestamp_secs(), next_unique_seq())
        });
        let (cancel, _guard) = app_state.register_task(tid);
        let mut report = list_available_upgrades_cancellable(app_state.winget.as_ref(), &cancel)?;
        let mut installed_apps = if app_state.is_installed_apps_snapshot_stale() {
            match app_state.uninstall.enumerate_installed_apps() {
                Ok(apps) => {
                    app_state.replace_installed_apps_snapshot(&apps);
                    rebuild_installed_apps_icon_index_from_list(&app_state, &apps);
                    apps
                }
                Err(_) => app_state.get_installed_apps_snapshot(),
            }
        } else {
            app_state.get_installed_apps_snapshot()
        };
        if !installed_apps.is_empty() && app_state.is_installed_apps_icon_index_stale() {
            rebuild_installed_apps_icon_index_from_list(&app_state, &installed_apps);
        }
        if !report.items.is_empty() && !installed_apps.is_empty() {
            reconcile_winget_upgrade_versions(&mut report, &installed_apps);
        }
        installed_apps.clear();
        let items = report
            .items
            .into_iter()
            .map(|item| {
                let icon_data_url = app_state
                    .lookup_installed_app_icon_by_name(&item.name, &item.id)
                    .and_then(|(path, idx)| app_state.get_or_extract_icon_with_index(&path, idx));
                WinGetUpgradeItemView {
                    item,
                    icon_data_url,
                }
            })
            .collect();
        Ok(WinGetUpgradeReportView {
            items,
            raw_line_count: report.raw_line_count,
            exit_code: report.exit_code,
            suppressed_up_to_date_count: report.suppressed_up_to_date_count,
        })
    })
    .await
}

#[tauri::command]
pub async fn run_winget_batch_upgrades(
    app: AppHandle,
    state: State<'_, AppState>,
    task_id: String,
    package_ids: Vec<String>,
    silent: bool,
) -> CoreResult<BatchUpgradeReport> {
    let app_state = state.inner().clone();
    run_blocking(move || {
        ensure_batch_len(package_ids.len(), "软件升级列表")?;
        let _op_guard = app_state.lock_uninstall_upgrade();
        let (cancel, _guard) = app_state.register_task(task_id.clone());
        let reporter = TauriProgressReporter::new(app, task_id);
        let _inv_guard = app_state.invalidate_on_drop(
            CacheInvalidationMask::STARTUP
                | CacheInvalidationMask::OPTIMIZER
                | CacheInvalidationMask::DISK_TREE
                | CacheInvalidationMask::ICON_PE
                | CacheInvalidationMask::HEALTH_FILES
                | CacheInvalidationMask::CONTEXT_MENU
                | CacheInvalidationMask::INSTALLED_APPS
                | CacheInvalidationMask::WINGET,
        );
        let report = run_batch_upgrades_cancellable(
            app_state.winget.as_ref(),
            &package_ids,
            silent,
            &cancel,
            &reporter,
        )?;
        Ok(report)
    })
    .await
}

// ---------------------------------------------------------------------------
// 9. Offline System Slimming (6)
// ---------------------------------------------------------------------------

#[tauri::command]
pub async fn analyze_old_drivers(state: State<'_, AppState>) -> CoreResult<DriverAnalysisReport> {
    let app_state = state.inner().clone();
    run_blocking(move || {
        let backup_dir = app_state.app_paths.driver_backups_dir.clone();
        core_analyze_old_drivers(app_state.pnputil.as_ref(), &backup_dir)
    })
    .await
}

fn is_reparse_point(p: &Path) -> bool {
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0000_0400;
        fs::symlink_metadata(p)
            .map(|m| (m.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0)
            .unwrap_or(true)
    }
    #[cfg(not(windows))]
    {
        fs::symlink_metadata(p)
            .map(|m| m.file_type().is_symlink())
            .unwrap_or(true)
    }
}

pub(crate) fn is_path_within_root(root: &Path, candidate: &Path) -> bool {
    let root_norm = normalize_windows_like_path(&root.to_string_lossy());
    let cand_norm = normalize_windows_like_path(&candidate.to_string_lossy());

    let collect_norm = |s: &str| -> Option<Vec<String>> {
        let mut parts = Vec::new();
        for comp in Path::new(s).components() {
            match comp {
                Component::ParentDir => return None,
                Component::CurDir => {}
                Component::Prefix(p) => {
                    parts.push(p.as_os_str().to_string_lossy().to_ascii_lowercase());
                }
                Component::RootDir => parts.push("\\".to_string()),
                Component::Normal(seg) => {
                    parts.push(seg.to_string_lossy().to_ascii_lowercase());
                }
            }
        }
        Some(parts)
    };

    let (Some(root_parts), Some(cand_parts)) =
        (collect_norm(&root_norm), collect_norm(&cand_norm))
    else {
        return false;
    };
    if root_parts.is_empty() || !cand_parts.starts_with(&root_parts) {
        return false;
    }

    // Reject symlinks/reparse points along existing ancestors and verify canonical containment.
    let mut cur = candidate;
    let mut deepest_existing: Option<&Path> = None;
    loop {
        if cur.exists() || fs::symlink_metadata(cur).is_ok() {
            if is_reparse_point(cur) {
                return false;
            }
            if deepest_existing.is_none() {
                deepest_existing = Some(cur);
            }
        }
        match cur.parent() {
            Some(parent) if parent != cur => cur = parent,
            _ => break,
        }
    }

    if let (Ok(canon_root), Some(existing)) = (fs::canonicalize(root), deepest_existing) {
        let Ok(canon_existing) = fs::canonicalize(existing) else {
            return false;
        };
        let cr = normalize_windows_like_path(&canon_root.to_string_lossy());
        let ce = normalize_windows_like_path(&canon_existing.to_string_lossy());
        let (Some(rp), Some(ep)) = (collect_norm(&cr), collect_norm(&ce)) else {
            return false;
        };
        if !ep.starts_with(&rp) {
            return false;
        }
    }
    true
}

#[tauri::command]
pub async fn backup_and_delete_old_driver(
    state: State<'_, AppState>,
    published_name: String,
    backup_dir: Option<String>,
    skip_backup: Option<bool>,
) -> CoreResult<DriverCleanupOutcome> {
    let app_state = state.inner().clone();
    let do_skip_backup = skip_backup.unwrap_or(false);
    run_blocking(move || {
        let trimmed = published_name.trim().to_ascii_lowercase();
        if !is_valid_oem_inf_name(&trimmed) {
            return Err(CoreError::UnsafePath {
                path: published_name,
                reason: "驱动包名称格式必须为 oem<数字>.inf".to_string(),
            });
        }

        let default_backup = app_state.app_paths.driver_backups_dir.clone();
        let resolved_backup_dir = match backup_dir.as_deref().map(str::trim).filter(|s| !s.is_empty())
        {
            Some(custom) => {
                let pb = PathBuf::from(custom);
                if !is_path_within_root(&default_backup, &pb) {
                    return Err(CoreError::UnsafePath {
                        path: custom.to_string(),
                        reason: "驱动备份路径无效或包含快捷链接，为保护系统安全已拒绝操作"
                            .to_string(),
                    });
                }
                pb
            }
            None => default_backup,
        };

        let analysis = core_analyze_old_drivers(app_state.pnputil.as_ref(), &resolved_backup_dir)?;
        let is_eligible = analysis
            .old_candidates
            .iter()
            .any(|c| c.package.published_name.eq_ignore_ascii_case(&trimmed));
        if !is_eligible {
            return Err(CoreError::ProtectedTarget {
                target: trimmed,
                reason: "该驱动当前正在使用、属于关键硬件类别，或未被更新版本替代".to_string(),
            });
        }

        let delete_command = build_driver_delete_command(&trimmed);
        if delete_command
            .args
            .iter()
            .any(|a| a.eq_ignore_ascii_case("/force") || a.eq_ignore_ascii_case("-force"))
        {
            return Err(CoreError::ProtectedTarget {
                target: trimmed,
                reason: "严禁使用强制参数删除驱动".to_string(),
            });
        }

        let pnputil_bin = locate_pnputil_exe();
        let _inv_guard = app_state.invalidate_on_drop(CacheInvalidationMask::DISK_TREE);

        let (pkg_backup_dir_str, export_command, exported) = if do_skip_backup {
            (
                String::new(),
                build_driver_export_command(&trimmed, &resolved_backup_dir),
                false,
            )
        } else {
            let pkg_backup_dir = resolved_backup_dir.join(trimmed.trim_end_matches(".inf"));
            fs::create_dir_all(&pkg_backup_dir)?;
            let export_cmd = build_driver_export_command(&trimmed, &pkg_backup_dir);

            let mut export_proc = Command::new(&pnputil_bin);
            export_proc.args(&export_cmd.args);
            apply_no_window(&mut export_proc);
            let export_out = export_proc.output()?;
            if !export_out.status.success() {
                let stderr = decode_windows_console_output(&export_out.stderr);
                let stdout = decode_windows_console_output(&export_out.stdout);
                let msg = if !stderr.trim().is_empty() {
                    stderr.trim().to_string()
                } else {
                    stdout.trim().to_string()
                };
                let code = if msg.to_ascii_lowercase().contains("access is denied")
                    || msg.contains("拒绝访问")
                {
                    5
                } else {
                    export_out.status.code().unwrap_or(1) as u32
                };
                return Err(CoreError::Win32 {
                    api: "pnputil /export-driver",
                    code,
                    message: if code == 5 {
                        "需要以管理员身份运行才能备份旧驱动，已中止删除".to_string()
                    } else {
                        "旧驱动导出备份失败，已中止删除".to_string()
                    },
                });
            }

            let has_inf_backup = fs::read_dir(&pkg_backup_dir)?.flatten().any(|e| {
                e.path()
                    .extension()
                    .and_then(|ext| ext.to_str())
                    .map(|ext| ext.eq_ignore_ascii_case("inf"))
                    .unwrap_or(false)
            });
            if !has_inf_backup {
                return Err(CoreError::Snapshot {
                    path: pkg_backup_dir,
                    reason: "驱动导出未生成有效 .inf 备份文件，已中止删除".to_string(),
                });
            }
            (
                pkg_backup_dir.to_string_lossy().into_owned(),
                export_cmd,
                true,
            )
        };

        let mut delete_proc = Command::new(&pnputil_bin);
        delete_proc.args(&delete_command.args);
        apply_no_window(&mut delete_proc);
        let delete_out = delete_proc.output()?;
        if !delete_out.status.success() {
            let stderr = decode_windows_console_output(&delete_out.stderr);
            let stdout = decode_windows_console_output(&delete_out.stdout);
            let msg = if !stderr.trim().is_empty() {
                stderr.trim().to_string()
            } else {
                stdout.trim().to_string()
            };
            let code = if msg.to_ascii_lowercase().contains("access is denied")
                || msg.contains("拒绝访问")
            {
                5
            } else {
                delete_out.status.code().unwrap_or(1) as u32
            };
            let message = if code == 5 {
                "需要以管理员身份运行才能移除旧驱动".to_string()
            } else if exported {
                "旧驱动已备份，但移除失败，请以管理员身份运行后重试".to_string()
            } else {
                "旧驱动移除失败，请以管理员身份运行后重试".to_string()
            };
            return Err(CoreError::Win32 {
                api: "pnputil /delete-driver",
                code,
                message,
            });
        }

        let detail = if exported {
            format!("已先完整导出备份至 '{pkg_backup_dir_str}'，并安全移除旧驱动包")
        } else {
            "已跳过备份并安全移除旧驱动包".to_string()
        };
        Ok(DriverCleanupOutcome {
            published_name: trimmed,
            backup_dir: pkg_backup_dir_str,
            export_command,
            delete_command,
            exported,
            deleted: true,
            detail,
        })
    })
    .await
}

#[tauri::command]
pub async fn inspect_windows_search_db(
    state: State<'_, AppState>,
    threshold_bytes: Option<u64>,
) -> CoreResult<SearchDbStatus> {
    let app_state = state.inner().clone();
    let threshold = threshold_bytes
        .filter(|&v| v > 0)
        .unwrap_or(DEFAULT_SEARCH_DB_BLOAT_THRESHOLD_BYTES);
    run_blocking(move || Ok(core_inspect_windows_search_db(app_state.env.as_ref(), threshold))).await
}

#[tauri::command]
pub async fn rebuild_windows_search_index(
    state: State<'_, AppState>,
    db_path: String,
    delete_backup_after_restart: Option<bool>,
) -> CoreResult<SearchIndexRebuildReport> {
    let app_state = state.inner().clone();
    let delete_backup = delete_backup_after_restart.unwrap_or(true);
    run_blocking(move || {
        if !is_valid_search_db_path(app_state.env.as_ref(), &db_path) {
            return Err(CoreError::ProtectedTarget {
                target: db_path,
                reason: "仅允许重建系统搜索索引库文件".to_string(),
            });
        }
        let _inv_guard = app_state.invalidate_on_drop(CacheInvalidationMask::DISK_TREE);
        core_rebuild_windows_search_index_with_options(
            app_state.search_rebuild.as_ref(),
            app_state.env.as_ref(),
            Path::new(db_path.trim()),
            SearchIndexRebuildOptions {
                delete_backup_after_restart: delete_backup,
            },
        )
    })
    .await
}

#[tauri::command]
pub async fn list_this_pc_namespaces(
    state: State<'_, AppState>,
) -> CoreResult<Vec<ThisPcNamespaceEntry>> {
    let app_state = state.inner().clone();
    run_blocking(move || {
        let entries = app_state.this_pc.enumerate_entries()?;
        app_state.set_this_pc_namespaces_snapshot(&entries);
        Ok(entries)
    })
    .await
}

#[tauri::command]
pub async fn disable_this_pc_entries_with_backup(
    state: State<'_, AppState>,
    entries: Vec<ThisPcNamespaceEntry>,
    backup_path: Option<String>,
) -> CoreResult<ThisPcDisableReport> {
    let app_state = state.inner().clone();
    run_blocking(move || {
        ensure_batch_len(entries.len(), "「此电脑」图标条目")?;
        let target_path = resolve_backup_reg_path(
            &app_state.app_paths.reg_backups_dir,
            backup_path.as_deref(),
            "this-pc-backup",
        )?;
        if entries.is_empty() {
            return core_disable_this_pc_entries(app_state.this_pc.as_ref(), &entries, &target_path);
        }
        let trusted_entries = app_state
            .resolve_this_pc_entries(&entries)
            .map_err(|reason| CoreError::UnsafePath {
                path: "this_pc_namespaces".to_string(),
                reason,
            })?;
        let report = core_disable_this_pc_entries(
            app_state.this_pc.as_ref(),
            &trusted_entries,
            &target_path,
        )?;
        if report.failed_count == 0 {
            app_state.prune_this_pc_namespaces_snapshot(&trusted_entries);
        }
        Ok(report)
    })
    .await
}

// ---------------------------------------------------------------------------
// 10. Physical Memory Cleaner & On-Demand Skip-UAC (6)
// ---------------------------------------------------------------------------

#[tauri::command]
pub async fn get_memory_snapshot(state: State<'_, AppState>) -> CoreResult<MemorySnapshot> {
    let app_state = state.inner().clone();
    run_blocking(move || app_state.memory.query_snapshot()).await
}

#[tauri::command]
pub async fn clean_memory_now(
    state: State<'_, AppState>,
    options: MemoryCleanOptions,
) -> CoreResult<MemoryCleanReport> {
    let app_state = state.inner().clone();
    run_blocking(move || {
        if app_state
            .memory_clean_in_flight
            .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
            .is_err()
        {
            return Err(CoreError::Other("正在执行内存清理，请稍候".to_string()));
        }
        struct ResetGuard(Arc<std::sync::atomic::AtomicBool>);
        impl Drop for ResetGuard {
            fn drop(&mut self) {
                self.0.store(false, Ordering::Release);
            }
        }
        let _guard = ResetGuard(Arc::clone(&app_state.memory_clean_in_flight));
        app_state.memory.clean_memory(&options)
    })
    .await
}

#[tauri::command]
pub async fn get_memory_cleaner_settings(
    state: State<'_, AppState>,
) -> CoreResult<MemoryCleanerSettings> {
    Ok(state.get_memory_settings())
}

#[tauri::command]
pub async fn save_memory_cleaner_settings(
    state: State<'_, AppState>,
    settings: MemoryCleanerSettings,
) -> CoreResult<MemoryCleanerSettings> {
    let app_state = state.inner().clone();
    run_blocking(move || {
        let _io_guard = app_state.lock_memory_settings_io();
        let sanitized = settings.sanitized();
        if sanitized.hotkey_enabled && parse_hotkey(&sanitized.hotkey).is_none() {
            return Err(CoreError::Other(
                "快捷键格式无效，请使用 Ctrl / Alt / Shift 搭配 F1-F12 或字母/数字".to_string(),
            ));
        }
        let prev = app_state.get_memory_settings();
        let path = memory_settings_path(&app_state.app_paths.root_dir);
        // Persist atomically first; roll back on disk if applying to the live worker fails.
        let saved = save_memory_settings_atomic(&path, &sanitized)?;
        if let Err(err) = app_state.update_memory_worker(saved.clone()) {
            if save_memory_settings_atomic(&path, &prev).is_err() {
                return Err(CoreError::Other(
                    "保存内存清理设置失败，请重新尝试保存".to_string(),
                ));
            }
            return Err(err);
        }
        app_state.set_memory_settings(saved.clone());
        Ok(saved)
    })
    .await
}

#[tauri::command]
pub async fn get_skip_uac_status() -> CoreResult<SkipUacStatus> {
    run_blocking(|| {
        let exe = std::env::current_exe()?;
        query_skip_uac_status(&exe)
    })
    .await
}

#[tauri::command]
pub async fn set_skip_uac_enabled(enabled: bool) -> CoreResult<SkipUacStatus> {
    run_blocking(move || {
        let exe = std::env::current_exe()?;
        apply_skip_uac(enabled, &exe)
    })
    .await
}

// ---------------------------------------------------------------------------
// 11. Context Menu, Backup Governance, Preferences, Close Action & Updater (12)
// ---------------------------------------------------------------------------

fn resolve_classic_icon_data_url(
    app_state: &AppState,
    item: &ContextMenuClassicItem,
) -> Option<String> {
    if let Some(ref icon_path) = item.icon_path {
        if let Some(url) = app_state.get_or_extract_icon_with_index(icon_path, item.icon_index) {
            return Some(url);
        }
    }
    if let Some(ref exe_path) = item.executable_path {
        return app_state.get_or_extract_icon_with_index(exe_path, None);
    }
    None
}

fn resolve_shell_new_icon_data_url(app_state: &AppState, item: &ShellNewItem) -> Option<String> {
    let icon_path = item.icon_path.as_deref()?;
    app_state.get_or_extract_icon_with_index(icon_path, item.icon_index)
}

#[tauri::command]
pub async fn list_context_menu_items(
    state: State<'_, AppState>,
) -> CoreResult<ContextMenuInventoryView> {
    let app_state = state.inner().clone();
    run_blocking(move || {
        let inv = app_state.context_menu.list_inventory()?;
        app_state.set_cached_context_menu(inv.clone());
        let classic_items = inv
            .classic_items
            .into_iter()
            .map(|item| {
                let icon_data_url = resolve_classic_icon_data_url(&app_state, &item);
                ContextMenuClassicViewItem {
                    item,
                    icon_data_url,
                }
            })
            .collect();
        let shell_new_items = inv
            .shell_new_items
            .into_iter()
            .map(|item| {
                let icon_data_url = resolve_shell_new_icon_data_url(&app_state, &item);
                ShellNewViewItem {
                    item,
                    icon_data_url,
                }
            })
            .collect();
        Ok(ContextMenuInventoryView {
            classic_items,
            shell_new_items,
            blocked_clsids: inv.blocked_clsids,
            win11_classic_status: inv.win11_classic_status,
        })
    })
    .await
}

#[tauri::command]
pub async fn set_context_menu_classic_enabled(
    state: State<'_, AppState>,
    id: String,
    enabled: bool,
) -> CoreResult<ContextMenuClassicViewItem> {
    let app_state = state.inner().clone();
    run_blocking(move || {
        let target = match app_state
            .get_cached_context_menu()
            .and_then(|inv| inv.classic_items.into_iter().find(|i| i.id == id))
        {
            Some(cached) => cached,
            None => {
                let inv = app_state.context_menu.list_inventory()?;
                app_state.set_cached_context_menu(inv.clone());
                inv.classic_items
                    .into_iter()
                    .find(|i| i.id == id)
                    .ok_or_else(|| CoreError::NotFound(format!("未找到右键菜单项: {id}")))?
            }
        };
        let updated = app_state
            .context_menu
            .set_classic_item_enabled(&target, enabled)?;
        app_state.upsert_cached_classic_item(updated.clone());
        let icon_data_url = resolve_classic_icon_data_url(&app_state, &updated);
        Ok(ContextMenuClassicViewItem {
            item: updated,
            icon_data_url,
        })
    })
    .await
}

#[tauri::command]
pub async fn set_context_menu_shell_new_enabled(
    state: State<'_, AppState>,
    id: String,
    enabled: bool,
) -> CoreResult<ShellNewViewItem> {
    let app_state = state.inner().clone();
    run_blocking(move || {
        let target = match app_state
            .get_cached_context_menu()
            .and_then(|inv| inv.shell_new_items.into_iter().find(|i| i.id == id))
        {
            Some(cached) => cached,
            None => {
                let inv = app_state.context_menu.list_inventory()?;
                app_state.set_cached_context_menu(inv.clone());
                inv.shell_new_items
                    .into_iter()
                    .find(|i| i.id == id)
                    .ok_or_else(|| CoreError::NotFound(format!("未找到新建菜单项: {id}")))?
            }
        };
        let updated = app_state
            .context_menu
            .set_shell_new_enabled(&target, enabled)?;
        app_state.upsert_cached_shell_new_item(updated.clone());
        let icon_data_url = resolve_shell_new_icon_data_url(&app_state, &updated);
        Ok(ShellNewViewItem {
            item: updated,
            icon_data_url,
        })
    })
    .await
}

#[tauri::command]
pub async fn set_context_menu_clsid_blocked(
    state: State<'_, AppState>,
    hive: RegistryHive,
    clsid: String,
    blocked: bool,
    display_label: Option<String>,
) -> CoreResult<()> {
    let app_state = state.inner().clone();
    run_blocking(move || {
        if let Some(label) = display_label.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
            if label.chars().any(|c| c.is_control())
                || label.chars().count() > MAX_CLSID_DISPLAY_LABEL_CHARS
            {
                return Err(CoreError::Other(format!(
                    "菜单项显示名称长度超出上限（最多 {MAX_CLSID_DISPLAY_LABEL_CHARS} 个字符）或包含控制字符"
                )));
            }
        }
        app_state.context_menu.set_clsid_blocked(
            hive,
            &clsid,
            blocked,
            display_label.as_deref(),
        )?;
        app_state.clear_context_menu_cache();
        Ok(())
    })
    .await
}

#[tauri::command]
pub async fn set_win11_classic_menu_enabled(
    state: State<'_, AppState>,
    enabled: bool,
) -> CoreResult<Win11ClassicMenuStatus> {
    let app_state = state.inner().clone();
    run_blocking(move || {
        let status = app_state
            .context_menu
            .set_win11_classic_menu_enabled(enabled)?;
        app_state.update_cached_win11_status(status);
        Ok(status)
    })
    .await
}

#[tauri::command]
pub async fn restart_explorer() -> CoreResult<()> {
    run_blocking(|| {
        use windows::core::PWSTR;
        use windows::Win32::Foundation::{CloseHandle, FILETIME, HANDLE};
        use windows::Win32::System::Diagnostics::ToolHelp::{
            CreateToolhelp32Snapshot, Process32FirstW, Process32NextW, PROCESSENTRY32W,
            TH32CS_SNAPPROCESS,
        };
        use windows::Win32::System::Threading::{
            GetProcessTimes, OpenProcess, QueryFullProcessImageNameW, TerminateProcess,
            PROCESS_NAME_WIN32, PROCESS_QUERY_LIMITED_INFORMATION, PROCESS_TERMINATE,
        };

        let explorer_exe = locate_explorer_exe();
        if !explorer_exe.is_file() {
            return Err(CoreError::NotFound("未找到系统资源管理器程序".to_string()));
        }
        let target_norm =
            normalize_windows_like_path(&explorer_exe.to_string_lossy()).to_ascii_lowercase();

        // Capture a medium-IL shell token BEFORE terminating explorer.exe so an elevated
        // RCleaner never respawns Explorer at High Integrity Level.
        let elevated = is_current_process_elevated();
        let medium_token = if elevated {
            let Some(tok) = acquire_shell_medium_token() else {
                return Err(CoreError::Win32 {
                    api: "acquire_shell_medium_token",
                    code: 5,
                    message: "当前处于管理员模式，无法以普通权限重启资源管理器，为保护系统安全已中止操作".to_string(),
                });
            };
            Some(tok)
        } else {
            None
        };

        fn query_explorer_identity(handle: HANDLE) -> Option<((u32, u32), String)> {
            let mut creation = FILETIME::default();
            let mut exit_ft = FILETIME::default();
            let mut kernel_ft = FILETIME::default();
            let mut user_ft = FILETIME::default();
            unsafe {
                GetProcessTimes(
                    handle,
                    &mut creation,
                    &mut exit_ft,
                    &mut kernel_ft,
                    &mut user_ft,
                )
            }
            .ok()?;
            let mut buf = vec![0u16; 1024];
            let mut len = buf.len() as u32;
            unsafe {
                QueryFullProcessImageNameW(
                    handle,
                    PROCESS_NAME_WIN32,
                    PWSTR(buf.as_mut_ptr()),
                    &mut len,
                )
            }
            .ok()?;
            let full = String::from_utf16_lossy(&buf[..len as usize]);
            let norm = normalize_windows_like_path(&full).to_ascii_lowercase();
            Some(((creation.dwLowDateTime, creation.dwHighDateTime), norm))
        }

        fn list_exact_explorer_pids(target_norm: &str) -> Vec<(u32, (u32, u32))> {
            struct SnapGuard(HANDLE);
            impl Drop for SnapGuard {
                fn drop(&mut self) {
                    if !self.0.is_invalid() {
                        unsafe {
                            let _ = CloseHandle(self.0);
                        }
                    }
                }
            }
            let Ok(snap) = (unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0) }) else {
                return Vec::new();
            };
            let guard = SnapGuard(snap);
            let mut out = Vec::new();
            let mut entry = PROCESSENTRY32W {
                dwSize: std::mem::size_of::<PROCESSENTRY32W>() as u32,
                ..Default::default()
            };
            if unsafe { Process32FirstW(guard.0, &mut entry) }.is_ok() {
                loop {
                    let len = entry
                        .szExeFile
                        .iter()
                        .position(|&u| u == 0)
                        .unwrap_or(entry.szExeFile.len());
                    let exe_name =
                        String::from_utf16_lossy(&entry.szExeFile[..len]).to_ascii_lowercase();
                    if exe_name == "explorer.exe" {
                        if let Ok(h) = unsafe {
                            OpenProcess(
                                PROCESS_QUERY_LIMITED_INFORMATION,
                                false,
                                entry.th32ProcessID,
                            )
                        } {
                            let _hg = RawTokenGuard(h);
                            if let Some((ct, full_norm)) = query_explorer_identity(h) {
                                if full_norm == target_norm {
                                    out.push((entry.th32ProcessID, ct));
                                }
                            }
                        }
                    }
                    if unsafe { Process32NextW(guard.0, &mut entry) }.is_err() {
                        break;
                    }
                }
            }
            out
        }

        let initial_targets = list_exact_explorer_pids(&target_norm);
        for (pid, orig_ct) in &initial_targets {
            if let Ok(h) = unsafe {
                OpenProcess(
                    PROCESS_TERMINATE | PROCESS_QUERY_LIMITED_INFORMATION,
                    false,
                    *pid,
                )
            } {
                let _hg = RawTokenGuard(h);
                if let Some((cur_ct, cur_norm)) = query_explorer_identity(h) {
                    if cur_ct == *orig_ct && cur_norm == target_norm {
                        unsafe {
                            let _ = TerminateProcess(h, 0);
                        }
                    }
                }
            }
        }

        let orig_pids: std::collections::HashSet<u32> =
            initial_targets.iter().map(|(pid, _)| *pid).collect();
        let wait_deadline = std::time::Instant::now() + Duration::from_millis(1_500);
        while std::time::Instant::now() < wait_deadline {
            let live = list_exact_explorer_pids(&target_norm);
            if !live.iter().any(|(pid, _)| orig_pids.contains(pid)) {
                break;
            }
            std::thread::sleep(Duration::from_millis(100));
        }

        // Give Windows Shell a brief moment to auto-restart Explorer.
        std::thread::sleep(Duration::from_millis(300));
        if !list_exact_explorer_pids(&target_norm).is_empty() {
            return Ok(());
        }

        if elevated {
            let Some(ref token) = medium_token else {
                return Err(CoreError::Win32 {
                    api: "acquire_shell_medium_token",
                    code: 5,
                    message: "未能以普通权限重启资源管理器，为保护系统安全已中止操作；请按 Ctrl+Shift+Esc 打开任务管理器，点击「运行新任务」并输入 explorer.exe 恢复桌面。".to_string(),
                });
            };
            let cmd_line = quote_explorer_arg(&explorer_exe.to_string_lossy());
            if !spawn_with_token(token, &explorer_exe, &cmd_line) {
                return Err(CoreError::Win32 {
                    api: "CreateProcessWithTokenW(explorer.exe)",
                    code: 5,
                    message: "未能以普通权限重启资源管理器，为保护系统安全已中止操作；请按 Ctrl+Shift+Esc 打开任务管理器，点击「运行新任务」并输入 explorer.exe 恢复桌面。".to_string(),
                });
            }
        } else {
            let _ = Command::new(&explorer_exe).spawn()?;
        }
        Ok(())
    })
    .await
}

#[tauri::command]
pub async fn get_backup_storage_summary(
    state: State<'_, AppState>,
) -> CoreResult<BackupStorageSummary> {
    let app_state = state.inner().clone();
    run_blocking(move || Ok(core_inspect_backup_storage(&app_state.app_paths, app_state.env.as_ref())))
        .await
}

#[tauri::command]
pub async fn purge_backup_storage(
    state: State<'_, AppState>,
    scope: BackupPurgeScope,
    older_than_days: Option<u32>,
) -> CoreResult<BackupPurgeReport> {
    let app_state = state.inner().clone();
    run_blocking(move || {
        let _inv_guard = app_state
            .invalidate_on_drop(CacheInvalidationMask::DISK_TREE | CacheInvalidationMask::OPTIMIZER);
        core_purge_backup_storage(
            &app_state.app_paths,
            app_state.env.as_ref(),
            scope,
            older_than_days,
        )
    })
    .await
}

#[tauri::command]
pub async fn get_app_preferences(state: State<'_, AppState>) -> CoreResult<AppPreferences> {
    Ok(state.get_app_preferences())
}

#[tauri::command]
pub async fn save_app_preferences(
    state: State<'_, AppState>,
    prefs: AppPreferences,
) -> CoreResult<AppPreferences> {
    let app_state = state.inner().clone();
    run_blocking(move || {
        let _io_guard = app_state.lock_prefs_io();
        let current = app_state.get_app_preferences();
        // Preserve server-owned update check timestamp against stale client overwrites.
        let mut merged = prefs;
        merged.last_update_check_unix_secs = current.last_update_check_unix_secs;
        let path = app_preferences_path(&app_state.app_paths.root_dir);
        let saved = save_app_preferences_atomic(&path, &merged)?;
        app_state.set_app_preferences(saved.clone());
        Ok(saved)
    })
    .await
}

#[tauri::command]
pub async fn perform_window_close_action(
    app: AppHandle,
    state: State<'_, AppState>,
    action: String,
) -> CoreResult<()> {
    match action.trim() {
        "minimize_to_tray" if state.is_tray_alive() => {
            if let Some(win) = app.get_webview_window("main") {
                let _ = win.hide();
            }
            Ok(())
        }
        "minimize_to_tray" | "exit" => {
            state.force_exit_requested.store(true, Ordering::SeqCst);
            let app_clone = app.clone();
            let state_clone = state.inner().clone();
            std::thread::spawn(move || {
                state_clone.stop_tray();
                state_clone.stop_memory_worker();
                state_clone.cancel_all_tasks();
                app_clone.exit(0);
            });
            Ok(())
        }
        other => Err(CoreError::Other(format!(
            "不支持的窗口关闭动作: {other}"
        ))),
    }
}

#[tauri::command]
pub async fn check_app_update(
    state: State<'_, AppState>,
    force: Option<bool>,
) -> CoreResult<AppUpdateCheckResult> {
    let app_state = state.inner().clone();
    let force = force.unwrap_or(false);
    run_blocking(move || check_github_latest_release(&app_state, force)).await
}

#[tauri::command]
pub async fn open_external_url(url: String) -> CoreResult<()> {
    use windows::core::PCWSTR;
    use windows::Win32::Foundation::GetLastError;
    use windows::Win32::UI::Shell::{ShellExecuteExW, SEE_MASK_FLAG_NO_UI, SHELLEXECUTEINFOW};
    use windows::Win32::UI::WindowsAndMessaging::SW_SHOWNORMAL;

    run_blocking(move || {
        let trimmed = url.trim().to_string();
        if !validate_github_release_url(&trimmed) {
            return Err(CoreError::UnsafePath {
                path: trimmed,
                reason: "仅允许打开官方 GitHub 仓库及其发布页面链接".to_string(),
            });
        }
        // When running elevated, delegate URL open to Explorer running with medium-IL token
        // so the user's browser never inherits administrator privileges.
        if is_current_process_elevated() {
            if let Some(token) = acquire_shell_medium_token() {
                let explorer = locate_explorer_exe();
                let cmd_line = format!(
                    "{} {}",
                    quote_explorer_arg(&explorer.to_string_lossy()),
                    quote_explorer_arg(&trimmed)
                );
                if spawn_with_token(&token, &explorer, &cmd_line) {
                    return Ok(());
                }
            }
        }
        let _com = crate::icon_util::ComGuard::new();
        let verb_w: Vec<u16> = "open\0".encode_utf16().collect();
        let url_w: Vec<u16> = trimmed.encode_utf16().chain(std::iter::once(0)).collect();
        let mut sei = SHELLEXECUTEINFOW {
            cbSize: std::mem::size_of::<SHELLEXECUTEINFOW>() as u32,
            fMask: SEE_MASK_FLAG_NO_UI,
            lpVerb: PCWSTR(verb_w.as_ptr()),
            lpFile: PCWSTR(url_w.as_ptr()),
            lpParameters: PCWSTR::null(),
            nShow: SW_SHOWNORMAL.0,
            ..Default::default()
        };
        if unsafe { ShellExecuteExW(&mut sei) }.is_err() {
            let code = unsafe { GetLastError().0 };
            return Err(CoreError::Win32 {
                api: "ShellExecuteExW(open_url)",
                code,
                message: "无法打开默认浏览器，请检查系统默认浏览器设置".to_string(),
            });
        }
        Ok(())
    })
    .await
}

// ---------------------------------------------------------------------------
// 12. Native Recycle Bin Inspection & Controlled Emptying (2)
// ---------------------------------------------------------------------------

#[tauri::command]
pub async fn inspect_recycle_bin() -> CoreResult<RecycleBinSummary> {
    run_blocking(core_inspect_recycle_bin).await
}

#[tauri::command]
pub async fn empty_recycle_bin(
    state: State<'_, AppState>,
    drive_root: Option<String>,
) -> CoreResult<RecycleBinEmptyReport> {
    let app_state = state.inner().clone();
    run_blocking(move || {
        let _inv_guard = app_state.invalidate_on_drop(CacheInvalidationMask::DISK_TREE);
        core_empty_recycle_bin(drive_root.as_deref())
    })
    .await
}

// ---------------------------------------------------------------------------
// 13. Disk Health, Controlled Top-File Recycle & System Slimming Additions (10)
// ---------------------------------------------------------------------------

fn collect_normalized_path_parts(raw: &str) -> Option<Vec<String>> {
    let mut parts = Vec::new();
    for comp in Path::new(raw).components() {
        match comp {
            Component::ParentDir => return None,
            Component::CurDir => {}
            Component::Prefix(p) => {
                parts.push(p.as_os_str().to_string_lossy().to_ascii_lowercase());
            }
            Component::RootDir => parts.push("\\".to_string()),
            Component::Normal(seg) => {
                parts.push(seg.to_string_lossy().to_ascii_lowercase());
            }
        }
    }
    Some(parts)
}

pub(crate) fn normalize_cleanmgr_drive_letter(raw: &str) -> CoreResult<String> {
    if raw.bytes().any(|b| b < 0x20 || b == 0x7F || b == b'"') {
        return Err(CoreError::UnsafePath {
            path: raw.to_string(),
            reason: "盘符参数包含非法控制字符或引号".to_string(),
        });
    }
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(CoreError::UnsafePath {
            path: raw.to_string(),
            reason: "盘符参数不能为空".to_string(),
        });
    }
    let bytes = trimmed.as_bytes();
    let valid = match bytes.len() {
        1 => bytes[0].is_ascii_alphabetic(),
        2 => bytes[0].is_ascii_alphabetic() && bytes[1] == b':',
        3 => bytes[0].is_ascii_alphabetic() && bytes[1] == b':' && (bytes[2] == b'\\' || bytes[2] == b'/'),
        _ => false,
    };
    if !valid {
        return Err(CoreError::UnsafePath {
            path: trimmed.to_string(),
            reason: "仅接受单个本地盘符（如 C 或 C:）".to_string(),
        });
    }
    let ch = (bytes[0] as char).to_ascii_uppercase();
    Ok(format!("{ch}:"))
}

pub(crate) fn validate_driver_backup_inf_path(
    backup_root: &Path,
    raw_inf_path: &str,
) -> CoreResult<PathBuf> {
    if raw_inf_path
        .bytes()
        .any(|b| b < 0x20 || b == 0x7F || b == b'"')
    {
        return Err(CoreError::ProtectedTarget {
            target: raw_inf_path.to_string(),
            reason: "驱动备份路径包含非法控制字符或引号".to_string(),
        });
    }
    let trimmed = raw_inf_path.trim();
    if trimmed.is_empty() {
        return Err(CoreError::ProtectedTarget {
            target: raw_inf_path.to_string(),
            reason: "驱动备份路径不能为空".to_string(),
        });
    }
    let slash_norm = trimmed.replace('/', "\\");
    if slash_norm.starts_with(r"\\") || slash_norm.starts_with(r"\??\") {
        return Err(CoreError::ProtectedTarget {
            target: trimmed.to_string(),
            reason: "拒绝从网络路径或设备路径恢复驱动".to_string(),
        });
    }
    if slash_norm
        .split('\\')
        .any(|seg| seg.trim_end_matches(' ') == "..")
    {
        return Err(CoreError::ProtectedTarget {
            target: trimmed.to_string(),
            reason: "驱动备份路径禁止包含 '..' 跳转".to_string(),
        });
    }
    let bytes = slash_norm.as_bytes();
    if bytes.len() < 4 || !bytes[0].is_ascii_alphabetic() || bytes[1] != b':' || bytes[2] != b'\\' {
        return Err(CoreError::ProtectedTarget {
            target: trimmed.to_string(),
            reason: "驱动备份文件必须位于本地绝对路径下".to_string(),
        });
    }
    if slash_norm[2..].contains(':') {
        return Err(CoreError::ProtectedTarget {
            target: trimmed.to_string(),
            reason: "驱动备份路径包含不支持的特殊字符".to_string(),
        });
    }
    let file_name = slash_norm.rsplit('\\').next().unwrap_or("");
    if file_name.ends_with('.') || file_name.ends_with(' ') {
        return Err(CoreError::ProtectedTarget {
            target: trimmed.to_string(),
            reason: "驱动备份文件名禁止以点或空格结尾".to_string(),
        });
    }
    let ext_ok = Path::new(file_name)
        .extension()
        .and_then(|e| e.to_str())
        .is_some_and(|e| e.eq_ignore_ascii_case("inf"));
    if !ext_ok {
        return Err(CoreError::ProtectedTarget {
            target: trimmed.to_string(),
            reason: "仅允许从扩展名为 .inf 的备份文件恢复驱动".to_string(),
        });
    }

    if !backup_root.is_dir() {
        return Err(CoreError::ProtectedTarget {
            target: trimmed.to_string(),
            reason: "驱动备份目录不存在，已拒绝越界恢复".to_string(),
        });
    }

    let cand_pb = PathBuf::from(&slash_norm);
    let cand_meta = fs::symlink_metadata(&cand_pb).map_err(|_| {
        CoreError::NotFound(format!("未找到驱动备份文件: {trimmed}"))
    })?;
    if cand_meta.file_type().is_symlink() || is_reparse_point(&cand_pb) || !cand_meta.is_file() {
        return Err(CoreError::ProtectedTarget {
            target: trimmed.to_string(),
            reason: "驱动备份路径无效或包含快捷链接，为保护系统安全已拒绝操作".to_string(),
        });
    }

    // Check every existing ancestor of both candidate and backup_root for reparse points.
    for start in [cand_pb.as_path(), backup_root] {
        let mut cur = start;
        loop {
            if is_reparse_point(cur) {
                return Err(CoreError::ProtectedTarget {
                    target: cur.to_string_lossy().into_owned(),
                    reason: "驱动备份路径无效或包含快捷链接，为保护系统安全已拒绝操作".to_string(),
                });
            }
            match cur.parent() {
                Some(parent) if parent != cur => cur = parent,
                _ => break,
            }
        }
    }

    let canon_root = fs::canonicalize(backup_root)?;
    let canon_inf = fs::canonicalize(&cand_pb)?;
    let cr_str = normalize_windows_like_path(&canon_root.to_string_lossy());
    let ci_str = normalize_windows_like_path(&canon_inf.to_string_lossy());
    if ci_str.starts_with(r"\\") || cr_str.starts_with(r"\\") {
        return Err(CoreError::ProtectedTarget {
            target: ci_str,
            reason: "规范化后的驱动备份路径指向网络位置，已拒绝".to_string(),
        });
    }
    let (Some(root_parts), Some(inf_parts)) = (
        collect_normalized_path_parts(&cr_str),
        collect_normalized_path_parts(&ci_str),
    ) else {
        return Err(CoreError::ProtectedTarget {
            target: ci_str,
            reason: "无法校验规范化驱动备份路径".to_string(),
        });
    };
    if root_parts.is_empty()
        || !inf_parts.starts_with(&root_parts)
        || inf_parts.len() <= root_parts.len()
    {
        return Err(CoreError::ProtectedTarget {
            target: trimmed.to_string(),
            reason: "驱动备份文件必须严格位于应用驱动备份目录之内".to_string(),
        });
    }
    let canon_ext_ok = Path::new(&ci_str)
        .extension()
        .and_then(|e| e.to_str())
        .is_some_and(|e| e.eq_ignore_ascii_case("inf"));
    if !canon_ext_ok {
        return Err(CoreError::ProtectedTarget {
            target: ci_str,
            reason: "规范化后的驱动备份文件扩展名必须为 .inf".to_string(),
        });
    }
    Ok(PathBuf::from(ci_str))
}

fn sum_backup_dir_bytes(dir: &Path) -> u64 {
    const MAX_FILES: usize = 2_000;
    const MAX_DEPTH: usize = 3;
    let mut total = 0u64;
    let mut seen = 0usize;
    let mut stack = vec![(dir.to_path_buf(), 0usize)];
    while let Some((cur, depth)) = stack.pop() {
        let Ok(rd) = fs::read_dir(&cur) else {
            continue;
        };
        for entry in rd.flatten() {
            let p = entry.path();
            let Ok(meta) = fs::symlink_metadata(&p) else {
                continue;
            };
            if meta.file_type().is_symlink() || is_reparse_point(&p) {
                continue;
            }
            if meta.is_dir() {
                if depth < MAX_DEPTH {
                    stack.push((p, depth + 1));
                }
            } else if meta.is_file() {
                total = total.saturating_add(meta.len());
                seen += 1;
                if seen >= MAX_FILES {
                    return total;
                }
            }
        }
    }
    total
}

fn list_driver_backups_in_dir(root: &Path) -> CoreResult<Vec<DriverBackupEntry>> {
    if !root.is_dir() || is_reparse_point(root) {
        return Ok(Vec::new());
    }
    let mut entries = Vec::new();
    let mut dir_size_cache: HashMap<PathBuf, u64> = HashMap::new();
    let mut stack: Vec<(PathBuf, usize)> = vec![(root.to_path_buf(), 0)];

    while let Some((dir, depth)) = stack.pop() {
        let Ok(rd) = fs::read_dir(&dir) else {
            continue;
        };
        for item in rd.flatten() {
            let p = item.path();
            let Ok(meta) = fs::symlink_metadata(&p) else {
                continue;
            };
            if meta.file_type().is_symlink() || is_reparse_point(&p) {
                continue;
            }
            if meta.is_dir() {
                if depth < 2 {
                    stack.push((p, depth + 1));
                }
                continue;
            }
            if !meta.is_file() {
                continue;
            }
            let is_inf = p
                .extension()
                .and_then(|e| e.to_str())
                .is_some_and(|e| e.eq_ignore_ascii_case("inf"));
            if !is_inf {
                continue;
            }
            let file_name = item.file_name().to_string_lossy().into_owned();
            let name = if depth == 0 {
                file_name
            } else {
                p.strip_prefix(root)
                    .map(|rel| rel.to_string_lossy().into_owned())
                    .unwrap_or(file_name)
            };
            let total_bytes = if depth == 0 {
                meta.len()
            } else {
                *dir_size_cache
                    .entry(dir.clone())
                    .or_insert_with(|| sum_backup_dir_bytes(&dir))
            };
            let modified_unix_secs = meta
                .modified()
                .ok()
                .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
                .map(|d| d.as_secs())
                .unwrap_or(0);
            entries.push(DriverBackupEntry {
                name,
                inf_path: p.to_string_lossy().into_owned(),
                backup_dir: dir.to_string_lossy().into_owned(),
                total_bytes,
                modified_unix_secs,
            });
        }
    }

    entries.sort_by(|a, b| {
        b.modified_unix_secs
            .cmp(&a.modified_unix_secs)
            .then_with(|| a.name.cmp(&b.name))
    });
    Ok(entries)
}

#[tauri::command]
pub async fn inspect_disks_health() -> CoreResult<DiskHealthReport> {
    run_blocking(core_inspect_disks_health).await
}

#[tauri::command]
pub async fn load_disk_health_ledger(
    state: State<'_, AppState>,
) -> CoreResult<DiskHealthLedgerView> {
    let app_state = state.inner().clone();
    run_blocking(move || {
        let _guard = app_state.lock_disk_health_ledger();
        let path = disk_health_ledger_path(&app_state.app_paths);
        match core_load_disk_health_ledger(&path) {
            Ok(ledger) => Ok(build_ledger_view(ledger)),
            Err(err) => {
                eprintln!(
                    "[RCleaner][WARN] load_disk_health_ledger failed for '{}': {err}; returning empty v1 ledger",
                    path.display()
                );
                Ok(empty_disk_health_ledger_view())
            }
        }
    })
    .await
}

#[tauri::command]
pub async fn record_disk_health_snapshot(
    state: State<'_, AppState>,
    manual: bool,
    note: Option<String>,
) -> CoreResult<DiskHealthSyncResult> {
    let app_state = state.inner().clone();
    run_blocking(move || {
        let clean_note = sanitize_disk_health_note(note.as_deref());
        let report = core_inspect_disks_health()?;
        let _guard = app_state.lock_disk_health_ledger();
        let path = disk_health_ledger_path(&app_state.app_paths);
        let ledger = core_record_disk_health_snapshots(
            &path,
            &report,
            manual,
            clean_note.as_deref(),
            unix_timestamp_secs(),
        )?;
        Ok(DiskHealthSyncResult {
            report,
            ledger: build_ledger_view(ledger),
        })
    })
    .await
}

pub(crate) const MAX_DISK_UID_LEN: usize = 128;
pub(crate) const MAX_DISK_MODEL_CHARS: usize = 200;

pub(crate) fn validate_disk_tbw_budget_inputs(
    disk_uid: &str,
    model: &str,
) -> CoreResult<(String, String)> {
    if disk_uid.len() > MAX_DISK_UID_LEN {
        return Err(CoreError::Other(format!(
            "磁盘标识长度超出上限（最多 {MAX_DISK_UID_LEN} 字节）"
        )));
    }
    let uid = disk_uid.trim();
    if uid.is_empty() || uid.chars().any(|c| c.is_control()) {
        return Err(CoreError::Other(
            "磁盘标识无效，不能为空或包含控制字符".to_string(),
        ));
    }
    let clean_model: String = model
        .chars()
        .filter(|c| !c.is_control())
        .collect::<String>()
        .trim()
        .to_string();
    if clean_model.chars().count() > MAX_DISK_MODEL_CHARS {
        return Err(CoreError::Other(format!(
            "磁盘型号长度超出上限（最多 {MAX_DISK_MODEL_CHARS} 个字符）"
        )));
    }
    Ok((uid.to_string(), clean_model))
}

#[tauri::command]
pub async fn set_disk_tbw_budget(
    state: State<'_, AppState>,
    disk_uid: String,
    model: String,
    tbw_budget_gb: Option<u64>,
) -> CoreResult<DiskHealthLedgerView> {
    let app_state = state.inner().clone();
    run_blocking(move || {
        let (uid, clean_model) = validate_disk_tbw_budget_inputs(&disk_uid, &model)?;
        let _guard = app_state.lock_disk_health_ledger();
        let path = disk_health_ledger_path(&app_state.app_paths);
        let ledger = core_set_disk_tbw_budget(&path, &uid, &clean_model, tbw_budget_gb)?;
        Ok(build_ledger_view(ledger))
    })
    .await
}

#[tauri::command]
pub async fn format_disk_health_text_report(
    disk: PhysicalDiskHealth,
    tbw_budget_gb: Option<u64>,
) -> CoreResult<String> {
    run_blocking(move || Ok(core_format_disk_health_text_report(&disk, tbw_budget_gb))).await
}

#[tauri::command]
pub async fn inspect_hibernation_status() -> CoreResult<HibernationStatus> {
    run_blocking(core_inspect_hibernation_status).await
}

#[tauri::command]
pub async fn set_hibernation_enabled(
    state: State<'_, AppState>,
    enabled: bool,
) -> CoreResult<HibernationToggleReport> {
    let app_state = state.inner().clone();
    run_blocking(move || {
        let _inv_guard = app_state.invalidate_on_drop(CacheInvalidationMask::DISK_TREE);
        core_set_hibernation_enabled(enabled)
    })
    .await
}

#[tauri::command]
pub async fn get_cached_winsxs_analysis(
    state: State<'_, AppState>,
) -> CoreResult<Option<WinSxSAnalysisReport>> {
    let app_state = state.inner().clone();
    run_blocking(move || {
        let _guard = app_state.lock_winsxs_cache();
        let cache_path = winsxs_cache_path(&app_state.app_paths);
        Ok(core_load_cached_winsxs_analysis(
            &cache_path,
            unix_timestamp_secs(),
        ))
    })
    .await
}

#[tauri::command]
pub async fn analyze_winsxs_component_store(
    app: AppHandle,
    state: State<'_, AppState>,
    task_id: String,
) -> CoreResult<WinSxSAnalysisReport> {
    let app_state = state.inner().clone();
    run_blocking(move || {
        let Some(_dism_guard) = app_state.try_lock_dism_io() else {
            return Err(CoreError::Other(
                "另一项组件存储分析或清理任务正在进行中，请稍候".to_string(),
            ));
        };
        let (cancel, _guard) = app_state.register_task(task_id.clone());
        let reporter = TauriProgressReporter::new(app, task_id);
        let report = core_analyze_winsxs_component_store(&cancel, &reporter)?;
        let _cache_guard = app_state.lock_winsxs_cache();
        let cache_path = winsxs_cache_path(&app_state.app_paths);
        let _ = core_save_cached_winsxs_analysis(&cache_path, &report);
        Ok(report)
    })
    .await
}

#[tauri::command]
pub async fn clean_winsxs_component_store(
    app: AppHandle,
    state: State<'_, AppState>,
    task_id: String,
    reset_base: bool,
) -> CoreResult<WinSxSCleanReport> {
    struct WinsxsCacheInvalidateGuard<'a> {
        state: &'a AppState,
        cache_path: PathBuf,
    }
    impl Drop for WinsxsCacheInvalidateGuard<'_> {
        fn drop(&mut self) {
            let _cache_guard = self.state.lock_winsxs_cache();
            let _ = core_invalidate_cached_winsxs_analysis(&self.cache_path);
        }
    }

    let app_state = state.inner().clone();
    run_blocking(move || {
        let Some(_dism_guard) = app_state.try_lock_dism_io() else {
            return Err(CoreError::Other(
                "另一项组件存储分析或清理任务正在进行中，请稍候".to_string(),
            ));
        };
        if !is_current_process_elevated() {
            return Err(CoreError::Win32 {
                api: "dism.exe",
                code: 5,
                message: "需要管理员权限才能清理 WinSxS 组件存储".to_string(),
            });
        }
        let (cancel, _guard) = app_state.register_task(task_id.clone());
        cancel.check()?;
        let cache_path = winsxs_cache_path(&app_state.app_paths);
        {
            let _cache_guard = app_state.lock_winsxs_cache();
            let _ = core_invalidate_cached_winsxs_analysis(&cache_path);
        }
        let _winsxs_cache_guard = WinsxsCacheInvalidateGuard {
            state: &app_state,
            cache_path,
        };
        let _inv_guard = app_state.invalidate_on_drop(CacheInvalidationMask::DISK_TREE);
        let reporter = TauriProgressReporter::new(app, task_id);
        core_clean_winsxs_component_store(reset_base, &cancel, &reporter)
    })
    .await
}

#[tauri::command]
pub async fn inspect_legacy_windows_installations(
    state: State<'_, AppState>,
    task_id: String,
) -> CoreResult<LegacyWindowsReport> {
    let app_state = state.inner().clone();
    run_blocking(move || {
        let (cancel, _guard) = app_state.register_task(task_id);
        core_inspect_legacy_windows_installations(&cancel)
    })
    .await
}

#[tauri::command]
pub async fn open_disk_cleanup(drive_letter: Option<String>) -> CoreResult<()> {
    run_blocking(move || {
        let sys_root = std::env::var_os("SystemRoot")
            .or_else(|| std::env::var_os("WINDIR"))
            .ok_or_else(|| CoreError::NotFound("未找到系统目录，无法定位磁盘清理工具".to_string()))?;
        let cleanmgr_exe = PathBuf::from(sys_root).join("System32").join("cleanmgr.exe");
        if !cleanmgr_exe.is_file() {
            return Err(CoreError::NotFound(format!(
                "未找到系统磁盘清理工具: {}",
                cleanmgr_exe.display()
            )));
        }
        let mut cmd = Command::new(&cleanmgr_exe);
        if let Some(raw) = drive_letter.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
            let norm_drive = normalize_cleanmgr_drive_letter(raw)?;
            cmd.args(["/d", &norm_drive]);
        }
        cmd.spawn().map_err(|err| {
            if err.raw_os_error() == Some(740) {
                CoreError::Win32 {
                    api: "cleanmgr.exe",
                    code: 5,
                    message: "打开系统磁盘清理需要管理员权限，请以管理员身份运行后重试".to_string(),
                }
            } else {
                CoreError::Io(err)
            }
        })?;
        Ok(())
    })
    .await
}

#[tauri::command]
pub async fn list_driver_backups(state: State<'_, AppState>) -> CoreResult<Vec<DriverBackupEntry>> {
    let app_state = state.inner().clone();
    run_blocking(move || list_driver_backups_in_dir(&app_state.app_paths.driver_backups_dir)).await
}

#[tauri::command]
pub async fn restore_backed_up_driver(
    state: State<'_, AppState>,
    inf_path: String,
) -> CoreResult<String> {
    let app_state = state.inner().clone();
    run_blocking(move || {
        let canonical_inf =
            validate_driver_backup_inf_path(&app_state.app_paths.driver_backups_dir, &inf_path)?;
        let _inv_guard = app_state.invalidate_on_drop(CacheInvalidationMask::HEALTH_FILES);
        core_restore_backed_up_driver(&canonical_inf)
    })
    .await
}

#[tauri::command]
pub async fn recycle_disk_top_files(
    app: AppHandle,
    state: State<'_, AppState>,
    task_id: String,
    paths: Vec<String>,
) -> CoreResult<CleanExecutionReport> {
    let app_state = state.inner().clone();
    run_blocking(move || {
        ensure_batch_len(paths.len(), "大文件路径")?;
        let (cancel, _guard) = app_state.register_task(task_id.clone());
        let reporter = TauriProgressReporter::new(app, task_id);
        let safety = SafetyContext::from_env(app_state.env.as_ref());

        let mut matched_files = Vec::new();
        for raw in &paths {
            let trimmed = raw.trim();
            if trimmed.is_empty() {
                continue;
            }
            let pb = PathBuf::from(trimmed);
            if !app_state.is_in_disk_top_files_allowlist(&pb) {
                return Err(CoreError::ProtectedTarget {
                    target: trimmed.to_string(),
                    reason: "该文件不在当前磁盘扫描可清理白名单中，请先重新分析磁盘后再试"
                        .to_string(),
                });
            }
            safety.validate_deletable_target(&pb)?;
            let size_bytes = fs::symlink_metadata(&pb).map(|m| m.len()).unwrap_or(0);
            matched_files.push(MatchedFile {
                rule_id: "disk.top_files".to_string(),
                path: pb,
                size_bytes,
                modified_unix_secs: None,
            });
        }

        if matched_files.is_empty() {
            return Err(CoreError::Other("未选择任何可移入回收站的大文件".to_string()));
        }

        let total_bytes = matched_files.iter().map(|f| f.size_bytes).sum();
        let total_files = matched_files.len();
        let summary = CleanScanSummary {
            reports: vec![RuleScanReport {
                rule_id: "disk.top_files".to_string(),
                rule_name: "磁盘大文件（移入回收站）".to_string(),
                category: RuleCategory::Custom,
                risk: RiskLevel::High,
                risk_tier: RiskTier::Caution,
                risk_note: RiskTier::Caution.label_zh().to_string(),
                allow_select_all: false,
                default_selected: false,
                matched_files,
                skipped: Vec::new(),
                total_bytes,
            }],
            total_files,
            total_bytes,
            total_skipped: 0,
        };
        let options = CleanerOptions {
            strategy: DeleteStrategy::RecycleBin,
            include_disabled_rules: false,
            allow_caution: true,
        };
        let report = execute_clean_with_options(
            &summary,
            &RecycleBinDeleter,
            &options,
            app_state.env.as_ref(),
            &cancel,
            &reporter,
        )?;
        let deleted: Vec<PathBuf> = report
            .outcomes
            .iter()
            .filter(|o| o.kind == FileCleanOutcomeKind::Deleted)
            .map(|o| o.path.clone())
            .collect();
        if report.deleted_files > 0 {
            let mut affected_drives = std::collections::HashSet::new();
            for p in &deleted {
                affected_drives.insert(crate::state::normalize_drive_bucket_key(p));
            }
            for drive_key in affected_drives {
                app_state.invalidate_disk_tree_session_for_drive(&drive_key);
            }
            app_state.prune_disk_top_files_allowlist(&deleted);
        }
        Ok(report)
    })
    .await
}
