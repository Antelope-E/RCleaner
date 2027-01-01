//! Global Tauri state container, cooperative task cancellation guards, throttled progress
//! reporting, and thread-safe runtime caches (health files, startup items, disk tree sessions,
//! executable icons, PE display names, and optimizer app cards).

use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use rcleaner_core::{
    normalize_windows_like_path, resolve_current_app_paths, AppPaths, BrowserInspector,
    CancelToken, ContextMenuBackend, ContextMenuClassicItem, ContextMenuInventory, CoreError,
    CoreResult, DeepFileLeftover, DeepRegistryLeftover, DiskTreeSession, EnvProvider,
    InstalledApp, MemoryCleanerBackend, OptimizerAppCard, OwnedHealthCheckDeps, PnpUtilRunner,
    PostUninstallRegistryScanner, ProcessSampler, ProgressEvent, ProgressReporter, ProgressStage,
    RegistryHive, RegistryOrphanBackend, RegistryOrphanEntry, RegistryScanScope, RegistryView,
    RiskTier, SearchIndexRebuildBackend, ShellNewItem, SocialDataLocator, StartupBackend,
    StartupItem, StorageMode, SystemEnvProvider, ThisPcNamespaceBackend, ThisPcNamespaceEntry,
    UninstallBackend, Win11ClassicMenuStatus, WinGetRunner,
};
use serde::{Deserialize, Serialize};
use tauri::{AppHandle, Emitter};

use crate::app_prefs::{app_preferences_path, load_app_preferences, AppPreferences};
use crate::memory_worker::{
    load_memory_settings, memory_settings_path, MemoryCleanerSettings, MemoryWorkerHandle,
};
use crate::tray::TrayWorkerHandle;

/// Frozen Tauri event name pushed to the frontend for live progress updates.
pub const PROGRESS_EVENT_NAME: &str = "rcleaner://progress";

/// Default minimum emission interval (within the 50-80ms anti-storm window).
pub const DEFAULT_PROGRESS_THROTTLE: Duration = Duration::from_millis(60);

/// Maximum number of in-memory `DiskTreeSession` objects retained simultaneously.
pub const MAX_DISK_TREE_SESSIONS: usize = 6;

/// Maximum number of non-`Caution` entries cached in `scanned_tiers`.
pub const MAX_SCANNED_TIERS: usize = 100_000;

/// Independent hard cap for `Caution` entries so huge social scans stay strictly O(N).
pub const MAX_CAUTION_SCANNED_TIERS: usize = 300_000;

/// Unified hard cap for the session file allowlist.
pub const MAX_SCANNED_ALLOWLIST: usize = 300_000;

/// TTL for cached installed-app snapshots used by WinGet version reconciliation.
pub const INSTALLED_APPS_SNAPSHOT_TTL: Duration = Duration::from_secs(300);

/// Dual-table scanned risk store eliminating O(N^2) `retain` loops when `Caution` entries dominate.
/// Fails closed if `Caution` ever exceeds `MAX_CAUTION_SCANNED_TIERS`.
#[derive(Default)]
struct ScannedTiersStore {
    caution: HashMap<String, String>,
    non_caution: HashMap<String, (String, RiskTier)>,
    caution_overflowed: bool,
}

impl ScannedTiersStore {
    fn insert_one(&mut self, key: String, rule_id: String, tier: RiskTier) {
        if tier == RiskTier::Caution {
            self.non_caution.remove(&key);
            if self.caution.len() >= MAX_CAUTION_SCANNED_TIERS && !self.caution.contains_key(&key) {
                self.caution_overflowed = true;
                return;
            }
            self.caution.insert(key, rule_id);
        } else {
            if self.caution.contains_key(&key) {
                return;
            }
            if let Some((_, existing_tier)) = self.non_caution.get(&key) {
                // Never downgrade an existing Moderate record to Safe.
                if *existing_tier > tier {
                    return;
                }
            }
            if self.non_caution.len() >= MAX_SCANNED_TIERS && !self.non_caution.contains_key(&key) {
                self.non_caution.clear();
            }
            self.non_caution.insert(key, (rule_id, tier));
        }
    }

    fn lookup(&self, key: &str) -> Option<(String, RiskTier)> {
        if let Some(rule_id) = self.caution.get(key) {
            return Some((rule_id.clone(), RiskTier::Caution));
        }
        if let Some(hit) = self.non_caution.get(key) {
            return Some(hit.clone());
        }
        if self.caution_overflowed {
            return Some(("caution.overflow_guard".to_string(), RiskTier::Caution));
        }
        None
    }

    fn remove(&mut self, key: &str) {
        self.caution.remove(key);
        self.non_caution.remove(key);
    }

    fn clear(&mut self) {
        self.caution.clear();
        self.non_caution.clear();
        self.caution_overflowed = false;
    }

    fn reserve_exact_counts(&mut self, caution_add: usize, non_caution_add: usize) {
        let caution_room = MAX_CAUTION_SCANNED_TIERS.saturating_sub(self.caution.len());
        if caution_add > 0 && caution_room > 0 {
            self.caution.reserve(caution_add.min(caution_room));
        }
        let non_caution_room = MAX_SCANNED_TIERS.saturating_sub(self.non_caution.len());
        if non_caution_add > 0 && non_caution_room > 0 {
            self.non_caution.reserve(non_caution_add.min(non_caution_room));
        }
    }
}

/// Merged scanned risk tier store and session file allowlist protected by a single mutex.
/// Fails closed to `RiskTier::Caution` whenever an allowlisted path lacks a tier entry.
#[derive(Default)]
struct ScannedCacheState {
    tiers: ScannedTiersStore,
    allowlist: HashSet<String>,
}

impl ScannedCacheState {
    fn insert_allowlist(&mut self, key: String) {
        if self.allowlist.contains(&key) {
            return;
        }
        if self.allowlist.len() >= MAX_SCANNED_ALLOWLIST {
            return;
        }
        self.allowlist.insert(key);
    }

    fn lookup_tier(&self, key: &str) -> Option<(String, RiskTier)> {
        if let Some(hit) = self.tiers.lookup(key) {
            return Some(hit);
        }
        if self.allowlist.contains(key) {
            return Some(("allowlist.missing_tier_guard".to_string(), RiskTier::Caution));
        }
        None
    }

    fn lookup_allowed_tier(&self, key: &str) -> Option<(String, RiskTier)> {
        if !self.allowlist.contains(key) {
            return None;
        }
        Some(self.tiers.lookup(key).unwrap_or_else(|| {
            ("allowlist.missing_tier_guard".to_string(), RiskTier::Caution)
        }))
    }
}

/// Merged Health Check cleanable files and item risk tiers protected by a single mutex.
#[derive(Default)]
struct HealthCheckCacheState {
    files: HashMap<String, Vec<PathBuf>>,
    item_tiers: HashMap<String, RiskTier>,
}

/// Backend-owned snapshot of the most recent post-uninstall leftover scan.
struct LeftoverScanSnapshot {
    files: HashMap<String, DeepFileLeftover>,
    regs: HashMap<String, DeepRegistryLeftover>,
}

type RegistryOrphanKey = (
    RegistryScanScope,
    RegistryHive,
    RegistryView,
    String,
    Option<String>,
);
type ThisPcEntryKey = (RegistryHive, RegistryView, String, String);
type InstalledAppsSnapshotCache = Arc<Mutex<(Option<Instant>, HashMap<String, InstalledApp>)>>;

fn registry_orphan_key(entry: &RegistryOrphanEntry) -> RegistryOrphanKey {
    (
        entry.scope,
        entry.hive,
        entry.view,
        entry.subkey.trim_matches('\\').to_ascii_lowercase(),
        entry.value_name.as_deref().map(|v| v.to_ascii_lowercase()),
    )
}

fn this_pc_entry_key(entry: &ThisPcNamespaceEntry) -> ThisPcEntryKey {
    (
        entry.hive,
        entry.view,
        entry.clsid.trim().to_ascii_uppercase(),
        entry.subkey.trim_matches('\\').to_ascii_lowercase(),
    )
}

/// Bitmask controlling which runtime caches are invalidated by `StateInvalidationGuard`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CacheInvalidationMask(u16);

impl CacheInvalidationMask {
    pub const STARTUP: Self = Self(1 << 0);
    pub const OPTIMIZER: Self = Self(1 << 1);
    pub const DISK_TREE: Self = Self(1 << 2);
    pub const ICON_PE: Self = Self(1 << 3);
    pub const HEALTH_FILES: Self = Self(1 << 4);
    pub const CONTEXT_MENU: Self = Self(1 << 5);
    pub const INSTALLED_APPS: Self = Self(1 << 6);
    pub const WINGET: Self = Self(1 << 7);
    pub const DUPLICATES: Self = Self(1 << 8);

    pub const fn contains(self, other: Self) -> bool {
        (self.0 & other.0) == other.0
    }
}

impl std::ops::BitOr for CacheInvalidationMask {
    type Output = Self;
    fn bitor(self, rhs: Self) -> Self::Output {
        Self(self.0 | rhs.0)
    }
}

impl std::ops::BitOrAssign for CacheInvalidationMask {
    fn bitor_assign(&mut self, rhs: Self) {
        self.0 |= rhs.0;
    }
}

/// RAII guard that invalidates the configured caches on drop (normal return, `?`, or cancel).
pub struct StateInvalidationGuard<'a> {
    state: &'a AppState,
    mask: CacheInvalidationMask,
}

impl Drop for StateInvalidationGuard<'_> {
    fn drop(&mut self) {
        self.state.invalidate_caches(self.mask);
    }
}

/// Event payload matching `ui/src/api/types.ts::TaskProgressPayload`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TaskProgressPayload {
    pub task_id: String,
    pub stage: ProgressStage,
    pub processed: u64,
    pub total_estimate: Option<u64>,
    pub scanned_bytes: u64,
    pub current_path: Option<String>,
}

/// Generic throttled `ProgressReporter` adapter used both by `TauriProgressReporter` and unit tests.
pub struct ThrottledProgressReporter<F> {
    task_id: String,
    min_interval: Duration,
    last_state: Mutex<Option<(Instant, ProgressStage)>>,
    emit_fn: F,
}

impl<F> ThrottledProgressReporter<F>
where
    F: Fn(TaskProgressPayload) + Send + Sync,
{
    pub fn new(task_id: impl Into<String>, min_interval: Duration, emit_fn: F) -> Self {
        Self {
            task_id: task_id.into(),
            min_interval,
            last_state: Mutex::new(None),
            emit_fn,
        }
    }
}

impl<F> ProgressReporter for ThrottledProgressReporter<F>
where
    F: Fn(TaskProgressPayload) + Send + Sync,
{
    fn report(&self, event: ProgressEvent) {
        let now = Instant::now();
        let is_complete = event
            .estimated_total_items
            .map(|total| event.processed_items >= total)
            .unwrap_or(false);
        let is_streaming_stage = event.stage == ProgressStage::WinGetBatchUpgrade;

        let should_emit = {
            let mut guard = self.last_state.lock().unwrap_or_else(|e| e.into_inner());
            let emit = match *guard {
                None => true,
                Some((prev_time, prev_stage)) => {
                    prev_stage != event.stage
                        || is_complete
                        || is_streaming_stage
                        || now.duration_since(prev_time) >= self.min_interval
                }
            };
            if emit {
                *guard = Some((now, event.stage));
            }
            emit
        };

        if should_emit {
            (self.emit_fn)(TaskProgressPayload {
                task_id: self.task_id.clone(),
                stage: event.stage,
                processed: event.processed_items,
                total_estimate: event.estimated_total_items,
                scanned_bytes: event.scanned_bytes,
                current_path: event.current_path_summary,
            });
        }
    }
}

/// Real Tauri progress reporter emitting `rcleaner://progress` events with lightweight throttling.
pub struct TauriProgressReporter {
    inner: ThrottledProgressReporter<Box<dyn Fn(TaskProgressPayload) + Send + Sync>>,
}

impl TauriProgressReporter {
    pub fn new(app: AppHandle, task_id: impl Into<String>) -> Self {
        let emit_fn: Box<dyn Fn(TaskProgressPayload) + Send + Sync> = Box::new(move |payload| {
            let _ = app.emit(PROGRESS_EVENT_NAME, payload);
        });
        Self {
            inner: ThrottledProgressReporter::new(task_id, DEFAULT_PROGRESS_THROTTLE, emit_fn),
        }
    }
}

impl ProgressReporter for TauriProgressReporter {
    fn report(&self, event: ProgressEvent) {
        self.inner.report(event);
    }
}

/// Entry stored in `active_tasks`, pairing a `CancelToken` with a unique registration ID
/// so dropping a stale guard never removes a replacement task with the same `task_id`.
#[derive(Clone)]
struct ActiveTaskEntry {
    reg_id: u64,
    token: CancelToken,
}

/// RAII guard removing a task from `AppState::active_tasks` upon exit, error, or cancellation.
pub struct TaskGuard {
    active_tasks: Arc<Mutex<HashMap<String, ActiveTaskEntry>>>,
    task_id: String,
    reg_id: u64,
}

impl Drop for TaskGuard {
    fn drop(&mut self) {
        let mut map = self.active_tasks.lock().unwrap_or_else(|e| e.into_inner());
        let should_remove = map
            .get(&self.task_id)
            .map(|entry| entry.reg_id == self.reg_id)
            .unwrap_or(false);
        if should_remove {
            map.remove(&self.task_id);
        }
    }
}

type DiskTreeSessionCache = Arc<Mutex<Vec<(String, Arc<DiskTreeSession>)>>>;
type AppIconIndexCache = Arc<Mutex<(Option<Instant>, HashMap<String, (PathBuf, Option<i32>)>)>>;
type LeftoverScanCache = Arc<Mutex<Option<LeftoverScanSnapshot>>>;
type RegistryOrphansCache = Arc<Mutex<Option<HashMap<RegistryOrphanKey, RegistryOrphanEntry>>>>;
type ThisPcNamespacesCache = Arc<Mutex<Option<HashMap<ThisPcEntryKey, ThisPcNamespaceEntry>>>>;

/// Maximum number of entries cached in `icon_cache` and `pe_name_cache`.
pub const MAX_ICON_AND_PE_CACHE: usize = 512;

/// TTL for `installed_apps_icon_index` so newly installed apps refresh icons automatically.
pub const INSTALLED_APPS_ICON_INDEX_TTL: Duration = Duration::from_secs(300);

/// Shared application state injected into Tauri IPC commands via `.manage(...)`.
#[derive(Clone)]
pub struct AppState {
    active_tasks: Arc<Mutex<HashMap<String, ActiveTaskEntry>>>,
    reg_seq: Arc<AtomicU64>,
    disk_scan_seq: Arc<AtomicU64>,
    scanned_cache: Arc<Mutex<ScannedCacheState>>,
    duplicate_groups_cache: Arc<Mutex<Vec<Vec<String>>>>,
    health_check_cache: Arc<Mutex<HealthCheckCacheState>>,
    startup_items_cache: Arc<Mutex<HashMap<String, StartupItem>>>,
    startup_friendly_names: Arc<Mutex<HashMap<String, String>>>,
    context_menu_cache: Arc<Mutex<Option<ContextMenuInventory>>>,
    disk_tree_sessions: DiskTreeSessionCache,
    disk_top_files_allowlist: Arc<Mutex<HashMap<String, HashSet<String>>>>,
    icon_cache: Arc<Mutex<HashMap<String, String>>>,
    pe_name_cache: Arc<Mutex<HashMap<String, Option<String>>>>,
    installed_apps_icon_index: AppIconIndexCache,
    installed_apps_snapshot: InstalledAppsSnapshotCache,
    last_uninstalled_app: Arc<Mutex<Option<InstalledApp>>>,
    last_leftover_scan_cache: LeftoverScanCache,
    registry_orphans_cache: RegistryOrphansCache,
    this_pc_namespaces_cache: ThisPcNamespacesCache,
    optimizer_cards_cache: Arc<Mutex<HashMap<String, OptimizerAppCard>>>,
    optimizer_io_lock: Arc<Mutex<()>>,
    prefs_io_lock: Arc<Mutex<()>>,
    memory_settings_io_lock: Arc<Mutex<()>>,
    uninstall_upgrade_lock: Arc<Mutex<()>>,
    dism_io_lock: Arc<Mutex<()>>,
    disk_health_ledger_lock: Arc<Mutex<()>>,
    winsxs_cache_lock: Arc<Mutex<()>>,
    memory_settings: Arc<Mutex<MemoryCleanerSettings>>,
    memory_worker: Arc<Mutex<Option<MemoryWorkerHandle>>>,
    app_prefs: Arc<Mutex<AppPreferences>>,
    tray_handle: Arc<Mutex<Option<TrayWorkerHandle>>>,
    pub memory_clean_in_flight: Arc<AtomicBool>,
    pub force_exit_requested: Arc<AtomicBool>,
    pub memory: Arc<dyn MemoryCleanerBackend>,
    pub context_menu: Arc<dyn ContextMenuBackend>,
    pub app_paths: AppPaths,
    pub health_deps: OwnedHealthCheckDeps,
    pub env: Arc<dyn EnvProvider>,
    pub browsers: Arc<dyn BrowserInspector>,
    pub startup: Arc<dyn StartupBackend>,
    pub sampler: Arc<dyn ProcessSampler>,
    pub winget: Arc<dyn WinGetRunner>,
    pub social_locator: Arc<dyn SocialDataLocator>,
    pub pnputil: Arc<dyn PnpUtilRunner>,
    pub registry_orphans: Arc<dyn RegistryOrphanBackend>,
    pub uninstall: Arc<dyn UninstallBackend>,
    pub post_uninstall_reg: Arc<dyn PostUninstallRegistryScanner>,
    pub search_rebuild: Arc<dyn SearchIndexRebuildBackend>,
    pub this_pc: Arc<dyn ThisPcNamespaceBackend>,
}

impl AppState {
    /// Constructs production state backed by real Windows adapters and resolved storage paths.
    #[cfg(windows)]
    pub fn new_production() -> Self {
        use rcleaner_core::{
            DefaultBrowserInspector, SystemPnpUtilRunner, SystemWinGetRunner,
            WindowsBrowserProcessInspector, WindowsContextMenuBackend, WindowsMemoryCleanerBackend,
            WindowsPostUninstallRegistryScanner, WindowsProcessSampler,
            WindowsRegistryOrphanBackend, WindowsSearchIndexRebuildBackend,
            WindowsSocialDataLocator, WindowsStartupBackend, WindowsThisPcNamespaceBackend,
            WindowsUninstallBackend,
        };

        let app_paths = resolve_current_app_paths().unwrap_or_else(|_| {
            AppPaths::from_root(StorageMode::Standard, std::env::temp_dir().join("RCleaner"))
        });

        let memory: Arc<dyn MemoryCleanerBackend> = Arc::new(WindowsMemoryCleanerBackend);
        let context_menu: Arc<dyn ContextMenuBackend> = Arc::new(WindowsContextMenuBackend);
        let initial_memory_settings = load_memory_settings(&memory_settings_path(&app_paths.root_dir));
        let initial_app_prefs = load_app_preferences(&app_preferences_path(&app_paths.root_dir));

        let env: Arc<dyn EnvProvider> = Arc::new(SystemEnvProvider);
        let browsers: Arc<dyn BrowserInspector> = Arc::new(DefaultBrowserInspector::new(
            WindowsBrowserProcessInspector,
        ));
        let startup: Arc<dyn StartupBackend> = Arc::new(WindowsStartupBackend);
        let sampler: Arc<dyn ProcessSampler> = Arc::new(WindowsProcessSampler);
        let winget: Arc<dyn WinGetRunner> = Arc::new(SystemWinGetRunner);
        let social_locator: Arc<dyn SocialDataLocator> = Arc::new(WindowsSocialDataLocator);
        let pnputil: Arc<dyn PnpUtilRunner> = Arc::new(SystemPnpUtilRunner);
        let registry_orphans: Arc<dyn RegistryOrphanBackend> =
            Arc::new(WindowsRegistryOrphanBackend);
        let uninstall: Arc<dyn UninstallBackend> = Arc::new(WindowsUninstallBackend);
        let post_uninstall_reg: Arc<dyn PostUninstallRegistryScanner> =
            Arc::new(WindowsPostUninstallRegistryScanner);
        let search_rebuild: Arc<dyn SearchIndexRebuildBackend> =
            Arc::new(WindowsSearchIndexRebuildBackend);
        let this_pc: Arc<dyn ThisPcNamespaceBackend> = Arc::new(WindowsThisPcNamespaceBackend);

        let health_deps = OwnedHealthCheckDeps {
            env: Arc::clone(&env),
            browsers: Arc::clone(&browsers),
            startup: Arc::clone(&startup),
            sampler: Arc::clone(&sampler),
            winget: Arc::clone(&winget),
            social_locator: Some(Arc::clone(&social_locator)),
            ai_options: None,
            pnputil: Some(Arc::clone(&pnputil)),
        };

        Self {
            active_tasks: Arc::new(Mutex::new(HashMap::new())),
            reg_seq: Arc::new(AtomicU64::new(1)),
            disk_scan_seq: Arc::new(AtomicU64::new(1)),
            scanned_cache: Arc::new(Mutex::new(ScannedCacheState::default())),
            duplicate_groups_cache: Arc::new(Mutex::new(Vec::new())),
            health_check_cache: Arc::new(Mutex::new(HealthCheckCacheState::default())),
            startup_items_cache: Arc::new(Mutex::new(HashMap::new())),
            startup_friendly_names: Arc::new(Mutex::new(HashMap::new())),
            context_menu_cache: Arc::new(Mutex::new(None)),
            disk_tree_sessions: Arc::new(Mutex::new(Vec::new())),
            disk_top_files_allowlist: Arc::new(Mutex::new(HashMap::new())),
            icon_cache: Arc::new(Mutex::new(HashMap::new())),
            pe_name_cache: Arc::new(Mutex::new(HashMap::new())),
            installed_apps_icon_index: Arc::new(Mutex::new((None, HashMap::new()))),
            installed_apps_snapshot: Arc::new(Mutex::new((None, HashMap::new()))),
            last_uninstalled_app: Arc::new(Mutex::new(None)),
            last_leftover_scan_cache: Arc::new(Mutex::new(None)),
            registry_orphans_cache: Arc::new(Mutex::new(None)),
            this_pc_namespaces_cache: Arc::new(Mutex::new(None)),
            optimizer_cards_cache: Arc::new(Mutex::new(HashMap::new())),
            optimizer_io_lock: Arc::new(Mutex::new(())),
            prefs_io_lock: Arc::new(Mutex::new(())),
            memory_settings_io_lock: Arc::new(Mutex::new(())),
            uninstall_upgrade_lock: Arc::new(Mutex::new(())),
            dism_io_lock: Arc::new(Mutex::new(())),
            disk_health_ledger_lock: Arc::new(Mutex::new(())),
            winsxs_cache_lock: Arc::new(Mutex::new(())),
            memory_settings: Arc::new(Mutex::new(initial_memory_settings)),
            memory_worker: Arc::new(Mutex::new(None)),
            app_prefs: Arc::new(Mutex::new(initial_app_prefs)),
            tray_handle: Arc::new(Mutex::new(None)),
            memory_clean_in_flight: Arc::new(AtomicBool::new(false)),
            force_exit_requested: Arc::new(AtomicBool::new(false)),
            memory,
            context_menu,
            app_paths,
            health_deps,
            env,
            browsers,
            startup,
            sampler,
            winget,
            social_locator,
            pnputil,
            registry_orphans,
            uninstall,
            post_uninstall_reg,
            search_rebuild,
            this_pc,
        }
    }

    /// Serializes optimizer exclusion, startup toggle, and sleep-snapshot disk mutations.
    pub fn lock_optimizer_io(&self) -> std::sync::MutexGuard<'_, ()> {
        self.optimizer_io_lock
            .lock()
            .unwrap_or_else(|e| e.into_inner())
    }

    /// Serializes `app_preferences.json` updates between UI and updater throttling.
    pub fn lock_prefs_io(&self) -> std::sync::MutexGuard<'_, ()> {
        self.prefs_io_lock.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Serializes `memory_cleaner_settings.json` persistence and hotkey reload.
    pub fn lock_memory_settings_io(&self) -> std::sync::MutexGuard<'_, ()> {
        self.memory_settings_io_lock
            .lock()
            .unwrap_or_else(|e| e.into_inner())
    }

    /// Serializes uninstall, broken-entry removal, and WinGet batch upgrades.
    pub fn lock_uninstall_upgrade(&self) -> std::sync::MutexGuard<'_, ()> {
        self.uninstall_upgrade_lock
            .lock()
            .unwrap_or_else(|e| e.into_inner())
    }

    /// Acquires the global WinSxS DISM serialization lock without blocking worker threads.
    pub fn try_lock_dism_io(&self) -> Option<std::sync::MutexGuard<'_, ()>> {
        match self.dism_io_lock.try_lock() {
            Ok(guard) => Some(guard),
            Err(std::sync::TryLockError::Poisoned(p)) => Some(p.into_inner()),
            Err(std::sync::TryLockError::WouldBlock) => None,
        }
    }

    /// Serializes reads/writes against `disk_health_ledger.json`.
    pub fn lock_disk_health_ledger(&self) -> std::sync::MutexGuard<'_, ()> {
        self.disk_health_ledger_lock
            .lock()
            .unwrap_or_else(|e| e.into_inner())
    }

    /// Serializes reads/writes/invalidation against `winsxs_analysis_cache.json`.
    pub fn lock_winsxs_cache(&self) -> std::sync::MutexGuard<'_, ()> {
        self.winsxs_cache_lock
            .lock()
            .unwrap_or_else(|e| e.into_inner())
    }

    /// Signals cooperative cancellation on every currently active background task.
    pub fn cancel_all_tasks(&self) {
        let map = self.active_tasks.lock().unwrap_or_else(|e| e.into_inner());
        for entry in map.values() {
            entry.token.cancel();
        }
    }

    /// Registers a new cooperative `CancelToken` for `task_id` and returns its RAII cleanup guard.
    pub fn register_task(&self, task_id: impl Into<String>) -> (CancelToken, TaskGuard) {
        let id = task_id.into();
        let token = CancelToken::new();
        let reg_id = self.reg_seq.fetch_add(1, Ordering::Relaxed);

        {
            let mut map = self.active_tasks.lock().unwrap_or_else(|e| e.into_inner());
            if let Some(prev) = map.insert(
                id.clone(),
                ActiveTaskEntry {
                    reg_id,
                    token: token.clone(),
                },
            ) {
                prev.token.cancel();
            }
        }

        let guard = TaskGuard {
            active_tasks: Arc::clone(&self.active_tasks),
            task_id: id,
            reg_id,
        };
        (token, guard)
    }

    /// Cancels an active task matching `task_id` or any child task prefixed with `"{task_id}:"`.
    pub fn cancel_task(&self, task_id: &str) -> bool {
        let prefix = format!("{task_id}:");
        let map = self.active_tasks.lock().unwrap_or_else(|e| e.into_inner());
        let mut matched = false;
        for (key, entry) in map.iter() {
            if key == task_id || key.starts_with(&prefix) {
                entry.token.cancel();
                matched = true;
            }
        }
        matched
    }

    /// Returns the count of currently registered active tasks.
    #[cfg(test)]
    pub fn active_task_count(&self) -> usize {
        self.active_tasks
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .len()
    }

    /// Records the scanned `(rule_id, RiskTier)` for a candidate file path so execution enforces
    /// `allow_caution` gating accurately in O(1) amortized time under a single lock.
    pub fn record_scanned_tier(&self, path: &Path, rule_id: String, tier: RiskTier) {
        let key = normalize_path_key(path);
        let mut cache = self.scanned_cache.lock().unwrap_or_else(|e| e.into_inner());
        cache.tiers.insert_one(key.clone(), rule_id, tier);
        cache.insert_allowlist(key);
    }

    /// Resets `scanned_cache` (including `caution_overflowed` and allowlist).
    pub fn reset_scanned_tiers(&self) {
        let mut cache = self.scanned_cache.lock().unwrap_or_else(|e| e.into_inner());
        cache.tiers.clear();
        cache.allowlist.clear();
    }

    /// Records candidate file paths into the active session allowlist without altering risk tiers.
    pub fn record_scanned_allowlist<P, I>(&self, paths: I)
    where
        P: AsRef<Path>,
        I: IntoIterator<Item = P>,
    {
        let keys: Vec<String> = paths
            .into_iter()
            .map(|p| normalize_path_key(p.as_ref()))
            .collect();
        if keys.is_empty() {
            return;
        }
        let mut cache = self.scanned_cache.lock().unwrap_or_else(|e| e.into_inner());
        let room = MAX_SCANNED_ALLOWLIST.saturating_sub(cache.allowlist.len());
        if room > 0 {
            cache.allowlist.reserve(keys.len().min(room));
        }
        for key in keys {
            cache.insert_allowlist(key);
        }
    }

    /// Returns `true` strictly when `path` was discovered in a backend scan during this session.
    pub fn is_in_scanned_allowlist(&self, path: &Path) -> bool {
        let key = normalize_path_key(path);
        self.scanned_cache
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .allowlist
            .contains(&key)
    }

    /// Removes deleted paths from the session allowlist.
    pub fn prune_scanned_allowlist(&self, paths: &[PathBuf]) {
        if paths.is_empty() {
            return;
        }
        let mut cache = self.scanned_cache.lock().unwrap_or_else(|e| e.into_inner());
        for p in paths {
            cache.allowlist.remove(&normalize_path_key(p));
        }
    }

    /// Atomically removes deleted paths from both `tiers` and `allowlist` under a single lock.
    pub fn prune_scanned_cache(&self, paths: &[PathBuf]) {
        if paths.is_empty() {
            return;
        }
        let mut cache = self.scanned_cache.lock().unwrap_or_else(|e| e.into_inner());
        for p in paths {
            let key = normalize_path_key(p);
            cache.tiers.remove(&key);
            cache.allowlist.remove(&key);
        }
    }

    /// Batch-records scanned `(path, rule_id, RiskTier)` entries under a single lock in O(N) time.
    /// Reserves caution, non-caution, and allowlist buckets strictly according to actual counts.
    pub fn record_scanned_tiers_batch<P, I>(&self, entries: I)
    where
        P: AsRef<Path>,
        I: IntoIterator<Item = (P, String, RiskTier)>,
    {
        let mut caution_count = 0usize;
        let mut non_caution_count = 0usize;
        let materialized: Vec<(String, String, RiskTier)> = entries
            .into_iter()
            .map(|(path, rule_id, tier)| {
                if tier == RiskTier::Caution {
                    caution_count += 1;
                } else {
                    non_caution_count += 1;
                }
                (normalize_path_key(path.as_ref()), rule_id, tier)
            })
            .collect();
        if materialized.is_empty() {
            return;
        }
        let mut cache = self.scanned_cache.lock().unwrap_or_else(|e| e.into_inner());
        cache
            .tiers
            .reserve_exact_counts(caution_count, non_caution_count);
        let room = MAX_SCANNED_ALLOWLIST.saturating_sub(cache.allowlist.len());
        if room > 0 {
            cache.allowlist.reserve(materialized.len().min(room));
        }
        for (key, rule_id, tier) in materialized {
            cache.tiers.insert_one(key.clone(), rule_id, tier);
            cache.insert_allowlist(key);
        }
    }

    /// Atomically verifies allowlist membership and resolves `(rule_id, RiskTier)`.
    /// Missing tier entries on allowlisted paths fail closed to `RiskTier::Caution`.
    pub fn lookup_allowed_scanned_tier(&self, path: &Path) -> Option<(String, RiskTier)> {
        let key = normalize_path_key(path);
        let cache = self.scanned_cache.lock().unwrap_or_else(|e| e.into_inner());
        cache.lookup_allowed_tier(&key)
    }

    /// Forces `caution_overflowed` during unit testing to assert fail-closed lookup behavior.
    #[cfg(test)]
    pub(crate) fn set_caution_overflowed_for_test(&self, overflowed: bool) {
        self.scanned_cache
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .tiers
            .caution_overflowed = overflowed;
    }

    /// Replaces the cached duplicate file groups (normalized lowercase paths, deduplicated per group).
    pub fn set_duplicate_groups_cache(&self, groups: &[Vec<PathBuf>]) {
        let mut normalized_groups = Vec::with_capacity(groups.len());
        for group in groups {
            let mut seen = HashSet::with_capacity(group.len());
            let mut norm_group = Vec::with_capacity(group.len());
            for path in group {
                let key = normalize_path_key(path);
                if seen.insert(key.clone()) {
                    norm_group.push(key);
                }
            }
            if !norm_group.is_empty() {
                normalized_groups.push(norm_group);
            }
        }
        *self
            .duplicate_groups_cache
            .lock()
            .unwrap_or_else(|e| e.into_inner()) = normalized_groups;
    }

    /// Clears all cached duplicate groups.
    pub fn clear_duplicate_groups_cache(&self) {
        self.duplicate_groups_cache
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clear();
    }

    /// Removes deleted paths from cached duplicate groups, retaining single surviving copies
    /// so subsequent cleanup calls still refuse deleting the last copy in a group.
    pub fn prune_duplicate_groups_cache(&self, deleted: &[PathBuf]) {
        if deleted.is_empty() {
            return;
        }
        let deleted_keys: HashSet<String> = deleted.iter().map(|p| normalize_path_key(p)).collect();
        let mut groups = self
            .duplicate_groups_cache
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        for group in groups.iter_mut() {
            group.retain(|p| !deleted_keys.contains(p));
        }
        groups.retain(|group| !group.is_empty());
    }

    /// Validates that `selected_paths` all belong to cached duplicate groups and never delete
    /// every remaining copy of any duplicate group.
    pub fn validate_duplicate_clean_targets(
        &self,
        selected_paths: &[String],
    ) -> rcleaner_core::CoreResult<()> {
        let mut selected_set = HashSet::new();
        for raw in selected_paths {
            let trimmed = raw.trim();
            if !trimmed.is_empty() {
                selected_set.insert(normalize_path_key(Path::new(trimmed)));
            }
        }
        if selected_set.is_empty() {
            return Ok(());
        }
        let groups = self
            .duplicate_groups_cache
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        if groups.is_empty() {
            return Err(CoreError::ProtectedTarget {
                target: "duplicates".to_string(),
                reason: "未找到当前重复文件扫描会话，请先重新扫描重复文件".to_string(),
            });
        }
        let mut known_paths = HashSet::new();
        for group in groups.iter() {
            for key in group {
                known_paths.insert(key.as_str());
            }
        }
        for raw in selected_paths {
            let trimmed = raw.trim();
            if trimmed.is_empty() {
                continue;
            }
            let key = normalize_path_key(Path::new(trimmed));
            if !known_paths.contains(key.as_str()) {
                return Err(CoreError::UnsafePath {
                    path: trimmed.to_string(),
                    reason: "目标文件不在当前重复文件扫描结果中，已拒绝清理".to_string(),
                });
            }
        }
        for group in groups.iter() {
            if !group.is_empty() && group.iter().all(|p| selected_set.contains(p)) {
                return Err(CoreError::ProtectedTarget {
                    target: group[0].clone(),
                    reason: "每组重复文件至少必须保留 1 份副本，已拒绝删光整组全部文件"
                        .to_string(),
                });
            }
        }
        Ok(())
    }

    /// Returns a RAII guard that invalidates the requested cache subsets on drop.
    pub fn invalidate_on_drop(&self, mask: CacheInvalidationMask) -> StateInvalidationGuard<'_> {
        StateInvalidationGuard { state: self, mask }
    }

    /// Immediately invalidates the cache subsets selected by `mask`.
    pub fn invalidate_caches(&self, mask: CacheInvalidationMask) {
        if mask.contains(CacheInvalidationMask::STARTUP) {
            self.clear_startup_cache();
        }
        if mask.contains(CacheInvalidationMask::OPTIMIZER) {
            self.clear_optimizer_cards_cache();
        }
        if mask.contains(CacheInvalidationMask::DISK_TREE) {
            self.invalidate_disk_tree_sessions();
        }
        if mask.contains(CacheInvalidationMask::DISK_TREE)
            || mask.contains(CacheInvalidationMask::DUPLICATES)
        {
            self.clear_duplicate_groups_cache();
        }
        if mask.contains(CacheInvalidationMask::ICON_PE) {
            self.clear_icon_and_pe_caches();
        }
        if mask.contains(CacheInvalidationMask::HEALTH_FILES) {
            self.clear_health_check_files();
        }
        if mask.contains(CacheInvalidationMask::CONTEXT_MENU) {
            self.clear_context_menu_cache();
        }
        if mask.contains(CacheInvalidationMask::INSTALLED_APPS) {
            self.clear_installed_apps_snapshot();
        }
        if mask.contains(CacheInvalidationMask::WINGET) {
            // Frontend invalidates its WinGet view; backend icon index is tied to INSTALLED_APPS.
            let mut guard = self
                .installed_apps_icon_index
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            guard.0 = None;
        }
    }

    /// Replaces the trusted backend snapshot of installed Win32 applications.
    pub fn replace_installed_apps_snapshot(&self, apps: &[InstalledApp]) {
        let mut map = HashMap::with_capacity(apps.len());
        for app in apps {
            map.insert(app.id.clone(), app.clone());
        }
        *self
            .installed_apps_snapshot
            .lock()
            .unwrap_or_else(|e| e.into_inner()) = (Some(Instant::now()), map);
    }

    /// Returns whether the installed-app snapshot cache is empty or past its 5-minute TTL.
    pub fn is_installed_apps_snapshot_stale(&self) -> bool {
        let guard = self
            .installed_apps_snapshot
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        guard.1.is_empty()
            || guard
                .0
                .map(|ts| ts.elapsed() >= INSTALLED_APPS_SNAPSHOT_TTL)
                .unwrap_or(true)
    }

    /// Looks up a trusted `InstalledApp` by ID from the latest backend enumeration snapshot.
    pub fn get_cached_installed_app(&self, app_id: &str) -> Option<InstalledApp> {
        self.installed_apps_snapshot
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .1
            .get(app_id)
            .cloned()
    }

    /// Returns a snapshot clone of all cached installed applications, or an empty vec if unpopulated.
    pub fn get_installed_apps_snapshot(&self) -> Vec<InstalledApp> {
        self.installed_apps_snapshot
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .1
            .values()
            .cloned()
            .collect()
    }

    /// Clears the installed-app snapshot cache without discarding `last_uninstalled_app`.
    pub fn clear_installed_apps_snapshot(&self) {
        let mut snap = self
            .installed_apps_snapshot
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        snap.0 = None;
        snap.1.clear();
        drop(snap);
        let mut guard = self
            .installed_apps_icon_index
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        guard.0 = None;
        guard.1.clear();
    }

    /// Records the trusted backend `InstalledApp` metadata right before starting uninstallation.
    pub fn set_last_uninstalled_app(&self, app: InstalledApp) {
        *self
            .last_uninstalled_app
            .lock()
            .unwrap_or_else(|e| e.into_inner()) = Some(app);
    }

    /// Retrieves the most recently uninstalled `InstalledApp` if its ID matches `app_id`.
    pub fn get_last_uninstalled_app(&self, app_id: &str) -> Option<InstalledApp> {
        self.last_uninstalled_app
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .as_ref()
            .filter(|app| app.id == app_id)
            .cloned()
    }

    /// Records the latest backend-owned post-uninstall leftover scan outputs.
    pub fn set_last_leftover_scan(
        &self,
        file_items: &[DeepFileLeftover],
        reg_items: &[DeepRegistryLeftover],
    ) {
        let mut files = HashMap::with_capacity(file_items.len());
        for item in file_items {
            files.insert(normalize_path_key(&item.path), item.clone());
        }
        let mut regs = HashMap::with_capacity(reg_items.len());
        for item in reg_items {
            regs.insert(item.id.clone(), item.clone());
        }
        *self
            .last_leftover_scan_cache
            .lock()
            .unwrap_or_else(|e| e.into_inner()) = Some(LeftoverScanSnapshot { files, regs });
    }

    /// Resolves submitted leftover entries strictly to the backend-original cached entries so
    /// client-tampered `confidence`/`hive`/`subkey`/`value_name` fields are ignored.
    pub fn resolve_leftover_clean_targets(
        &self,
        req_files: &[DeepFileLeftover],
        req_regs: &[DeepRegistryLeftover],
    ) -> Result<(Vec<DeepFileLeftover>, Vec<DeepRegistryLeftover>), String> {
        let guard = self
            .last_leftover_scan_cache
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let Some(snapshot) = guard.as_ref() else {
            return Err("未找到最近的卸载残留扫描会话，请先重新扫描残留".to_string());
        };
        let mut seen_files = HashSet::with_capacity(req_files.len());
        let mut trusted_files = Vec::with_capacity(req_files.len());
        for f in req_files {
            let key = normalize_path_key(&f.path);
            let Some(orig) = snapshot.files.get(&key) else {
                return Err(format!("文件残留项不在最近一次扫描结果中: {}", f.path.display()));
            };
            if seen_files.insert(key) {
                trusted_files.push(orig.clone());
            }
        }
        let mut seen_regs = HashSet::with_capacity(req_regs.len());
        let mut trusted_regs = Vec::with_capacity(req_regs.len());
        for r in req_regs {
            let Some(orig) = snapshot.regs.get(&r.id) else {
                return Err(format!("注册表残留项不在最近一次扫描结果中: {}", r.id));
            };
            if seen_regs.insert(r.id.clone()) {
                trusted_regs.push(orig.clone());
            }
        }
        Ok((trusted_files, trusted_regs))
    }

    /// Prunes removed leftover entries from the latest scan cache.
    pub fn prune_last_leftover_scan(&self, deleted_files: &[PathBuf], deleted_reg_ids: &[String]) {
        let mut guard = self
            .last_leftover_scan_cache
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        if let Some(snapshot) = guard.as_mut() {
            for p in deleted_files {
                snapshot.files.remove(&normalize_path_key(p));
            }
            for id in deleted_reg_ids {
                snapshot.regs.remove(id);
            }
        }
    }

    /// Caches the backend-owned registry orphan entries from the latest scan.
    pub fn set_registry_orphans_snapshot(&self, entries: &[RegistryOrphanEntry]) {
        let mut map = HashMap::with_capacity(entries.len());
        for entry in entries {
            map.insert(registry_orphan_key(entry), entry.clone());
        }
        *self
            .registry_orphans_cache
            .lock()
            .unwrap_or_else(|e| e.into_inner()) = Some(map);
    }

    /// Resolves submitted registry orphan cleanup requests strictly from the latest backend scan.
    pub fn resolve_registry_orphan_targets(
        &self,
        requested: &[RegistryOrphanEntry],
    ) -> Result<Vec<RegistryOrphanEntry>, String> {
        let guard = self
            .registry_orphans_cache
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let Some(snapshot) = guard.as_ref() else {
            return Err("未找到最近的注册表残留扫描会话，请先重新扫描".to_string());
        };
        let mut seen = HashSet::with_capacity(requested.len());
        let mut out = Vec::with_capacity(requested.len());
        for entry in requested {
            let key = registry_orphan_key(entry);
            let Some(orig) = snapshot.get(&key) else {
                return Err(format!(
                    "注册表残留项不在最近一次扫描结果中: {}",
                    entry.subkey
                ));
            };
            if seen.insert(key) {
                out.push(orig.clone());
            }
        }
        Ok(out)
    }

    /// Removes cleaned registry orphan entries from the session snapshot.
    pub fn prune_registry_orphans_snapshot(&self, removed: &[RegistryOrphanEntry]) {
        if removed.is_empty() {
            return;
        }
        let mut guard = self
            .registry_orphans_cache
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        if let Some(snapshot) = guard.as_mut() {
            for entry in removed {
                snapshot.remove(&registry_orphan_key(entry));
            }
        }
    }

    /// Caches the backend-enumerated "This PC" namespace entries for backup/disable validation.
    pub fn set_this_pc_namespaces_snapshot(&self, entries: &[ThisPcNamespaceEntry]) {
        let mut map = HashMap::with_capacity(entries.len());
        for entry in entries {
            map.insert(this_pc_entry_key(entry), entry.clone());
        }
        *self
            .this_pc_namespaces_cache
            .lock()
            .unwrap_or_else(|e| e.into_inner()) = Some(map);
    }

    /// Resolves submitted "This PC" disable entries strictly to the backend-enumerated snapshot.
    pub fn resolve_this_pc_entries(
        &self,
        requested: &[ThisPcNamespaceEntry],
    ) -> Result<Vec<ThisPcNamespaceEntry>, String> {
        let guard = self
            .this_pc_namespaces_cache
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let Some(snapshot) = guard.as_ref() else {
            return Err("未找到最近的「此电脑」图标枚举会话，请先刷新列表".to_string());
        };
        let mut seen = HashSet::with_capacity(requested.len());
        let mut out = Vec::with_capacity(requested.len());
        for entry in requested {
            let key = this_pc_entry_key(entry);
            let Some(orig) = snapshot.get(&key) else {
                return Err(format!(
                    "「此电脑」图标项不在最近一次枚举结果中: {}",
                    entry.clsid
                ));
            };
            if seen.insert(key) {
                out.push(orig.clone());
            }
        }
        Ok(out)
    }

    /// Removes hidden "This PC" namespace entries from the session snapshot.
    pub fn prune_this_pc_namespaces_snapshot(&self, removed: &[ThisPcNamespaceEntry]) {
        if removed.is_empty() {
            return;
        }
        let mut guard = self
            .this_pc_namespaces_cache
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        if let Some(snapshot) = guard.as_mut() {
            for entry in removed {
                snapshot.remove(&this_pc_entry_key(entry));
            }
        }
    }

    /// Clears all cached Health Check cleanable file lists and item risk tiers under one lock.
    pub fn clear_health_check_files(&self) {
        let mut cache = self
            .health_check_cache
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        cache.files.clear();
        cache.item_tiers.clear();
    }

    /// Removes deleted paths from `scanned_cache.tiers` after cleanup completes.
    pub fn prune_scanned_tiers(&self, paths: &[PathBuf]) {
        if paths.is_empty() {
            return;
        }
        let mut cache = self.scanned_cache.lock().unwrap_or_else(|e| e.into_inner());
        for p in paths {
            cache.tiers.remove(&normalize_path_key(p));
        }
    }

    /// Looks up the previously scanned `(rule_id, RiskTier)` for `path`.
    /// Allowlisted paths lacking an explicit tier fail closed to `RiskTier::Caution`.
    pub fn lookup_scanned_tier(&self, path: &Path) -> Option<(String, RiskTier)> {
        let key = normalize_path_key(path);
        let cache = self.scanned_cache.lock().unwrap_or_else(|e| e.into_inner());
        cache.lookup_tier(&key)
    }

    /// Atomically replaces both Health Check cleanable files and item risk tiers under one lock.
    pub fn set_health_check_snapshot(
        &self,
        files: HashMap<String, Vec<PathBuf>>,
        item_tiers: HashMap<String, RiskTier>,
    ) {
        let mut cache = self
            .health_check_cache
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        cache.files = files;
        cache.item_tiers = item_tiers;
    }

    /// Replaces the latest Health Check cleanable files mapping (`item_id -> real file paths`).
    pub fn set_health_check_files(&self, files: HashMap<String, Vec<PathBuf>>) {
        let mut cache = self
            .health_check_cache
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        cache.files = files;
    }

    /// Replaces the latest Health Check item risk tier mapping (`item_id -> RiskTier`).
    pub fn set_health_check_item_tiers(&self, tiers: HashMap<String, RiskTier>) {
        let mut cache = self
            .health_check_cache
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        cache.item_tiers = tiers;
    }

    /// Prunes deleted file paths from `health_check_cache` after cleanup completes.
    pub fn prune_health_check_files(&self, deleted: &[PathBuf]) {
        if deleted.is_empty() {
            return;
        }
        let deleted_keys: std::collections::HashSet<String> =
            deleted.iter().map(|p| normalize_path_key(p)).collect();
        let mut cache = self
            .health_check_cache
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        for list in cache.files.values_mut() {
            list.retain(|p| !deleted_keys.contains(&normalize_path_key(p)));
        }
        cache.files.retain(|_, list| !list.is_empty());
        if !cache.item_tiers.is_empty() {
            let remaining: HashSet<String> = cache.files.keys().cloned().collect();
            cache.item_tiers.retain(|k, _| remaining.contains(k));
        }
    }

    /// Resolves deduplicated real file paths for the requested Health Check item IDs.
    pub fn get_health_check_files_for_items(&self, item_ids: &[String]) -> Vec<PathBuf> {
        self.get_health_check_entries_for_items(item_ids)
            .into_iter()
            .map(|(_, _, p)| p)
            .collect()
    }

    /// Resolves deduplicated `(item_id, item_tier, path)` entries preserving item ownership
    /// under a single lock so files and tiers are always read from the same snapshot.
    pub fn get_health_check_entries_for_items(
        &self,
        item_ids: &[String],
    ) -> Vec<(String, Option<RiskTier>, PathBuf)> {
        let cache = self
            .health_check_cache
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let mut seen = std::collections::HashSet::new();
        let mut out = Vec::new();
        for id in item_ids {
            let tier = cache.item_tiers.get(id).copied();
            if let Some(paths) = cache.files.get(id) {
                for p in paths {
                    let key = normalize_path_key(p);
                    if seen.insert(key) {
                        out.push((id.clone(), tier, p.clone()));
                    }
                }
            }
        }
        out
    }

    /// Returns a clone of the cached context menu inventory if present.
    pub fn get_cached_context_menu(&self) -> Option<ContextMenuInventory> {
        self.context_menu_cache
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }

    /// Replaces the cached raw context menu inventory.
    pub fn set_cached_context_menu(&self, inventory: ContextMenuInventory) {
        *self
            .context_menu_cache
            .lock()
            .unwrap_or_else(|e| e.into_inner()) = Some(inventory);
    }

    /// Clears the cached context menu inventory.
    pub fn clear_context_menu_cache(&self) {
        *self
            .context_menu_cache
            .lock()
            .unwrap_or_else(|e| e.into_inner()) = None;
    }

    /// Updates a single classic item inside the cached context menu inventory.
    pub fn upsert_cached_classic_item(&self, item: ContextMenuClassicItem) {
        let mut guard = self
            .context_menu_cache
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        if let Some(inv) = guard.as_mut() {
            if let Some(slot) = inv.classic_items.iter_mut().find(|i| i.id == item.id) {
                *slot = item;
            }
        }
    }

    /// Updates a single ShellNew item inside the cached context menu inventory.
    pub fn upsert_cached_shell_new_item(&self, item: ShellNewItem) {
        let mut guard = self
            .context_menu_cache
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        if let Some(inv) = guard.as_mut() {
            if let Some(slot) = inv.shell_new_items.iter_mut().find(|i| i.id == item.id) {
                *slot = item;
            }
        }
    }

    /// Updates the cached Win11 classic context menu status.
    pub fn update_cached_win11_status(&self, status: Win11ClassicMenuStatus) {
        let mut guard = self
            .context_menu_cache
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        if let Some(inv) = guard.as_mut() {
            inv.win11_classic_status = status;
        }
    }

    /// Returns a clone of the current app preferences.
    pub fn get_app_preferences(&self) -> AppPreferences {
        self.app_prefs
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }

    /// Updates the in-memory app preferences.
    pub fn set_app_preferences(&self, prefs: AppPreferences) {
        *self.app_prefs.lock().unwrap_or_else(|e| e.into_inner()) = prefs;
    }

    /// Starts the native Win32 system tray icon worker once.
    pub fn start_tray(&self, app: AppHandle) {
        let mut slot = self.tray_handle.lock().unwrap_or_else(|e| e.into_inner());
        if slot.is_some() {
            return;
        }
        *slot = Some(TrayWorkerHandle::start(app, self.clone()));
    }

    /// Returns whether the native Win32 tray icon thread is currently alive.
    pub fn is_tray_alive(&self) -> bool {
        self.tray_handle
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .as_ref()
            .is_some_and(TrayWorkerHandle::is_alive)
    }

    /// Gracefully removes the native Win32 tray icon and joins its thread.
    pub fn stop_tray(&self) {
        let handle_opt = self
            .tray_handle
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .take();
        if let Some(mut handle) = handle_opt {
            handle.stop();
        }
    }

    /// Atomically replaces the cached startup inventory after a full enumeration.
    pub fn replace_startup_cache(&self, items: &[StartupItem]) {
        let mut new_map = HashMap::with_capacity(items.len());
        for item in items {
            new_map.insert(item.id.clone(), item.clone());
        }
        let mut map = self
            .startup_items_cache
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        *map = new_map;
    }

    /// Retrieves a single cached startup item for low-latency toggle operations.
    pub fn get_cached_startup_item(&self, item_id: &str) -> Option<StartupItem> {
        self.startup_items_cache
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(item_id)
            .cloned()
    }

    /// Inserts or updates a single startup item in cache.
    pub fn upsert_startup_cache(&self, item: StartupItem) {
        self.startup_items_cache
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(item.id.clone(), item);
    }

    /// Invalidates the startup cache after bulk optimizer sleep/wake operations.
    pub fn clear_startup_cache(&self) {
        self.startup_items_cache
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clear();
        self.startup_friendly_names
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clear();
    }

    /// Replaces the cached disambiguated friendly display names keyed by startup item ID.
    pub fn replace_startup_friendly_names(&self, entries: HashMap<String, String>) {
        let mut map = self
            .startup_friendly_names
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        *map = entries;
    }

    /// Retrieves a cached disambiguated friendly display name for `item_id`.
    pub fn get_cached_startup_friendly_name(&self, item_id: &str) -> Option<String> {
        self.startup_friendly_names
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(item_id)
            .cloned()
    }

    /// Allocates a unique disk scan session ID and stores the session (keeping at most
    /// `MAX_DISK_TREE_SESSIONS` recent sessions).
    pub fn insert_disk_tree_session(&self, session: Arc<DiskTreeSession>) -> String {
        let seq = self.disk_scan_seq.fetch_add(1, Ordering::Relaxed);
        let scan_id = format!("disk-tree-{seq}");
        let mut list = self
            .disk_tree_sessions
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        list.retain(|(id, _)| id != &scan_id);
        list.push((scan_id.clone(), session));
        while list.len() > MAX_DISK_TREE_SESSIONS {
            list.remove(0);
        }
        scan_id
    }

    /// Looks up a previously cached disk tree session by `scan_id`.
    pub fn get_disk_tree_session(&self, scan_id: &str) -> Option<Arc<DiskTreeSession>> {
        let list = self
            .disk_tree_sessions
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        list.iter()
            .find(|(id, _)| id == scan_id)
            .map(|(_, s)| Arc::clone(s))
    }

    /// Invalidates all cached disk tree sessions and clears the top-file recycle allowlist.
    pub fn invalidate_disk_tree_sessions(&self) {
        self.disk_tree_sessions
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clear();
        self.clear_disk_top_files_allowlist();
    }

    /// Removes only cached disk tree sessions matching `drive_root` (e.g. `"c:\\"`),
    /// preserving sessions for other drives and all `disk_top_files_allowlist` buckets.
    pub fn invalidate_disk_tree_session_for_drive(&self, drive_root: &str) {
        let target_key = normalize_drive_bucket_key(Path::new(drive_root));
        if target_key == "_unknown" {
            return;
        }
        let mut list = self
            .disk_tree_sessions
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        list.retain(|(_, session)| normalize_drive_bucket_key(session.root_path()) != target_key);
    }

    /// Replaces the disk top-files allowlist bucket strictly for `drive_root` without clearing other drives.
    pub fn replace_disk_top_files_allowlist_for_drive<P, I>(&self, drive_root: &Path, paths: I)
    where
        P: AsRef<Path>,
        I: IntoIterator<Item = P>,
    {
        let bucket = normalize_drive_bucket_key(drive_root);
        let mut next = HashSet::new();
        for p in paths {
            next.insert(normalize_path_key(p.as_ref()));
        }
        let mut buckets = self
            .disk_top_files_allowlist
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        if next.is_empty() {
            buckets.remove(&bucket);
        } else {
            buckets.insert(bucket, next);
        }
    }

    /// Returns `true` when `path` is present in any active per-drive top-files allowlist bucket.
    pub fn is_in_disk_top_files_allowlist(&self, path: &Path) -> bool {
        let key = normalize_path_key(path);
        let bucket = normalize_drive_bucket_key(path);
        let buckets = self
            .disk_top_files_allowlist
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        buckets.get(&bucket).is_some_and(|set| set.contains(&key))
            || buckets.values().any(|set| set.contains(&key))
    }

    /// Removes recycled paths from their matching allowlist buckets (falling back across buckets).
    pub fn prune_disk_top_files_allowlist(&self, paths: &[PathBuf]) {
        if paths.is_empty() {
            return;
        }
        let mut buckets = self
            .disk_top_files_allowlist
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        for p in paths {
            let key = normalize_path_key(p);
            for set in buckets.values_mut() {
                set.remove(&key);
            }
        }
        buckets.retain(|_, set| !set.is_empty());
    }

    /// Clears all per-drive disk top-files allowlist buckets.
    pub fn clear_disk_top_files_allowlist(&self) {
        self.disk_top_files_allowlist
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clear();
    }

    /// Returns the number of cached disk tree sessions (bounded by `MAX_DISK_TREE_SESSIONS`).
    #[cfg(test)]
    pub fn disk_tree_session_count(&self) -> usize {
        self.disk_tree_sessions
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .len()
    }

    /// Returns a cached PNG Base64 data URL for `exe_path`, extracting on first lookup.
    /// Transient failures (`None`) are never cached permanently.
    pub fn get_or_extract_icon(&self, exe_path: &Path) -> Option<String> {
        self.get_or_extract_icon_with_index(exe_path, None)
    }

    /// Returns a cached PNG Base64 data URL for `(icon_path, index)`. Bounded at
    /// `MAX_ICON_AND_PE_CACHE` entries; transient failures (`None`) are not cached.
    pub fn get_or_extract_icon_with_index(
        &self,
        icon_path: &Path,
        index: Option<i32>,
    ) -> Option<String> {
        let base_key = normalize_path_key(icon_path);
        let key = match index {
            Some(idx) => format!("{base_key}|{idx}"),
            None => base_key,
        };
        if let Some(cached) = self
            .icon_cache
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(&key)
            .cloned()
        {
            return Some(cached);
        }
        let extracted = crate::icon_util::extract_icon_data_url_with_index(icon_path, index)?;
        let mut map = self.icon_cache.lock().unwrap_or_else(|e| e.into_inner());
        if map.len() >= MAX_ICON_AND_PE_CACHE && !map.contains_key(&key) {
            let remove_keys: Vec<String> =
                map.keys().take(MAX_ICON_AND_PE_CACHE / 2).cloned().collect();
            for rk in remove_keys {
                map.remove(&rk);
            }
        }
        map.insert(key, extracted.clone());
        Some(extracted)
    }

    /// Returns a cached PE `ProductName`/`FileDescription` for `exe_path`, extracting on first lookup.
    /// Bounded at `MAX_ICON_AND_PE_CACHE` entries.
    pub fn get_or_extract_pe_name(&self, exe_path: &Path) -> Option<String> {
        let key = normalize_path_key(exe_path);
        if let Some(cached) = self
            .pe_name_cache
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(&key)
            .cloned()
        {
            return cached;
        }
        let extracted = crate::icon_util::extract_pe_display_name(exe_path);
        let mut map = self.pe_name_cache.lock().unwrap_or_else(|e| e.into_inner());
        if map.len() >= MAX_ICON_AND_PE_CACHE && !map.contains_key(&key) {
            let remove_keys: Vec<String> =
                map.keys().take(MAX_ICON_AND_PE_CACHE / 2).cloned().collect();
            for rk in remove_keys {
                map.remove(&rk);
            }
        }
        map.insert(key, extracted.clone());
        extracted
    }

    /// Clears cached executable icons, PE display names, and updater icon index after changes.
    pub fn clear_icon_and_pe_caches(&self) {
        self.icon_cache
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clear();
        self.pe_name_cache
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clear();
        let mut guard = self
            .installed_apps_icon_index
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        guard.0 = None;
        guard.1.clear();
    }

    /// Replaces the normalized installed-app name -> icon source index for software updater rows.
    pub fn replace_installed_apps_icon_index(
        &self,
        entries: HashMap<String, (PathBuf, Option<i32>)>,
    ) {
        let mut guard = self
            .installed_apps_icon_index
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        *guard = (Some(Instant::now()), entries);
    }

    /// Returns whether the installed-app icon index is empty or past its 5-minute TTL.
    pub fn is_installed_apps_icon_index_stale(&self) -> bool {
        let guard = self
            .installed_apps_icon_index
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        guard.1.is_empty()
            || guard
                .0
                .map(|ts| ts.elapsed() >= INSTALLED_APPS_ICON_INDEX_TTL)
                .unwrap_or(true)
    }

    /// Matches a WinGet upgrade item to a cached installed-app icon source by normalized name or ID tail.
    pub fn lookup_installed_app_icon_by_name(
        &self,
        name: &str,
        pkg_id: &str,
    ) -> Option<(PathBuf, Option<i32>)> {
        let guard = self
            .installed_apps_icon_index
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let map = &guard.1;
        if map.is_empty() {
            return None;
        }
        let norm_name = normalize_app_match_key(name);
        if !norm_name.is_empty() {
            if let Some(hit) = map.get(&norm_name) {
                return Some(hit.clone());
            }
        }
        let id_tail = pkg_id.rsplit('.').next().unwrap_or(pkg_id);
        let norm_tail = normalize_app_match_key(id_tail);
        if !norm_tail.is_empty() {
            if let Some(hit) = map.get(&norm_tail) {
                return Some(hit.clone());
            }
        }
        if norm_name.len() >= 4 {
            for (key, val) in map.iter() {
                if key.len() >= 4 && (key.starts_with(&norm_name) || norm_name.starts_with(key)) {
                    return Some(val.clone());
                }
            }
        }
        if norm_tail.len() >= 4 {
            for (key, val) in map.iter() {
                if key.len() >= 4 && (key.contains(&norm_tail) || norm_tail.contains(key)) {
                    return Some(val.clone());
                }
            }
        }
        None
    }

    /// Returns a clone of the current memory cleaner settings.
    pub fn get_memory_settings(&self) -> MemoryCleanerSettings {
        self.memory_settings
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }

    /// Updates the in-memory copy of the memory cleaner settings.
    pub fn set_memory_settings(&self, settings: MemoryCleanerSettings) {
        let mut guard = self
            .memory_settings
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        *guard = settings.sanitized();
    }

    /// Starts the in-process timer/threshold watcher and global hotkey threads once.
    pub fn start_memory_worker(&self, app: AppHandle) {
        let mut slot = self
            .memory_worker
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        if slot.is_some() {
            return;
        }
        let initial = self.get_memory_settings();
        *slot = Some(MemoryWorkerHandle::start(
            app,
            Arc::clone(&self.memory),
            Arc::clone(&self.memory_clean_in_flight),
            initial,
        ));
    }

    /// Synchronously applies updated settings to the active memory worker (if running).
    pub fn update_memory_worker(&self, settings: MemoryCleanerSettings) -> CoreResult<()> {
        let slot = self
            .memory_worker
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        if let Some(worker) = slot.as_ref() {
            worker.update_settings(settings)?;
        }
        Ok(())
    }

    /// Gracefully stops background memory threads and unregisters any global hotkey.
    pub fn stop_memory_worker(&self) {
        let worker_opt = self
            .memory_worker
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .take();
        if let Some(mut worker) = worker_opt {
            worker.stop();
        }
    }

    /// Atomically replaces cached optimizer app cards for fast single-app sleep actions.
    pub fn replace_optimizer_cards_cache(&self, cards: &[OptimizerAppCard]) {
        let mut new_map = HashMap::with_capacity(cards.len());
        for card in cards {
            new_map.insert(card.app_id.clone(), card.clone());
        }
        let mut map = self
            .optimizer_cards_cache
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        *map = new_map;
    }

    /// Invalidates cached optimizer app cards after startup/sleep/wake/exclusion/uninstall changes.
    pub fn clear_optimizer_cards_cache(&self) {
        self.optimizer_cards_cache
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clear();
    }

    /// Retrieves a cached optimizer app card by `app_id`.
    pub fn get_cached_optimizer_card(&self, app_id: &str) -> Option<OptimizerAppCard> {
        self.optimizer_cards_cache
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(app_id)
            .cloned()
    }

    /// Builds an isolated mock-backed `AppState` for unit tests with zero host side effects.
    #[cfg(test)]
    pub fn new_with_mocks(app_paths: AppPaths) -> Self {
        use rcleaner_core::{
            DefaultBrowserInspector, MapEnvProvider, MockBrowserProcessInspector,
            MockContextMenuBackend, MockMemoryCleanerBackend, MockPnpUtilRunner,
            MockPostUninstallRegistryScanner, MockProcessSampler, MockRegistryOrphanBackend,
            MockSocialDataLocator, MockStartupBackend, MockUninstallBackend, MockWinGetRunner,
            ThisPcNamespaceEntry,
        };

        struct NoopSearchBackend;
        impl SearchIndexRebuildBackend for NoopSearchBackend {
            fn stop_wsearch_service(&self) -> CoreResult<()> {
                Ok(())
            }
            fn start_wsearch_service(&self) -> CoreResult<()> {
                Ok(())
            }
            fn rename_search_db(&self, _from: &Path, _to: &Path) -> CoreResult<()> {
                Ok(())
            }
        }

        struct NoopThisPcBackend;
        impl ThisPcNamespaceBackend for NoopThisPcBackend {
            fn enumerate_entries(&self) -> CoreResult<Vec<ThisPcNamespaceEntry>> {
                Ok(Vec::new())
            }
            fn disable_entry(&self, _entry: &ThisPcNamespaceEntry) -> CoreResult<()> {
                Ok(())
            }
        }

        let memory: Arc<dyn MemoryCleanerBackend> = Arc::new(MockMemoryCleanerBackend::default());
        let context_menu: Arc<dyn ContextMenuBackend> = Arc::new(MockContextMenuBackend::default());
        let env: Arc<dyn EnvProvider> = Arc::new(MapEnvProvider::new());
        let browsers: Arc<dyn BrowserInspector> = Arc::new(DefaultBrowserInspector::new(
            MockBrowserProcessInspector::default(),
        ));
        let startup: Arc<dyn StartupBackend> = Arc::new(MockStartupBackend::default());
        let sampler: Arc<dyn ProcessSampler> = Arc::new(MockProcessSampler::new(vec![], 1));
        let winget: Arc<dyn WinGetRunner> = Arc::new(MockWinGetRunner {
            response: Ok(rcleaner_core::WinGetRawOutput {
                exit_code: 0,
                stdout: "No installed package found matching input criteria.".to_string(),
                stderr: String::new(),
            }),
            not_found: false,
            package_responses: HashMap::new(),
            cancel_after_package: None,
        });
        let social_locator: Arc<dyn SocialDataLocator> = Arc::new(MockSocialDataLocator::default());
        let pnputil: Arc<dyn PnpUtilRunner> = Arc::new(MockPnpUtilRunner::default());
        let registry_orphans: Arc<dyn RegistryOrphanBackend> =
            Arc::new(MockRegistryOrphanBackend::default());
        let uninstall: Arc<dyn UninstallBackend> = Arc::new(MockUninstallBackend::default());
        let post_uninstall_reg: Arc<dyn PostUninstallRegistryScanner> =
            Arc::new(MockPostUninstallRegistryScanner::default());
        let search_rebuild: Arc<dyn SearchIndexRebuildBackend> = Arc::new(NoopSearchBackend);
        let this_pc: Arc<dyn ThisPcNamespaceBackend> = Arc::new(NoopThisPcBackend);

        let health_deps = OwnedHealthCheckDeps {
            env: Arc::clone(&env),
            browsers: Arc::clone(&browsers),
            startup: Arc::clone(&startup),
            sampler: Arc::clone(&sampler),
            winget: Arc::clone(&winget),
            social_locator: Some(Arc::clone(&social_locator)),
            ai_options: None,
            pnputil: Some(Arc::clone(&pnputil)),
        };

        Self {
            active_tasks: Arc::new(Mutex::new(HashMap::new())),
            reg_seq: Arc::new(AtomicU64::new(1)),
            disk_scan_seq: Arc::new(AtomicU64::new(1)),
            scanned_cache: Arc::new(Mutex::new(ScannedCacheState::default())),
            duplicate_groups_cache: Arc::new(Mutex::new(Vec::new())),
            health_check_cache: Arc::new(Mutex::new(HealthCheckCacheState::default())),
            startup_items_cache: Arc::new(Mutex::new(HashMap::new())),
            startup_friendly_names: Arc::new(Mutex::new(HashMap::new())),
            context_menu_cache: Arc::new(Mutex::new(None)),
            disk_tree_sessions: Arc::new(Mutex::new(Vec::new())),
            disk_top_files_allowlist: Arc::new(Mutex::new(HashMap::new())),
            icon_cache: Arc::new(Mutex::new(HashMap::new())),
            pe_name_cache: Arc::new(Mutex::new(HashMap::new())),
            installed_apps_icon_index: Arc::new(Mutex::new((None, HashMap::new()))),
            installed_apps_snapshot: Arc::new(Mutex::new((None, HashMap::new()))),
            last_uninstalled_app: Arc::new(Mutex::new(None)),
            last_leftover_scan_cache: Arc::new(Mutex::new(None)),
            registry_orphans_cache: Arc::new(Mutex::new(None)),
            this_pc_namespaces_cache: Arc::new(Mutex::new(None)),
            optimizer_cards_cache: Arc::new(Mutex::new(HashMap::new())),
            optimizer_io_lock: Arc::new(Mutex::new(())),
            prefs_io_lock: Arc::new(Mutex::new(())),
            memory_settings_io_lock: Arc::new(Mutex::new(())),
            uninstall_upgrade_lock: Arc::new(Mutex::new(())),
            dism_io_lock: Arc::new(Mutex::new(())),
            disk_health_ledger_lock: Arc::new(Mutex::new(())),
            winsxs_cache_lock: Arc::new(Mutex::new(())),
            memory_settings: Arc::new(Mutex::new(MemoryCleanerSettings::default())),
            memory_worker: Arc::new(Mutex::new(None)),
            app_prefs: Arc::new(Mutex::new(AppPreferences::default())),
            tray_handle: Arc::new(Mutex::new(None)),
            memory_clean_in_flight: Arc::new(AtomicBool::new(false)),
            force_exit_requested: Arc::new(AtomicBool::new(false)),
            memory,
            context_menu,
            app_paths,
            health_deps,
            env,
            browsers,
            startup,
            sampler,
            winget,
            social_locator,
            pnputil,
            registry_orphans,
            uninstall,
            post_uninstall_reg,
            search_rebuild,
            this_pc,
        }
    }
}

/// Normalizes an application display name or package ID segment for fuzzy icon lookup.
pub fn normalize_app_match_key(raw: &str) -> String {
    let mut s = raw.trim().to_ascii_lowercase();
    for tag in ["(64-bit)", "(32-bit)", "(x64)", "(x86)", "(arm64)", "64-bit", "32-bit"] {
        s = s.replace(tag, " ");
    }
    let tokens: Vec<&str> = s
        .split(|c: char| !c.is_alphanumeric() && !('\u{4e00}'..='\u{9fff}').contains(&c))
        .filter(|t| !t.is_empty())
        .collect();
    let mut kept = Vec::new();
    for tok in tokens {
        let is_ver = tok.starts_with('v')
            && tok.len() >= 2
            && tok[1..].bytes().all(|b| b.is_ascii_digit() || b == b'.');
        let is_pure_digits = tok.bytes().all(|b| b.is_ascii_digit());
        if is_ver || (is_pure_digits && !kept.is_empty()) {
            break;
        }
        kept.push(tok);
    }
    kept.join("")
}

fn normalize_path_key(path: &Path) -> String {
    normalize_windows_like_path(&path.to_string_lossy()).to_ascii_lowercase()
}

pub(crate) fn normalize_drive_bucket_key(path: &Path) -> String {
    let norm = normalize_windows_like_path(&path.to_string_lossy());
    let trimmed = norm.trim();
    let bytes = trimmed.as_bytes();
    if bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' {
        format!("{}:\\", (bytes[0] as char).to_ascii_lowercase())
    } else {
        let low = trimmed.to_ascii_lowercase();
        if low.is_empty() {
            "_unknown".to_string()
        } else {
            low
        }
    }
}
