use std::collections::{BTreeMap, HashMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::thread;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};

use crate::error::{CoreError, CoreResult};
use crate::models::{
    serialize_opt_path_lossy, serialize_path_lossy, unix_timestamp_secs, ServiceStartType,
    StartupSourceKind,
};
use crate::progress::CancelToken;
use crate::safety::{self, normalize_windows_like_path};
use crate::startup::{StartupBackend, StartupItem};
use crate::storage::{atomic_write_bytes, AppPaths};

static SNAPSHOT_ID_SEQ: AtomicU64 = AtomicU64::new(0);

/// Lightweight app installation metadata used to cluster startup entries into `AppGroup` cards.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InstalledAppHint {
    pub display_name: String,
    pub publisher: Option<String>,
    pub install_location: Option<PathBuf>,
}

/// Logical application group aggregating related Run entries, services, tasks, and shell menus.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AppGroup {
    pub id: String,
    pub name: String,
    pub publisher: Option<String>,
    pub install_root: Option<PathBuf>,
    pub items: Vec<StartupItem>,
    pub protected_count: usize,
}

const GENERIC_CONTAINER_DIRS: &[&str] = &[
    "软件",
    "常用软件",
    "工具",
    "桌面",
    "下载",
    "useful software",
    "software",
    "tools",
    "apps",
    "applications",
    "desktop",
    "downloads",
    "portable",
    "bin",
    "runtime",
    "x64",
    "win64",
    "x86",
    "amd64",
    "program files",
    "program files (x86)",
    "programs",
    "common files",
    "startup",
    "start menu",
    "windowsapps",
    "root",
    "appdata",
    "local",
    "roaming",
    "programdata",
    "users",
    "temp",
    "tmp",
];

const SUB_RUNTIME_DIRS: &[&str] = &[
    "bin",
    "runtime",
    "x64",
    "win64",
    "x86",
    "amd64",
    "release",
    "debug",
    "current",
    "app",
    "client",
    "resources",
    "update",
    "root",
];

const GENERIC_HOST_INTERPRETERS: &[&str] = &[
    "node.exe",
    "python.exe",
    "pythonw.exe",
    "java.exe",
    "javaw.exe",
    "cmd.exe",
    "powershell.exe",
    "pwsh.exe",
    "conhost.exe",
    "wscript.exe",
    "cscript.exe",
    "rundll32.exe",
    "updater.exe",
    "helper.exe",
    "service.exe",
    "client.exe",
    "launcher.exe",
    "agent.exe",
    "msedgewebview2.exe",
    "qtwebengineprocess.exe",
    "electron.exe",
    "dotnet.exe",
    "explorer.exe",
    "svchost.exe",
];

const CAMEL_CASE_COMPONENT_SUFFIXES: &[&str] = &[
    "Service",
    "Updater",
    "Helper",
    "Agent",
    "Daemon",
    "Tray",
    "Launcher",
    "Monitor",
];

const COMPONENT_SUFFIXES: &[&str] = &[
    "privileged",
    "helper",
    "updater",
    "update",
    "service",
    "svc",
    "daemon",
    "agent",
    "tray",
    "launcher",
    "monitor",
    "watcher",
    "background",
    "autostart",
    "startup",
    "elevation",
    "elevator",
    "client",
    "admin",
    "core",
    "broker",
];

fn is_version_dir_name(name_low: &str) -> bool {
    if name_low.is_empty() {
        return false;
    }
    if let Some(rest) = name_low.strip_prefix("office") {
        if !rest.is_empty() && rest.bytes().all(|b| b.is_ascii_digit()) {
            return true;
        }
    }
    let stripped = name_low
        .strip_prefix("app-")
        .or_else(|| name_low.strip_prefix('v'))
        .unwrap_or(name_low);
    let mut has_digit = false;
    for ch in stripped.chars() {
        if ch.is_ascii_digit() {
            has_digit = true;
        } else if ch != '.' && ch != '_' && ch != '-' {
            return false;
        }
    }
    has_digit
}

fn is_generic_container_dir(name: &str) -> bool {
    let low = name.trim().to_ascii_lowercase();
    if low.is_empty() || low.starts_with("s-1-5-") {
        return true;
    }
    GENERIC_CONTAINER_DIRS.contains(&low.as_str())
}

fn is_sub_runtime_dir(name: &str) -> bool {
    let low = name.trim().to_ascii_lowercase();
    SUB_RUNTIME_DIRS.contains(&low.as_str()) || is_version_dir_name(&low)
}

fn strip_exe_stem(raw: &str) -> String {
    let trimmed = raw.trim();
    let low = trimmed.to_ascii_lowercase();
    for ext in [".exe", ".lnk", ".bat", ".cmd"] {
        if let Some(prefix) = low.strip_suffix(ext) {
            return trimmed[..prefix.len()].to_string();
        }
    }
    trimmed.to_string()
}

/// Normalizes an app/entry name to lowercase and strips trailing component qualifiers
/// (`privileged`, `helper`, `updater`, `service`, `client`, `admin`, `core`, `broker`,
/// and unseparated camelCase tails) in a unified case-preserving loop.
fn normalize_app_base_name(raw: &str) -> String {
    let mut original = strip_exe_stem(raw).trim().to_string();
    loop {
        let mut stripped_any = false;
        let low = original.to_ascii_lowercase();
        for &suf in COMPONENT_SUFFIXES {
            for sep in [' ', '-', '_', '.'] {
                let tail = format!("{sep}{suf}");
                if let Some(rest_low) = low.strip_suffix(&tail) {
                    // `to_ascii_lowercase()` preserves UTF-8 byte lengths 1:1.
                    let candidate = original[..rest_low.len()].trim_end_matches([' ', '-', '_', '.']);
                    if candidate.chars().count() >= 2 {
                        original = candidate.to_string();
                        stripped_any = true;
                        break;
                    }
                }
            }
            if stripped_any {
                break;
            }
        }
        if !stripped_any {
            for &suf in CAMEL_CASE_COMPONENT_SUFFIXES {
                if let Some(prefix) = original.strip_suffix(suf) {
                    if prefix.chars().count() >= 2
                        && prefix
                            .chars()
                            .last()
                            .is_some_and(|c| c.is_ascii_lowercase() || c.is_ascii_digit())
                    {
                        original = prefix.trim_end_matches([' ', '-', '_', '.']).to_string();
                        stripped_any = true;
                        break;
                    }
                }
            }
        }
        if !stripped_any {
            break;
        }
    }
    original.trim().to_ascii_lowercase()
}

fn has_sep_component_suffix(raw: &str) -> bool {
    let low = strip_exe_stem(raw).trim().to_ascii_lowercase();
    COMPONENT_SUFFIXES.iter().any(|&suf| {
        [' ', '-', '_', '.']
            .iter()
            .any(|sep| low.ends_with(&format!("{sep}{suf}")))
    })
}

fn has_component_suffix(raw: &str) -> bool {
    let trimmed = strip_exe_stem(raw).trim().to_string();
    if CAMEL_CASE_COMPONENT_SUFFIXES.iter().any(|&suf| {
        trimmed.strip_suffix(suf).is_some_and(|prefix| {
            prefix.chars().count() >= 2
                && prefix
                    .chars()
                    .last()
                    .is_some_and(|c| c.is_ascii_lowercase() || c.is_ascii_digit())
        })
    }) {
        return true;
    }
    has_sep_component_suffix(&trimmed)
}

fn derive_install_root_with_display(raw_exe: &Path) -> Option<(String, String, String)> {
    let norm = normalize_windows_like_path(&raw_exe.to_string_lossy());
    let mut cur = norm.rsplit_once('\\')?.0;
    loop {
        if cur.len() <= 3 {
            return None;
        }
        let leaf = cur.rsplit('\\').next().unwrap_or(cur);
        if is_sub_runtime_dir(leaf) {
            if let Some((parent, _)) = cur.rsplit_once('\\') {
                cur = parent;
                continue;
            }
            return None;
        }
        if is_generic_container_dir(leaf) {
            return None;
        }
        return Some((cur.to_ascii_lowercase(), cur.to_string(), leaf.to_string()));
    }
}

/// Clusters four-in-one startup items and shell menu entries into `AppGroup` records using:
/// 1) longest `Uninstall.InstallLocation` path prefix;
/// 2) executable install directory prefix (skipping generic container folders);
/// 3) normalized executable stem fallback (avoids dirty names like `软件`/`Tools`/`bin`);
/// 4) publisher / normalized entry name fallback.
pub fn group_startup_items(
    items: &[StartupItem],
    installed_apps: &[InstalledAppHint],
) -> Vec<AppGroup> {
    let mut normalized_hints: Vec<(&InstalledAppHint, String)> = installed_apps
        .iter()
        .filter_map(|hint| {
            let loc = hint.install_location.as_ref()?;
            let norm = normalize_windows_like_path(&loc.to_string_lossy()).to_ascii_lowercase();
            let leaf = norm.rsplit('\\').next().unwrap_or(&norm);
            if norm.len() <= 3 || is_generic_container_dir(leaf) {
                None
            } else {
                Some((hint, norm))
            }
        })
        .collect();
    // Longest prefix wins to avoid matching broad parents like `C:\Program Files`.
    normalized_hints.sort_by_key(|a| std::cmp::Reverse(a.1.len()));

    let mut groups: BTreeMap<String, AppGroup> = BTreeMap::new();

    for item in items {
        let exe_norm = item
            .executable_path
            .as_ref()
            .map(|p| normalize_windows_like_path(&p.to_string_lossy()).to_ascii_lowercase());

        let (group_key, group_name, publisher, install_root) =
            if let (Some(exe_path), Some(raw_exe)) = (exe_norm.as_ref(), item.executable_path.as_ref())
            {
                if let Some((hint, norm_loc)) = normalized_hints
                    .iter()
                    .find(|(_, loc)| path_starts_with_dir(exe_path, loc))
                {
                    (
                        format!("loc:{norm_loc}"),
                        hint.display_name.clone(),
                        hint.publisher.clone().or_else(|| item.publisher.clone()),
                        hint.install_location.clone(),
                    )
                } else if let Some((root_key, root_disp, leaf_disp)) =
                    derive_install_root_with_display(raw_exe)
                {
                    (
                        format!("dir:{root_key}"),
                        leaf_disp,
                        item.publisher.clone(),
                        Some(PathBuf::from(root_disp)),
                    )
                } else if let Some(stem) = raw_exe.file_name().map(|n| strip_exe_stem(&n.to_string_lossy()))
                {
                    let base = normalize_app_base_name(&stem);
                    let key = if base.is_empty() {
                        stem.to_ascii_lowercase()
                    } else {
                        base
                    };
                    (format!("app:{key}"), stem, item.publisher.clone(), None)
                } else {
                    let base = normalize_app_base_name(&item.name);
                    let key = if base.is_empty() {
                        item.name.trim().to_ascii_lowercase()
                    } else {
                        base
                    };
                    (
                        format!("name:{key}"),
                        item.name.clone(),
                        item.publisher.clone(),
                        None,
                    )
                }
            } else {
                let base = normalize_app_base_name(&item.name);
                let key = if base.is_empty() {
                    item.name.trim().to_ascii_lowercase()
                } else {
                    base
                };
                (
                    format!("name:{key}"),
                    item.name.clone(),
                    item.publisher.clone(),
                    None,
                )
            };

        let entry = groups.entry(group_key.clone()).or_insert_with(|| AppGroup {
            id: group_key,
            name: group_name,
            publisher,
            install_root,
            items: Vec::new(),
            protected_count: 0,
        });
        if item.protected {
            entry.protected_count += 1;
        }
        if entry.publisher.is_none() && item.publisher.is_some() {
            entry.publisher = item.publisher.clone();
        }
        entry.items.push(item.clone());
    }

    let mut result: Vec<AppGroup> = groups.into_values().collect();
    for group in &mut result {
        group.items.sort_by(|a, b| a.id.cmp(&b.id));
    }
    result.sort_by(|a, b| {
        b.items
            .len()
            .cmp(&a.items.len())
            .then_with(|| a.name.to_ascii_lowercase().cmp(&b.name.to_ascii_lowercase()))
    });
    result
}

fn path_starts_with_dir(path: &str, dir: &str) -> bool {
    if path == dir {
        return true;
    }
    path.strip_prefix(dir)
        .map(|rest| rest.starts_with('\\'))
        .unwrap_or(false)
}

// ---------------------------------------------------------------------------
// On-demand single-shot process sampling (NO background threads or services)
// ---------------------------------------------------------------------------

/// Raw single-instant snapshot for one OS process.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RawProcessSample {
    pub pid: u32,
    pub name: String,
    #[serde(default, serialize_with = "serialize_opt_path_lossy")]
    pub executable_path: Option<PathBuf>,
    /// Cumulative kernel + user CPU time in 100-nanosecond FILETIME ticks.
    pub cpu_time_100ns: u64,
    pub working_set_bytes: u64,
}

/// Computed delta metric across two on-demand process snapshots.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ProcessMetric {
    pub pid: u32,
    pub name: String,
    #[serde(default, serialize_with = "serialize_opt_path_lossy")]
    pub executable_path: Option<PathBuf>,
    pub cpu_percent: f32,
    pub working_set_bytes: u64,
}

/// Computes normalized CPU percentage deltas and working set memory from two snapshots.
pub fn compute_process_metrics(
    before: &[RawProcessSample],
    after: &[RawProcessSample],
    elapsed_ms: u64,
    logical_cpus: usize,
) -> Vec<ProcessMetric> {
    let prev_by_pid: HashMap<u32, &RawProcessSample> =
        before.iter().map(|s| (s.pid, s)).collect();
    let total_capacity_100ns =
        (elapsed_ms.max(1) as f64) * 10_000.0 * (logical_cpus.max(1) as f64);

    let mut metrics = Vec::with_capacity(after.len());
    for cur in after {
        let cpu_percent = match prev_by_pid.get(&cur.pid) {
            Some(prev) => {
                let same_proc = match (&cur.executable_path, &prev.executable_path) {
                    (Some(a), Some(b)) => normalize_windows_like_path(&a.to_string_lossy())
                        .eq_ignore_ascii_case(&normalize_windows_like_path(&b.to_string_lossy())),
                    _ => cur.name.eq_ignore_ascii_case(&prev.name),
                };
                if same_proc {
                    let delta = cur.cpu_time_100ns.saturating_sub(prev.cpu_time_100ns) as f64;
                    ((delta / total_capacity_100ns) * 100.0).clamp(0.0, 100.0) as f32
                } else {
                    0.0
                }
            }
            None => 0.0,
        };
        metrics.push(ProcessMetric {
            pid: cur.pid,
            name: cur.name.clone(),
            executable_path: cur.executable_path.clone(),
            cpu_percent,
            working_set_bytes: cur.working_set_bytes,
        });
    }

    metrics.sort_by(|a, b| {
        b.cpu_percent
            .total_cmp(&a.cpu_percent)
            .then_with(|| b.working_set_bytes.cmp(&a.working_set_bytes))
            .then_with(|| a.pid.cmp(&b.pid))
    });
    metrics
}

/// Trait abstracting single-instant process sampling (`Send + Sync`).
pub trait ProcessSampler: Send + Sync {
    fn sample_once(&self) -> CoreResult<Vec<RawProcessSample>>;
    fn logical_cpus(&self) -> usize {
        std::thread::available_parallelism()
            .map(|n| n.get())
            .unwrap_or(1)
    }
}

/// Performs one explicit on-demand sampling pair separated by `interval` (never spawns daemons).
pub fn sample_processes_once(
    sampler: &dyn ProcessSampler,
    interval: Duration,
) -> CoreResult<Vec<ProcessMetric>> {
    let cancel = CancelToken::new();
    sample_processes_once_cancellable(sampler, interval, &cancel)
}

/// Cancellable variant of `sample_processes_once`, slicing sleep into <= 50ms polls.
pub fn sample_processes_once_cancellable(
    sampler: &dyn ProcessSampler,
    interval: Duration,
    cancel: &CancelToken,
) -> CoreResult<Vec<ProcessMetric>> {
    cancel.check()?;
    let before = sampler.sample_once()?;
    let mut remaining = interval;
    let slice = Duration::from_millis(50);
    while !remaining.is_zero() {
        cancel.check()?;
        let step = remaining.min(slice);
        thread::sleep(step);
        remaining = remaining.saturating_sub(step);
    }
    cancel.check()?;
    let after = sampler.sample_once()?;
    let elapsed_ms = interval.as_millis().max(1) as u64;
    Ok(compute_process_metrics(
        &before,
        &after,
        elapsed_ms,
        sampler.logical_cpus(),
    ))
}

/// Deterministic mock process sampler returning sequential snapshots for tests.
#[derive(Debug)]
pub struct MockProcessSampler {
    snapshots: Vec<Vec<RawProcessSample>>,
    cursor: std::sync::atomic::AtomicUsize,
    cpus: usize,
}

impl MockProcessSampler {
    pub fn new(snapshots: Vec<Vec<RawProcessSample>>, cpus: usize) -> Self {
        Self {
            snapshots,
            cursor: std::sync::atomic::AtomicUsize::new(0),
            cpus,
        }
    }
}

impl ProcessSampler for MockProcessSampler {
    fn sample_once(&self) -> CoreResult<Vec<RawProcessSample>> {
        let idx = self
            .cursor
            .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        Ok(self
            .snapshots
            .get(idx)
            .or_else(|| self.snapshots.last())
            .cloned()
            .unwrap_or_default())
    }

    fn logical_cpus(&self) -> usize {
        self.cpus
    }
}

/// Real Windows one-shot process sampler using `Toolhelp32`, `GetProcessTimes`, and `GetProcessMemoryInfo`.
#[cfg(windows)]
#[derive(Debug, Default, Clone, Copy)]
pub struct WindowsProcessSampler;

#[cfg(windows)]
impl ProcessSampler for WindowsProcessSampler {
    fn sample_once(&self) -> CoreResult<Vec<RawProcessSample>> {
        use windows::core::PWSTR;
        use windows::Win32::Foundation::{
            CloseHandle, ERROR_INSUFFICIENT_BUFFER, FILETIME, HANDLE,
        };
        use windows::Win32::System::Diagnostics::ToolHelp::{
            CreateToolhelp32Snapshot, Process32FirstW, Process32NextW, PROCESSENTRY32W,
            TH32CS_SNAPPROCESS,
        };
        use windows::Win32::System::ProcessStatus::{GetProcessMemoryInfo, PROCESS_MEMORY_COUNTERS};
        use windows::Win32::System::Threading::{
            GetProcessTimes, OpenProcess, QueryFullProcessImageNameW, PROCESS_NAME_WIN32,
            PROCESS_QUERY_LIMITED_INFORMATION,
        };

        fn query_process_image_path(handle: HANDLE) -> Option<PathBuf> {
            let mut cap = 512usize;
            for _ in 0..4 {
                let mut buf = vec![0u16; cap];
                let mut size = buf.len() as u32;
                match unsafe {
                    QueryFullProcessImageNameW(
                        handle,
                        PROCESS_NAME_WIN32,
                        PWSTR(buf.as_mut_ptr()),
                        &mut size,
                    )
                } {
                    Ok(()) if size > 0 => {
                        let raw = String::from_utf16_lossy(&buf[..size as usize]);
                        let norm = normalize_windows_like_path(&raw);
                        if !norm.is_empty() {
                            return Some(PathBuf::from(norm));
                        }
                        return None;
                    }
                    Err(err) if (err.code().0 as u32) & 0xFFFF == ERROR_INSUFFICIENT_BUFFER.0 => {
                        cap = cap.saturating_mul(2).min(32_768);
                    }
                    _ => return None,
                }
            }
            None
        }

        struct HandleGuard(HANDLE);
        impl Drop for HandleGuard {
            fn drop(&mut self) {
                if !self.0.is_invalid() {
                    // SAFETY: sole owner of valid OS handle.
                    unsafe {
                        let _ = CloseHandle(self.0);
                    }
                }
            }
        }

        fn ft_to_u64(ft: FILETIME) -> u64 {
            ((ft.dwHighDateTime as u64) << 32) | (ft.dwLowDateTime as u64)
        }

        let snap = unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0) }.map_err(|e| {
            CoreError::Win32 {
                api: "CreateToolhelp32Snapshot",
                code: e.code().0 as u32,
                message: e.message(),
            }
        })?;
        let snap_guard = HandleGuard(snap);

        let mut samples = Vec::new();
        let mut entry = PROCESSENTRY32W {
            dwSize: std::mem::size_of::<PROCESSENTRY32W>() as u32,
            ..Default::default()
        };

        if unsafe { Process32FirstW(snap_guard.0, &mut entry) }.is_ok() {
            loop {
                let len = entry
                    .szExeFile
                    .iter()
                    .position(|&u| u == 0)
                    .unwrap_or(entry.szExeFile.len());
                let name = String::from_utf16_lossy(&entry.szExeFile[..len]);
                let pid = entry.th32ProcessID;
                let mut cpu_time_100ns = 0u64;
                let mut working_set_bytes = 0u64;
                let mut executable_path = None;

                if pid != 0 {
                    if let Ok(proc_handle) =
                        unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid) }
                    {
                        let pguard = HandleGuard(proc_handle);
                        executable_path = query_process_image_path(pguard.0);
                        let (mut ct, mut et, mut kt, mut ut) = (
                            FILETIME::default(),
                            FILETIME::default(),
                            FILETIME::default(),
                            FILETIME::default(),
                        );
                        if unsafe { GetProcessTimes(pguard.0, &mut ct, &mut et, &mut kt, &mut ut) }
                            .is_ok()
                        {
                            cpu_time_100ns = ft_to_u64(kt).saturating_add(ft_to_u64(ut));
                        }
                        let mut pmc = PROCESS_MEMORY_COUNTERS {
                            cb: std::mem::size_of::<PROCESS_MEMORY_COUNTERS>() as u32,
                            ..Default::default()
                        };
                        if unsafe { GetProcessMemoryInfo(pguard.0, &mut pmc, pmc.cb) }.is_ok() {
                            working_set_bytes = pmc.WorkingSetSize as u64;
                        }
                    }
                }

                samples.push(RawProcessSample {
                    pid,
                    name,
                    executable_path,
                    cpu_time_100ns,
                    working_set_bytes,
                });

                if unsafe { Process32NextW(snap_guard.0, &mut entry) }.is_err() {
                    break;
                }
            }
        }

        Ok(samples)
    }
}

// ---------------------------------------------------------------------------
// Scene Profiles, Atomic StateSnapshot Persistence, and Idempotent Rollback
// ---------------------------------------------------------------------------

pub const SNAPSHOT_SCHEMA_VERSION: u32 = 1;

/// Explicit user-triggered scene profile kind.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SceneProfileKind {
    Game,
    Work,
    Default,
}

/// Desired action for an entry matched by a scene profile rule.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProfileAction {
    Disable,
    Enable,
    SetServiceStartType(ServiceStartType),
}

/// Single rule inside a scene profile referencing an item ID.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProfileRule {
    pub item_id: String,
    pub action: ProfileAction,
}

/// Named scene profile orchestrating controlled startup/service/task transitions.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SceneProfile {
    pub kind: SceneProfileKind,
    pub name: String,
    pub description: String,
    pub rules: Vec<ProfileRule>,
    pub rollback_on_partial_failure: bool,
}

/// Built-in empty template profiles ready to be populated with user-selected items in GUI.
pub fn builtin_default_profiles() -> Vec<SceneProfile> {
    vec![
        SceneProfile {
            kind: SceneProfileKind::Game,
            name: "Game Mode".to_string(),
            description: "Temporarily pauses user-selected updaters and non-essential background entries while keeping anti-cheat and security intact.".to_string(),
            rules: Vec::new(),
            rollback_on_partial_failure: false,
        },
        SceneProfile {
            kind: SceneProfileKind::Work,
            name: "Work Mode".to_string(),
            description: "Pauses user-selected entertainment/launcher entries for focused work sessions.".to_string(),
            rules: Vec::new(),
            rollback_on_partial_failure: false,
        },
        SceneProfile {
            kind: SceneProfileKind::Default,
            name: "Default Mode".to_string(),
            description: "Baseline configuration with no forced overrides.".to_string(),
            rules: Vec::new(),
            rollback_on_partial_failure: false,
        },
    ]
}

/// Original pre-mutation state captured for a single item inside `StateSnapshot`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SnapshotEntry {
    pub item: StartupItem,
    pub original_enabled: bool,
    pub original_service_start_type: Option<ServiceStartType>,
    pub original_raw_approved_bytes: Option<Vec<u8>>,
}

/// Atomic JSON snapshot enabling exact, idempotent rollback after profile transitions.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StateSnapshot {
    pub schema_version: u32,
    pub snapshot_id: String,
    pub profile_kind: SceneProfileKind,
    #[serde(default)]
    pub profile_name: Option<String>,
    pub created_at_unix_secs: u64,
    pub entries: Vec<SnapshotEntry>,
}

/// Per-item outcome produced by `apply_profile`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ApplyItemOutcome {
    pub item_id: String,
    pub succeeded: bool,
    pub error: Option<String>,
}

/// Summary of applying a `SceneProfile`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ApplyProfileReport {
    pub snapshot: StateSnapshot,
    pub outcomes: Vec<ApplyItemOutcome>,
    pub succeeded_count: usize,
    pub failed_count: usize,
    pub auto_rolled_back: bool,
    #[serde(default)]
    pub rollback_report: Option<RollbackReport>,
}

/// Per-item outcome produced by `rollback_snapshot`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RollbackItemOutcome {
    pub item_id: String,
    pub succeeded: bool,
    pub error: Option<String>,
}

/// Summary of rolling back a `StateSnapshot`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RollbackReport {
    pub snapshot_id: String,
    pub outcomes: Vec<RollbackItemOutcome>,
    pub restored_count: usize,
    pub failed_count: usize,
}

impl RollbackReport {
    /// Converts a report containing failures into `CoreError::RollbackPartialFailure`.
    pub fn into_result(self) -> CoreResult<Self> {
        if self.failed_count > 0 {
            let details: Vec<String> = self
                .outcomes
                .iter()
                .filter(|o| !o.succeeded)
                .map(|o| {
                    format!(
                        "{}: {}",
                        o.item_id,
                        o.error.as_deref().unwrap_or("unknown rollback error")
                    )
                })
                .collect();
            return Err(CoreError::RollbackPartialFailure {
                failed_count: self.failed_count,
                total_count: self.outcomes.len(),
                details,
            });
        }
        Ok(self)
    }
}

/// Atomically persists a `StateSnapshot` via `storage::atomic_write_bytes`.
pub fn save_snapshot_atomic(path: &Path, snapshot: &StateSnapshot) -> CoreResult<()> {
    let payload = serde_json::to_vec_pretty(snapshot)?;
    atomic_write_bytes(path, &payload)
}

/// Loads and validates a previously saved `StateSnapshot` JSON file.
pub fn load_snapshot(path: &Path) -> CoreResult<StateSnapshot> {
    let raw = fs::read_to_string(path).map_err(|e| CoreError::Snapshot {
        path: path.to_path_buf(),
        reason: e.to_string(),
    })?;
    let snapshot: StateSnapshot = serde_json::from_str(&raw)?;
    if snapshot.schema_version != SNAPSHOT_SCHEMA_VERSION {
        return Err(CoreError::Snapshot {
            path: path.to_path_buf(),
            reason: format!(
                "unsupported snapshot schema_version {}, expected {SNAPSHOT_SCHEMA_VERSION}",
                snapshot.schema_version
            ),
        });
    }
    Ok(snapshot)
}

/// Applies a `SceneProfile` to `backend` after atomically persisting a pre-change `StateSnapshot`.
pub fn apply_profile(
    backend: &dyn StartupBackend,
    profile: &SceneProfile,
    snapshot_path: &Path,
) -> CoreResult<ApplyProfileReport> {
    let current_items = backend.enumerate_all()?;
    let by_id: HashMap<String, StartupItem> = current_items
        .into_iter()
        .map(|item| (item.id.clone(), item))
        .collect();

    let mut entries = Vec::new();
    for rule in &profile.rules {
        if let Some(item) = by_id.get(&rule.item_id) {
            if !entries.iter().any(|e: &SnapshotEntry| e.item.id == item.id) {
                entries.push(SnapshotEntry {
                    item: item.clone(),
                    original_enabled: item.enabled,
                    original_service_start_type: item.service_start_type,
                    original_raw_approved_bytes: item.raw_approved_bytes.clone(),
                });
            }
        }
    }

    let now = unix_timestamp_secs();
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.subsec_nanos())
        .unwrap_or(0);
    let seq = SNAPSHOT_ID_SEQ.fetch_add(1, Ordering::Relaxed);
    let snapshot = StateSnapshot {
        schema_version: SNAPSHOT_SCHEMA_VERSION,
        snapshot_id: format!("snap-{:?}-{now}-{nanos:09}-{seq}", profile.kind)
            .to_ascii_lowercase(),
        profile_kind: profile.kind,
        profile_name: Some(profile.name.clone()),
        created_at_unix_secs: now,
        entries,
    };

    // Snapshot MUST be durably persisted before any mutation occurs.
    save_snapshot_atomic(snapshot_path, &snapshot)?;

    let mut outcomes = Vec::with_capacity(profile.rules.len());
    let mut succeeded_ids = Vec::new();
    let mut succeeded_count = 0usize;
    let mut failed_count = 0usize;
    let mut permission_denied_failures = 0usize;

    for rule in &profile.rules {
        let Some(item) = by_id.get(&rule.item_id) else {
            failed_count += 1;
            outcomes.push(ApplyItemOutcome {
                item_id: rule.item_id.clone(),
                succeeded: false,
                error: Some("item not found in current startup inventory".to_string()),
            });
            continue;
        };

        let res = match rule.action {
            ProfileAction::Disable => {
                if item.source == StartupSourceKind::Service {
                    backend.set_service_start_type(item, ServiceStartType::Manual)
                } else {
                    backend.set_enabled(item, false)
                }
            }
            ProfileAction::Enable => {
                if item.source == StartupSourceKind::Service {
                    backend.set_service_start_type(item, ServiceStartType::Automatic)
                } else {
                    backend.set_enabled(item, true)
                }
            }
            ProfileAction::SetServiceStartType(st) => backend.set_service_start_type(item, st),
        };

        match res {
            Ok(()) => {
                succeeded_count += 1;
                succeeded_ids.push(rule.item_id.clone());
                outcomes.push(ApplyItemOutcome {
                    item_id: rule.item_id.clone(),
                    succeeded: true,
                    error: None,
                });
            }
            Err(err) => {
                if error_indicates_permission_denied(&err) {
                    permission_denied_failures += 1;
                }
                failed_count += 1;
                outcomes.push(ApplyItemOutcome {
                    item_id: rule.item_id.clone(),
                    succeeded: false,
                    error: Some(err.to_string()),
                });
            }
        }
    }

    let mut auto_rolled_back = false;
    let mut rollback_report = None;
    if failed_count > 0 && profile.rollback_on_partial_failure && !succeeded_ids.is_empty() {
        let subset_entries: Vec<SnapshotEntry> = snapshot
            .entries
            .iter()
            .filter(|e| succeeded_ids.contains(&e.item.id))
            .cloned()
            .collect();
        let subset = StateSnapshot {
            entries: subset_entries,
            ..snapshot.clone()
        };
        let rb = rollback_snapshot(backend, &subset)?;
        auto_rolled_back = rb.failed_count == 0;
        rollback_report = Some(rb);
    }

    if failed_count > 0 && permission_denied_failures > 0 {
        return Err(CoreError::Win32 {
            api: "apply_profile",
            code: 5,
            message: format!("需要管理员权限才能应用配置「{}」中的系统项", profile.name),
        });
    }

    Ok(ApplyProfileReport {
        snapshot,
        outcomes,
        succeeded_count,
        failed_count,
        auto_rolled_back,
        rollback_report,
    })
}

/// Idempotently restores every captured entry inside `snapshot` to its exact pre-change state.
pub fn rollback_snapshot(
    backend: &dyn StartupBackend,
    snapshot: &StateSnapshot,
) -> CoreResult<RollbackReport> {
    let mut outcomes = Vec::with_capacity(snapshot.entries.len());
    let mut restored_count = 0usize;
    let mut failed_count = 0usize;

    for entry in &snapshot.entries {
        let res = backend.restore_item_state(
            &entry.item,
            entry.original_enabled,
            entry.original_service_start_type,
            entry.original_raw_approved_bytes.as_deref(),
        );
        match res {
            Ok(()) => {
                restored_count += 1;
                outcomes.push(RollbackItemOutcome {
                    item_id: entry.item.id.clone(),
                    succeeded: true,
                    error: None,
                });
            }
            Err(err) => {
                failed_count += 1;
                outcomes.push(RollbackItemOutcome {
                    item_id: entry.item.id.clone(),
                    succeeded: false,
                    error: Some(err.to_string()),
                });
            }
        }
    }

    Ok(RollbackReport {
        snapshot_id: snapshot.snapshot_id.clone(),
        outcomes,
        restored_count,
        failed_count,
    })
}

// ---------------------------------------------------------------------------
// Minimalist Third-Party App Sleep / Wake Optimizer (zero OS noise)
// ---------------------------------------------------------------------------

/// Default filename inside `optimizer_snapshots_dir` storing user-excluded app IDs.
pub const OPTIMIZER_EXCLUSIONS_FILENAME: &str = "optimizer_exclusions.json";

/// Prefix placed in `StateSnapshot::profile_name` for single-app sleep snapshots.
pub const APP_SLEEP_PROFILE_PREFIX: &str = "app_sleep:";

/// Resource impact bucket computed for a third-party optimizer app card.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ImpactLevel {
    High,
    Medium,
    Low,
}

/// User-facing status for a third-party optimizer app card.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OptimizerAppStatus {
    Active,
    Sleeping,
    Excluded,
}

/// Origin of a card's `Sleeping` state.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SleepingSource {
    RCleaner,
    External,
}

/// Clean, noise-free card representing one controllable application (including user-mode Microsoft apps).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct OptimizerAppCard {
    pub app_id: String,
    pub display_name: String,
    pub publisher: Option<String>,
    #[serde(serialize_with = "serialize_opt_path_lossy")]
    pub executable_path: Option<PathBuf>,
    pub impact_level: ImpactLevel,
    #[serde(default)]
    pub impact_score: u8,
    #[serde(default)]
    pub impact_reasons: Vec<String>,
    pub status: OptimizerAppStatus,
    #[serde(default)]
    pub sleeping_source: Option<SleepingSource>,
    pub item_ids: Vec<String>,
    pub enabled_item_count: usize,
    pub total_item_count: usize,
    pub running_process_count: usize,
    pub working_set_bytes: u64,
    pub cpu_percent: f32,
    pub active_snapshot_id: Option<String>,
    #[serde(default)]
    pub manual_only_services: bool,
}

/// Result returned after sleeping a single third-party application.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AppSleepReport {
    pub app_id: String,
    pub display_name: String,
    pub snapshot_id: String,
    #[serde(serialize_with = "serialize_path_lossy")]
    pub snapshot_path: PathBuf,
    pub slept_count: usize,
    pub failed_items: Vec<(String, String)>,
}

/// Persisted list of third-party app IDs excluded from sleep recommendations.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct OptimizerExclusions {
    #[serde(default)]
    pub excluded_app_ids: Vec<String>,
}

/// Resolves the canonical path for `optimizer_exclusions.json` inside `AppPaths`.
pub fn optimizer_exclusions_path(app_paths: &AppPaths) -> PathBuf {
    app_paths
        .optimizer_snapshots_dir
        .join(OPTIMIZER_EXCLUSIONS_FILENAME)
}

/// Loads persisted `OptimizerExclusions` (returns empty list if file does not exist).
pub fn load_optimizer_exclusions(path: &Path) -> CoreResult<OptimizerExclusions> {
    match fs::read_to_string(path) {
        Ok(raw) => Ok(serde_json::from_str(&raw)?),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(OptimizerExclusions::default()),
        Err(err) => Err(CoreError::Io(err)),
    }
}

/// Atomically persists `OptimizerExclusions` via `storage::atomic_write_bytes`.
pub fn save_optimizer_exclusions_atomic(
    path: &Path,
    exclusions: &OptimizerExclusions,
) -> CoreResult<()> {
    let mut normalized = exclusions.clone();
    normalized.excluded_app_ids.sort();
    normalized.excluded_app_ids.dedup();
    let payload = serde_json::to_vec_pretty(&normalized)?;
    atomic_write_bytes(path, &payload)
}

/// Loads all active `app_sleep:*` snapshots found inside `snapshots_dir`.
pub fn load_active_sleep_snapshots(snapshots_dir: &Path) -> Vec<(PathBuf, StateSnapshot)> {
    let Ok(rd) = fs::read_dir(snapshots_dir) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for entry in rd.flatten() {
        let path = entry.path();
        if path.extension().and_then(|s| s.to_str()) != Some("json") {
            continue;
        }
        if path.file_name().and_then(|n| n.to_str()) == Some(OPTIMIZER_EXCLUSIONS_FILENAME) {
            continue;
        }
        if let Ok(snap) = load_snapshot(&path) {
            if snap
                .profile_name
                .as_deref()
                .map(|p| p.starts_with(APP_SLEEP_PROFILE_PREFIX))
                .unwrap_or(false)
            {
                out.push((path, snap));
            }
        }
    }
    out.sort_by_key(|(_, s)| std::cmp::Reverse(s.created_at_unix_secs));
    out
}

fn is_os_system_exe_path(path: &Path) -> bool {
    let norm = normalize_windows_like_path(&path.to_string_lossy()).to_ascii_lowercase();
    if norm.is_empty() {
        return false;
    }
    if norm.starts_with("%systemroot%\\")
        || norm.starts_with("%windir%\\")
        || norm.starts_with("\\systemroot\\")
    {
        return true;
    }
    for seg in [
        "\\windows\\system32\\",
        "\\windows\\syswow64\\",
        "\\windows\\sysarm32\\",
        "\\windows\\systemapps\\",
        "\\windows\\winsxs\\",
        "\\windows\\servicing\\",
        "\\windows\\microsoft.net\\",
        "\\windows\\immersivecontrolpanel\\",
        "\\program files\\windows defender\\",
        "\\programdata\\microsoft\\windows defender\\",
    ] {
        if norm.contains(seg) {
            return true;
        }
    }
    false
}

/// Identifies OS infrastructure/protected items purely by protection flags, OS core paths,
/// and MUI resource strings — allowing user-mode Microsoft apps (Office, OneDrive, VS, Edge, Terminal).
fn is_os_noise_item(item: &StartupItem) -> bool {
    if item.protected || item.source == StartupSourceKind::RegistryRunOnce {
        return true;
    }
    if item.source == StartupSourceKind::ScheduledTask
        && safety::is_protected_task(&item.location)
    {
        return true;
    }
    if item
        .publisher
        .as_deref()
        .map(|p| p.trim_start().to_ascii_lowercase().starts_with("$(@%systemroot%"))
        .unwrap_or(false)
    {
        return true;
    }
    if let Some(ref exe) = item.executable_path {
        if is_os_system_exe_path(exe) {
            return true;
        }
    }
    if let Some(ref cmd) = item.command {
        let low = cmd.replace('/', "\\").to_ascii_lowercase();
        if low.starts_with("%systemroot%\\")
            || low.starts_with("%windir%\\")
            || low.starts_with("\\systemroot\\")
            || low.contains("\\windows\\system32\\")
            || low.contains("\\windows\\syswow64\\")
            || low.contains("\\windows\\sysarm32\\")
            || low.contains("\\windows\\systemapps\\")
            || low.contains("\\windows\\winsxs\\")
            || low.contains("\\windows\\servicing\\")
            || low.contains("\\windows\\microsoft.net\\")
            || low.contains("\\windows\\immersivecontrolpanel\\")
        {
            return true;
        }
    }
    false
}

fn safe_snapshot_file_stem(app_id: &str) -> String {
    let mut out = String::with_capacity(app_id.len());
    for ch in app_id.chars() {
        if ch.is_ascii_alphanumeric() || ch == '-' || ch == '_' {
            out.push(ch);
        } else {
            out.push('_');
        }
    }
    if out.is_empty() {
        "app".to_string()
    } else {
        out.chars().take(64).collect()
    }
}

fn publishers_match(a: &str, b: &str) -> bool {
    let na = a.trim().to_ascii_lowercase();
    let nb = b.trim().to_ascii_lowercase();
    if na.is_empty() || nb.is_empty() {
        return false;
    }
    if na == nb {
        return true;
    }
    let wa = na.split(|c: char| !c.is_alphanumeric()).next().unwrap_or("");
    let wb = nb.split(|c: char| !c.is_alphanumeric()).next().unwrap_or("");
    wa.len() >= 3 && wa == wb
}

fn canonical_merge_family(group: &AppGroup) -> Option<(&'static str, &'static str)> {
    let name_low = group.name.trim().to_ascii_lowercase();
    let root_low = group
        .install_root
        .as_ref()
        .map(|p| normalize_windows_like_path(&p.to_string_lossy()).to_ascii_lowercase())
        .unwrap_or_default();
    let has_office_item = group.items.iter().any(|i| {
        i.executable_path.as_ref().is_some_and(|p| {
            let ex = normalize_windows_like_path(&p.to_string_lossy()).to_ascii_lowercase();
            ex.contains("\\microsoft office\\")
                || ex.contains("\\microsoft shared\\clicktorun\\")
                || ex.ends_with("\\officeclicktorun.exe")
                || ex.ends_with("\\officec2rclient.exe")
        })
    });
    let is_office_name = name_low == "office"
        || name_low == "microsoft office"
        || name_low == "microsoft 365 and office"
        || name_low.starts_with("microsoft office ")
        || name_low.contains("clicktorun")
        || name_low.contains("officec2rclient");
    let is_office_root = root_low.contains("\\microsoft office")
        || root_low.contains("\\microsoft shared\\clicktorun");
    if is_office_name || is_office_root || has_office_item {
        Some(("family:microsoft_office", "Microsoft Office"))
    } else {
        None
    }
}

fn groups_compatible_for_merge(a: &AppGroup, b: &AppGroup) -> bool {
    let pub_a = a.publisher.as_deref().map(str::trim).filter(|s| !s.is_empty());
    let pub_b = b.publisher.as_deref().map(str::trim).filter(|s| !s.is_empty());
    match (pub_a, pub_b) {
        (Some(pa), Some(pb)) => publishers_match(pa, pb),
        _ => true,
    }
}

fn merge_groups_by_base_name(raw_groups: Vec<AppGroup>) -> Vec<AppGroup> {
    let mut buckets: BTreeMap<String, Vec<AppGroup>> = BTreeMap::new();
    for mut group in raw_groups {
        let family = canonical_merge_family(&group);
        let merge_key = if let Some((fam_key, fam_name)) = family {
            group.name = fam_name.to_string();
            fam_key.to_string()
        } else {
            let base = normalize_app_base_name(&group.name);
            if base.chars().count() >= 2 && !is_generic_container_dir(&base) {
                format!("base:{base}")
            } else {
                group.id.to_ascii_lowercase()
            }
        };

        let bucket = buckets.entry(merge_key).or_default();
        if let Some(existing) = bucket.iter_mut().find(|e| groups_compatible_for_merge(e, &group)) {
            if let Some((_, fam_name)) = family {
                existing.name = fam_name.to_string();
            } else {
                let prefer_new_name = (has_sep_component_suffix(&existing.name)
                    && !has_sep_component_suffix(&group.name))
                    || (has_component_suffix(&existing.name)
                        && !has_component_suffix(&group.name))
                    || (existing.name == existing.name.to_ascii_lowercase()
                        && group.name != group.name.to_ascii_lowercase()
                        && !has_component_suffix(&group.name));
                if prefer_new_name {
                    existing.name = group.name;
                }
            }
            if existing.install_root.is_none() && group.install_root.is_some() {
                existing.install_root = group.install_root;
            }
            if existing.publisher.is_none() && group.publisher.is_some() {
                existing.publisher = group.publisher;
            }
            existing.protected_count += group.protected_count;
            for item in group.items {
                if !existing.items.iter().any(|x| x.id == item.id) {
                    existing.items.push(item);
                }
            }
        } else {
            bucket.push(group);
        }
    }

    let mut out: Vec<AppGroup> = buckets.into_values().flatten().collect();
    for g in &mut out {
        g.items.sort_by(|a, b| a.id.cmp(&b.id));
    }
    out
}

fn evaluate_card_impact(
    status: OptimizerAppStatus,
    manual_only_services: bool,
    controllable: &[&StartupItem],
    running_process_count: usize,
    working_set_bytes: u64,
    cpu_percent: f32,
) -> (ImpactLevel, u8, Vec<String>) {
    const MIB: u64 = 1024 * 1024;
    let enabled_items: Vec<&&StartupItem> = controllable.iter().filter(|i| i.enabled).collect();
    let enabled_item_count = enabled_items.len();

    if status == OptimizerAppStatus::Sleeping
        || (status == OptimizerAppStatus::Excluded && enabled_item_count == 0 && !manual_only_services)
    {
        return (
            ImpactLevel::Low,
            0,
            vec!["已停用全部后台自启入口".to_string()],
        );
    }
    if manual_only_services {
        return (
            ImpactLevel::Low,
            15,
            vec!["仅含按需手动服务，不随开机常驻".to_string()],
        );
    }

    let enabled_services = enabled_items
        .iter()
        .filter(|i| i.source == StartupSourceKind::Service)
        .count();
    let enabled_tasks = enabled_items
        .iter()
        .filter(|i| i.source == StartupSourceKind::ScheduledTask)
        .count();
    let enabled_plain_runs = enabled_items
        .iter()
        .filter(|i| {
            matches!(
                i.source,
                StartupSourceKind::RegistryRun
                    | StartupSourceKind::RegistryRunOnce
                    | StartupSourceKind::StartupFolder
            )
        })
        .count();
    let mem_mb = working_set_bytes / MIB;

    // Guard against flagging a single ordinary auto-start app as High just because its window is open.
    if enabled_services == 0 && enabled_tasks == 0 && enabled_item_count <= 1 {
        let mut reasons = vec!["含 1 项开机自启".to_string()];
        if running_process_count > 0 && (cpu_percent >= 10.0 || working_set_bytes >= 1024 * MIB) {
            if cpu_percent >= 10.0 {
                reasons.push(format!("当前 CPU 占用持续偏高 ({cpu_percent:.1}%)"));
            }
            if working_set_bytes >= 1024 * MIB {
                reasons.push(format!("当前进程内存占用偏高 ({mem_mb} MB)"));
            }
            let score = (75u32
                + if cpu_percent >= 10.0 { 10 } else { 0 }
                + if working_set_bytes >= 1024 * MIB { 10 } else { 0 })
            .min(95) as u8;
            reasons.truncate(3);
            return (ImpactLevel::High, score, reasons);
        }
        if running_process_count > 0 && working_set_bytes >= 150 * MIB {
            reasons.push(format!("当前运行占用主要来自前台使用 ({mem_mb} MB)"));
            if cpu_percent >= 3.0 {
                reasons.push(format!("当前前台 CPU 活动 {cpu_percent:.1}%"));
            }
            let extra = ((mem_mb.saturating_sub(150)) / 40).min(20) as u8;
            let score = 45u8.saturating_add(extra).min(65);
            reasons.truncate(3);
            return (ImpactLevel::Medium, score, reasons);
        }
        let score = if running_process_count > 0 {
            reasons.push(format!("当前运行内存 {mem_mb} MB"));
            (20u32 + (mem_mb / 10).min(18) as u32).min(38) as u8
        } else {
            reasons.push("当前无运行中后台进程".to_string());
            18
        };
        reasons.truncate(3);
        return (ImpactLevel::Low, score, reasons);
    }

    let mut score = (enabled_services as u32) * 30
        + (enabled_tasks as u32) * 22
        + (enabled_plain_runs as u32) * 15;
    if running_process_count > 0 {
        score += if working_set_bytes >= 512 * MIB {
            30
        } else if working_set_bytes >= 256 * MIB {
            25
        } else if working_set_bytes >= 150 * MIB {
            18
        } else if working_set_bytes >= 64 * MIB {
            10
        } else if working_set_bytes > 0 {
            4
        } else {
            0
        };
        score += if cpu_percent >= 8.0 {
            25
        } else if cpu_percent >= 3.0 {
            12
        } else if cpu_percent >= 1.0 {
            5
        } else {
            0
        };
    }

    let hard_high = enabled_services + enabled_tasks >= 2
        || enabled_item_count >= 3
        || (enabled_services >= 1
            && running_process_count > 0
            && (working_set_bytes >= 256 * MIB || cpu_percent >= 8.0));

    let (level, final_score) = if hard_high || score >= 70 {
        (ImpactLevel::High, score.clamp(70, 100) as u8)
    } else if score >= 40 || enabled_services >= 1 || enabled_item_count >= 2 {
        (ImpactLevel::Medium, score.clamp(40, 69) as u8)
    } else {
        (ImpactLevel::Low, score.min(39) as u8)
    };

    let mut reasons = Vec::with_capacity(3);
    if enabled_services > 0 {
        reasons.push(format!("含 {enabled_services} 个常驻后台服务"));
    }
    if enabled_tasks > 0 {
        reasons.push(format!("含 {enabled_tasks} 个启用计划任务"));
    }
    if enabled_plain_runs > 0 && reasons.len() < 3 {
        reasons.push(format!("含 {enabled_plain_runs} 项开机自启"));
    }
    if running_process_count > 0 && reasons.len() < 3 {
        if cpu_percent >= 3.0 {
            reasons.push(format!("当前内存 {mem_mb} MB / CPU {cpu_percent:.1}%"));
        } else {
            reasons.push(format!("当前关联进程内存 {mem_mb} MB"));
        }
    }
    if reasons.is_empty() {
        reasons.push(format!("含 {enabled_item_count} 项后台启动入口"));
    }
    reasons.truncate(3);

    (level, final_score, reasons)
}

/// Clusters controllable background entries (including user-mode Microsoft apps while excluding
/// OS core infrastructure) into deduplicated `OptimizerAppCard` views with external sleep detection.
pub fn build_optimizer_app_cards(
    items: &[StartupItem],
    installed_apps: &[InstalledAppHint],
    metrics: &[ProcessMetric],
    snapshots: &[StateSnapshot],
    excluded_app_ids: &[String],
) -> Vec<OptimizerAppCard> {
    // Only consider active `app_sleep:*` snapshots (never misclassify scene snapshots).
    let sleep_snapshots: Vec<&StateSnapshot> = snapshots
        .iter()
        .filter(|snap| {
            snap.profile_name
                .as_deref()
                .is_some_and(|p| p.starts_with(APP_SLEEP_PROFILE_PREFIX))
        })
        .collect();
    let mut active_snaps_by_app: HashMap<&str, &StateSnapshot> = HashMap::new();
    for &snap in &sleep_snapshots {
        if let Some(app_id) = snap
            .profile_name
            .as_deref()
            .and_then(|p| p.strip_prefix(APP_SLEEP_PROFILE_PREFIX))
        {
            match active_snaps_by_app.get(app_id) {
                Some(existing) if existing.created_at_unix_secs >= snap.created_at_unix_secs => {}
                _ => {
                    active_snaps_by_app.insert(app_id, snap);
                }
            }
        }
    }

    let controllable_items: Vec<StartupItem> = items
        .iter()
        .filter(|item| item.source != StartupSourceKind::ShellContextMenu && !is_os_noise_item(item))
        .cloned()
        .collect();
    if controllable_items.is_empty() {
        return Vec::new();
    }

    let groups = merge_groups_by_base_name(group_startup_items(&controllable_items, installed_apps));

    let mut cards = Vec::new();
    for group in groups {
        if let Some(ref root) = group.install_root {
            if is_os_system_exe_path(root) {
                continue;
            }
        }

        let controllable: Vec<&StartupItem> = group
            .items
            .iter()
            .filter(|i| !is_os_noise_item(i))
            .collect();
        // Cards must own at least one non-protected persistent background item.
        if controllable.is_empty() {
            continue;
        }

        let executable_path = controllable
            .iter()
            .find_map(|i| i.executable_path.clone());
        let item_ids: Vec<String> = controllable.iter().map(|i| i.id.clone()).collect();
        let total_item_count = controllable.len();
        let enabled_item_count = controllable.iter().filter(|i| i.enabled).count();

        // Match running processes preferentially by full image path (or non-generic install root),
        // falling back to non-generic exe filename only when the sampler did not provide a path.
        let exe_paths: HashSet<String> = controllable
            .iter()
            .filter_map(|i| i.executable_path.as_ref())
            .map(|p| normalize_windows_like_path(&p.to_string_lossy()).to_ascii_lowercase())
            .filter(|p| {
                let leaf = p.rsplit('\\').next().unwrap_or(p.as_str());
                !GENERIC_HOST_INTERPRETERS.contains(&leaf)
            })
            .collect();
        let install_root_low = group
            .install_root
            .as_ref()
            .map(|p| normalize_windows_like_path(&p.to_string_lossy()).to_ascii_lowercase())
            .filter(|r| {
                let leaf = r.rsplit('\\').next().unwrap_or(r.as_str());
                r.len() > 3 && !is_generic_container_dir(leaf) && !is_os_system_exe_path(Path::new(r))
            });
        let exe_names: HashSet<String> = controllable
            .iter()
            .filter_map(|i| i.executable_path.as_ref())
            .filter_map(|p| p.file_name())
            .map(|n| n.to_string_lossy().to_ascii_lowercase())
            .filter(|name| !GENERIC_HOST_INTERPRETERS.contains(&name.as_str()))
            .collect();

        let mut running_pids = HashSet::new();
        let mut working_set_bytes = 0u64;
        let mut cpu_percent = 0f32;
        if !exe_names.is_empty() || !exe_paths.is_empty() {
            for m in metrics {
                let matched = if let Some(ref mpath) = m.executable_path {
                    let norm_mpath =
                        normalize_windows_like_path(&mpath.to_string_lossy()).to_ascii_lowercase();
                    let mleaf = norm_mpath.rsplit('\\').next().unwrap_or(norm_mpath.as_str());
                    if GENERIC_HOST_INTERPRETERS.contains(&mleaf) {
                        false
                    } else if exe_paths.contains(&norm_mpath) {
                        true
                    } else if let Some(ref root) = install_root_low {
                        path_starts_with_dir(&norm_mpath, root)
                    } else {
                        false
                    }
                } else {
                    let proc_name = m.name.to_ascii_lowercase();
                    !GENERIC_HOST_INTERPRETERS.contains(&proc_name.as_str())
                        && exe_names.contains(&proc_name)
                };
                if matched && running_pids.insert(m.pid) {
                    working_set_bytes = working_set_bytes.saturating_add(m.working_set_bytes);
                    cpu_percent += m.cpu_percent;
                }
            }
        }
        let running_process_count = running_pids.len();

        let active_snapshot_id = active_snaps_by_app
            .get(group.id.as_str())
            .copied()
            .or_else(|| {
                sleep_snapshots.iter().copied().find(|s| {
                    s.entries
                        .iter()
                        .any(|e| item_ids.iter().any(|id| id == &e.item.id))
                })
            })
            .map(|s| s.snapshot_id.clone());

        let is_excluded = excluded_app_ids.iter().any(|id| id == &group.id);
        let manual_only_services = enabled_item_count == 0
            && !controllable.is_empty()
            && controllable.iter().all(|i| {
                i.source == StartupSourceKind::Service
                    && i.service_start_type == Some(ServiceStartType::Manual)
            });
        let (status, sleeping_source) = if is_excluded {
            (OptimizerAppStatus::Excluded, None)
        } else if manual_only_services {
            (OptimizerAppStatus::Active, None)
        } else if enabled_item_count == 0 {
            let src = if active_snapshot_id.is_some() {
                SleepingSource::RCleaner
            } else {
                SleepingSource::External
            };
            (OptimizerAppStatus::Sleeping, Some(src))
        } else {
            (OptimizerAppStatus::Active, None)
        };

        let (impact_level, impact_score, impact_reasons) = evaluate_card_impact(
            status,
            manual_only_services,
            &controllable,
            running_process_count,
            working_set_bytes,
            cpu_percent,
        );

        cards.push(OptimizerAppCard {
            app_id: group.id,
            display_name: group.name,
            publisher: group.publisher,
            executable_path,
            impact_level,
            impact_score,
            impact_reasons,
            status,
            sleeping_source,
            item_ids,
            enabled_item_count,
            total_item_count,
            running_process_count,
            working_set_bytes,
            cpu_percent,
            active_snapshot_id,
            manual_only_services,
        });
    }

    cards.sort_by(|a, b| {
        a.status
            .cmp(&b.status)
            .then_with(|| a.impact_level.cmp(&b.impact_level))
            .then_with(|| b.impact_score.cmp(&a.impact_score))
            .then_with(|| b.working_set_bytes.cmp(&a.working_set_bytes))
            .then_with(|| {
                a.display_name
                    .to_ascii_lowercase()
                    .cmp(&b.display_name.to_ascii_lowercase())
            })
    });
    cards
}

fn text_indicates_permission_denied(msg: &str) -> bool {
    let low = msg.to_ascii_lowercase();
    low.contains("permission_denied")
        || low.contains("access is denied")
        || low.contains("拒绝访问")
        || low.contains("0x80070005")
        || low.contains("0x800702e4")
        || low.contains("2147942405")
        || low.contains("2147943140")
        || low.contains("code 5:")
        || low.contains("code 740:")
        || low.contains("win32 5")
        || low.contains("win32 740")
}

fn error_indicates_permission_denied(err: &CoreError) -> bool {
    err.is_permission_denied() || text_indicates_permission_denied(&err.to_string())
}

/// Puts one third-party app to sleep:
/// 1) atomically saves a `StateSnapshot` with `profile_name = "app_sleep:<app_id>"`;
/// 2) disables every enabled unprotected item and any third-party `Manual` service (services use
///    `Disabled` while snapshot keeps their exact pre-sleep `StartType` for lossless wake);
/// 3) rolls back and surfaces `CoreError::Win32 { code: 5 }` if permission denial blocks items,
///    or removes the snapshot file and returns an error if zero items succeeded.
pub fn sleep_optimizer_app(
    backend: &dyn StartupBackend,
    app_card: &OptimizerAppCard,
    all_items: &[StartupItem],
    snapshots_dir: &Path,
) -> CoreResult<AppSleepReport> {
    let target_items: Vec<&StartupItem> = all_items
        .iter()
        .filter(|i| app_card.item_ids.iter().any(|id| id == &i.id))
        .filter(|i| {
            !is_os_noise_item(i)
                && (i.enabled
                    || (i.source == StartupSourceKind::Service
                        && i.service_start_type == Some(ServiceStartType::Manual)))
        })
        .collect();

    if target_items.is_empty() {
        return Err(CoreError::Other(format!(
            "application '{}' has no enabled controllable background items to sleep",
            app_card.display_name
        )));
    }

    fs::create_dir_all(snapshots_dir)?;
    let now = unix_timestamp_secs();
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.subsec_nanos())
        .unwrap_or(0);
    let seq = SNAPSHOT_ID_SEQ.fetch_add(1, Ordering::Relaxed);
    let snapshot_id = format!(
        "sleep-{}-{now}-{nanos:09}-{seq}",
        safe_snapshot_file_stem(&app_card.app_id)
    );
    let snapshot_path = snapshots_dir.join(format!("{snapshot_id}.json"));

    let entries: Vec<SnapshotEntry> = target_items
        .iter()
        .map(|&item| SnapshotEntry {
            item: item.clone(),
            original_enabled: item.enabled,
            original_service_start_type: item.service_start_type,
            original_raw_approved_bytes: item.raw_approved_bytes.clone(),
        })
        .collect();

    let mut snapshot = StateSnapshot {
        schema_version: SNAPSHOT_SCHEMA_VERSION,
        snapshot_id: snapshot_id.clone(),
        profile_kind: SceneProfileKind::Work,
        profile_name: Some(format!("{APP_SLEEP_PROFILE_PREFIX}{}", app_card.app_id)),
        created_at_unix_secs: now,
        entries,
    };

    save_snapshot_atomic(&snapshot_path, &snapshot)?;

    let mut slept_ids = Vec::new();
    let mut failed_items = Vec::new();
    let mut permission_denied_failures = 0usize;
    for item in target_items {
        let res = if item.source == StartupSourceKind::Service {
            backend.set_service_start_type(item, ServiceStartType::Disabled)
        } else {
            backend.set_enabled(item, false)
        };
        match res {
            Ok(()) => slept_ids.push(item.id.clone()),
            Err(err) => {
                if error_indicates_permission_denied(&err) {
                    permission_denied_failures += 1;
                }
                failed_items.push((item.id.clone(), err.to_string()));
            }
        }
    }

    if !failed_items.is_empty() {
        let mut rollback_note = String::new();
        if !slept_ids.is_empty() {
            let subset_entries: Vec<SnapshotEntry> = snapshot
                .entries
                .iter()
                .filter(|e| slept_ids.contains(&e.item.id))
                .cloned()
                .collect();
            let subset = StateSnapshot {
                entries: subset_entries,
                ..snapshot.clone()
            };
            match rollback_snapshot(backend, &subset) {
                Ok(rb) if rb.failed_count == 0 => {
                    let _ = fs::remove_file(&snapshot_path);
                    rollback_note = format!("已回滚 {} 项变更", rb.restored_count);
                }
                Ok(rb) => {
                    let failed_rb_ids: HashSet<String> = rb
                        .outcomes
                        .iter()
                        .filter(|o| !o.succeeded)
                        .map(|o| o.item_id.clone())
                        .collect();
                    let failed_rb_detail: Vec<String> = rb
                        .outcomes
                        .iter()
                        .filter(|o| !o.succeeded)
                        .map(|o| {
                            format!(
                                "{}: {}",
                                o.item_id,
                                o.error.as_deref().unwrap_or("未知错误")
                            )
                        })
                        .collect();
                    snapshot.entries.retain(|e| failed_rb_ids.contains(&e.item.id));
                    let _ = save_snapshot_atomic(&snapshot_path, &snapshot);
                    rollback_note = format!(
                        "部分回滚失败（已恢复 {} 项，失败 {} 项：{}）",
                        rb.restored_count,
                        rb.failed_count,
                        failed_rb_detail.join("；")
                    );
                }
                Err(rb_err) => {
                    snapshot.entries.retain(|e| slept_ids.contains(&e.item.id));
                    let _ = save_snapshot_atomic(&snapshot_path, &snapshot);
                    rollback_note = format!("回滚执行失败：{rb_err}");
                }
            }
        } else {
            let _ = fs::remove_file(&snapshot_path);
        }

        let fail_summary = failed_items
            .iter()
            .map(|(id, err)| format!("{id}: {err}"))
            .collect::<Vec<_>>()
            .join("；");
        if permission_denied_failures > 0 {
            let message = if rollback_note.is_empty() {
                format!(
                    "需要管理员权限才能睡眠应用「{}」的后台服务或高权限任务",
                    app_card.display_name
                )
            } else {
                format!(
                    "需要管理员权限才能睡眠应用「{}」的后台服务或高权限任务（{rollback_note}）",
                    app_card.display_name
                )
            };
            return Err(CoreError::Win32 {
                api: "sleep_optimizer_app",
                code: 5,
                message,
            });
        }
        let message = if rollback_note.is_empty() {
            format!(
                "未能睡眠应用「{}」：{fail_summary}",
                app_card.display_name
            )
        } else {
            format!(
                "未能完整睡眠应用「{}」：{fail_summary}；{rollback_note}",
                app_card.display_name
            )
        };
        return Err(CoreError::Other(message));
    }

    Ok(AppSleepReport {
        app_id: app_card.app_id.clone(),
        display_name: app_card.display_name.clone(),
        snapshot_id,
        snapshot_path,
        slept_count: slept_ids.len(),
        failed_items,
    })
}

/// Wakes a sleeping third-party app from its snapshot file, deleting the snapshot only after
/// every item restores cleanly.
pub fn wake_optimizer_app(
    backend: &dyn StartupBackend,
    snapshot_path: &Path,
) -> CoreResult<RollbackReport> {
    let snapshot = load_snapshot(snapshot_path)?;
    let report = rollback_snapshot(backend, &snapshot)?;
    if report.failed_count == 0 {
        let _ = fs::remove_file(snapshot_path);
    }
    Ok(report)
}

/// Wakes every active `app_sleep:*` snapshot stored under `snapshots_dir`.
pub fn wake_all_optimizer_apps(
    backend: &dyn StartupBackend,
    snapshots_dir: &Path,
) -> CoreResult<Vec<RollbackReport>> {
    let active = load_active_sleep_snapshots(snapshots_dir);
    let mut reports = Vec::with_capacity(active.len());
    for (path, _) in active {
        reports.push(wake_optimizer_app(backend, &path)?);
    }
    Ok(reports)
}

/// Universal wake entry handling RCleaner-managed snapshots (`SleepingSource::RCleaner`),
/// externally disabled apps (`SleepingSource::External`, e.g. paused via Task Manager or ExternalOptimizer),
/// and mixed states (restores snapshot items first, then wakes remaining disabled entries conservatively).
pub fn wake_optimizer_app_card(
    backend: &dyn StartupBackend,
    app_card: &OptimizerAppCard,
    all_items: &[StartupItem],
    snapshots_dir: &Path,
) -> CoreResult<RollbackReport> {
    let active_snaps = load_active_sleep_snapshots(snapshots_dir);
    let expected_profile = format!("{APP_SLEEP_PROFILE_PREFIX}{}", app_card.app_id);
    let mut outcomes = Vec::new();
    let mut restored_count = 0usize;
    let mut failed_count = 0usize;
    let mut permission_denied_failures = 0usize;
    let mut snapshot_id = format!("external-wake:{}", app_card.app_id);
    let mut handled_ids: HashSet<String> = HashSet::new();

    let matching_snaps: Vec<(PathBuf, StateSnapshot)> = active_snaps
        .into_iter()
        .filter(|(_, snap)| {
            app_card.active_snapshot_id.as_deref() == Some(snap.snapshot_id.as_str())
                || snap.profile_name.as_deref() == Some(expected_profile.as_str())
                || snap
                    .entries
                    .iter()
                    .any(|e| app_card.item_ids.iter().any(|id| id == &e.item.id))
        })
        .collect();

    for (idx, (snap_path, _)) in matching_snaps.into_iter().enumerate() {
        let snap_report = wake_optimizer_app(backend, &snap_path)?;
        if idx == 0 {
            snapshot_id = snap_report.snapshot_id;
        }
        restored_count += snap_report.restored_count;
        failed_count += snap_report.failed_count;
        for outcome in snap_report.outcomes {
            if !outcome.succeeded
                && outcome
                    .error
                    .as_deref()
                    .is_some_and(text_indicates_permission_denied)
            {
                permission_denied_failures += 1;
            }
            handled_ids.insert(outcome.item_id.clone());
            outcomes.push(outcome);
        }
        if permission_denied_failures > 0 {
            return Err(CoreError::Win32 {
                api: "wake_optimizer_app_card",
                code: 5,
                message: format!(
                    "需要管理员权限才能唤醒应用「{}」的后台服务或高权限任务",
                    app_card.display_name
                ),
            });
        }
    }

    // Wake any remaining disabled controllable items not covered by the snapshots (mixed/external state).
    for item in all_items
        .iter()
        .filter(|i| app_card.item_ids.iter().any(|id| id == &i.id))
        .filter(|i| !handled_ids.contains(&i.id))
        .filter(|i| !i.enabled && !is_os_noise_item(i))
    {
        if item.source == StartupSourceKind::Service
            && item.service_start_type == Some(ServiceStartType::Manual)
        {
            continue;
        }
        let res = if item.source == StartupSourceKind::Service
            && item.service_start_type == Some(ServiceStartType::Disabled)
        {
            let target_mode = if item.delayed_auto_start_hint() {
                ServiceStartType::AutomaticDelayed
            } else {
                // Conservative wake avoids forcing immediate boot start for unknown external services.
                ServiceStartType::Manual
            };
            backend.set_service_start_type(item, target_mode)
        } else {
            backend.set_enabled(item, true)
        };
        match res {
            Ok(()) => {
                restored_count += 1;
                outcomes.push(RollbackItemOutcome {
                    item_id: item.id.clone(),
                    succeeded: true,
                    error: None,
                });
            }
            Err(err) => {
                if error_indicates_permission_denied(&err) {
                    return Err(CoreError::Win32 {
                        api: "wake_optimizer_app_card",
                        code: 5,
                        message: format!(
                            "需要管理员权限才能唤醒应用「{}」的后台服务或高权限任务",
                            app_card.display_name
                        ),
                    });
                }
                failed_count += 1;
                outcomes.push(RollbackItemOutcome {
                    item_id: item.id.clone(),
                    succeeded: false,
                    error: Some(err.to_string()),
                });
            }
        }
    }

    Ok(RollbackReport {
        snapshot_id,
        outcomes,
        restored_count,
        failed_count,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::models::{RegistryHive, RegistryView};
    use crate::startup::{
        make_service_startup_id, make_shell_menu_id, make_task_startup_id, MockStartupBackend,
    };

    fn make_run(id: &str, name: &str, exe: &str, approved: Vec<u8>) -> StartupItem {
        StartupItem {
            id: id.to_string(),
            name: name.to_string(),
            source: StartupSourceKind::RegistryRun,
            command: Some(format!("\"{exe}\" --tray")),
            executable_path: Some(PathBuf::from(exe)),
            publisher: Some("Acme Tools".to_string()),
            enabled: true,
            protected: false,
            hive: Some(RegistryHive::Hkcu),
            view: Some(RegistryView::Wow64_64),
            location: r"HKEY_CURRENT_USER\Software\Microsoft\Windows\CurrentVersion\Run".to_string(),
            service_start_type: None,
            raw_approved_bytes: Some(approved),
        }
    }

    #[test]
    fn clusters_run_service_task_and_shell_menu_into_app_group() {
        let exe = r"C:\Apps\AcmeSuite\bin\acme.exe";
        let run = make_run("reg:acme", "AcmeTray", exe, vec![0x02; 12]);
        let svc = StartupItem {
            id: make_service_startup_id("AcmeUpdater"),
            name: "AcmeUpdater".to_string(),
            source: StartupSourceKind::Service,
            command: Some(r"C:\Apps\AcmeSuite\updater.exe".to_string()),
            executable_path: Some(PathBuf::from(r"C:\Apps\AcmeSuite\updater.exe")),
            publisher: Some("Acme Tools".to_string()),
            enabled: true,
            protected: false,
            hive: None,
            view: None,
            location: r"SCM\AcmeUpdater".to_string(),
            service_start_type: Some(ServiceStartType::Automatic),
            raw_approved_bytes: None,
        };
        let task = StartupItem {
            id: make_task_startup_id(r"\Acme\TelemetryOff"),
            name: "AcmeTask".to_string(),
            source: StartupSourceKind::ScheduledTask,
            command: Some(r"C:\Apps\AcmeSuite\task.exe".to_string()),
            executable_path: Some(PathBuf::from(r"C:\Apps\AcmeSuite\task.exe")),
            publisher: Some("Acme Tools".to_string()),
            enabled: true,
            protected: false,
            hive: None,
            view: None,
            location: r"\Acme\TelemetryOff".to_string(),
            service_start_type: None,
            raw_approved_bytes: None,
        };
        let shell = StartupItem {
            id: make_shell_menu_id(RegistryHive::Hkcu, r"Software\Classes\*\shell", "OpenAcme"),
            name: "OpenAcme".to_string(),
            source: StartupSourceKind::ShellContextMenu,
            command: Some(r"C:\Apps\AcmeSuite\acme.exe %1".to_string()),
            executable_path: Some(PathBuf::from(r"C:\Apps\AcmeSuite\acme.exe")),
            publisher: Some("Acme Tools".to_string()),
            enabled: true,
            protected: false,
            hive: Some(RegistryHive::Hkcu),
            view: None,
            location: r"HKEY_CURRENT_USER\Software\Classes\*\shell\OpenAcme".to_string(),
            service_start_type: None,
            raw_approved_bytes: None,
        };

        let hints = vec![InstalledAppHint {
            display_name: "Acme Suite".to_string(),
            publisher: Some("Acme Tools".to_string()),
            install_location: Some(PathBuf::from(r"C:\Apps\AcmeSuite")),
        }];

        let groups = group_startup_items(&[run, svc, task, shell], &hints);
        assert_eq!(groups.len(), 1);
        assert_eq!(groups[0].name, "Acme Suite");
        assert_eq!(groups[0].items.len(), 4);
    }

    #[test]
    fn computes_cpu_delta_and_working_set_metrics() {
        let sampler = MockProcessSampler::new(
            vec![
                vec![RawProcessSample {
                    pid: 100,
                    name: "demo.exe".to_string(),
                    executable_path: None,
                    cpu_time_100ns: 1_000_000,
                    working_set_bytes: 10_000,
                }],
                vec![RawProcessSample {
                    pid: 100,
                    name: "demo.exe".to_string(),
                    executable_path: None,
                    cpu_time_100ns: 6_000_000, // 500ms CPU delta over 1000ms wall on 2 CPUs => 25%
                    working_set_bytes: 20_480,
                }],
            ],
            2,
        );

        let metrics = sample_processes_once(&sampler, Duration::from_millis(1_000)).unwrap();
        assert_eq!(metrics.len(), 1);
        assert!((metrics[0].cpu_percent - 25.0).abs() < 0.1);
        assert_eq!(metrics[0].working_set_bytes, 20_480);
    }

    #[test]
    fn applies_game_profile_handles_partial_failure_and_rolls_back_idempotently() {
        let dir = tempfile::tempdir().unwrap();
        let snap_path = dir.path().join("state_snapshot.json");

        let raw_orig = vec![0x06, 0x00, 0x00, 0x00, 0x11, 0x22, 0x33, 0x44, 0, 0, 0, 0];
        let run = make_run("reg:app1", "App1", r"C:\Apps\App1\app1.exe", raw_orig.clone());
        let svc = StartupItem {
            id: make_service_startup_id("DemoUpdaterSvc"),
            name: "DemoUpdaterSvc".to_string(),
            source: StartupSourceKind::Service,
            command: Some(r"C:\Apps\App1\svc.exe".to_string()),
            executable_path: Some(PathBuf::from(r"C:\Apps\App1\svc.exe")),
            publisher: Some("Demo".to_string()),
            enabled: true,
            protected: false,
            hive: None,
            view: None,
            location: r"SCM\DemoUpdaterSvc".to_string(),
            service_start_type: Some(ServiceStartType::Automatic),
            raw_approved_bytes: None,
        };
        let failing_task = StartupItem {
            id: make_task_startup_id(r"\Demo\FailTask"),
            name: "FailTask".to_string(),
            source: StartupSourceKind::ScheduledTask,
            command: Some(r"C:\Apps\App1\task.exe".to_string()),
            executable_path: Some(PathBuf::from(r"C:\Apps\App1\task.exe")),
            publisher: Some("Demo".to_string()),
            enabled: true,
            protected: false,
            hive: None,
            view: None,
            location: r"\Demo\FailTask".to_string(),
            service_start_type: None,
            raw_approved_bytes: None,
        };

        let backend = MockStartupBackend::new(vec![run.clone(), svc.clone(), failing_task.clone()]);
        backend.inject_failure(&failing_task.id);

        let profile = SceneProfile {
            kind: SceneProfileKind::Game,
            name: "Game".to_string(),
            description: "Test".to_string(),
            rules: vec![
                ProfileRule {
                    item_id: run.id.clone(),
                    action: ProfileAction::Disable,
                },
                ProfileRule {
                    item_id: svc.id.clone(),
                    action: ProfileAction::SetServiceStartType(ServiceStartType::Manual),
                },
                ProfileRule {
                    item_id: failing_task.id.clone(),
                    action: ProfileAction::Disable,
                },
            ],
            rollback_on_partial_failure: false,
        };

        let apply_report = apply_profile(&backend, &profile, &snap_path).unwrap();
        assert_eq!(apply_report.succeeded_count, 2);
        assert_eq!(apply_report.failed_count, 1);
        assert!(!backend.get_item(&run.id).unwrap().enabled);
        assert_eq!(
            backend.get_item(&svc.id).unwrap().service_start_type,
            Some(ServiceStartType::Manual)
        );
        assert!(snap_path.is_file());
        assert!(!dir.path().join("state_snapshot.json.tmp").exists());

        // Clear simulated failure, load persisted snapshot, rollback twice idempotently.
        backend.clear_failure(&failing_task.id);
        let loaded = load_snapshot(&snap_path).unwrap();
        let rb1 = rollback_snapshot(&backend, &loaded).unwrap();
        assert_eq!(rb1.failed_count, 0);
        let rb2 = rollback_snapshot(&backend, &loaded).unwrap();
        assert_eq!(rb2.failed_count, 0);

        assert_eq!(backend.get_item(&run.id).unwrap(), run);
        assert_eq!(backend.get_item(&svc.id).unwrap(), svc);
        assert_eq!(backend.get_item(&failing_task.id).unwrap(), failing_task);
    }

    #[test]
    fn atomic_snapshot_overwrite_succeeds() {
        let dir = tempfile::tempdir().unwrap();
        let snap_path = dir.path().join("snap.json");
        let snap1 = StateSnapshot {
            schema_version: SNAPSHOT_SCHEMA_VERSION,
            snapshot_id: "s1".to_string(),
            profile_kind: SceneProfileKind::Work,
            profile_name: None,
            created_at_unix_secs: 1,
            entries: vec![],
        };
        let snap2 = StateSnapshot {
            snapshot_id: "s2".to_string(),
            ..snap1.clone()
        };
        save_snapshot_atomic(&snap_path, &snap1).unwrap();
        save_snapshot_atomic(&snap_path, &snap2).unwrap();
        assert_eq!(load_snapshot(&snap_path).unwrap().snapshot_id, "s2");
    }

    #[test]
    fn optimizer_app_cards_filter_os_noise_and_sleep_wake_roundtrip() {
        let dir = tempfile::tempdir().unwrap();
        let snaps_dir = dir.path().join("snaps");
        let excl_path = dir.path().join(OPTIMIZER_EXCLUSIONS_FILENAME);

        let mut items = Vec::new();
        // 50 OS / Microsoft noise entries that must never surface.
        for i in 0..25 {
            items.push(StartupItem {
                id: format!("service:sys_{i}"),
                name: format!("SysSvc{i}"),
                source: StartupSourceKind::Service,
                command: Some(r"C:\Windows\System32\svchost.exe -k netsvcs".to_string()),
                executable_path: Some(PathBuf::from(r"C:\Windows\System32\svchost.exe")),
                publisher: Some("Microsoft Corporation".to_string()),
                enabled: true,
                protected: true,
                hive: None,
                view: None,
                location: format!("SCM\\SysSvc{i}"),
                service_start_type: Some(ServiceStartType::Automatic),
                raw_approved_bytes: None,
            });
            items.push(StartupItem {
                id: format!("reg:ms_{i}"),
                name: format!("MsHelper{i}"),
                source: StartupSourceKind::RegistryRun,
                command: Some(r"C:\Windows\System32\helper.exe".to_string()),
                executable_path: Some(PathBuf::from(r"C:\Windows\System32\helper.exe")),
                publisher: Some("Microsoft Corporation".to_string()),
                enabled: true,
                protected: false,
                hive: Some(RegistryHive::Hklm),
                view: Some(RegistryView::Wow64_64),
                location: r"HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Windows\CurrentVersion\Run".to_string(),
                service_start_type: None,
                raw_approved_bytes: Some(vec![0x02; 12]),
            });
        }

        // 3 genuine third-party apps.
        let orig_bytes = vec![0x06, 0x00, 0x00, 0x00, 0xAA, 0xBB, 0xCC, 0xDD, 0, 0, 0, 0];
        let app_a_run = make_run("reg:appa", "AppATray", r"C:\Apps\AppA\appa.exe", orig_bytes.clone());
        let app_a_svc = StartupItem {
            id: make_service_startup_id("AppAUpdater"),
            name: "AppAUpdater".to_string(),
            source: StartupSourceKind::Service,
            command: Some(r"C:\Apps\AppA\updater.exe".to_string()),
            executable_path: Some(PathBuf::from(r"C:\Apps\AppA\updater.exe")),
            publisher: Some("VendorA".to_string()),
            enabled: true,
            protected: false,
            hive: None,
            view: None,
            location: r"SCM\AppAUpdater".to_string(),
            service_start_type: Some(ServiceStartType::AutomaticDelayed),
            raw_approved_bytes: None,
        };
        let app_b = make_run("reg:appb", "AppBTray", r"C:\Apps\AppB\appb.exe", vec![0x02; 12]);
        let app_c = make_run("reg:appc", "AppCTray", r"C:\Apps\AppC\appc.exe", vec![0x02; 12]);
        items.extend([
            app_a_run.clone(),
            app_a_svc.clone(),
            app_b.clone(),
            app_c.clone(),
        ]);

        let metrics = vec![ProcessMetric {
            pid: 4242,
            name: "appa.exe".to_string(),
            executable_path: None,
            cpu_percent: 4.5,
            working_set_bytes: 200 * 1024 * 1024,
        }];
        let cards = build_optimizer_app_cards(&items, &[], &metrics, &[], &[]);
        assert_eq!(cards.len(), 3);
        assert_eq!(cards[0].impact_level, ImpactLevel::High);
        assert_eq!(cards[0].status, OptimizerAppStatus::Active);

        // Save/load exclusions and verify classification.
        let excl = OptimizerExclusions {
            excluded_app_ids: vec![cards[2].app_id.clone()],
        };
        save_optimizer_exclusions_atomic(&excl_path, &excl).unwrap();
        let loaded_excl = load_optimizer_exclusions(&excl_path).unwrap();
        let cards_with_excl =
            build_optimizer_app_cards(&items, &[], &metrics, &[], &loaded_excl.excluded_app_ids);
        assert_eq!(
            cards_with_excl
                .iter()
                .filter(|c| c.status == OptimizerAppStatus::Excluded)
                .count(),
            1
        );

        // Sleep AppA -> status becomes Sleeping -> wake -> byte-identical restoration.
        let backend = MockStartupBackend::new(vec![app_a_run.clone(), app_a_svc.clone(), app_b, app_c]);
        let app_a_card = cards[0].clone();
        let sleep_rep = sleep_optimizer_app(&backend, &app_a_card, &items, &snaps_dir).unwrap();
        assert_eq!(sleep_rep.slept_count, 2);
        assert!(sleep_rep.snapshot_path.is_file());

        let after_sleep = backend.enumerate_all().unwrap();
        let active_snaps: Vec<StateSnapshot> = load_active_sleep_snapshots(&snaps_dir)
            .into_iter()
            .map(|(_, s)| s)
            .collect();
        let sleeping_cards = build_optimizer_app_cards(&after_sleep, &[], &[], &active_snaps, &[]);
        let card_a_sleeping = sleeping_cards
            .iter()
            .find(|c| c.app_id == app_a_card.app_id)
            .unwrap();
        assert_eq!(card_a_sleeping.status, OptimizerAppStatus::Sleeping);
        assert_eq!(card_a_sleeping.sleeping_source, Some(SleepingSource::RCleaner));

        let wake_reps = wake_all_optimizer_apps(&backend, &snaps_dir).unwrap();
        assert_eq!(wake_reps.len(), 1);
        assert_eq!(wake_reps[0].failed_count, 0);
        assert!(!sleep_rep.snapshot_path.exists());
        assert_eq!(backend.get_item(&app_a_run.id).unwrap(), app_a_run);
        assert_eq!(backend.get_item(&app_a_svc.id).unwrap(), app_a_svc);
    }

    #[test]
    fn optimizer_allows_ms_apps_detects_external_sleep_merges_case_and_skips_generic_dirs() {
        let dir = tempfile::tempdir().unwrap();
        let snaps_dir = dir.path().join("snaps");

        let office = StartupItem {
            id: "reg:office".to_string(),
            name: "OfficeClickToRun".to_string(),
            source: StartupSourceKind::RegistryRun,
            command: Some(r"C:\Program Files\Microsoft Office\root\Office16\WINWORD.EXE".to_string()),
            executable_path: Some(PathBuf::from(
                r"C:\Program Files\Microsoft Office\root\Office16\WINWORD.EXE",
            )),
            publisher: Some("Microsoft Corporation".to_string()),
            enabled: true,
            protected: false,
            hive: Some(RegistryHive::Hklm),
            view: Some(RegistryView::Wow64_64),
            location: r"HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Windows\CurrentVersion\Run".to_string(),
            service_start_type: None,
            raw_approved_bytes: Some(vec![0x02; 12]),
        };
        let onedrive = StartupItem {
            id: "reg:onedrive".to_string(),
            name: "OneDrive".to_string(),
            source: StartupSourceKind::RegistryRun,
            command: Some(r"C:\TestUser\AppData\Local\Microsoft\OneDrive\OneDrive.exe".to_string()),
            executable_path: Some(PathBuf::from(
                r"C:\TestUser\AppData\Local\Microsoft\OneDrive\OneDrive.exe",
            )),
            publisher: Some("Microsoft Corporation".to_string()),
            enabled: true,
            protected: false,
            hive: Some(RegistryHive::Hkcu),
            view: Some(RegistryView::Wow64_64),
            location: r"HKEY_CURRENT_USER\Software\Microsoft\Windows\CurrentVersion\Run".to_string(),
            service_start_type: None,
            raw_approved_bytes: Some(vec![0x02; 12]),
        };
        // Externally disabled app that is currently running foreground: MUST be Sleeping(External), NOT Active.
        let proxy_a = StartupItem {
            id: "reg:proxyclient".to_string(),
            name: "proxyClient".to_string(),
            source: StartupSourceKind::RegistryRun,
            command: Some(r"D:\Portable\proxyClient\proxyClient.exe".to_string()),
            executable_path: Some(PathBuf::from(r"D:\Portable\proxyClient\proxyClient.exe")),
            publisher: None,
            enabled: false,
            protected: false,
            hive: Some(RegistryHive::Hkcu),
            view: Some(RegistryView::Wow64_64),
            location: r"HKEY_CURRENT_USER\Software\Microsoft\Windows\CurrentVersion\Run".to_string(),
            service_start_type: None,
            raw_approved_bytes: Some(vec![0x03; 12]),
        };
        let proxy_b = StartupItem {
            id: "task:proxyclient".to_string(),
            name: "ProxyClient".to_string(),
            source: StartupSourceKind::ScheduledTask,
            command: Some(r"D:\Portable\ProxyClient\proxyClient.exe".to_string()),
            executable_path: Some(PathBuf::from(r"D:\Portable\ProxyClient\proxyClient.exe")),
            publisher: None,
            enabled: false,
            protected: false,
            hive: None,
            view: None,
            location: r"\ProxyClient".to_string(),
            service_start_type: None,
            raw_approved_bytes: None,
        };
        // Suffix merge (`GuardApp` + `guardapp privileged`).
        let guard_1 = make_run("reg:guardapp", "GuardApp", r"D:\Tools\GuardApp\GuardApp.exe", vec![0x02; 12]);
        let guard_2 = StartupItem {
            id: "task:guardapp_priv".to_string(),
            name: "guardapp privileged".to_string(),
            source: StartupSourceKind::ScheduledTask,
            command: Some(r"D:\Tools\GuardApp\guardapp-privileged.exe".to_string()),
            executable_path: Some(PathBuf::from(r"D:\Tools\GuardApp\guardapp-privileged.exe")),
            publisher: None,
            enabled: true,
            protected: false,
            hive: None,
            view: None,
            location: r"\guardapp privileged".to_string(),
            service_start_type: None,
            raw_approved_bytes: None,
        };
        // Generic Chinese folder `软件` must NOT collapse distinct apps or produce a card named `软件`.
        let mem_util = make_run(
            "reg:memutil",
            "MemUtil",
            r"D:\TestApps\软件\MemUtil.exe",
            vec![0x02; 12],
        );
        let key_tool = make_run(
            "reg:keytool",
            "KeyTool",
            r"D:\TestApps\软件\KeyTool.exe",
            vec![0x02; 12],
        );
        // Core System32 noise must still be dropped.
        let sys32_svc = StartupItem {
            id: "service:sys32".to_string(),
            name: "SysCore".to_string(),
            source: StartupSourceKind::Service,
            command: Some(r"C:\Windows\System32\svchost.exe".to_string()),
            executable_path: Some(PathBuf::from(r"C:\Windows\System32\svchost.exe")),
            publisher: Some("Microsoft Corporation".to_string()),
            enabled: true,
            protected: false,
            hive: None,
            view: None,
            location: r"SCM\SysCore".to_string(),
            service_start_type: Some(ServiceStartType::Automatic),
            raw_approved_bytes: None,
        };

        let all_items = vec![
            office,
            onedrive,
            proxy_a.clone(),
            proxy_b.clone(),
            guard_1,
            guard_2,
            mem_util,
            key_tool,
            sys32_svc,
        ];
        let metrics = vec![ProcessMetric {
            pid: 99,
            name: "proxyclient.exe".to_string(),
            executable_path: None,
            cpu_percent: 1.0,
            working_set_bytes: 60 * 1024 * 1024,
        }];
        let cards = build_optimizer_app_cards(&all_items, &[], &metrics, &[], &[]);

        // Microsoft apps appear (and never as `Office16`) while System32 does not.
        assert!(cards.iter().any(|c| c.display_name.contains("Office")));
        assert!(!cards.iter().any(|c| c.display_name.eq_ignore_ascii_case("Office16")));
        assert!(cards.iter().any(|c| c.display_name.contains("OneDrive")));
        assert!(!cards.iter().any(|c| c.display_name.eq_ignore_ascii_case("SysCore")));

        // `软件` must never appear; MemUtil & KeyTool are separate cards.
        assert!(!cards.iter().any(|c| c.display_name == "软件"));
        assert!(cards.iter().any(|c| c.display_name == "MemUtil"));
        assert!(cards.iter().any(|c| c.display_name == "KeyTool"));

        // `proxyClient` + `ProxyClient` merge into 1 Sleeping(External) card even though process is running.
        let proxy_cards: Vec<&OptimizerAppCard> = cards
            .iter()
            .filter(|c| c.display_name.eq_ignore_ascii_case("proxyclient"))
            .collect();
        assert_eq!(proxy_cards.len(), 1);
        assert_eq!(proxy_cards[0].status, OptimizerAppStatus::Sleeping);
        assert_eq!(proxy_cards[0].sleeping_source, Some(SleepingSource::External));

        // `GuardApp` + `guardapp privileged` merge into 1 card.
        let guard_cards: Vec<&OptimizerAppCard> = cards
            .iter()
            .filter(|c| c.display_name.to_ascii_lowercase().contains("guardapp"))
            .collect();
        assert_eq!(guard_cards.len(), 1);
        assert_eq!(guard_cards[0].total_item_count, 2);

        // External wake re-enables both disabled ProxyClient items without any snapshot file.
        let backend = MockStartupBackend::new(vec![proxy_a.clone(), proxy_b.clone()]);
        let wake_rep =
            wake_optimizer_app_card(&backend, proxy_cards[0], &all_items, &snaps_dir).unwrap();
        assert_eq!(wake_rep.restored_count, 2);
        assert_eq!(wake_rep.failed_count, 0);
        assert!(backend.get_item(&proxy_a.id).unwrap().enabled);
        assert!(backend.get_item(&proxy_b.id).unwrap().enabled);
    }

    #[test]
    fn optimizer_external_wake_respects_delayed_hint_startup_dir_and_interpreters() {
        let dir = tempfile::tempdir().unwrap();
        let snaps_dir = dir.path().join("snaps");

        // External Disabled service WITH delayed hint wakes to AutomaticDelayed; WITHOUT wakes to Manual.
        let mut svc_delayed = StartupItem {
            id: make_service_startup_id("DelayedSvc"),
            name: "DelayedSvc".to_string(),
            source: StartupSourceKind::Service,
            command: Some(r"D:\Apps\DelayedSuite\svc.exe".to_string()),
            executable_path: Some(PathBuf::from(r"D:\Apps\DelayedSuite\svc.exe")),
            publisher: Some("SuiteVendor".to_string()),
            enabled: false,
            protected: false,
            hive: None,
            view: None,
            location: r"SCM\DelayedSvc".to_string(),
            service_start_type: Some(ServiceStartType::Disabled),
            raw_approved_bytes: None,
        };
        svc_delayed.set_delayed_auto_start_hint(true);
        let svc_plain = StartupItem {
            id: make_service_startup_id("PlainSvc"),
            name: "PlainSvc".to_string(),
            source: StartupSourceKind::Service,
            command: Some(r"D:\Apps\PlainSuite\svc.exe".to_string()),
            executable_path: Some(PathBuf::from(r"D:\Apps\PlainSuite\svc.exe")),
            publisher: Some("OtherVendor".to_string()),
            enabled: false,
            protected: false,
            hive: None,
            view: None,
            location: r"SCM\PlainSvc".to_string(),
            service_start_type: Some(ServiceStartType::Disabled),
            raw_approved_bytes: None,
        };
        // Non-snapshot Manual service must be ignored by optimizer cards.
        let svc_manual = StartupItem {
            id: make_service_startup_id("ManualSvc"),
            name: "ManualSvc".to_string(),
            source: StartupSourceKind::Service,
            command: Some(r"D:\Apps\ManualSuite\svc.exe".to_string()),
            executable_path: Some(PathBuf::from(r"D:\Apps\ManualSuite\svc.exe")),
            publisher: Some("ManualVendor".to_string()),
            enabled: false,
            protected: false,
            hive: None,
            view: None,
            location: r"SCM\ManualSvc".to_string(),
            service_start_type: Some(ServiceStartType::Manual),
            raw_approved_bytes: None,
        };
        // Two shortcuts inside Startup folder must NOT merge into a dirty `Startup` card.
        let lnk1 = StartupItem {
            id: "folder:hkcu:Alpha.lnk".to_string(),
            name: "Alpha.lnk".to_string(),
            source: StartupSourceKind::StartupFolder,
            command: Some(r"C:\TestUser\AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Startup\Alpha.lnk".to_string()),
            executable_path: Some(PathBuf::from(r"C:\TestUser\AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Startup\Alpha.lnk")),
            publisher: None,
            enabled: true,
            protected: false,
            hive: Some(RegistryHive::Hkcu),
            view: Some(RegistryView::Wow64_64),
            location: r"C:\TestUser\AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Startup".to_string(),
            service_start_type: None,
            raw_approved_bytes: Some(vec![0x02; 12]),
        };
        let lnk2 = StartupItem {
            id: "folder:hkcu:Beta.lnk".to_string(),
            name: "Beta.lnk".to_string(),
            source: StartupSourceKind::StartupFolder,
            command: Some(r"C:\TestUser\AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Startup\Beta.lnk".to_string()),
            executable_path: Some(PathBuf::from(r"C:\TestUser\AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Startup\Beta.lnk")),
            publisher: None,
            enabled: true,
            protected: false,
            hive: Some(RegistryHive::Hkcu),
            view: Some(RegistryView::Wow64_64),
            location: r"C:\TestUser\AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Startup".to_string(),
            service_start_type: None,
            raw_approved_bytes: Some(vec![0x02; 12]),
        };
        // Generic interpreter `node.exe` must NOT attribute memory to an app card.
        let script_app = make_run(
            "reg:scriptapp",
            "ScriptApp",
            r"D:\Apps\ScriptApp\node.exe",
            vec![0x02; 12],
        );
        // Cross-vendor same base name must NOT merge.
        let cross_a = StartupItem {
            id: "reg:cross_a".to_string(),
            name: "Nova".to_string(),
            source: StartupSourceKind::RegistryRun,
            command: Some(r"D:\VendorA\Nova\nova.exe".to_string()),
            executable_path: Some(PathBuf::from(r"D:\VendorA\Nova\nova.exe")),
            publisher: Some("Alpha Corp".to_string()),
            enabled: true,
            protected: false,
            hive: Some(RegistryHive::Hkcu),
            view: Some(RegistryView::Wow64_64),
            location: r"HKEY_CURRENT_USER\Software\Microsoft\Windows\CurrentVersion\Run".to_string(),
            service_start_type: None,
            raw_approved_bytes: Some(vec![0x02; 12]),
        };
        let cross_b = StartupItem {
            id: "reg:cross_b".to_string(),
            name: "NovaUpdater".to_string(),
            source: StartupSourceKind::RegistryRun,
            command: Some(r"D:\VendorB\NovaUpdater\NovaUpdater.exe".to_string()),
            executable_path: Some(PathBuf::from(r"D:\VendorB\NovaUpdater\NovaUpdater.exe")),
            publisher: Some("Beta LLC".to_string()),
            enabled: true,
            protected: false,
            hive: Some(RegistryHive::Hkcu),
            view: Some(RegistryView::Wow64_64),
            location: r"HKEY_CURRENT_USER\Software\Microsoft\Windows\CurrentVersion\Run".to_string(),
            service_start_type: None,
            raw_approved_bytes: Some(vec![0x02; 12]),
        };

        let all = vec![
            svc_delayed.clone(),
            svc_plain.clone(),
            svc_manual,
            lnk1,
            lnk2,
            script_app,
            cross_a,
            cross_b,
        ];
        let metrics = vec![ProcessMetric {
            pid: 500,
            name: "node.exe".to_string(),
            executable_path: None,
            cpu_percent: 25.0,
            working_set_bytes: 500 * 1024 * 1024,
        }];
        let cards = build_optimizer_app_cards(&all, &[], &metrics, &[], &[]);

        assert!(!cards.iter().any(|c| c.display_name.eq_ignore_ascii_case("Startup")));
        let manual_card = cards
            .iter()
            .find(|c| c.display_name.contains("ManualSuite"))
            .expect("third-party Manual service app must appear in Active");
        assert_eq!(manual_card.status, OptimizerAppStatus::Active);
        assert_eq!(manual_card.impact_level, ImpactLevel::Low);
        assert!(manual_card.manual_only_services);
        assert!(cards.iter().any(|c| c.display_name == "Alpha"));
        assert!(cards.iter().any(|c| c.display_name == "Beta"));
        let node_card = cards.iter().find(|c| c.display_name == "ScriptApp").unwrap();
        assert_eq!(node_card.working_set_bytes, 0);
        assert_eq!(
            cards
                .iter()
                .filter(|c| c.display_name.to_ascii_lowercase().contains("nova"))
                .count(),
            2
        );

        let backend = MockStartupBackend::new(vec![svc_delayed.clone(), svc_plain.clone()]);
        let delayed_card = cards.iter().find(|c| c.display_name == "DelayedSuite").unwrap();
        let plain_card = cards.iter().find(|c| c.display_name == "PlainSuite").unwrap();
        wake_optimizer_app_card(&backend, delayed_card, &all, &snaps_dir).unwrap();
        wake_optimizer_app_card(&backend, plain_card, &all, &snaps_dir).unwrap();
        assert_eq!(
            backend.get_item(&svc_delayed.id).unwrap().service_start_type,
            Some(ServiceStartType::AutomaticDelayed)
        );
        assert_eq!(
            backend.get_item(&svc_plain.id).unwrap().service_start_type,
            Some(ServiceStartType::Manual)
        );
    }

    #[test]
    fn optimizer_ignores_scene_snapshot_and_handles_mixed_wake() {
        let dir = tempfile::tempdir().unwrap();
        let snaps_dir = dir.path().join("snaps");
        let run_a = make_run("reg:mix:a", "MixApp", r"D:\Apps\MixApp\a.exe", vec![0x02; 12]);
        let run_b = StartupItem {
            id: "task:mix:b".to_string(),
            name: "MixApp Helper".to_string(),
            source: StartupSourceKind::ScheduledTask,
            command: Some(r"D:\Apps\MixApp\helper.exe".to_string()),
            executable_path: Some(PathBuf::from(r"D:\Apps\MixApp\helper.exe")),
            publisher: Some("MixVendor".to_string()),
            enabled: false,
            protected: false,
            hive: None,
            view: None,
            location: r"\MixApp Helper".to_string(),
            service_start_type: None,
            raw_approved_bytes: None,
        };
        let scene_snap = StateSnapshot {
            schema_version: SNAPSHOT_SCHEMA_VERSION,
            snapshot_id: "scene-1".to_string(),
            profile_kind: SceneProfileKind::Game,
            profile_name: Some("Game".to_string()),
            created_at_unix_secs: 1,
            entries: vec![SnapshotEntry {
                item: run_a.clone(),
                original_enabled: true,
                original_service_start_type: None,
                original_raw_approved_bytes: Some(vec![0x02; 12]),
            }],
        };
        let disabled_a = StartupItem {
            enabled: false,
            raw_approved_bytes: Some(vec![0x03; 12]),
            ..run_a.clone()
        };
        let cards_with_scene =
            build_optimizer_app_cards(&[disabled_a.clone(), run_b.clone()], &[], &[], &[scene_snap], &[]);
        assert_eq!(cards_with_scene.len(), 1);
        assert_eq!(
            cards_with_scene[0].sleeping_source,
            Some(SleepingSource::External)
        );

        // Sleep `run_a` via RCleaner snapshot while `run_b` is already externally disabled.
        let backend = MockStartupBackend::new(vec![run_a.clone(), run_b.clone()]);
        let sleep_card = build_optimizer_app_cards(&[run_a.clone(), run_b.clone()], &[], &[], &[], &[]);
        sleep_optimizer_app(&backend, &sleep_card[0], &[run_a.clone(), run_b.clone()], &snaps_dir)
            .unwrap();
        let after = backend.enumerate_all().unwrap();
        let snaps: Vec<StateSnapshot> = load_active_sleep_snapshots(&snaps_dir)
            .into_iter()
            .map(|(_, s)| s)
            .collect();
        let sleeping = build_optimizer_app_cards(&after, &[], &[], &snaps, &[]);
        assert_eq!(sleeping[0].status, OptimizerAppStatus::Sleeping);
        assert_eq!(sleeping[0].sleeping_source, Some(SleepingSource::RCleaner));

        let wake = wake_optimizer_app_card(&backend, &sleeping[0], &after, &snaps_dir).unwrap();
        assert_eq!(wake.restored_count, 2);
        assert_eq!(wake.failed_count, 0);
        assert!(backend.get_item(&run_a.id).unwrap().enabled);
        assert!(backend.get_item(&run_b.id).unwrap().enabled);
    }

    #[test]
    fn optimizer_merges_split_families_forces_sleeping_low_and_filters_softlanding() {
        let store_run = make_run(
            "reg:store",
            "StoreLauncher",
            r"D:\Apps\StoreLauncher\store.exe",
            vec![0x02; 12],
        );
        let store_svc = StartupItem {
            id: make_service_startup_id("StoreLauncher Client Service"),
            name: "StoreLauncher Client Service".to_string(),
            source: StartupSourceKind::Service,
            command: Some(r"C:\Program Files\Common Files\StoreLauncher\service.exe".to_string()),
            executable_path: Some(PathBuf::from(
                r"C:\Program Files\Common Files\StoreLauncher\service.exe",
            )),
            publisher: None,
            enabled: false,
            protected: false,
            hive: None,
            view: None,
            location: r"SCM\StoreLauncher Client Service".to_string(),
            service_start_type: Some(ServiceStartType::Disabled),
            raw_approved_bytes: None,
        };
        let proxy_a = StartupItem {
            id: "reg:proxytool".to_string(),
            name: "proxyTool".to_string(),
            source: StartupSourceKind::RegistryRun,
            command: Some(r"D:\Portable\Tools\proxyTool.exe".to_string()),
            executable_path: Some(PathBuf::from(r"D:\Portable\Tools\proxyTool.exe")),
            publisher: None,
            enabled: false,
            protected: false,
            hive: Some(RegistryHive::Hkcu),
            view: Some(RegistryView::Wow64_64),
            location: r"HKEY_CURRENT_USER\Software\Microsoft\Windows\CurrentVersion\Run".to_string(),
            service_start_type: None,
            raw_approved_bytes: Some(vec![0x03; 12]),
        };
        let proxy_b = StartupItem {
            id: "task:proxytool".to_string(),
            name: "ProxyTool".to_string(),
            source: StartupSourceKind::ScheduledTask,
            command: Some(r"D:\Portable\Tools\ProxyTool.exe".to_string()),
            executable_path: Some(PathBuf::from(r"D:\Portable\Tools\ProxyTool.exe")),
            publisher: None,
            enabled: false,
            protected: false,
            hive: None,
            view: None,
            location: r"\ProxyTool".to_string(),
            service_start_type: None,
            raw_approved_bytes: None,
        };
        let guard_main = make_run(
            "reg:guardapp",
            "GuardApp",
            r"D:\Apps\GuardApp\guardapp.exe",
            vec![0x02; 12],
        );
        let guard_priv = StartupItem {
            id: "task:guardapp:priv".to_string(),
            name: "GuardApp Privileged".to_string(),
            source: StartupSourceKind::ScheduledTask,
            command: Some(r"D:\Apps\GuardApp\guardapp-privileged.exe".to_string()),
            executable_path: Some(PathBuf::from(r"D:\Apps\GuardApp\guardapp-privileged.exe")),
            publisher: None,
            enabled: true,
            protected: false,
            hive: None,
            view: None,
            location: r"\GuardApp Privileged".to_string(),
            service_start_type: None,
            raw_approved_bytes: None,
        };
        let guard_admin = StartupItem {
            id: "svc:guardapp:admin".to_string(),
            name: "guardapp-admin".to_string(),
            source: StartupSourceKind::Service,
            command: Some(r"C:\Program Files\Common Files\guardapp-admin.exe".to_string()),
            executable_path: Some(PathBuf::from(
                r"C:\Program Files\Common Files\guardapp-admin.exe",
            )),
            publisher: None,
            enabled: true,
            protected: false,
            hive: None,
            view: None,
            location: r"SCM\guardapp-admin".to_string(),
            service_start_type: Some(ServiceStartType::Automatic),
            raw_approved_bytes: None,
        };
        let office_a = StartupItem {
            id: "reg:office:a".to_string(),
            name: "Microsoft 365 and Office".to_string(),
            source: StartupSourceKind::RegistryRun,
            command: Some(r"C:\Program Files\Microsoft Office\root\Office16\WINWORD.EXE".to_string()),
            executable_path: Some(PathBuf::from(
                r"C:\Program Files\Microsoft Office\root\Office16\WINWORD.EXE",
            )),
            publisher: Some("Microsoft Corporation".to_string()),
            enabled: true,
            protected: false,
            hive: Some(RegistryHive::Hklm),
            view: Some(RegistryView::Wow64_64),
            location: r"HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Windows\CurrentVersion\Run".to_string(),
            service_start_type: None,
            raw_approved_bytes: Some(vec![0x02; 12]),
        };
        let office_b = StartupItem {
            id: "svc:office:c2r".to_string(),
            name: "ClickToRun".to_string(),
            source: StartupSourceKind::Service,
            command: Some(
                r"C:\Program Files\Common Files\Microsoft Shared\ClickToRun\OfficeClickToRun.exe"
                    .to_string(),
            ),
            executable_path: Some(PathBuf::from(
                r"C:\Program Files\Common Files\Microsoft Shared\ClickToRun\OfficeClickToRun.exe",
            )),
            publisher: None,
            enabled: true,
            protected: false,
            hive: None,
            view: None,
            location: r"SCM\ClickToRunSvc".to_string(),
            service_start_type: Some(ServiceStartType::Automatic),
            raw_approved_bytes: None,
        };
        let office_hints = vec![InstalledAppHint {
            display_name: "Microsoft Office 家庭和学生版 2021".to_string(),
            publisher: Some("Microsoft Corporation".to_string()),
            install_location: Some(PathBuf::from(r"C:\Program Files\Microsoft Office")),
        }];
        let softlanding = StartupItem {
            id: "task:softlanding".to_string(),
            name: "SoftLandingCreativeManagementTask".to_string(),
            source: StartupSourceKind::ScheduledTask,
            command: Some(r"D:\Apps\Noise\soft.exe".to_string()),
            executable_path: Some(PathBuf::from(r"D:\Apps\Noise\soft.exe")),
            publisher: None,
            enabled: true,
            protected: false,
            hive: None,
            view: None,
            location: r"\SoftLandingCreativeManagementTask".to_string(),
            service_start_type: None,
            raw_approved_bytes: None,
        };

        let items = vec![
            store_run,
            store_svc,
            proxy_a,
            proxy_b,
            guard_main,
            guard_priv,
            guard_admin,
            office_a,
            office_b,
            softlanding,
        ];
        // Active foreground process on a Sleeping card MUST still yield `ImpactLevel::Low`.
        let metrics = vec![ProcessMetric {
            pid: 777,
            name: "proxytool.exe".to_string(),
            executable_path: None,
            cpu_percent: 12.0,
            working_set_bytes: 512 * 1024 * 1024,
        }];
        let cards = build_optimizer_app_cards(&items, &office_hints, &metrics, &[], &[]);

        assert!(!cards
            .iter()
            .any(|c| c.display_name.to_ascii_lowercase().contains("softlanding")));

        let store_cards: Vec<&OptimizerAppCard> = cards
            .iter()
            .filter(|c| c.display_name.to_ascii_lowercase().contains("storelauncher"))
            .collect();
        assert_eq!(store_cards.len(), 1);
        assert_eq!(store_cards[0].total_item_count, 2);
        assert_eq!(store_cards[0].display_name, "StoreLauncher");

        let proxy_cards: Vec<&OptimizerAppCard> = cards
            .iter()
            .filter(|c| c.display_name.eq_ignore_ascii_case("proxytool"))
            .collect();
        assert_eq!(proxy_cards.len(), 1);
        assert_eq!(proxy_cards[0].status, OptimizerAppStatus::Sleeping);
        assert_eq!(proxy_cards[0].impact_level, ImpactLevel::Low);

        let guard_cards: Vec<&OptimizerAppCard> = cards
            .iter()
            .filter(|c| c.display_name.to_ascii_lowercase().contains("guardapp"))
            .collect();
        assert_eq!(guard_cards.len(), 1);
        assert_eq!(guard_cards[0].total_item_count, 3);

        let office_cards: Vec<&OptimizerAppCard> = cards
            .iter()
            .filter(|c| c.display_name == "Microsoft Office")
            .collect();
        assert_eq!(office_cards.len(), 1);
        assert_eq!(office_cards[0].total_item_count, 2);
    }

    #[test]
    fn manual_only_service_sleep_wake_roundtrips_and_permission_denied_propagates() {
        let dir = tempfile::tempdir().unwrap();
        let snaps_dir = dir.path().join("snaps");

        let manual_svc = StartupItem {
            id: make_service_startup_id("ChatHelperSvc"),
            name: "ChatHelperSvc".to_string(),
            source: StartupSourceKind::Service,
            command: Some(r"D:\Apps\ChatClient\helper.exe".to_string()),
            executable_path: Some(PathBuf::from(r"D:\Apps\ChatClient\helper.exe")),
            publisher: Some("ChatVendor".to_string()),
            enabled: false,
            protected: false,
            hive: None,
            view: None,
            location: r"SCM\ChatHelperSvc".to_string(),
            service_start_type: Some(ServiceStartType::Manual),
            raw_approved_bytes: None,
        };
        let high_metrics = vec![ProcessMetric {
            pid: 9001,
            name: "helper.exe".to_string(),
            executable_path: None,
            cpu_percent: 15.0,
            working_set_bytes: 512 * 1024 * 1024,
        }];
        let cards = build_optimizer_app_cards(
            std::slice::from_ref(&manual_svc),
            &[],
            &high_metrics,
            &[],
            &[],
        );
        assert_eq!(cards.len(), 1);
        assert_eq!(cards[0].status, OptimizerAppStatus::Active);
        assert_eq!(cards[0].impact_level, ImpactLevel::Low);
        assert!(cards[0].manual_only_services);

        // Sleep transitions Manual -> Disabled; wake restores exact Manual (not Automatic).
        let backend = MockStartupBackend::new(vec![manual_svc.clone()]);
        let sleep_rep = sleep_optimizer_app(
            &backend,
            &cards[0],
            std::slice::from_ref(&manual_svc),
            &snaps_dir,
        )
        .unwrap();
        assert_eq!(sleep_rep.slept_count, 1);
        assert_eq!(
            backend.get_item(&manual_svc.id).unwrap().service_start_type,
            Some(ServiceStartType::Disabled)
        );
        let after_sleep = backend.enumerate_all().unwrap();
        let active_snaps: Vec<StateSnapshot> = load_active_sleep_snapshots(&snaps_dir)
            .into_iter()
            .map(|(_, s)| s)
            .collect();
        let sleeping_cards =
            build_optimizer_app_cards(&after_sleep, &[], &high_metrics, &active_snaps, &[]);
        assert_eq!(sleeping_cards[0].status, OptimizerAppStatus::Sleeping);
        assert_eq!(sleeping_cards[0].sleeping_source, Some(SleepingSource::RCleaner));
        assert!(!sleeping_cards[0].manual_only_services);

        let wake_rep =
            wake_optimizer_app_card(&backend, &sleeping_cards[0], &after_sleep, &snaps_dir)
                .unwrap();
        assert_eq!(wake_rep.restored_count, 1);
        assert_eq!(
            backend.get_item(&manual_svc.id).unwrap().service_start_type,
            Some(ServiceStartType::Manual)
        );

        // COM E_ACCESSDENIED (0x8007_0005) during sleep rolls back partial items and surfaces PERMISSION_DENIED.
        let run_ok = make_run("reg:suite:ok", "SuiteApp", r"D:\Apps\SuiteApp\app.exe", vec![0x02; 12]);
        let task_denied = StartupItem {
            id: make_task_startup_id(r"\SuiteApp\ElevatedTask"),
            name: "SuiteApp Helper".to_string(),
            source: StartupSourceKind::ScheduledTask,
            command: Some(r"D:\Apps\SuiteApp\helper.exe".to_string()),
            executable_path: Some(PathBuf::from(r"D:\Apps\SuiteApp\helper.exe")),
            publisher: Some("Acme Tools".to_string()),
            enabled: true,
            protected: false,
            hive: None,
            view: None,
            location: r"\SuiteApp\ElevatedTask".to_string(),
            service_start_type: None,
            raw_approved_bytes: None,
        };
        let suite_items = vec![run_ok.clone(), task_denied.clone()];
        let suite_cards = build_optimizer_app_cards(&suite_items, &[], &[], &[], &[]);
        assert_eq!(suite_cards.len(), 1);
        let perm_backend = MockStartupBackend::new(suite_items.clone());
        perm_backend.inject_permission_denied(&task_denied.id);

        let sleep_err = sleep_optimizer_app(&perm_backend, &suite_cards[0], &suite_items, &snaps_dir)
            .unwrap_err();
        assert_eq!(sleep_err.code(), "PERMISSION_DENIED");
        assert!(sleep_err.is_permission_denied());
        // Partial `run_ok` change was rolled back so app is not left half-slept.
        assert!(perm_backend.get_item(&run_ok.id).unwrap().enabled);

        // External wake permission denial also maps cleanly to PERMISSION_DENIED.
        let disabled_task = StartupItem {
            enabled: false,
            ..task_denied.clone()
        };
        let ext_backend = MockStartupBackend::new(vec![disabled_task.clone()]);
        ext_backend.inject_permission_denied(&disabled_task.id);
        let ext_card = build_optimizer_app_cards(
            std::slice::from_ref(&disabled_task),
            &[],
            &[],
            &[],
            &[],
        );
        let wake_err = wake_optimizer_app_card(
            &ext_backend,
            &ext_card[0],
            std::slice::from_ref(&disabled_task),
            &snaps_dir,
        )
        .unwrap_err();
        assert_eq!(wake_err.code(), "PERMISSION_DENIED");

        // `apply_profile` permission denial also maps cleanly to PERMISSION_DENIED.
        let profile = SceneProfile {
            kind: SceneProfileKind::Game,
            name: "GameTest".to_string(),
            description: "test".to_string(),
            rules: vec![ProfileRule {
                item_id: task_denied.id.clone(),
                action: ProfileAction::Disable,
            }],
            rollback_on_partial_failure: true,
        };
        let prof_err = apply_profile(&perm_backend, &profile, &snaps_dir.join("prof.json"))
            .unwrap_err();
        assert_eq!(prof_err.code(), "PERMISSION_DENIED");
    }

    #[test]
    fn structured_impact_scoring_avoids_foreground_false_red_and_explains_reasons() {
        const MIB: u64 = 1024 * 1024;

        // 1. Single HKCU\Run app occupying 400 MiB foreground RAM => Medium (not High).
        let single_run = make_run(
            "reg:fg_app",
            "ForegroundApp",
            r"D:\Apps\ForegroundApp\fg.exe",
            vec![0x02; 12],
        );
        let fg_metrics = vec![ProcessMetric {
            pid: 1001,
            name: "fg.exe".to_string(),
            executable_path: None,
            cpu_percent: 1.5,
            working_set_bytes: 400 * MIB,
        }];
        let fg_cards = build_optimizer_app_cards(
            std::slice::from_ref(&single_run),
            &[],
            &fg_metrics,
            &[],
            &[],
        );
        assert_eq!(fg_cards.len(), 1);
        assert_eq!(fg_cards[0].impact_level, ImpactLevel::Medium);
        assert!((40..=69).contains(&fg_cards[0].impact_score));
        assert!(fg_cards[0].impact_reasons.iter().any(|r| r.contains("含 1 项开机自启")));
        assert!(fg_cards[0].impact_reasons.iter().any(|r| r.contains("前台使用")));

        // 1b. Same single Run app with < 150 MiB => Low.
        let light_metrics = vec![ProcessMetric {
            pid: 1001,
            name: "fg.exe".to_string(),
            executable_path: None,
            cpu_percent: 0.2,
            working_set_bytes: 80 * MIB,
        }];
        let light_cards = build_optimizer_app_cards(
            std::slice::from_ref(&single_run),
            &[],
            &light_metrics,
            &[],
            &[],
        );
        assert_eq!(light_cards[0].impact_level, ImpactLevel::Low);

        // 1c. Extreme foreground load (CPU >= 10% or RAM >= 1024 MiB) => High.
        let extreme_metrics = vec![ProcessMetric {
            pid: 1001,
            name: "fg.exe".to_string(),
            executable_path: None,
            cpu_percent: 12.0,
            working_set_bytes: 1200 * MIB,
        }];
        let extreme_cards = build_optimizer_app_cards(
            std::slice::from_ref(&single_run),
            &[],
            &extreme_metrics,
            &[],
            &[],
        );
        assert_eq!(extreme_cards[0].impact_level, ImpactLevel::High);

        // 2. App with 1 service + 2 scheduled tasks => High with score >= 70.
        let svc = StartupItem {
            id: make_service_startup_id("HeavySuiteSvc"),
            name: "HeavySuiteSvc".to_string(),
            source: StartupSourceKind::Service,
            command: Some(r"D:\Apps\HeavySuite\svc.exe".to_string()),
            executable_path: Some(PathBuf::from(r"D:\Apps\HeavySuite\svc.exe")),
            publisher: Some("HeavyVendor".to_string()),
            enabled: true,
            protected: false,
            hive: None,
            view: None,
            location: r"SCM\HeavySuiteSvc".to_string(),
            service_start_type: Some(ServiceStartType::Automatic),
            raw_approved_bytes: None,
        };
        let t1 = StartupItem {
            id: make_task_startup_id(r"\HeavySuite\Sync1"),
            name: "HeavySuite Sync".to_string(),
            source: StartupSourceKind::ScheduledTask,
            command: Some(r"D:\Apps\HeavySuite\sync1.exe".to_string()),
            executable_path: Some(PathBuf::from(r"D:\Apps\HeavySuite\sync1.exe")),
            publisher: Some("HeavyVendor".to_string()),
            enabled: true,
            protected: false,
            hive: None,
            view: None,
            location: r"\HeavySuite\Sync1".to_string(),
            service_start_type: None,
            raw_approved_bytes: None,
        };
        let t2 = StartupItem {
            id: make_task_startup_id(r"\HeavySuite\Sync2"),
            name: "HeavySuite Update".to_string(),
            source: StartupSourceKind::ScheduledTask,
            command: Some(r"D:\Apps\HeavySuite\sync2.exe".to_string()),
            executable_path: Some(PathBuf::from(r"D:\Apps\HeavySuite\sync2.exe")),
            publisher: Some("HeavyVendor".to_string()),
            enabled: true,
            protected: false,
            hive: None,
            view: None,
            location: r"\HeavySuite\Sync2".to_string(),
            service_start_type: None,
            raw_approved_bytes: None,
        };
        let heavy_cards = build_optimizer_app_cards(&[svc, t1, t2], &[], &[], &[], &[]);
        assert_eq!(heavy_cards.len(), 1);
        assert_eq!(heavy_cards[0].impact_level, ImpactLevel::High);
        assert!(heavy_cards[0].impact_score >= 70);
        assert!(!heavy_cards[0].impact_reasons.is_empty());

        // 3. Sleeping & manual_only_services => Low with exact Chinese reasons.
        let sleeping_run = StartupItem {
            enabled: false,
            raw_approved_bytes: Some(vec![0x03; 12]),
            ..single_run
        };
        let manual_svc = StartupItem {
            id: make_service_startup_id("OnDemandSvc"),
            name: "OnDemandSvc".to_string(),
            source: StartupSourceKind::Service,
            command: Some(r"D:\Apps\OnDemand\svc.exe".to_string()),
            executable_path: Some(PathBuf::from(r"D:\Apps\OnDemand\svc.exe")),
            publisher: Some("DemandVendor".to_string()),
            enabled: false,
            protected: false,
            hive: None,
            view: None,
            location: r"SCM\OnDemandSvc".to_string(),
            service_start_type: Some(ServiceStartType::Manual),
            raw_approved_bytes: None,
        };
        let low_cards = build_optimizer_app_cards(&[sleeping_run, manual_svc], &[], &[], &[], &[]);
        let slp = low_cards
            .iter()
            .find(|c| c.status == OptimizerAppStatus::Sleeping)
            .unwrap();
        assert_eq!(slp.impact_level, ImpactLevel::Low);
        assert_eq!(slp.impact_score, 0);
        assert!(slp.impact_reasons[0].contains("已停用"));

        let man = low_cards.iter().find(|c| c.manual_only_services).unwrap();
        assert_eq!(man.impact_level, ImpactLevel::Low);
        assert_eq!(man.impact_score, 15);
        assert!(man.impact_reasons[0].contains("按需手动服务"));
    }

    #[test]
    fn excludes_run_once_avoids_cross_app_exe_collision_and_rolls_back_any_partial_sleep_failure() {
        let dir = tempfile::tempdir().unwrap();
        let snaps_dir = dir.path().join("snaps");

        let run_once = StartupItem {
            id: "reg:once".to_string(),
            name: "OneShotSetup".to_string(),
            source: StartupSourceKind::RegistryRunOnce,
            command: Some(r"D:\Apps\Once\setup.exe".to_string()),
            executable_path: Some(PathBuf::from(r"D:\Apps\Once\setup.exe")),
            publisher: None,
            enabled: true,
            protected: false,
            hive: Some(RegistryHive::Hkcu),
            view: Some(RegistryView::Wow64_64),
            location: r"HKEY_CURRENT_USER\Software\Microsoft\Windows\CurrentVersion\RunOnce".to_string(),
            service_start_type: None,
            raw_approved_bytes: None,
        };
        let app_a = make_run("reg:appa", "AppA", r"D:\Apps\AppA\app.exe", vec![0x02; 12]);
        let app_b = make_run("reg:appb", "AppB", r"D:\Apps\AppB\app.exe", vec![0x02; 12]);
        let metrics = vec![ProcessMetric {
            pid: 3001,
            name: "app.exe".to_string(),
            executable_path: Some(PathBuf::from(r"D:\Apps\AppB\app.exe")),
            cpu_percent: 5.0,
            working_set_bytes: 300 * 1024 * 1024,
        }];
        let cards = build_optimizer_app_cards(&[run_once, app_a, app_b], &[], &metrics, &[], &[]);
        assert_eq!(cards.len(), 2);
        let card_a = cards.iter().find(|c| c.display_name == "AppA").unwrap();
        let card_b = cards.iter().find(|c| c.display_name == "AppB").unwrap();
        assert_eq!(card_a.working_set_bytes, 0);
        assert_eq!(card_b.working_set_bytes, 300 * 1024 * 1024);

        // Non-permission partial failure rolls back already-slept items and includes rollback note.
        let r1 = make_run("reg:suite:1", "SuiteOne", r"D:\Apps\SuiteOne\one.exe", vec![0x02; 12]);
        let r2 = StartupItem {
            id: "task:suite:2".to_string(),
            name: "SuiteOne Helper".to_string(),
            source: StartupSourceKind::ScheduledTask,
            command: Some(r"D:\Apps\SuiteOne\helper.exe".to_string()),
            executable_path: Some(PathBuf::from(r"D:\Apps\SuiteOne\helper.exe")),
            publisher: Some("Acme Tools".to_string()),
            enabled: true,
            protected: false,
            hive: None,
            view: None,
            location: r"\SuiteOne\Helper".to_string(),
            service_start_type: None,
            raw_approved_bytes: None,
        };
        let suite_items = vec![r1.clone(), r2.clone()];
        let suite_cards = build_optimizer_app_cards(&suite_items, &[], &[], &[], &[]);
        let backend = MockStartupBackend::new(suite_items.clone());
        backend.inject_failure(&r2.id);
        let err = sleep_optimizer_app(&backend, &suite_cards[0], &suite_items, &snaps_dir)
            .unwrap_err();
        assert!(err.to_string().contains("已回滚 1 项"));
        assert!(backend.get_item(&r1.id).unwrap().enabled);
    }
}
