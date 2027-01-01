//! In-process memory cleaner settings persistence, threshold/interval watcher thread,
//! and Win32 global hotkey listener thread (zero resident OS services).
//!
//! All threads exist strictly for the lifetime of the running RCleaner desktop process
//! and cleanly unregister hotkeys and exit upon application shutdown.

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::sync::{mpsc, Arc, Condvar, Mutex};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use rcleaner_core::{
    atomic_write_bytes, CoreError, CoreResult, MemoryCleanOptions, MemoryCleanReport,
    MemoryCleanerBackend,
};
use serde::{Deserialize, Serialize};
use tauri::{AppHandle, Emitter};

/// Event pushed to the frontend after a background threshold/interval/hotkey memory cleanup.
pub const MEMORY_CLEANED_EVENT_NAME: &str = "rcleaner://memory-cleaned";
/// Event pushed once per session when background cleanup encounters `PERMISSION_DENIED`.
pub const MEMORY_PERMISSION_REQUIRED_EVENT_NAME: &str = "rcleaner://memory-permission-required";
/// Settings filename stored inside `app_paths.root_dir`.
pub const MEMORY_SETTINGS_FILENAME: &str = "memory_cleaner_settings.json";

pub const THRESHOLD_MIN_PERCENT: u32 = 60;
pub const THRESHOLD_MAX_PERCENT: u32 = 95;
pub const INTERVAL_MIN_MINUTES: u32 = 5;
pub const INTERVAL_MAX_MINUTES: u32 = 1440;
pub const DEFAULT_THRESHOLD_PERCENT: u32 = 80;
pub const DEFAULT_INTERVAL_MINUTES: u32 = 30;
pub const DEFAULT_HOTKEY: &str = "Ctrl+F1";
pub const MEMORY_SETTINGS_SCHEMA_VERSION: u32 = 2;

pub const THRESHOLD_BACKOFF_SECS: [u64; 3] = [180, 360, 600];
const WATCHER_POLL_INTERVAL: Duration = Duration::from_secs(2);

/// Tracks cooldown and exponential backoff (`180s -> 360s -> 600s`) for threshold auto-clean.
#[derive(Debug, Clone)]
pub(crate) struct ThresholdCooldownTracker {
    last_trigger: Option<Instant>,
    backoff_step: usize,
}

impl ThresholdCooldownTracker {
    pub(crate) fn new() -> Self {
        Self {
            last_trigger: None,
            backoff_step: 0,
        }
    }

    pub(crate) fn current_cooldown(&self) -> Duration {
        Duration::from_secs(THRESHOLD_BACKOFF_SECS[self.backoff_step.min(THRESHOLD_BACKOFF_SECS.len() - 1)])
    }

    pub(crate) fn can_trigger(&self, now: Instant) -> bool {
        self.last_trigger
            .map(|t| now.duration_since(t) >= self.current_cooldown())
            .unwrap_or(true)
    }

    pub(crate) fn on_below_threshold(&mut self) {
        self.backoff_step = 0;
    }

    pub(crate) fn record_attempt(
        &mut self,
        now: Instant,
        after_load_percent: Option<u32>,
        threshold_percent: u32,
    ) {
        self.last_trigger = Some(now);
        if after_load_percent.is_some_and(|v| v < threshold_percent) {
            self.backoff_step = 0;
        } else {
            self.backoff_step = (self.backoff_step + 1).min(THRESHOLD_BACKOFF_SECS.len() - 1);
        }
    }
}

pub const MOD_ALT: u32 = 0x0001;
pub const MOD_CONTROL: u32 = 0x0002;
pub const MOD_SHIFT: u32 = 0x0004;
pub const MOD_NOREPEAT: u32 = 0x4000;

fn default_threshold() -> u32 {
    DEFAULT_THRESHOLD_PERCENT
}

fn default_interval() -> u32 {
    DEFAULT_INTERVAL_MINUTES
}

fn default_hotkey() -> String {
    DEFAULT_HOTKEY.to_string()
}

/// Persisted configuration for physical memory cleanup automation and global hotkey.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct MemoryCleanerSettings {
    pub options: MemoryCleanOptions,
    pub auto_clean_on_threshold: bool,
    #[serde(default = "default_threshold")]
    pub threshold_percent: u32,
    pub auto_clean_on_interval: bool,
    #[serde(default = "default_interval")]
    pub interval_minutes: u32,
    pub hotkey_enabled: bool,
    #[serde(default = "default_hotkey")]
    pub hotkey: String,
    #[serde(default)]
    pub settings_schema_version: u32,
}

impl Default for MemoryCleanerSettings {
    fn default() -> Self {
        Self {
            options: MemoryCleanOptions::default(),
            auto_clean_on_threshold: false,
            threshold_percent: DEFAULT_THRESHOLD_PERCENT,
            auto_clean_on_interval: false,
            interval_minutes: DEFAULT_INTERVAL_MINUTES,
            hotkey_enabled: false,
            hotkey: DEFAULT_HOTKEY.to_string(),
            settings_schema_version: MEMORY_SETTINGS_SCHEMA_VERSION,
        }
    }
}

impl MemoryCleanerSettings {
    /// Clamps numeric ranges and normalizes blank hotkey strings to `DEFAULT_HOTKEY`.
    pub fn sanitized(&self) -> Self {
        let hotkey = self.hotkey.trim();
        Self {
            options: self.options.clone(),
            auto_clean_on_threshold: self.auto_clean_on_threshold,
            threshold_percent: self
                .threshold_percent
                .clamp(THRESHOLD_MIN_PERCENT, THRESHOLD_MAX_PERCENT),
            auto_clean_on_interval: self.auto_clean_on_interval,
            interval_minutes: self
                .interval_minutes
                .clamp(INTERVAL_MIN_MINUTES, INTERVAL_MAX_MINUTES),
            hotkey_enabled: self.hotkey_enabled,
            hotkey: if hotkey.is_empty() {
                DEFAULT_HOTKEY.to_string()
            } else {
                hotkey.to_string()
            },
            settings_schema_version: self
                .settings_schema_version
                .max(MEMORY_SETTINGS_SCHEMA_VERSION),
        }
    }
}

/// Event payload emitted on `rcleaner://memory-cleaned`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MemoryCleanedEventPayload {
    pub trigger: String,
    pub report: MemoryCleanReport,
}

pub fn memory_settings_path(root_dir: &Path) -> PathBuf {
    root_dir.join(MEMORY_SETTINGS_FILENAME)
}

/// Loads settings from disk, migrating legacy disabled `60%` defaults to `80%` (`schema v2`),
/// and gracefully returning defaults if missing or corrupted.
pub fn load_memory_settings(path: &Path) -> MemoryCleanerSettings {
    let Ok(bytes) = fs::read(path) else {
        return MemoryCleanerSettings::default();
    };
    let Ok(mut raw) = serde_json::from_slice::<MemoryCleanerSettings>(&bytes) else {
        return MemoryCleanerSettings::default();
    };
    let needs_migration = raw.settings_schema_version < MEMORY_SETTINGS_SCHEMA_VERSION;
    if needs_migration
        && !raw.auto_clean_on_threshold
        && raw.threshold_percent == THRESHOLD_MIN_PERCENT
    {
        raw.threshold_percent = DEFAULT_THRESHOLD_PERCENT;
    }
    let clean = raw.sanitized();
    if needs_migration {
        let _ = save_memory_settings_atomic(path, &clean);
    }
    clean
}

/// Atomically writes sanitized settings to disk using `rcleaner_core::atomic_write_bytes`.
pub fn save_memory_settings_atomic(
    path: &Path,
    settings: &MemoryCleanerSettings,
) -> CoreResult<MemoryCleanerSettings> {
    let clean = settings.sanitized();
    let payload = serde_json::to_vec_pretty(&clean)?;
    atomic_write_bytes(path, &payload)?;
    Ok(clean)
}

/// Parses a hotkey specification such as `"Ctrl+F1"` or `"Ctrl+Shift+M"` into `(modifiers, vk)`.
/// Rejects empty inputs, unknown keys, duplicate modifiers/keys, and bare keys without modifiers.
pub fn parse_hotkey(spec: &str) -> Option<(u32, u32)> {
    let trimmed = spec.trim();
    if trimmed.is_empty() {
        return None;
    }

    let mut modifiers = 0u32;
    let mut main_vk: Option<u32> = None;

    for raw_part in trimmed.split('+') {
        let token = raw_part.trim();
        if token.is_empty() {
            return None;
        }
        let low = token.to_ascii_lowercase();
        match low.as_str() {
            "ctrl" | "control" => {
                if (modifiers & MOD_CONTROL) != 0 {
                    return None;
                }
                modifiers |= MOD_CONTROL;
            }
            "alt" => {
                if (modifiers & MOD_ALT) != 0 {
                    return None;
                }
                modifiers |= MOD_ALT;
            }
            "shift" => {
                if (modifiers & MOD_SHIFT) != 0 {
                    return None;
                }
                modifiers |= MOD_SHIFT;
            }
            _ => {
                if main_vk.is_some() {
                    return None;
                }
                let vk = parse_main_vk(&low)?;
                main_vk = Some(vk);
            }
        }
    }

    if modifiers == 0 {
        return None;
    }
    Some((modifiers, main_vk?))
}

fn parse_main_vk(lower_key: &str) -> Option<u32> {
    if let Some(rest) = lower_key.strip_prefix('f') {
        if let Ok(num) = rest.parse::<u32>() {
            if (1..=12).contains(&num) {
                // VK_F1..=VK_F12 => 0x70..=0x7B
                return Some(0x70 + (num - 1));
            }
        }
    }
    if lower_key.len() == 1 {
        let b = lower_key.as_bytes()[0];
        if b.is_ascii_lowercase() {
            // VK_A..=VK_Z => 0x41..=0x5A
            return Some(u32::from(b.to_ascii_uppercase()));
        }
        if b.is_ascii_digit() {
            // VK_0..=VK_9 => 0x30..=0x39
            return Some(u32::from(b));
        }
    }
    None
}

mod win_hotkey_ffi {
    use core::ffi::c_void;

    pub const WM_HOTKEY: u32 = 0x0312;
    pub const WM_QUIT: u32 = 0x0012;
    pub const WM_APP_RELOAD_HOTKEY: u32 = 0x8001;
    pub const PM_NOREMOVE: u32 = 0x0000;
    pub const HOTKEY_ID_PRIMARY: i32 = 0x5243;
    pub const HOTKEY_ID_ALT: i32 = 0x5244;

    #[repr(C)]
    #[derive(Default, Copy, Clone)]
    pub struct Point {
        pub x: i32,
        pub y: i32,
    }

    #[repr(C)]
    #[derive(Default, Copy, Clone)]
    pub struct Msg {
        pub hwnd: *mut c_void,
        pub message: u32,
        pub wparam: usize,
        pub lparam: isize,
        pub time: u32,
        pub pt: Point,
        pub lprivate: u32,
    }

    #[link(name = "user32")]
    extern "system" {
        pub fn RegisterHotKey(hwnd: *mut c_void, id: i32, fs_modifiers: u32, vk: u32) -> i32;
        pub fn UnregisterHotKey(hwnd: *mut c_void, id: i32) -> i32;
        pub fn GetMessageW(
            lp_msg: *mut Msg,
            hwnd: *mut c_void,
            w_msg_filter_min: u32,
            w_msg_filter_max: u32,
        ) -> i32;
        pub fn PeekMessageW(
            lp_msg: *mut Msg,
            hwnd: *mut c_void,
            w_msg_filter_min: u32,
            w_msg_filter_max: u32,
            w_remove_msg: u32,
        ) -> i32;
        pub fn PostThreadMessageW(id_thread: u32, msg: u32, wparam: usize, lparam: isize) -> i32;
    }

    #[link(name = "kernel32")]
    extern "system" {
        pub fn GetCurrentThreadId() -> u32;
        pub fn GetLastError() -> u32;
    }
}

struct ReloadRequest {
    binding: Option<(u32, u32)>,
    reply: mpsc::SyncSender<CoreResult<()>>,
}

struct WorkerShared {
    settings: Mutex<MemoryCleanerSettings>,
    stop_flag: Mutex<bool>,
    stop_cv: Condvar,
    stop_requested: AtomicBool,
    clean_in_flight: Arc<AtomicBool>,
    permission_notified: AtomicBool,
    permission_denied_was_elevated: AtomicBool,
    pending_reload: Mutex<Option<ReloadRequest>>,
}

enum CleanRunOutcome {
    SkippedBusy,
    SkippedNoOptions,
    Completed(Box<MemoryCleanReport>),
    Failed,
}

fn run_background_clean(
    app: &AppHandle,
    backend: &Arc<dyn MemoryCleanerBackend>,
    shared: &Arc<WorkerShared>,
    trigger: &'static str,
) -> CleanRunOutcome {
    if shared
        .clean_in_flight
        .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
        .is_err()
    {
        return CleanRunOutcome::SkippedBusy;
    }
    struct InFlightGuard<'a>(&'a AtomicBool);
    impl Drop for InFlightGuard<'_> {
        fn drop(&mut self) {
            self.0.store(false, Ordering::Release);
        }
    }
    let _guard = InFlightGuard(&shared.clean_in_flight);

    let options = shared
        .settings
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .options
        .clone();
    if !options.any_selected() {
        return CleanRunOutcome::SkippedNoOptions;
    }

    match backend.clean_memory(&options) {
        Ok(report) => {
            shared.permission_notified.store(false, Ordering::Release);
            let _ = app.emit(
                MEMORY_CLEANED_EVENT_NAME,
                MemoryCleanedEventPayload {
                    trigger: trigger.to_string(),
                    report: report.clone(),
                },
            );
            CleanRunOutcome::Completed(Box::new(report))
        }
        Err(err) if err.is_permission_denied() => {
            shared
                .permission_denied_was_elevated
                .store(crate::privilege::is_current_process_elevated(), Ordering::Release);
            if !shared.permission_notified.swap(true, Ordering::AcqRel) {
                let _ = app.emit(
                    MEMORY_PERMISSION_REQUIRED_EVENT_NAME,
                    serde_json::json!({ "trigger": trigger }),
                );
            }
            CleanRunOutcome::Failed
        }
        Err(_) => {
            // Transient background cleanup errors must not spam popups.
            CleanRunOutcome::Failed
        }
    }
}

/// Process-scoped handle owning the threshold/interval watcher and global hotkey threads.
pub struct MemoryWorkerHandle {
    shared: Arc<WorkerShared>,
    hotkey_thread_id: Arc<AtomicU32>,
    watcher_join: Option<JoinHandle<()>>,
    hotkey_join: Option<JoinHandle<()>>,
}

impl MemoryWorkerHandle {
    /// Spawns both lightweight in-process background threads sharing `clean_in_flight` with
    /// manual and tray-triggered memory cleanups.
    pub fn start(
        app: AppHandle,
        backend: Arc<dyn MemoryCleanerBackend>,
        clean_in_flight: Arc<AtomicBool>,
        initial_settings: MemoryCleanerSettings,
    ) -> Self {
        let initial = initial_settings.sanitized();
        let shared = Arc::new(WorkerShared {
            settings: Mutex::new(initial.clone()),
            stop_flag: Mutex::new(false),
            stop_cv: Condvar::new(),
            stop_requested: AtomicBool::new(false),
            clean_in_flight,
            permission_notified: AtomicBool::new(false),
            permission_denied_was_elevated: AtomicBool::new(false),
            pending_reload: Mutex::new(None),
        });
        let hotkey_thread_id = Arc::new(AtomicU32::new(0));

        let watcher_shared = Arc::clone(&shared);
        let watcher_backend = Arc::clone(&backend);
        let watcher_app = app.clone();
        let watcher_join = thread::spawn(move || {
            let mut threshold_tracker = ThresholdCooldownTracker::new();
            let mut last_interval_clean = Instant::now();
            let mut prev_interval_enabled = initial.auto_clean_on_interval;
            let mut prev_interval_minutes = initial.interval_minutes;
            let mut prev_threshold_enabled = initial.auto_clean_on_threshold;
            let mut prev_threshold_percent = initial.threshold_percent;

            loop {
                let stop_now = {
                    let guard = watcher_shared
                        .stop_flag
                        .lock()
                        .unwrap_or_else(|e| e.into_inner());
                    if *guard {
                        true
                    } else {
                        let (guard, _) = watcher_shared
                            .stop_cv
                            .wait_timeout(guard, WATCHER_POLL_INTERVAL)
                            .unwrap_or_else(|e| e.into_inner());
                        *guard
                    }
                };
                if stop_now {
                    break;
                }

                let cur = watcher_shared
                    .settings
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .clone();

                if cur.auto_clean_on_interval != prev_interval_enabled
                    || cur.interval_minutes != prev_interval_minutes
                {
                    prev_interval_enabled = cur.auto_clean_on_interval;
                    prev_interval_minutes = cur.interval_minutes;
                    last_interval_clean = Instant::now();
                }

                if cur.auto_clean_on_threshold != prev_threshold_enabled
                    || cur.threshold_percent != prev_threshold_percent
                {
                    prev_threshold_enabled = cur.auto_clean_on_threshold;
                    prev_threshold_percent = cur.threshold_percent;
                    threshold_tracker = ThresholdCooldownTracker::new();
                }

                if watcher_shared.permission_notified.load(Ordering::Acquire) {
                    let was_elev = watcher_shared
                        .permission_denied_was_elevated
                        .load(Ordering::Acquire);
                    if !was_elev && crate::privilege::is_current_process_elevated() {
                        watcher_shared
                            .permission_notified
                            .store(false, Ordering::Release);
                    } else {
                        continue;
                    }
                }

                let now = Instant::now();
                if cur.auto_clean_on_interval
                    && now.duration_since(last_interval_clean)
                        >= Duration::from_secs(u64::from(cur.interval_minutes) * 60)
                {
                    last_interval_clean = now;
                    match run_background_clean(
                        &watcher_app,
                        &watcher_backend,
                        &watcher_shared,
                        "interval",
                    ) {
                        CleanRunOutcome::Completed(_) | CleanRunOutcome::Failed => {
                            continue;
                        }
                        CleanRunOutcome::SkippedBusy | CleanRunOutcome::SkippedNoOptions => {
                            // Still evaluate threshold check on the same tick.
                        }
                    }
                }

                if cur.auto_clean_on_threshold {
                    if let Ok(snap) = watcher_backend.query_snapshot() {
                        if snap.memory_load_percent < cur.threshold_percent {
                            threshold_tracker.on_below_threshold();
                        } else if threshold_tracker.can_trigger(now) {
                            match run_background_clean(
                                &watcher_app,
                                &watcher_backend,
                                &watcher_shared,
                                "threshold",
                            ) {
                                CleanRunOutcome::SkippedBusy
                                | CleanRunOutcome::SkippedNoOptions => {
                                    // Do not advance backoff when skipped due to concurrent clean.
                                }
                                CleanRunOutcome::Completed(report) => {
                                    threshold_tracker.record_attempt(
                                        now,
                                        Some(report.after.memory_load_percent),
                                        cur.threshold_percent,
                                    );
                                }
                                CleanRunOutcome::Failed => {
                                    threshold_tracker.record_attempt(
                                        now,
                                        None,
                                        cur.threshold_percent,
                                    );
                                }
                            }
                        }
                    }
                }
            }
        });

        let (tid_tx, tid_rx) = mpsc::sync_channel::<u32>(1);
        let hk_shared = Arc::clone(&shared);
        let hk_backend = Arc::clone(&backend);
        let hk_app = app;
        let hk_tid_store = Arc::clone(&hotkey_thread_id);
        let hk_initial_binding = if initial.hotkey_enabled {
            parse_hotkey(&initial.hotkey)
        } else {
            None
        };

        let hotkey_join = thread::spawn(move || {
            use core::ptr::null_mut;
            use win_hotkey_ffi::*;

            struct TidClearGuard(Arc<AtomicU32>);
            impl Drop for TidClearGuard {
                fn drop(&mut self) {
                    self.0.store(0, Ordering::SeqCst);
                }
            }
            let _tid_guard = TidClearGuard(Arc::clone(&hk_tid_store));

            let mut msg = Msg::default();
            // Force creation of the Win32 message queue before sharing thread ID.
            let tid = unsafe {
                let _ = PeekMessageW(&mut msg, null_mut(), 0, 0, PM_NOREMOVE);
                GetCurrentThreadId()
            };
            hk_tid_store.store(tid, Ordering::SeqCst);
            // Check stop_requested AFTER publishing tid so startup timeouts can never deadlock.
            if hk_shared.stop_requested.load(Ordering::SeqCst) {
                let _ = tid_tx.send(0);
                return;
            }
            let _ = tid_tx.send(tid);

            let mut active_id: Option<i32> = None;
            let mut active_binding: Option<(u32, u32)> = None;
            if let Some((mods, vk)) = hk_initial_binding {
                if unsafe { RegisterHotKey(null_mut(), HOTKEY_ID_PRIMARY, mods | MOD_NOREPEAT, vk) }
                    != 0
                {
                    active_id = Some(HOTKEY_ID_PRIMARY);
                    active_binding = Some((mods, vk));
                }
            }

            loop {
                let gm = unsafe { GetMessageW(&mut msg, null_mut(), 0, 0) };
                if gm <= 0 || msg.message == WM_QUIT {
                    break;
                }
                if msg.message == WM_HOTKEY
                    && active_id.is_some_and(|id| msg.wparam == id as usize)
                {
                    let app_c = hk_app.clone();
                    let backend_c = Arc::clone(&hk_backend);
                    let shared_c = Arc::clone(&hk_shared);
                    thread::spawn(move || {
                        let _ = run_background_clean(&app_c, &backend_c, &shared_c, "hotkey");
                    });
                } else if msg.message == WM_APP_RELOAD_HOTKEY {
                    let req_opt = hk_shared
                        .pending_reload
                        .lock()
                        .unwrap_or_else(|e| e.into_inner())
                        .take();
                    if let Some(req) = req_opt {
                        if req.binding == active_binding && (req.binding.is_none() || active_id.is_some())
                        {
                            let _ = req.reply.send(Ok(()));
                            continue;
                        }
                        match req.binding {
                            None => {
                                if let Some(old_id) = active_id.take() {
                                    unsafe {
                                        let _ = UnregisterHotKey(null_mut(), old_id);
                                    }
                                }
                                active_binding = None;
                                let _ = req.reply.send(Ok(()));
                            }
                            Some((mods, vk)) => {
                                // Atomic swap: register alternate ID first; only unregister old on success.
                                let next_id = if active_id == Some(HOTKEY_ID_PRIMARY) {
                                    HOTKEY_ID_ALT
                                } else {
                                    HOTKEY_ID_PRIMARY
                                };
                                if unsafe {
                                    RegisterHotKey(null_mut(), next_id, mods | MOD_NOREPEAT, vk)
                                } != 0
                                {
                                    if let Some(old_id) = active_id.replace(next_id) {
                                        unsafe {
                                            let _ = UnregisterHotKey(null_mut(), old_id);
                                        }
                                    }
                                    active_binding = Some((mods, vk));
                                    let _ = req.reply.send(Ok(()));
                                } else {
                                    let code = unsafe { GetLastError() };
                                    let _ = req.reply.send(Err(CoreError::Win32 {
                                        api: "RegisterHotKey",
                                        code,
                                        message: "全局快捷键已被其他程序占用，请更换其他组合键"
                                            .to_string(),
                                    }));
                                }
                            }
                        }
                    }
                }
            }

            if let Some(old_id) = active_id {
                unsafe {
                    let _ = UnregisterHotKey(null_mut(), old_id);
                }
            }
        });

        let _ = tid_rx.recv_timeout(Duration::from_secs(2));

        Self {
            shared,
            hotkey_thread_id,
            watcher_join: Some(watcher_join),
            hotkey_join: Some(hotkey_join),
        }
    }

    /// Dynamically applies updated settings and rebinds the global hotkey (returning any
    /// conflict error synchronously so broken hotkeys are never persisted).
    pub fn update_settings(&self, next: MemoryCleanerSettings) -> CoreResult<()> {
        let clean = next.sanitized();
        let target_binding = if clean.hotkey_enabled {
            let parsed = parse_hotkey(&clean.hotkey).ok_or_else(|| {
                CoreError::Other(
                    "快捷键格式无效，请使用 Ctrl / Alt / Shift 搭配 F1-F12 或字母/数字"
                        .to_string(),
                )
            })?;
            Some(parsed)
        } else {
            None
        };

        let tid = self.hotkey_thread_id.load(Ordering::Acquire);
        if tid == 0 {
            if clean.hotkey_enabled {
                return Err(CoreError::Other(
                    "全局快捷键监听线程未就绪，无法启用快捷键，请重启程序后重试".to_string(),
                ));
            }
        } else {
            let (tx, rx) = mpsc::sync_channel::<CoreResult<()>>(1);
            {
                let mut slot = self
                    .shared
                    .pending_reload
                    .lock()
                    .unwrap_or_else(|e| e.into_inner());
                *slot = Some(ReloadRequest {
                    binding: target_binding,
                    reply: tx,
                });
            }
            let posted = unsafe {
                win_hotkey_ffi::PostThreadMessageW(
                    tid,
                    win_hotkey_ffi::WM_APP_RELOAD_HOTKEY,
                    0,
                    0,
                )
            };
            if posted == 0 {
                let _ = self
                    .shared
                    .pending_reload
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .take();
                return Err(CoreError::Other("快捷键监听线程未响应，请重试".to_string()));
            }
            match rx.recv_timeout(Duration::from_secs(2)) {
                Ok(res) => res?,
                Err(_) => {
                    return Err(CoreError::Other("更新全局快捷键超时，请重试".to_string()));
                }
            }
        }

        {
            let mut settings = self
                .shared
                .settings
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            *settings = clean;
        }
        self.shared
            .permission_notified
            .store(false, Ordering::Release);
        self.shared.stop_cv.notify_all();
        Ok(())
    }

    /// Stops both background threads and ensures the global hotkey is unregistered.
    pub fn stop(&mut self) {
        self.shared.stop_requested.store(true, Ordering::SeqCst);
        {
            let mut stop = self
                .shared
                .stop_flag
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            if *stop {
                return;
            }
            *stop = true;
        }
        self.shared.stop_cv.notify_all();

        let tid = self.hotkey_thread_id.swap(0, Ordering::SeqCst);
        if tid != 0 {
            unsafe {
                let _ = win_hotkey_ffi::PostThreadMessageW(tid, win_hotkey_ffi::WM_QUIT, 0, 0);
            }
        }

        if let Some(j) = self.watcher_join.take() {
            let _ = j.join();
        }
        if let Some(j) = self.hotkey_join.take() {
            let _ = j.join();
        }
    }
}

impl Drop for MemoryWorkerHandle {
    fn drop(&mut self) {
        self.stop();
    }
}
