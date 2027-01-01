//! Session-scoped Win32 single-instance mutex, smooth elevation/skip-UAC handoff,
//! and cross-integrity-level (Medium IL -> High IL) wake signaling for the tray host window.

use std::ffi::c_void;
use std::sync::Mutex;
use std::thread;
use std::time::{Duration, Instant};

use crate::tray::TRAY_WND_CLASS_NAME;

/// Session-scoped mutex name (`Local\`) compatible across standard and elevated contexts
/// without interfering across separate RDP/terminal sessions.
pub(crate) const SINGLE_INSTANCE_MUTEX_NAME: &str = r"Local\RCleaner_SingleInstance_v1";

/// Registered window message name sent from a duplicate launch to wake the running instance.
pub(crate) const WAKE_WINDOW_MESSAGE_NAME: &str = "RCleaner_WakeExistingInstance_v1";

/// CLI flag passed during elevation or restart handoff so the new process waits briefly
/// for the exiting instance to release the single-instance mutex.
pub const HANDOFF_LAUNCH_ARG: &str = "--rcleaner-handoff";

const ERROR_ACCESS_DENIED: u32 = 5;
const ERROR_ALREADY_EXISTS: u32 = 183;

const HANDOFF_MAX_WAIT: Duration = Duration::from_millis(3_000);
const HANDOFF_POLL_INTERVAL: Duration = Duration::from_millis(50);

const WAKE_FIND_MAX_ATTEMPTS: usize = 50;
const WAKE_FIND_RETRY_INTERVAL: Duration = Duration::from_millis(50);

const ASFW_ANY: u32 = u32::MAX;
const SMTO_NORMAL: u32 = 0x0000;
const SMTO_ABORTIFHUNG: u32 = 0x0002;
const WAKE_SEND_TIMEOUT_MS: u32 = 1_500;
const FOREGROUND_HANDOFF_MAX_WAIT: Duration = Duration::from_millis(400);
const FOREGROUND_HANDOFF_POLL_INTERVAL: Duration = Duration::from_millis(25);

static INSTANCE_MUTEX: Mutex<Option<isize>> = Mutex::new(None);

#[link(name = "kernel32")]
extern "system" {
    fn CreateMutexW(
        lp_mutex_attributes: *const c_void,
        b_initial_owner: i32,
        lp_name: *const u16,
    ) -> *mut c_void;
    fn GetLastError() -> u32;
    fn CloseHandle(h_object: *mut c_void) -> i32;
}

#[link(name = "user32")]
extern "system" {
    fn RegisterWindowMessageW(lp_string: *const u16) -> u32;
    fn FindWindowW(lp_class_name: *const u16, lp_window_name: *const u16) -> *mut c_void;
    fn GetWindowThreadProcessId(hwnd: *mut c_void, lpdw_process_id: *mut u32) -> u32;
    fn AllowSetForegroundWindow(dw_process_id: u32) -> i32;
    fn GetForegroundWindow() -> *mut c_void;
    fn SendMessageTimeoutW(
        hwnd: *mut c_void,
        msg: u32,
        wparam: usize,
        lparam: isize,
        fu_flags: u32,
        u_timeout: u32,
        lpdw_result: *mut usize,
    ) -> isize;
}

/// Result of attempting to claim the session-scoped single-instance mutex.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AcquireOutcome {
    Acquired,
    AlreadyRunning,
}

enum TryAcquireResult {
    Acquired(isize),
    AlreadyExists,
    AccessDenied,
    OtherError,
}

fn to_wide_null(text: &str) -> Vec<u16> {
    text.encode_utf16().chain(std::iter::once(0)).collect()
}

fn close_raw_handle(raw: isize) {
    if raw != 0 {
        // SAFETY: `raw` is a valid owned Win32 kernel handle previously returned by `CreateMutexW`.
        unsafe {
            let _ = CloseHandle(raw as *mut c_void);
        }
    }
}

/// Returns the registered custom Win32 message ID used to wake an existing instance.
pub(crate) fn wake_window_message_id() -> u32 {
    let msg_w = to_wide_null(WAKE_WINDOW_MESSAGE_NAME);
    // SAFETY: `msg_w` is null-terminated UTF-16 and outlives the call.
    unsafe { RegisterWindowMessageW(msg_w.as_ptr()) }
}

fn try_acquire_mutex(mutex_name: &str) -> TryAcquireResult {
    let name_w = to_wide_null(mutex_name);
    // SAFETY: `name_w` is null-terminated UTF-16; `bInitialOwner = 0` uses object existence only.
    let handle = unsafe { CreateMutexW(std::ptr::null(), 0, name_w.as_ptr()) };
    let last_err = unsafe { GetLastError() };

    if !handle.is_null() {
        if last_err == ERROR_ALREADY_EXISTS {
            // Immediately drop duplicate handle so closing the original destroys the mutex cleanly.
            close_raw_handle(handle as isize);
            TryAcquireResult::AlreadyExists
        } else {
            TryAcquireResult::Acquired(handle as isize)
        }
    } else if last_err == ERROR_ACCESS_DENIED {
        // A higher-integrity (elevated) instance already owns the named mutex in this session.
        TryAcquireResult::AccessDenied
    } else {
        TryAcquireResult::OtherError
    }
}

fn store_mutex_handle(slot: &Mutex<Option<isize>>, handle: isize) {
    let mut guard = slot.lock().unwrap_or_else(|e| e.into_inner());
    if guard.is_none() {
        *guard = Some(handle);
    } else {
        close_raw_handle(handle);
    }
}

fn acquire_mutex_with_slot(
    slot: &Mutex<Option<isize>>,
    mutex_name: &str,
    is_handoff: bool,
    max_wait: Duration,
    poll_interval: Duration,
) -> AcquireOutcome {
    {
        let guard = slot.lock().unwrap_or_else(|e| e.into_inner());
        if guard.is_some() {
            return AcquireOutcome::Acquired;
        }
    }

    let deadline = if is_handoff {
        Some(Instant::now() + max_wait)
    } else {
        None
    };

    loop {
        match try_acquire_mutex(mutex_name) {
            TryAcquireResult::Acquired(handle) => {
                store_mutex_handle(slot, handle);
                return AcquireOutcome::Acquired;
            }
            TryAcquireResult::OtherError => {
                // Fail open on unexpected OS errors so startup is never permanently blocked.
                return AcquireOutcome::Acquired;
            }
            TryAcquireResult::AlreadyExists | TryAcquireResult::AccessDenied => {
                let Some(limit) = deadline else {
                    return AcquireOutcome::AlreadyRunning;
                };
                let now = Instant::now();
                if now >= limit {
                    return AcquireOutcome::AlreadyRunning;
                }
                let remaining = limit.saturating_duration_since(now);
                thread::sleep(poll_interval.min(remaining));
            }
        }
    }
}

fn release_mutex_slot(slot: &Mutex<Option<isize>>) {
    let handle = {
        let mut guard = slot.lock().unwrap_or_else(|e| e.into_inner());
        guard.take()
    };
    if let Some(raw) = handle {
        close_raw_handle(raw);
    }
}

/// Attempts to acquire the session-scoped single-instance mutex.
///
/// When `is_handoff` is `true`, retries every 50 ms up to 3,000 ms while an exiting instance
/// releases the mutex during elevation or skip-UAC restart handoff.
pub fn acquire_single_instance(is_handoff: bool) -> AcquireOutcome {
    acquire_mutex_with_slot(
        &INSTANCE_MUTEX,
        SINGLE_INSTANCE_MUTEX_NAME,
        is_handoff,
        HANDOFF_MAX_WAIT,
        HANDOFF_POLL_INTERVAL,
    )
}

/// Releases the held single-instance mutex handle so a replacement instance can take over.
///
/// Must only be called right after a replacement launch has already succeeded or immediately
/// before process termination. Idempotent when no handle is held.
pub fn release_for_handoff() {
    release_mutex_slot(&INSTANCE_MUTEX);
}

fn wait_for_foreground_pid(target_pid: u32, max_wait: Duration, poll_interval: Duration) {
    let deadline = Instant::now() + max_wait;
    loop {
        let fg_hwnd = unsafe { GetForegroundWindow() };
        if !fg_hwnd.is_null() {
            let mut fg_pid = 0u32;
            unsafe {
                let _ = GetWindowThreadProcessId(fg_hwnd, &mut fg_pid);
            }
            if fg_pid == target_pid {
                return;
            }
        }
        let now = Instant::now();
        if now >= deadline {
            return;
        }
        let remaining = deadline.saturating_duration_since(now);
        thread::sleep(poll_interval.min(remaining));
    }
}

/// Locates the running instance's hidden tray host window, grants it foreground activation
/// permission, delivers the custom wake message synchronously with timeout (UIPI-allowed by
/// `tray.rs`), and briefly waits until the target process owns the foreground window.
pub fn notify_existing_instance() -> bool {
    let wake_msg = wake_window_message_id();
    if wake_msg == 0 {
        return false;
    }

    let class_w = to_wide_null(TRAY_WND_CLASS_NAME);
    for attempt in 0..WAKE_FIND_MAX_ATTEMPTS {
        // SAFETY: `class_w` is null-terminated UTF-16; window title is optional null.
        let hwnd = unsafe { FindWindowW(class_w.as_ptr(), std::ptr::null()) };
        if !hwnd.is_null() {
            let mut pid = 0u32;
            let mut result = 0usize;
            // SAFETY: `hwnd` is non-null and `pid`/`result` are valid stack slots.
            let delivered = unsafe {
                let _ = GetWindowThreadProcessId(hwnd, &mut pid);
                let allowed_pid = pid != 0 && AllowSetForegroundWindow(pid) != 0;
                if !allowed_pid {
                    let _ = AllowSetForegroundWindow(ASFW_ANY);
                }
                SendMessageTimeoutW(
                    hwnd,
                    wake_msg,
                    0,
                    0,
                    SMTO_ABORTIFHUNG | SMTO_NORMAL,
                    WAKE_SEND_TIMEOUT_MS,
                    &mut result,
                ) != 0
            };
            if delivered && pid != 0 {
                wait_for_foreground_pid(
                    pid,
                    FOREGROUND_HANDOFF_MAX_WAIT,
                    FOREGROUND_HANDOFF_POLL_INTERVAL,
                );
            }
            return delivered;
        }
        if attempt + 1 < WAKE_FIND_MAX_ATTEMPTS {
            thread::sleep(WAKE_FIND_RETRY_INTERVAL);
        }
    }

    false
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::sync::Arc;
    use std::time::SystemTime;

    static TEST_MUTEX_SEQ: AtomicU64 = AtomicU64::new(0);

    fn unique_test_mutex_name(tag: &str) -> String {
        let seq = TEST_MUTEX_SEQ.fetch_add(1, Ordering::Relaxed);
        let pid = std::process::id();
        let nanos = SystemTime::now()
            .duration_since(SystemTime::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        format!(r"Local\RCleaner_SI_Test_{tag}_{pid}_{seq}_{nanos}")
    }

    #[test]
    fn duplicate_acquire_returns_already_running() {
        let name = unique_test_mutex_name("dup");
        assert_ne!(name, SINGLE_INSTANCE_MUTEX_NAME);

        let slot1 = Mutex::new(None);
        let slot2 = Mutex::new(None);

        assert_eq!(
            acquire_mutex_with_slot(&slot1, &name, false, HANDOFF_MAX_WAIT, HANDOFF_POLL_INTERVAL),
            AcquireOutcome::Acquired
        );
        assert_eq!(
            acquire_mutex_with_slot(&slot2, &name, false, HANDOFF_MAX_WAIT, HANDOFF_POLL_INTERVAL),
            AcquireOutcome::AlreadyRunning
        );

        release_mutex_slot(&slot1);
        release_mutex_slot(&slot2);
    }

    #[test]
    fn release_allows_immediate_reacquire() {
        let name = unique_test_mutex_name("reacquire");
        assert_ne!(name, SINGLE_INSTANCE_MUTEX_NAME);

        let slot1 = Mutex::new(None);
        let slot2 = Mutex::new(None);

        assert_eq!(
            acquire_mutex_with_slot(&slot1, &name, false, HANDOFF_MAX_WAIT, HANDOFF_POLL_INTERVAL),
            AcquireOutcome::Acquired
        );
        assert_eq!(
            acquire_mutex_with_slot(&slot2, &name, false, HANDOFF_MAX_WAIT, HANDOFF_POLL_INTERVAL),
            AcquireOutcome::AlreadyRunning
        );

        release_mutex_slot(&slot1);
        assert_eq!(
            acquire_mutex_with_slot(&slot2, &name, false, HANDOFF_MAX_WAIT, HANDOFF_POLL_INTERVAL),
            AcquireOutcome::Acquired
        );

        release_mutex_slot(&slot2);
    }

    #[test]
    fn handoff_retry_acquires_after_delayed_release() {
        let name = unique_test_mutex_name("handoff");
        assert_ne!(name, SINGLE_INSTANCE_MUTEX_NAME);

        let holder = Arc::new(Mutex::new(None));
        assert_eq!(
            acquire_mutex_with_slot(
                &holder,
                &name,
                false,
                HANDOFF_MAX_WAIT,
                HANDOFF_POLL_INTERVAL
            ),
            AcquireOutcome::Acquired
        );

        let holder_bg = Arc::clone(&holder);
        let releaser = thread::spawn(move || {
            thread::sleep(Duration::from_millis(150));
            release_mutex_slot(&holder_bg);
        });

        let waiter = Mutex::new(None);
        let started = Instant::now();
        let outcome =
            acquire_mutex_with_slot(&waiter, &name, true, HANDOFF_MAX_WAIT, HANDOFF_POLL_INTERVAL);
        let elapsed = started.elapsed();

        releaser.join().unwrap();
        assert_eq!(outcome, AcquireOutcome::Acquired);
        assert!(elapsed >= Duration::from_millis(100));
        assert!(elapsed < HANDOFF_MAX_WAIT);

        release_mutex_slot(&waiter);
    }

    #[test]
    fn wake_window_message_id_is_in_registered_range() {
        let msg = wake_window_message_id();
        assert!(msg >= 0xC000, "expected registered message >= 0xC000, got {msg:#x}");
        assert!(msg <= 0xFFFF, "expected registered message <= 0xFFFF, got {msg:#x}");
        assert_eq!(msg, wake_window_message_id());
    }
}
