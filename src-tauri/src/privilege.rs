//! Privilege inspection (`TokenElevation` + aligned integrity level) and UAC relaunch helper.

use std::sync::atomic::{AtomicBool, Ordering};

use rcleaner_core::{CoreError, CoreResult};
use serde::{Deserialize, Serialize};
use tauri::{AppHandle, Manager};

use crate::icon_util::ComGuard;
use crate::state::AppState;

static RELAUNCH_IN_FLIGHT: AtomicBool = AtomicBool::new(false);

pub const PENDING_ACTION_ARG_PREFIX: &str = "--pending-action=";
pub const PENDING_ACTION_ENABLE_SKIP_UAC: &str = "enable-skip-uac";
pub const PENDING_ACTION_DISABLE_SKIP_UAC: &str = "disable-skip-uac";

/// Strictly validates an optional post-elevation pending action against the allowlist.
pub fn validate_pending_action(raw: &str) -> CoreResult<&'static str> {
    match raw.trim() {
        PENDING_ACTION_ENABLE_SKIP_UAC => Ok(PENDING_ACTION_ENABLE_SKIP_UAC),
        PENDING_ACTION_DISABLE_SKIP_UAC => Ok(PENDING_ACTION_DISABLE_SKIP_UAC),
        other => Err(CoreError::Other(format!("不支持的启动参数：{other}"))),
    }
}

/// Extracts a whitelisted `--pending-action=<action>` from process CLI arguments.
pub fn parse_pending_action_from_args<I, S>(args: I) -> Option<&'static str>
where
    I: IntoIterator<Item = S>,
    S: AsRef<str>,
{
    for arg in args {
        if let Some(rest) = arg.as_ref().strip_prefix(PENDING_ACTION_ARG_PREFIX) {
            if let Ok(valid) = validate_pending_action(rest) {
                return Some(valid);
            }
        }
    }
    None
}

/// Current process privilege summary returned to the frontend.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PrivilegeStatus {
    pub is_elevated: bool,
    pub integrity_level: String,
}

/// Convenience helper returning whether the current process token is elevated.
pub fn is_current_process_elevated() -> bool {
    query_privilege_status()
        .map(|s| s.is_elevated)
        .unwrap_or(false)
}

/// Reads the current process elevation state and mandatory integrity level without mutating host state.
pub fn query_privilege_status() -> CoreResult<PrivilegeStatus> {
    use windows::Win32::Foundation::{
        CloseHandle, GetLastError, ERROR_INSUFFICIENT_BUFFER, HANDLE,
    };
    use windows::Win32::Security::{
        GetSidSubAuthority, GetSidSubAuthorityCount, GetTokenInformation, IsValidSid,
        TokenElevation, TokenIntegrityLevel, TOKEN_ELEVATION, TOKEN_MANDATORY_LABEL, TOKEN_QUERY,
    };
    use windows::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};

    struct HandleGuard(HANDLE);
    impl Drop for HandleGuard {
        fn drop(&mut self) {
            if !self.0.is_invalid() {
                // SAFETY: sole owner of a valid token handle.
                unsafe {
                    let _ = CloseHandle(self.0);
                }
            }
        }
    }

    let mut token = HANDLE::default();
    // SAFETY: queries the current pseudo-process handle for read-only token inspection.
    unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) }.map_err(|e| {
        CoreError::Win32 {
            api: "OpenProcessToken",
            code: e.code().0 as u32,
            message: e.message(),
        }
    })?;
    let guard = HandleGuard(token);

    let mut elevation = TOKEN_ELEVATION::default();
    let mut returned = 0u32;
    // SAFETY: buffer matches `TOKEN_ELEVATION` size and `guard.0` is valid.
    unsafe {
        GetTokenInformation(
            guard.0,
            TokenElevation,
            Some((&mut elevation as *mut TOKEN_ELEVATION).cast()),
            std::mem::size_of::<TOKEN_ELEVATION>() as u32,
            &mut returned,
        )
    }
    .map_err(|e| CoreError::Win32 {
        api: "GetTokenInformation(TokenElevation)",
        code: e.code().0 as u32,
        message: e.message(),
    })?;
    let is_elevated = elevation.TokenIsElevated != 0;

    let mut needed = 0u32;
    let probe = unsafe {
        GetTokenInformation(guard.0, TokenIntegrityLevel, None, 0, &mut needed)
    };
    let probe_err = unsafe { GetLastError() };

    let integrity_level = if probe.is_err()
        && probe_err == ERROR_INSUFFICIENT_BUFFER
        && needed >= std::mem::size_of::<TOKEN_MANDATORY_LABEL>() as u32
    {
        // Use 8-byte-aligned `Vec<u64>` backing for `TOKEN_MANDATORY_LABEL`.
        let words_len = (needed as usize).div_ceil(std::mem::size_of::<u64>());
        let mut buf: Vec<u64> = vec![0u64; words_len];
        let buf_bytes = (buf.len() * std::mem::size_of::<u64>()) as u32;
        let res = unsafe {
            GetTokenInformation(
                guard.0,
                TokenIntegrityLevel,
                Some(buf.as_mut_ptr().cast()),
                buf_bytes,
                &mut needed,
            )
        };
        if res.is_ok() {
            // SAFETY: `buf` is 8-byte aligned and large enough for `TOKEN_MANDATORY_LABEL`.
            let label = unsafe { &*(buf.as_ptr().cast::<TOKEN_MANDATORY_LABEL>()) };
            let sid = label.Label.Sid;
            if !sid.0.is_null() && unsafe { IsValidSid(sid).as_bool() } {
                let count_ptr = unsafe { GetSidSubAuthorityCount(sid) };
                let count = if count_ptr.is_null() {
                    0
                } else {
                    unsafe { *count_ptr as u32 }
                };
                if count > 0 {
                    let rid_ptr = unsafe { GetSidSubAuthority(sid, count - 1) };
                    let rid = if rid_ptr.is_null() {
                        0
                    } else {
                        unsafe { *rid_ptr }
                    };
                    integrity_label_from_rid(rid).to_string()
                } else {
                    fallback_integrity(is_elevated).to_string()
                }
            } else {
                fallback_integrity(is_elevated).to_string()
            }
        } else {
            fallback_integrity(is_elevated).to_string()
        }
    } else {
        fallback_integrity(is_elevated).to_string()
    };

    Ok(PrivilegeStatus {
        is_elevated,
        integrity_level,
    })
}

fn integrity_label_from_rid(rid: u32) -> &'static str {
    if rid >= 0x4000 {
        "system"
    } else if rid >= 0x3000 {
        "high"
    } else if rid >= 0x2000 {
        "medium"
    } else if rid >= 0x1000 {
        "low"
    } else {
        "untrusted"
    }
}

fn fallback_integrity(is_elevated: bool) -> &'static str {
    if is_elevated {
        "high"
    } else {
        "medium"
    }
}

fn quote_windows_arg(arg: &str) -> String {
    if !arg.is_empty() && !arg.chars().any(|c| c == ' ' || c == '\t' || c == '"') {
        return arg.to_string();
    }
    let mut out = String::with_capacity(arg.len() + 2);
    out.push('"');
    let mut backslashes = 0usize;
    for ch in arg.chars() {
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

fn build_forwarded_args_string(pending_action: Option<&'static str>) -> Option<String> {
    let mut args: Vec<String> = std::env::args_os()
        .skip(1)
        .filter(|os| {
            let s = os.to_string_lossy();
            s != rcleaner_core::SKIP_UAC_LAUNCH_ARG
                && s != crate::single_instance::HANDOFF_LAUNCH_ARG
                && !s.starts_with(PENDING_ACTION_ARG_PREFIX)
                && !s.contains(['\r', '\n', '\0'])
        })
        .map(|os| quote_windows_arg(&os.to_string_lossy()))
        .collect();
    args.push(crate::single_instance::HANDOFF_LAUNCH_ARG.to_string());
    if let Some(action) = pending_action {
        args.push(format!("{PENDING_ACTION_ARG_PREFIX}{action}"));
    }
    if args.is_empty() {
        None
    } else {
        Some(args.join(" "))
    }
}

/// Relaunches the current executable using `ShellExecuteExW("runas")` with parent HWND, STA COM
/// init, forwarded CLI arguments (plus optional whitelisted `--pending-action`), hotkey release
/// prior to spawning the elevated instance, re-entry guard, `WaitForInputIdle`, and graceful task
/// cancellation before exiting the old non-elevated instance.
pub fn relaunch_as_admin_impl(
    app: &AppHandle,
    state: &AppState,
    pending_action: Option<&str>,
) -> CoreResult<()> {
    use std::os::windows::ffi::OsStrExt;
    use windows::core::PCWSTR;
    use windows::Win32::Foundation::{CloseHandle, GetLastError, ERROR_CANCELLED, HWND};
    use windows::Win32::System::Threading::WaitForInputIdle;
    use windows::Win32::UI::Shell::{
        ShellExecuteExW, SEE_MASK_FLAG_NO_UI, SEE_MASK_NOCLOSEPROCESS, SHELLEXECUTEINFOW,
    };
    use windows::Win32::UI::WindowsAndMessaging::SW_SHOWNORMAL;

    struct InFlightGuard {
        armed: bool,
    }
    impl Drop for InFlightGuard {
        fn drop(&mut self) {
            if self.armed {
                RELAUNCH_IN_FLIGHT.store(false, Ordering::Release);
            }
        }
    }

    struct WorkerRestoreGuard<'a> {
        app: &'a AppHandle,
        state: &'a AppState,
        armed: bool,
    }
    impl Drop for WorkerRestoreGuard<'_> {
        fn drop(&mut self) {
            if self.armed && !self.state.force_exit_requested.load(Ordering::SeqCst) {
                self.state.start_memory_worker(self.app.clone());
                self.state.start_tray(self.app.clone());
            }
        }
    }

    let validated_action = match pending_action.map(str::trim).filter(|s| !s.is_empty()) {
        Some(raw) => Some(validate_pending_action(raw)?),
        None => None,
    };

    if query_privilege_status()?.is_elevated {
        return Ok(());
    }

    if RELAUNCH_IN_FLIGHT
        .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
        .is_err()
    {
        return Err(CoreError::Win32 {
            api: "ShellExecuteExW(runas)",
            code: 0,
            message: "relaunch request is already in progress".to_string(),
        });
    }
    let mut flight_guard = InFlightGuard { armed: true };
    let _com = ComGuard::new();

    let exe = std::env::current_exe()?;
    let exe_w: Vec<u16> = exe
        .as_os_str()
        .encode_wide()
        .chain(std::iter::once(0))
        .collect();
    let verb_w: Vec<u16> = "runas".encode_utf16().chain(std::iter::once(0)).collect();
    let params_w: Option<Vec<u16>> = build_forwarded_args_string(validated_action)
        .map(|s| s.encode_utf16().chain(std::iter::once(0)).collect());
    let dir_w: Option<Vec<u16>> = exe.parent().map(|p| {
        p.as_os_str()
            .encode_wide()
            .chain(std::iter::once(0))
            .collect()
    });

    let parent_hwnd = app
        .get_webview_window("main")
        .and_then(|w| w.hwnd().ok())
        .map(|h| HWND(h.0))
        .unwrap_or_default();

    let mut sei = SHELLEXECUTEINFOW {
        cbSize: std::mem::size_of::<SHELLEXECUTEINFOW>() as u32,
        fMask: SEE_MASK_NOCLOSEPROCESS | SEE_MASK_FLAG_NO_UI,
        hwnd: parent_hwnd,
        lpVerb: PCWSTR(verb_w.as_ptr()),
        lpFile: PCWSTR(exe_w.as_ptr()),
        lpParameters: params_w
            .as_deref()
            .map(|s| PCWSTR(s.as_ptr()))
            .unwrap_or(PCWSTR::null()),
        lpDirectory: dir_w
            .as_deref()
            .map(|s| PCWSTR(s.as_ptr()))
            .unwrap_or(PCWSTR::null()),
        nShow: SW_SHOWNORMAL.0,
        ..Default::default()
    };

    // Release the global hotkey and tray icon before launching the elevated process so
    // registration succeeds and zero ghost tray icons remain.
    state.stop_tray();
    state.stop_memory_worker();
    let mut restore_guard = WorkerRestoreGuard {
        app,
        state,
        armed: true,
    };

    // SAFETY: all wide strings outlive `ShellExecuteExW`, and `cbSize` matches `SHELLEXECUTEINFOW`.
    if unsafe { ShellExecuteExW(&mut sei) }.is_err() {
        let last_err = unsafe { GetLastError() };
        if last_err == ERROR_CANCELLED {
            return Err(CoreError::Cancelled);
        }
        let code = last_err.0;
        if code == 5 {
            return Err(CoreError::Win32 {
                api: "ShellExecuteExW(runas)",
                code: 5,
                message: "UAC elevation was denied".to_string(),
            });
        }
        return Err(CoreError::Win32 {
            api: "ShellExecuteExW(runas)",
            code,
            message: format!("failed to launch elevated instance (code {code})"),
        });
    }

    restore_guard.armed = false;
    // Release the single-instance mutex only after `ShellExecuteExW("runas")` succeeds so the
    // elevated child acquires immediately while UAC cancellation never drops the lock.
    crate::single_instance::release_for_handoff();

    if !sei.hProcess.is_invalid() {
        // Wait briefly for the elevated instance to initialize its message loop before exiting.
        unsafe {
            let _ = WaitForInputIdle(sei.hProcess, 1_500);
            let _ = CloseHandle(sei.hProcess);
        }
    }

    state.force_exit_requested.store(true, Ordering::SeqCst);
    state.cancel_all_tasks();
    flight_guard.armed = false;
    app.exit(0);
    Ok(())
}
