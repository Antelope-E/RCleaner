//! Strict-whitelist browser closing utilities (graceful `WM_CLOSE` first, optional force kill).
//!
//! Only `chrome.exe`, `msedge.exe`, `brave.exe`, and `firefox.exe` may ever be targeted.
//! Any other process name or arbitrary PID input is rejected with `CoreError::ProtectedTarget`.
//! Force-termination re-verifies process creation time and image filename on the opened handle
//! to eliminate PID-reuse kill risks, and reports UIPI `ERROR_ACCESS_DENIED` browsers explicitly.

use rcleaner_core::{CoreError, CoreResult};
use serde::{Deserialize, Serialize};

/// Outcome returned by `close_browsers_gracefully`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CloseBrowserReport {
    pub closed_browsers: Vec<String>,
    pub still_running: Vec<String>,
    pub terminated_pids: usize,
    pub used_force: bool,
    #[serde(default)]
    pub access_denied_browsers: Vec<String>,
}

/// Strictly maps a supported browser display name or exact executable name to its canonical
/// whitelisted executable filename. Returns `None` for any non-browser name.
pub fn map_browser_name_to_exe(name: &str) -> Option<&'static str> {
    match name.trim().to_ascii_lowercase().as_str() {
        "google chrome" | "chrome" | "chrome.exe" => Some("chrome.exe"),
        "microsoft edge" | "edge" | "msedge" | "msedge.exe" => Some("msedge.exe"),
        "brave" | "brave browser" | "brave.exe" => Some("brave.exe"),
        "mozilla firefox" | "firefox" | "firefox.exe" => Some("firefox.exe"),
        _ => None,
    }
}

fn canonical_display_name(exe: &str) -> &'static str {
    match exe {
        "chrome.exe" => "Google Chrome",
        "msedge.exe" => "Microsoft Edge",
        "brave.exe" => "Brave",
        "firefox.exe" => "Mozilla Firefox",
        _ => "Unknown",
    }
}

/// Validates and deduplicates requested browser targets against the strict four-browser whitelist.
pub fn validate_browser_targets(
    browser_names: &[String],
) -> CoreResult<Vec<(&'static str, &'static str)>> {
    let mut targets: Vec<(&'static str, &'static str)> = Vec::new();
    for raw in browser_names {
        let trimmed = raw.trim();
        let Some(exe) = map_browser_name_to_exe(trimmed) else {
            return Err(CoreError::ProtectedTarget {
                target: raw.clone(),
                reason: "仅允许关闭受支持的浏览器进程（Chrome / Edge / Brave / Firefox）"
                    .to_string(),
            });
        };
        if !targets.iter().any(|(_, existing_exe)| *existing_exe == exe) {
            targets.push((canonical_display_name(exe), exe));
        }
    }
    Ok(targets)
}

/// Closes whitelisted browser processes gracefully via `WM_CLOSE` (visible unowned top-level
/// windows only), or forcefully when `force` is explicitly confirmed by the user after verifying
/// creation time and full image basename on the opened handle.
pub fn close_browsers_gracefully(
    browser_names: &[String],
    force: bool,
) -> CoreResult<CloseBrowserReport> {
    use std::collections::{HashMap, HashSet};
    use std::thread;
    use std::time::{Duration, Instant};

    use windows::core::{BOOL, PWSTR};
    use windows::Win32::Foundation::{
        CloseHandle, GetLastError, ERROR_ACCESS_DENIED, FILETIME, HANDLE, HWND, LPARAM, WPARAM,
    };
    use windows::Win32::System::Diagnostics::ToolHelp::{
        CreateToolhelp32Snapshot, Process32FirstW, Process32NextW, PROCESSENTRY32W,
        TH32CS_SNAPPROCESS,
    };
    use windows::Win32::System::Threading::{
        GetProcessTimes, OpenProcess, QueryFullProcessImageNameW, TerminateProcess,
        PROCESS_NAME_WIN32, PROCESS_QUERY_LIMITED_INFORMATION, PROCESS_TERMINATE,
    };
    use windows::Win32::UI::WindowsAndMessaging::{
        EnumWindows, GetWindow, GetWindowThreadProcessId, IsWindowVisible, PostMessageW,
        GW_OWNER, WM_CLOSE,
    };

    struct HandleGuard(HANDLE);
    impl Drop for HandleGuard {
        fn drop(&mut self) {
            if !self.0.is_invalid() {
                unsafe {
                    let _ = CloseHandle(self.0);
                }
            }
        }
    }

    #[derive(Clone)]
    struct TrackedProcess {
        pid: u32,
        creation_low: u32,
        creation_high: u32,
        image_basename_lower: String,
        browser_label: &'static str,
    }

    struct EnumCloseCtx<'a> {
        pid_to_label: &'a HashMap<u32, &'static str>,
        denied_labels: &'a mut Vec<String>,
    }

    fn query_identity(handle: HANDLE) -> Option<((u32, u32), String)> {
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
        let base = full
            .rsplit(['\\', '/'])
            .next()
            .unwrap_or(&full)
            .to_ascii_lowercase();
        Some(((creation.dwLowDateTime, creation.dwHighDateTime), base))
    }

    fn push_unique(list: &mut Vec<String>, label: &str) {
        if !list.iter().any(|existing| existing == label) {
            list.push(label.to_string());
        }
    }

    type BrowserPidMap = HashMap<&'static str, Vec<u32>>;
    type ProcessSnapshot = (BrowserPidMap, Vec<TrackedProcess>);

    fn snapshot_processes(
        allowed_exes: &HashSet<&'static str>,
        record_identity: bool,
        denied_labels: &mut Vec<String>,
    ) -> CoreResult<ProcessSnapshot> {
        let snap = unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0) }.map_err(|e| {
            CoreError::Win32 {
                api: "CreateToolhelp32Snapshot",
                code: e.code().0 as u32,
                message: e.message(),
            }
        })?;
        let guard = HandleGuard(snap);

        let mut map: HashMap<&'static str, Vec<u32>> = HashMap::new();
        let mut tracked: Vec<TrackedProcess> = Vec::new();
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
                let exe_name = String::from_utf16_lossy(&entry.szExeFile[..len]).to_ascii_lowercase();
                if let Some(&canon_exe) = allowed_exes.get(exe_name.as_str()) {
                    let pid = entry.th32ProcessID;
                    map.entry(canon_exe).or_default().push(pid);
                    if record_identity {
                        let label = canonical_display_name(canon_exe);
                        match unsafe {
                            OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid)
                        } {
                            Ok(h) => {
                                let hg = HandleGuard(h);
                                if let Some(((low, high), base)) = query_identity(hg.0) {
                                    if base == canon_exe {
                                        tracked.push(TrackedProcess {
                                            pid,
                                            creation_low: low,
                                            creation_high: high,
                                            image_basename_lower: base,
                                            browser_label: label,
                                        });
                                    }
                                }
                            }
                            Err(e) => {
                                if (e.code().0 as u32) == (0x80070000 | ERROR_ACCESS_DENIED.0)
                                    || (e.code().0 as u32) == ERROR_ACCESS_DENIED.0
                                {
                                    push_unique(denied_labels, label);
                                }
                            }
                        }
                    }
                }
                if unsafe { Process32NextW(guard.0, &mut entry) }.is_err() {
                    break;
                }
            }
        }
        Ok((map, tracked))
    }

    unsafe extern "system" fn enum_close_cb(hwnd: HWND, lparam: LPARAM) -> BOOL {
        std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            if lparam.0 == 0 {
                return BOOL(1);
            }
            let ctx = unsafe { &mut *(lparam.0 as *mut EnumCloseCtx<'_>) };
            let mut pid = 0u32;
            let _ = unsafe { GetWindowThreadProcessId(hwnd, Some(&mut pid)) };
            if pid == 0 {
                return BOOL(1);
            }
            let Some(&label) = ctx.pid_to_label.get(&pid) else {
                return BOOL(1);
            };
            // Only send WM_CLOSE to visible top-level unowned main browser windows.
            let visible = unsafe { IsWindowVisible(hwnd).as_bool() };
            let owner = unsafe { GetWindow(hwnd, GW_OWNER) }.unwrap_or_default();
            if !visible || !owner.0.is_null() {
                return BOOL(1);
            }
            if unsafe { PostMessageW(Some(hwnd), WM_CLOSE, WPARAM(0), LPARAM(0)) }.is_err() {
                let err = unsafe { GetLastError() };
                if err == ERROR_ACCESS_DENIED {
                    push_unique(ctx.denied_labels, label);
                }
            }
            BOOL(1)
        }))
        .unwrap_or(BOOL(1))
    }

    let targets = validate_browser_targets(browser_names)?;
    if targets.is_empty() {
        return Ok(CloseBrowserReport {
            closed_browsers: Vec::new(),
            still_running: Vec::new(),
            terminated_pids: 0,
            used_force: force,
            access_denied_browsers: Vec::new(),
        });
    }

    let allowed_exes: HashSet<&'static str> = targets.iter().map(|(_, exe)| *exe).collect();
    let mut access_denied_browsers: Vec<String> = Vec::new();
    let (initial_map, tracked) =
        snapshot_processes(&allowed_exes, force, &mut access_denied_browsers)?;

    if initial_map.values().all(|pids| pids.is_empty()) {
        return Ok(CloseBrowserReport {
            closed_browsers: targets
                .iter()
                .map(|(label, _)| (*label).to_string())
                .collect(),
            still_running: Vec::new(),
            terminated_pids: 0,
            used_force: force,
            access_denied_browsers,
        });
    }

    let mut terminated_pids = 0usize;
    if force {
        for tp in &tracked {
            let handle = match unsafe {
                OpenProcess(
                    PROCESS_TERMINATE | PROCESS_QUERY_LIMITED_INFORMATION,
                    false,
                    tp.pid,
                )
            } {
                Ok(h) => HandleGuard(h),
                Err(e) => {
                    let raw = e.code().0 as u32;
                    if raw == (0x80070000 | ERROR_ACCESS_DENIED.0) || raw == ERROR_ACCESS_DENIED.0 {
                        push_unique(&mut access_denied_browsers, tp.browser_label);
                    }
                    continue;
                }
            };
            // Re-verify creation time and full image basename on the opened handle before kill.
            let Some(((cur_low, cur_high), cur_base)) = query_identity(handle.0) else {
                continue;
            };
            if cur_low != tp.creation_low
                || cur_high != tp.creation_high
                || cur_base != tp.image_basename_lower
            {
                continue;
            }
            if unsafe { TerminateProcess(handle.0, 1) }.is_ok() {
                terminated_pids += 1;
            } else {
                let err = unsafe { GetLastError() };
                if err == ERROR_ACCESS_DENIED {
                    push_unique(&mut access_denied_browsers, tp.browser_label);
                }
            }
        }
    } else {
        let mut pid_to_label: HashMap<u32, &'static str> = HashMap::new();
        for (exe, pids) in &initial_map {
            let label = canonical_display_name(exe);
            for &pid in pids {
                pid_to_label.insert(pid, label);
            }
        }
        let mut ctx = EnumCloseCtx {
            pid_to_label: &pid_to_label,
            denied_labels: &mut access_denied_browsers,
        };
        let ptr = (&mut ctx as *mut EnumCloseCtx<'_>) as isize;
        let _ = unsafe { EnumWindows(Some(enum_close_cb), LPARAM(ptr)) };
    }

    let wait_budget = if force {
        Duration::from_millis(1_500)
    } else {
        Duration::from_millis(3_500)
    };
    let deadline = Instant::now() + wait_budget;
    let mut dummy_denied = Vec::new();
    let (mut latest_map, _) = snapshot_processes(&allowed_exes, false, &mut dummy_denied)?;
    while Instant::now() < deadline && latest_map.values().any(|pids| !pids.is_empty()) {
        thread::sleep(Duration::from_millis(200));
        (latest_map, _) = snapshot_processes(&allowed_exes, false, &mut dummy_denied)?;
    }

    let mut closed_browsers = Vec::new();
    let mut still_running = Vec::new();
    for (label, exe) in targets {
        if latest_map.get(exe).map(|v| v.is_empty()).unwrap_or(true) {
            closed_browsers.push(label.to_string());
        } else {
            still_running.push(label.to_string());
        }
    }

    Ok(CloseBrowserReport {
        closed_browsers,
        still_running,
        terminated_pids,
        used_force: force,
        access_denied_browsers,
    })
}
