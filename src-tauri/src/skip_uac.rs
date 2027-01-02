//! On-demand skip-UAC scheduled task (`RCleanerSkipUAC`) management and anti-loop bootstrap.
//!
//! Never creates periodic triggers or resident background services: the registered task uses an
//! empty `<Triggers />` element and grants read/execute strictly to the current user SID plus
//! full access to SYSTEM and built-in Administrators.

use std::path::{Path, PathBuf};

pub use rcleaner_core::SKIP_UAC_LAUNCH_ARG;
use rcleaner_core::{
    extract_skip_uac_task_exe_path, generate_skip_uac_task_xml, CoreError, CoreResult,
    SKIP_UAC_TASK_NAME,
};
use serde::{Deserialize, Serialize};

/// Status of the on-demand `RCleanerSkipUAC` scheduled task relative to the current executable.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SkipUacStatus {
    pub enabled: bool,
    pub task_exists: bool,
    pub path_matches: bool,
    pub requires_elevation: bool,
    #[serde(default)]
    pub access_denied: bool,
}

/// Normalizes an executable path for case-insensitive comparison after stripping outer quotes
/// and the extended-length `\\?\` prefix.
pub(crate) fn normalize_exe_path_for_compare(raw: &str) -> String {
    let trimmed = raw.trim().trim_matches('"').trim();
    let stripped = if let Some(rest) = trimmed.strip_prefix(r"\\?\") {
        if rest.to_ascii_uppercase().starts_with(r"UNC\") {
            trimmed
        } else {
            rest
        }
    } else {
        trimmed
    };
    stripped.replace('/', "\\").to_ascii_lowercase()
}

/// Returns `true` when the task XML `<Command>` matches `current_exe` after normalization.
pub(crate) fn exe_paths_match(task_cmd: &str, current_exe: &Path) -> bool {
    let lhs = normalize_exe_path_for_compare(task_cmd);
    let rhs = normalize_exe_path_for_compare(&current_exe.to_string_lossy());
    !lhs.is_empty() && lhs == rhs
}

/// Returns `true` when the command line already carries `SKIP_UAC_LAUNCH_ARG`.
pub(crate) fn has_skip_uac_launch_arg<I, S>(args: I) -> bool
where
    I: IntoIterator<Item = S>,
    S: AsRef<str>,
{
    args.into_iter().any(|a| a.as_ref() == SKIP_UAC_LAUNCH_ARG)
}

/// Builds a least-privilege SDDL granting FA to SYSTEM/Admins and GRGX to the current user SID.
pub(crate) fn build_skip_uac_sddl(user_sid: &str) -> String {
    format!("D:(A;;FA;;;SY)(A;;FA;;;BA)(A;;GRGX;;;{user_sid})")
}

fn strip_extended_prefix(path: &Path) -> PathBuf {
    let s = path.to_string_lossy();
    if let Some(rest) = s.strip_prefix(r"\\?\") {
        if !rest.to_ascii_uppercase().starts_with(r"UNC\") {
            return PathBuf::from(rest);
        }
    }
    path.to_path_buf()
}

fn is_not_found_hresult(code: i32) -> bool {
    let u = code as u32;
    u == 0x8007_0002 || u == 0x8007_0003
}

fn is_access_denied_hresult(code: i32) -> bool {
    let u = code as u32;
    u == 0x8007_0005
}

fn query_current_user_sid() -> CoreResult<String> {
    use core::ffi::c_void;
    use windows::Win32::Foundation::{
        CloseHandle, GetLastError, ERROR_INSUFFICIENT_BUFFER, HANDLE,
    };
    use windows::Win32::Security::{
        GetTokenInformation, IsValidSid, TokenUser, PSID, TOKEN_QUERY, TOKEN_USER,
    };
    use windows::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};

    #[link(name = "advapi32")]
    extern "system" {
        fn ConvertSidToStringSidW(sid: *const c_void, string_sid: *mut *mut u16) -> i32;
    }

    #[link(name = "kernel32")]
    extern "system" {
        fn LocalFree(hmem: *mut c_void) -> *mut c_void;
    }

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

    struct LocalMemGuard(*mut u16);
    impl Drop for LocalMemGuard {
        fn drop(&mut self) {
            if !self.0.is_null() {
                unsafe {
                    let _ = LocalFree(self.0.cast());
                }
            }
        }
    }

    let mut token = HANDLE::default();
    unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) }.map_err(|e| {
        CoreError::Win32 {
            api: "OpenProcessToken",
            code: e.code().0 as u32,
            message: e.message(),
        }
    })?;
    let token_guard = HandleGuard(token);

    let mut needed = 0u32;
    let probe = unsafe { GetTokenInformation(token_guard.0, TokenUser, None, 0, &mut needed) };
    let probe_err = unsafe { GetLastError() };
    if probe.is_ok()
        || probe_err != ERROR_INSUFFICIENT_BUFFER
        || needed < std::mem::size_of::<TOKEN_USER>() as u32
    {
        return Err(CoreError::Win32 {
            api: "GetTokenInformation(TokenUser)",
            code: probe_err.0,
            message: "读取当前账户信息失败，无法配置自动管理员启动".to_string(),
        });
    }

    // 8-byte-aligned backing buffer for `TOKEN_USER`.
    let words = (needed as usize).div_ceil(std::mem::size_of::<u64>());
    let mut buf = vec![0u64; words];
    let buf_bytes = (buf.len() * std::mem::size_of::<u64>()) as u32;
    unsafe {
        GetTokenInformation(
            token_guard.0,
            TokenUser,
            Some(buf.as_mut_ptr().cast()),
            buf_bytes,
            &mut needed,
        )
    }
    .map_err(|e| CoreError::Win32 {
        api: "GetTokenInformation(TokenUser)",
        code: e.code().0 as u32,
        message: e.message(),
    })?;

    let token_user = unsafe { &*(buf.as_ptr().cast::<TOKEN_USER>()) };
    let sid: PSID = token_user.User.Sid;
    if sid.0.is_null() || !unsafe { IsValidSid(sid).as_bool() } {
        return Err(CoreError::Win32 {
            api: "IsValidSid",
            code: 0,
            message: "读取当前账户信息失败，无法配置自动管理员启动".to_string(),
        });
    }

    let mut str_ptr: *mut u16 = std::ptr::null_mut();
    if unsafe { ConvertSidToStringSidW(sid.0, &mut str_ptr) } == 0 || str_ptr.is_null() {
        let code = unsafe { GetLastError().0 };
        return Err(CoreError::Win32 {
            api: "ConvertSidToStringSidW",
            code,
            message: "读取当前账户信息失败，无法配置自动管理员启动".to_string(),
        });
    }
    let str_guard = LocalMemGuard(str_ptr);

    let mut len = 0usize;
    unsafe {
        while *str_guard.0.add(len) != 0 {
            len += 1;
        }
        let slice = std::slice::from_raw_parts(str_guard.0, len);
        Ok(String::from_utf16_lossy(slice))
    }
}

fn connect_root_folder() -> CoreResult<windows::Win32::System::TaskScheduler::ITaskFolder> {
    use windows::core::BSTR;
    use windows::Win32::System::Com::{CoCreateInstance, CLSCTX_INPROC_SERVER};
    use windows::Win32::System::TaskScheduler::{ITaskService, TaskScheduler};
    use windows::Win32::System::Variant::VARIANT;

    let service: ITaskService =
        unsafe { CoCreateInstance(&TaskScheduler, None, CLSCTX_INPROC_SERVER) }.map_err(|e| {
            CoreError::Com {
                api: "CoCreateInstance(TaskScheduler)",
                hresult: e.code().0 as u32,
                message: "连接系统计划任务服务失败，请稍后重试".to_string(),
            }
        })?;
    let empty = VARIANT::default();
    unsafe { service.Connect(&empty, &empty, &empty, &empty) }.map_err(|e| CoreError::Com {
        api: "ITaskService::Connect",
        hresult: e.code().0 as u32,
        message: "连接系统计划任务服务失败，请稍后重试".to_string(),
    })?;
    let root_path = BSTR::from("\\");
    unsafe { service.GetFolder(&root_path) }.map_err(|e| CoreError::Com {
        api: "ITaskService::GetFolder",
        hresult: e.code().0 as u32,
        message: "连接系统计划任务服务失败，请稍后重试".to_string(),
    })
}

/// Queries whether `RCleanerSkipUAC` exists, is enabled, and matches `current_exe`.
pub fn query_skip_uac_status(current_exe: &Path) -> CoreResult<SkipUacStatus> {
    use windows::core::BSTR;
    use windows::Win32::Foundation::VARIANT_FALSE;

    let is_elevated = crate::privilege::query_privilege_status()
        .map(|s| s.is_elevated)
        .unwrap_or(false);

    let _com = crate::icon_util::ComGuard::new();
    let result = {
        let root = connect_root_folder()?;
        let task_name = BSTR::from(SKIP_UAC_TASK_NAME);
        match unsafe { root.GetTask(&task_name) } {
            Ok(task) => {
                let xml = unsafe { task.Xml() }
                    .map(|b| b.to_string())
                    .unwrap_or_default();
                let task_enabled = unsafe { task.Enabled() }
                    .map(|b| b != VARIANT_FALSE)
                    .unwrap_or(true);
                let path_matches = extract_skip_uac_task_exe_path(&xml)
                    .map(|cmd| exe_paths_match(&cmd, current_exe))
                    .unwrap_or(false);
                Ok(SkipUacStatus {
                    enabled: task_enabled && path_matches,
                    task_exists: true,
                    path_matches,
                    requires_elevation: !is_elevated,
                    access_denied: false,
                })
            }
            Err(e) if is_not_found_hresult(e.code().0) => Ok(SkipUacStatus {
                enabled: false,
                task_exists: false,
                path_matches: false,
                requires_elevation: !is_elevated,
                access_denied: false,
            }),
            Err(e) if is_access_denied_hresult(e.code().0) => Ok(SkipUacStatus {
                enabled: false,
                task_exists: false,
                path_matches: false,
                requires_elevation: true,
                access_denied: true,
            }),
            Err(e) => Err(CoreError::Com {
                api: "ITaskFolder::GetTask",
                hresult: e.code().0 as u32,
                message: "读取自动管理员启动状态失败，请稍后重试".to_string(),
            }),
        }
    };
    drop(_com);
    result
}

/// Creates/updates or removes the on-demand `RCleanerSkipUAC` scheduled task (admin only).
pub fn set_skip_uac_enabled(enabled: bool, current_exe: &Path) -> CoreResult<SkipUacStatus> {
    use windows::core::BSTR;
    use windows::Win32::System::TaskScheduler::{
        TASK_CREATE_OR_UPDATE, TASK_LOGON_INTERACTIVE_TOKEN,
    };
    use windows::Win32::System::Variant::VARIANT;

    let is_elevated = crate::privilege::query_privilege_status()?.is_elevated;
    if !is_elevated {
        return Err(CoreError::Win32 {
            api: "set_skip_uac_enabled",
            code: 5,
            message: "请先以管理员身份运行，再开启下次自动以管理员身份运行".to_string(),
        });
    }

    let _com = crate::icon_util::ComGuard::new();
    let result = {
        let root = connect_root_folder()?;
        let task_name = BSTR::from(SKIP_UAC_TASK_NAME);

        if enabled {
            let clean_exe = strip_extended_prefix(current_exe);
            let xml = generate_skip_uac_task_xml(&clean_exe)?;
            let user_sid = query_current_user_sid()?;
            let sddl = build_skip_uac_sddl(&user_sid);

            let xml_bstr = BSTR::from(xml);
            let empty = VARIANT::default();
            let sddl_var = VARIANT::from(BSTR::from(sddl));

            let _registered = unsafe {
                root.RegisterTask(
                    &task_name,
                    &xml_bstr,
                    TASK_CREATE_OR_UPDATE.0,
                    &empty,
                    &empty,
                    TASK_LOGON_INTERACTIVE_TOKEN,
                    &sddl_var,
                )
            }
            .map_err(|e| CoreError::Com {
                api: "ITaskFolder::RegisterTask",
                hresult: e.code().0 as u32,
                message: "保存自动管理员启动配置失败，请确认已以管理员身份运行".to_string(),
            })?;
            Ok(())
        } else {
            match unsafe { root.DeleteTask(&task_name, 0) } {
                Ok(()) => Ok(()),
                Err(e) if is_not_found_hresult(e.code().0) => Ok(()),
                Err(e) => Err(CoreError::Com {
                    api: "ITaskFolder::DeleteTask",
                    hresult: e.code().0 as u32,
                    message: "关闭自动管理员启动配置失败，请确认已以管理员身份运行".to_string(),
                }),
            }
        }
    };
    result?;

    if enabled {
        query_skip_uac_status(current_exe)
    } else {
        Ok(SkipUacStatus {
            enabled: false,
            task_exists: false,
            path_matches: false,
            requires_elevation: false,
            access_denied: false,
        })
    }
}

fn strip_xml_comments(xml: &str) -> String {
    let mut out = String::with_capacity(xml.len());
    let mut rest = xml;
    while let Some(start) = rest.find("<!--") {
        out.push_str(&rest[..start]);
        let after_open = &rest[start + 4..];
        let Some(end) = after_open.find("-->") else {
            return out;
        };
        rest = &after_open[end + 3..];
    }
    out.push_str(rest);
    out
}

fn extract_xml_element_inner<'a>(xml: &'a str, tag: &str) -> Option<&'a str> {
    let lower = xml.to_ascii_lowercase();
    let tag_lower = tag.to_ascii_lowercase();
    let open_pat = format!("<{tag_lower}");
    let close_pat = format!("</{tag_lower}>");
    let mut search_from = 0usize;
    while let Some(rel) = lower[search_from..].find(&open_pat) {
        let start = search_from + rel;
        let after_name = start + open_pat.len();
        let next_byte = lower.as_bytes().get(after_name).copied()?;
        if !matches!(next_byte, b'>' | b' ' | b'\t' | b'\r' | b'\n' | b'/') {
            search_from = after_name;
            continue;
        }
        let gt_rel = lower[after_name..].find('>')?;
        let gt_pos = after_name + gt_rel;
        if lower[after_name..gt_pos].trim_end().ends_with('/') {
            search_from = gt_pos + 1;
            continue;
        }
        let content_start = gt_pos + 1;
        let close_rel = lower[content_start..].find(&close_pat)?;
        let content_end = content_start + close_rel;
        return Some(&xml[content_start..content_end]);
    }
    None
}

/// Validates that a Skip-UAC scheduled task XML targets `current_exe`, carries the anti-loop
/// launch argument inside `<Actions><Exec><Arguments>`, and declares `HighestAvailable` inside
/// `<Principals><RunLevel>`.
pub(crate) fn is_valid_skip_uac_task_xml(xml: &str, current_exe: &Path) -> bool {
    let cleaned = strip_xml_comments(xml);
    let Some(principals) = extract_xml_element_inner(&cleaned, "Principals") else {
        return false;
    };
    let Some(run_level) = extract_xml_element_inner(principals, "RunLevel") else {
        return false;
    };
    if run_level.trim() != "HighestAvailable" {
        return false;
    }
    let Some(actions) = extract_xml_element_inner(&cleaned, "Actions") else {
        return false;
    };
    let Some(exec) = extract_xml_element_inner(actions, "Exec") else {
        return false;
    };
    let Some(cmd) = extract_skip_uac_task_exe_path(exec) else {
        return false;
    };
    if !exe_paths_match(&cmd, current_exe) {
        return false;
    }
    let Some(args_inner) = extract_xml_element_inner(exec, "Arguments") else {
        return false;
    };
    args_inner
        .split_whitespace()
        .any(|tok| tok == SKIP_UAC_LAUNCH_ARG)
}

const SKIP_UAC_ATTEMPTED_ENV: &str = "RCLEANER_SKIP_UAC_ATTEMPTED";

/// Early startup bootstrap invoked in `main()` before creating any Tauri/WebView2 window.
/// Returns `true` only when a matching, enabled `RCleanerSkipUAC` task was triggered cleanly.
pub fn try_bootstrap_via_skip_uac() -> bool {
    use std::thread;
    use std::time::{Duration, Instant};
    use windows::core::{BSTR, PCWSTR};
    use windows::Win32::Foundation::VARIANT_FALSE;
    use windows::Win32::System::Variant::VARIANT;
    use windows::Win32::UI::WindowsAndMessaging::{
        AllowSetForegroundWindow, FindWindowW, GetWindowThreadProcessId, ASFW_ANY,
    };

    // Anti-loop guard 1: launched by the scheduled task itself.
    let cli_args = std::env::args_os().map(|s| s.to_string_lossy().into_owned());
    if has_skip_uac_launch_arg(cli_args) {
        return false;
    }
    // Anti-loop guard 2: environment flag prevents restart storms across child invocations.
    if std::env::var_os(SKIP_UAC_ATTEMPTED_ENV).is_some() {
        return false;
    }
    // Anti-loop guard 3: already running elevated.
    if crate::privilege::is_current_process_elevated() {
        return false;
    }
    // Anti-loop guard 4: only run when task exists, is enabled, valid XML, and matches current exe.
    let Ok(current_exe) = std::env::current_exe() else {
        return false;
    };

    let _com = crate::icon_util::ComGuard::new();
    let launched = {
        let Ok(root) = connect_root_folder() else {
            return false;
        };
        let task_name = BSTR::from(SKIP_UAC_TASK_NAME);
        let Ok(task) = (unsafe { root.GetTask(&task_name) }) else {
            return false;
        };
        let task_enabled = unsafe { task.Enabled() }
            .map(|b| b != VARIANT_FALSE)
            .unwrap_or(false);
        if !task_enabled {
            return false;
        }
        let Ok(xml_bstr) = (unsafe { task.Xml() }) else {
            return false;
        };
        if !is_valid_skip_uac_task_xml(&xml_bstr.to_string(), &current_exe) {
            return false;
        }
        std::env::set_var(SKIP_UAC_ATTEMPTED_ENV, "1");
        unsafe {
            let _ = AllowSetForegroundWindow(ASFW_ANY);
        }
        let empty = VARIANT::default();
        match unsafe { task.Run(&empty) } {
            Ok(running_task) => unsafe {
                running_task
                    .State()
                    .map(|st| st.0 >= 2)
                    .unwrap_or_else(|_| running_task.InstanceGuid().is_ok())
            },
            Err(_) => false,
        }
    };
    drop(_com);
    if launched {
        crate::single_instance::release_for_handoff();
        let class_w: Vec<u16> = crate::tray::TRAY_WND_CLASS_NAME
            .encode_utf16()
            .chain(std::iter::once(0))
            .collect();
        let self_pid = std::process::id();
        let deadline = Instant::now() + Duration::from_millis(1_500);
        let poll_interval = Duration::from_millis(50);
        loop {
            if let Ok(hwnd) = unsafe { FindWindowW(PCWSTR(class_w.as_ptr()), PCWSTR::null()) } {
                if !hwnd.is_invalid() {
                    let mut new_pid = 0u32;
                    unsafe {
                        let _ = GetWindowThreadProcessId(hwnd, Some(&mut new_pid));
                    }
                    if new_pid != 0 && new_pid != self_pid {
                        unsafe {
                            let _ = AllowSetForegroundWindow(new_pid);
                        }
                        break;
                    }
                }
            }
            let now = Instant::now();
            if now >= deadline {
                break;
            }
            let remaining = deadline.saturating_duration_since(now);
            thread::sleep(poll_interval.min(remaining));
        }
    }
    launched
}
