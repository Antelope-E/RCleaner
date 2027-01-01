use crate::error::CoreResult;
use crate::models::ServiceStartType;
use crate::safety::{normalize_windows_like_path, EnvProvider, SystemEnvProvider};
use crate::startup::StartupItem;

/// Builds a deterministic ID for a Windows SCM service entry.
pub fn make_service_startup_id(service_name: &str) -> String {
    format!("service:{}", service_name.to_ascii_lowercase())
}

/// Returns `true` if a service binary path points outside core Windows OS directories,
/// expanding `%SystemRoot%`, `%WINDIR%`, `%SystemDrive%`, and kernel `\SystemRoot\` / `\??\` prefixes.
pub fn is_third_party_service_path(binary_path: &str) -> bool {
    is_third_party_service_path_with(binary_path, &SystemEnvProvider)
}

/// Environment-injectable variant of `is_third_party_service_path`.
pub fn is_third_party_service_path_with(binary_path: &str, env: &dyn EnvProvider) -> bool {
    let trimmed = binary_path.trim();
    if trimmed.is_empty() {
        return false;
    }

    // Extract executable token (quoted path or up to `.exe`/`.sys`/`.dll` on a word boundary).
    let raw_exe = if let Some(rest) = trimmed.strip_prefix('"') {
        rest.split('"').next().unwrap_or("")
    } else {
        let low = trimmed.to_ascii_lowercase();
        let mut best: Option<usize> = None;
        for ext in [".exe", ".sys", ".dll"] {
            let mut from = 0usize;
            while let Some(rel) = low[from..].find(ext) {
                let end = from + rel + ext.len();
                let ok_boundary = end == low.len()
                    || low.as_bytes()[end].is_ascii_whitespace()
                    || matches!(low.as_bytes()[end], b'"' | b'/' | b',');
                if ok_boundary {
                    best = Some(match best {
                        Some(prev) => prev.min(end),
                        None => end,
                    });
                    break;
                }
                from = end;
            }
        }
        if let Some(pos) = best {
            &trimmed[..pos]
        } else {
            trimmed.split_whitespace().next().unwrap_or("")
        }
    };

    let sys_root = env
        .get_var("SystemRoot")
        .or_else(|| env.get_var("WINDIR"))
        .unwrap_or_else(|| r"C:\Windows".to_string());
    let sys_drive = env
        .get_var("SystemDrive")
        .unwrap_or_else(|| sys_root.get(..2).unwrap_or("C:").to_string());

    let mut path_str = raw_exe.trim().replace('/', "\\");
    // Multi-pass iterative env expansion covering `%SystemRoot%`, `%WINDIR%`, `%ProgramW6432%`, etc.
    for _ in 0..4 {
        let mut next = String::with_capacity(path_str.len());
        let chars: Vec<char> = path_str.chars().collect();
        let mut i = 0;
        let mut changed = false;
        while i < chars.len() {
            if chars[i] == '%' {
                if let Some(rel_end) = chars[i + 1..].iter().position(|&c| c == '%') {
                    let end = i + 1 + rel_end;
                    if end > i + 1 {
                        let var: String = chars[i + 1..end].iter().collect();
                        let replacement = if var.eq_ignore_ascii_case("SystemRoot")
                            || var.eq_ignore_ascii_case("WINDIR")
                        {
                            Some(sys_root.clone())
                        } else if var.eq_ignore_ascii_case("SystemDrive") {
                            Some(sys_drive.clone())
                        } else {
                            env.get_var(&var)
                        };
                        if let Some(val) = replacement {
                            next.push_str(val.trim_end_matches('\\'));
                            i = end + 1;
                            changed = true;
                            continue;
                        }
                    }
                }
            }
            next.push(chars[i]);
            i += 1;
        }
        path_str = next;
        if !changed {
            break;
        }
    }

    path_str = path_str.replace('/', "\\");
    loop {
        let low = path_str.to_ascii_lowercase();
        if let Some(rest) = low.strip_prefix(r"\??\globalroot\") {
            path_str = path_str[r"\??\globalroot\".len()..].to_string();
            let _ = rest;
        } else if let Some(rest) = path_str.strip_prefix(r"\??\") {
            path_str = rest.to_string();
        } else if let Some(rest) = path_str.strip_prefix(r"\\?\") {
            path_str = rest.to_string();
        } else {
            break;
        }
    }

    // Reject path traversal segments conservatively (treat as protected).
    if path_str.split('\\').any(|seg| seg == "..") {
        return false;
    }

    let low = path_str.to_ascii_lowercase();
    if low.starts_with(r"\systemroot\") {
        path_str = format!(
            "{}\\{}",
            sys_root.trim_end_matches('\\'),
            &path_str[r"\systemroot\".len()..]
        );
    } else if low.starts_with(r"systemroot\") {
        path_str = format!(
            "{}\\{}",
            sys_root.trim_end_matches('\\'),
            &path_str[r"systemroot\".len()..]
        );
    } else if low.starts_with(r"\system32\") || low.starts_with(r"\syswow64\") {
        path_str = format!("{}{}", sys_root.trim_end_matches('\\'), path_str);
    } else if low.starts_with(r"system32\") || low.starts_with(r"syswow64\") {
        path_str = format!("{}\\{}", sys_root.trim_end_matches('\\'), path_str);
    }

    let norm = normalize_windows_like_path(&path_str).to_ascii_lowercase();
    if norm.is_empty() {
        return false;
    }

    if matches!(
        norm.as_str(),
        "svchost.exe"
            | "services.exe"
            | "lsass.exe"
            | "wininit.exe"
            | "winlogon.exe"
            | "csrss.exe"
            | "dwm.exe"
            | "tiworker.exe"
            | "trustedinstaller.exe"
            | "vssvc.exe"
            | "msdtc.exe"
            | "rundll32.exe"
            | "spoolsv.exe"
            | "searchindexer.exe"
            | "wmiprvse.exe"
            | "msiexec.exe"
            | "dllhost.exe"
            | "conhost.exe"
            | "cmd.exe"
            | "taskhostw.exe"
            | "sihost.exe"
            | "explorer.exe"
    ) {
        return false;
    }

    let sys_root_norm = normalize_windows_like_path(&sys_root).to_ascii_lowercase();
    let sys_root_prefix = format!("{}\\", sys_root_norm.trim_end_matches('\\'));
    // Protect executables sitting directly under `%SystemRoot%\*.exe` (e.g. explorer.exe, regedit.exe).
    if let Some(rel) = norm.strip_prefix(&sys_root_prefix) {
        if !rel.contains('\\') && rel.ends_with(".exe") {
            return false;
        }
    }
    for sub in [
        "system32\\",
        "syswow64\\",
        "sysarm32\\",
        "systemapps\\",
        "winsxs\\",
        "microsoft.net\\",
        "servicing\\",
        "drivers\\",
        "immersivecontrolpanel\\",
        "bcastdvr\\",
        "shellexperiences\\",
        "systemresources\\",
        "diagnostics\\",
        "security\\",
    ] {
        if norm.starts_with(&format!("{sys_root_prefix}{sub}"))
            || norm.contains(&format!("\\windows\\{sub}"))
        {
            return false;
        }
    }

    !(norm.contains("\\programdata\\microsoft\\windows defender\\")
        || norm.contains("\\programdata\\microsoft\\windows defender advanced threat protection\\")
        || norm.contains("\\program files\\windows defender\\")
        || norm.contains("\\program files\\windows defender advanced threat protection\\")
        || norm.contains("\\program files (x86)\\windows defender\\")
        || norm.contains("\\program files (x86)\\windows defender advanced threat protection\\"))
}

#[cfg(windows)]
pub(crate) fn enumerate_services() -> CoreResult<Vec<StartupItem>> {
    use windows::core::PCWSTR;
    use windows::Win32::Foundation::{ERROR_INSUFFICIENT_BUFFER, ERROR_MORE_DATA};
    use windows::Win32::System::Services::{
        CloseServiceHandle, EnumServicesStatusExW, OpenSCManagerW, OpenServiceW,
        QueryServiceConfig2W, QueryServiceConfigW, ENUM_SERVICE_STATUS_PROCESSW,
        QUERY_SERVICE_CONFIGW, SC_ENUM_PROCESS_INFO, SC_HANDLE, SC_MANAGER_ENUMERATE_SERVICE,
        SERVICE_CONFIG_DELAYED_AUTO_START_INFO, SERVICE_DELAYED_AUTO_START_INFO,
        SERVICE_QUERY_CONFIG, SERVICE_STATE_ALL, SERVICE_WIN32,
    };

    use crate::error::CoreError;
    use crate::models::StartupSourceKind;
    use crate::safety;
    use crate::startup::registry::extract_executable_from_command;

    struct ScGuard(SC_HANDLE);
    impl Drop for ScGuard {
        fn drop(&mut self) {
            if !self.0.is_invalid() {
                // SAFETY: sole owner of valid SC_HANDLE.
                unsafe {
                    let _ = CloseServiceHandle(self.0);
                }
            }
        }
    }

    fn pwstr_to_string(ptr: windows::core::PWSTR) -> String {
        if ptr.is_null() {
            return String::new();
        }
        // SAFETY: Win32 service strings returned by SCM APIs are NUL-terminated.
        unsafe { ptr.to_string().unwrap_or_default() }
    }

    let scm = unsafe { OpenSCManagerW(PCWSTR::null(), PCWSTR::null(), SC_MANAGER_ENUMERATE_SERVICE) }
        .map_err(|e| CoreError::Win32 {
            api: "OpenSCManagerW",
            code: e.code().0 as u32,
            message: e.message(),
        })?;
    let scm_guard = ScGuard(scm);

    // 8-byte aligned backing store (`Vec<u64>`) avoids alignment UB when reading SCM structs.
    let mut bytes_needed = 0u32;
    let mut services_returned = 0u32;
    let mut resume_handle = 0u32;
    let mut aligned_buf: Vec<u64> = Vec::new();
    let mut enum_done = false;
    for _ in 0..4 {
        let byte_slice_opt = if aligned_buf.is_empty() {
            None
        } else {
            let byte_len = aligned_buf.len() * std::mem::size_of::<u64>();
            Some(unsafe {
                std::slice::from_raw_parts_mut(aligned_buf.as_mut_ptr() as *mut u8, byte_len)
            })
        };
        let res = unsafe {
            EnumServicesStatusExW(
                scm_guard.0,
                SC_ENUM_PROCESS_INFO,
                SERVICE_WIN32,
                SERVICE_STATE_ALL,
                byte_slice_opt,
                &mut bytes_needed,
                &mut services_returned,
                Some(&mut resume_handle),
                PCWSTR::null(),
            )
        };
        match res {
            Ok(()) => {
                enum_done = true;
                break;
            }
            Err(err) => {
                let code = (err.code().0 as u32) & 0xFFFF;
                if code == ERROR_MORE_DATA.0 && bytes_needed > 0 {
                    let words = (bytes_needed as usize).div_ceil(8) + 64;
                    aligned_buf.resize(words, 0);
                    resume_handle = 0;
                    services_returned = 0;
                    continue;
                }
                return Err(CoreError::Win32 {
                    api: "EnumServicesStatusExW",
                    code: err.code().0 as u32,
                    message: err.message(),
                });
            }
        }
    }
    if !enum_done {
        return Err(CoreError::Win32 {
            api: "EnumServicesStatusExW",
            code: ERROR_MORE_DATA.0,
            message: "exhausted ERROR_MORE_DATA retries enumerating SCM services".to_string(),
        });
    }

    let capacity_bytes = aligned_buf.len() * std::mem::size_of::<u64>();
    let rec_size = std::mem::size_of::<ENUM_SERVICE_STATUS_PROCESSW>();
    let max_records = capacity_bytes / rec_size.max(1);
    let count = (services_returned as usize).min(max_records);
    if count == 0 {
        return Ok(Vec::new());
    }

    // SAFETY: `aligned_buf` is 8-byte aligned and large enough for `count` records.
    let records = unsafe {
        std::slice::from_raw_parts(
            aligned_buf.as_ptr() as *const ENUM_SERVICE_STATUS_PROCESSW,
            count,
        )
    };

    let mut items = Vec::with_capacity(records.len());
    for rec in records {
        let service_name = pwstr_to_string(rec.lpServiceName);
        if service_name.is_empty() {
            continue;
        }
        let service_w: Vec<u16> = service_name
            .encode_utf16()
            .chain(std::iter::once(0))
            .collect();
        let Ok(svc_handle) =
            (unsafe { OpenServiceW(scm_guard.0, PCWSTR(service_w.as_ptr()), SERVICE_QUERY_CONFIG) })
        else {
            continue;
        };
        let svc_guard = ScGuard(svc_handle);

        let mut cfg_needed = 0u32;
        let _ = unsafe { QueryServiceConfigW(svc_guard.0, None, 0, &mut cfg_needed) };
        if cfg_needed == 0 {
            continue;
        }
        let mut cfg_aligned: Vec<u64> = vec![0; (cfg_needed as usize).div_ceil(8) + 8];
        let mut got_cfg = false;
        for _ in 0..3 {
            let cap_bytes = (cfg_aligned.len() * std::mem::size_of::<u64>()) as u32;
            let cfg_ptr = cfg_aligned.as_mut_ptr() as *mut QUERY_SERVICE_CONFIGW;
            match unsafe { QueryServiceConfigW(svc_guard.0, Some(cfg_ptr), cap_bytes, &mut cfg_needed) } {
                Ok(()) => {
                    got_cfg = true;
                    break;
                }
                Err(err) => {
                    let code = (err.code().0 as u32) & 0xFFFF;
                    if code == ERROR_INSUFFICIENT_BUFFER.0 && cfg_needed > 0 {
                        cfg_aligned.resize((cfg_needed as usize).div_ceil(8) + 8, 0);
                        continue;
                    }
                    break;
                }
            }
        }
        if !got_cfg || cfg_aligned.len() * 8 < std::mem::size_of::<QUERY_SERVICE_CONFIGW>() {
            continue;
        }

        // SAFETY: `cfg_aligned` is 8-byte aligned and sized >= `QUERY_SERVICE_CONFIGW`.
        let cfg = unsafe { &*(cfg_aligned.as_ptr() as *const QUERY_SERVICE_CONFIGW) };
        let mut start_type = ServiceStartType::from_win32(cfg.dwStartType.0);

        // Distinguish Automatic vs Automatic (Delayed Start), and capture delayed hint even on
        // Disabled/Manual services so external wake can restore `AutomaticDelayed` accurately.
        let mut delayed_auto_start_hint = false;
        if matches!(
            start_type,
            ServiceStartType::Automatic | ServiceStartType::Disabled | ServiceStartType::Manual
        ) {
            let mut delayed_buf = [0u8; std::mem::size_of::<SERVICE_DELAYED_AUTO_START_INFO>()];
            let mut d_needed = 0u32;
            if unsafe {
                QueryServiceConfig2W(
                    svc_guard.0,
                    SERVICE_CONFIG_DELAYED_AUTO_START_INFO,
                    Some(&mut delayed_buf),
                    &mut d_needed,
                )
            }
            .is_ok()
            {
                let info = unsafe {
                    std::ptr::read_unaligned(
                        delayed_buf.as_ptr() as *const SERVICE_DELAYED_AUTO_START_INFO
                    )
                };
                if info.fDelayedAutostart.as_bool() {
                    if start_type == ServiceStartType::Automatic {
                        start_type = ServiceStartType::AutomaticDelayed;
                    } else {
                        delayed_auto_start_hint = true;
                    }
                }
            }
        }

        let binary_path = pwstr_to_string(cfg.lpBinaryPathName);
        let is_third_party = is_third_party_service_path(&binary_path);
        let protected = safety::is_protected_service(&service_name) || !is_third_party;
        let executable_path = extract_executable_from_command(&binary_path);
        let enabled = matches!(
            start_type,
            ServiceStartType::Automatic
                | ServiceStartType::AutomaticDelayed
                | ServiceStartType::Boot
                | ServiceStartType::System
        );

        let mut item = StartupItem {
            id: make_service_startup_id(&service_name),
            name: service_name.clone(),
            source: StartupSourceKind::Service,
            command: if binary_path.is_empty() {
                None
            } else {
                Some(binary_path)
            },
            executable_path,
            publisher: None,
            enabled,
            protected,
            hive: None,
            view: None,
            location: format!("SCM\\{service_name}"),
            service_start_type: Some(start_type),
            raw_approved_bytes: None,
        };
        if delayed_auto_start_hint {
            item.set_delayed_auto_start_hint(true);
        }
        items.push(item);
    }

    Ok(items)
}

#[cfg(windows)]
pub(crate) fn set_service_start_type_win32(
    service_name: &str,
    start_type: ServiceStartType,
) -> CoreResult<()> {
    use windows::core::PCWSTR;
    use windows::Win32::Foundation::ERROR_INSUFFICIENT_BUFFER;
    use windows::Win32::System::Services::{
        ChangeServiceConfig2W, ChangeServiceConfigW, CloseServiceHandle, OpenSCManagerW,
        OpenServiceW, QueryServiceConfig2W, QueryServiceConfigW, ENUM_SERVICE_TYPE,
        QUERY_SERVICE_CONFIGW, SC_HANDLE, SC_MANAGER_CONNECT, SERVICE_CHANGE_CONFIG,
        SERVICE_CONFIG_DELAYED_AUTO_START_INFO, SERVICE_DELAYED_AUTO_START_INFO, SERVICE_ERROR,
        SERVICE_NO_CHANGE, SERVICE_QUERY_CONFIG, SERVICE_START_TYPE,
    };

    use crate::error::CoreError;
    use crate::safety;

    if safety::is_protected_service(service_name) {
        return Err(CoreError::ProtectedTarget {
            target: service_name.to_string(),
            reason: "受保护的系统服务禁止修改".to_string(),
        });
    }

    struct ScGuard(SC_HANDLE);
    impl Drop for ScGuard {
        fn drop(&mut self) {
            if !self.0.is_invalid() {
                // SAFETY: sole owner of valid SC_HANDLE.
                unsafe {
                    let _ = CloseServiceHandle(self.0);
                }
            }
        }
    }

    let scm = unsafe { OpenSCManagerW(PCWSTR::null(), PCWSTR::null(), SC_MANAGER_CONNECT) }
        .map_err(|e| CoreError::Win32 {
            api: "OpenSCManagerW",
            code: e.code().0 as u32,
            message: e.message(),
        })?;
    let scm_guard = ScGuard(scm);

    let service_w: Vec<u16> = service_name
        .encode_utf16()
        .chain(std::iter::once(0))
        .collect();
    let svc = unsafe {
        OpenServiceW(
            scm_guard.0,
            PCWSTR(service_w.as_ptr()),
            SERVICE_QUERY_CONFIG | SERVICE_CHANGE_CONFIG,
        )
    }
    .map_err(|e| CoreError::Win32 {
        api: "OpenServiceW",
        code: e.code().0 as u32,
        message: e.message(),
    })?;
    let svc_guard = ScGuard(svc);

    // Secondary verification of live service binary path & Boot/System start type before mutating.
    let mut cfg_needed = 0u32;
    let _ = unsafe { QueryServiceConfigW(svc_guard.0, None, 0, &mut cfg_needed) };
    if cfg_needed == 0 {
        return Err(CoreError::Other(format!(
            "无法读取服务「{service_name}」的配置，已拒绝修改"
        )));
    }
    let mut cfg_aligned: Vec<u64> = vec![0; (cfg_needed as usize).div_ceil(8) + 8];
    let mut got_cfg = false;
    for _ in 0..3 {
        let cap_bytes = (cfg_aligned.len() * std::mem::size_of::<u64>()) as u32;
        match unsafe {
            QueryServiceConfigW(
                svc_guard.0,
                Some(cfg_aligned.as_mut_ptr() as *mut QUERY_SERVICE_CONFIGW),
                cap_bytes,
                &mut cfg_needed,
            )
        } {
            Ok(()) => {
                got_cfg = true;
                break;
            }
            Err(err) => {
                let code = (err.code().0 as u32) & 0xFFFF;
                if code == ERROR_INSUFFICIENT_BUFFER.0 && cfg_needed > 0 {
                    cfg_aligned.resize((cfg_needed as usize).div_ceil(8) + 8, 0);
                    continue;
                }
                return Err(CoreError::Win32 {
                    api: "QueryServiceConfigW",
                    code: err.code().0 as u32,
                    message: err.message(),
                });
            }
        }
    }
    if !got_cfg || cfg_aligned.len() * 8 < std::mem::size_of::<QUERY_SERVICE_CONFIGW>() {
        return Err(CoreError::Other(format!(
            "读取服务「{service_name}」配置不完整，已拒绝修改"
        )));
    }
    let cfg = unsafe { &*(cfg_aligned.as_ptr() as *const QUERY_SERVICE_CONFIGW) };
    let prev_start_raw = cfg.dwStartType.0;
    let prev_start = ServiceStartType::from_win32(prev_start_raw);
    if matches!(prev_start, ServiceStartType::Boot | ServiceStartType::System) {
        return Err(CoreError::ProtectedTarget {
            target: service_name.to_string(),
            reason: "引导或系统核心级别服务禁止修改".to_string(),
        });
    }
    let binary_path = if cfg.lpBinaryPathName.is_null() {
        String::new()
    } else {
        unsafe { cfg.lpBinaryPathName.to_string().unwrap_or_default() }
    };
    if !is_third_party_service_path(&binary_path) {
        return Err(CoreError::ProtectedTarget {
            target: service_name.to_string(),
            reason: "系统目录服务禁止修改".to_string(),
        });
    }
    let mut prev_delayed = false;
    let mut delayed_buf = [0u8; std::mem::size_of::<SERVICE_DELAYED_AUTO_START_INFO>()];
    let mut d_needed = 0u32;
    if unsafe {
        QueryServiceConfig2W(
            svc_guard.0,
            SERVICE_CONFIG_DELAYED_AUTO_START_INFO,
            Some(&mut delayed_buf),
            &mut d_needed,
        )
    }
    .is_ok()
    {
        let info = unsafe {
            std::ptr::read_unaligned(delayed_buf.as_ptr() as *const SERVICE_DELAYED_AUTO_START_INFO)
        };
        prev_delayed = info.fDelayedAutostart.as_bool();
    }

    unsafe {
        ChangeServiceConfigW(
            svc_guard.0,
            ENUM_SERVICE_TYPE(SERVICE_NO_CHANGE),
            SERVICE_START_TYPE(start_type.to_win32()),
            SERVICE_ERROR(SERVICE_NO_CHANGE),
            PCWSTR::null(),
            PCWSTR::null(),
            None,
            PCWSTR::null(),
            PCWSTR::null(),
            PCWSTR::null(),
            PCWSTR::null(),
        )
    }
    .map_err(|e| CoreError::Win32 {
        api: "ChangeServiceConfigW",
        code: e.code().0 as u32,
        message: e.message(),
    })?;

    if matches!(
        start_type,
        ServiceStartType::Automatic | ServiceStartType::AutomaticDelayed
    ) {
        let info = SERVICE_DELAYED_AUTO_START_INFO {
            fDelayedAutostart: (start_type == ServiceStartType::AutomaticDelayed).into(),
        };
        if let Err(e) = unsafe {
            ChangeServiceConfig2W(
                svc_guard.0,
                SERVICE_CONFIG_DELAYED_AUTO_START_INFO,
                Some(&info as *const _ as *const core::ffi::c_void),
            )
        } {
            // Roll back `ChangeServiceConfigW` so start type and delayed flag stay consistent.
            let _ = unsafe {
                ChangeServiceConfigW(
                    svc_guard.0,
                    ENUM_SERVICE_TYPE(SERVICE_NO_CHANGE),
                    SERVICE_START_TYPE(prev_start_raw),
                    SERVICE_ERROR(SERVICE_NO_CHANGE),
                    PCWSTR::null(),
                    PCWSTR::null(),
                    None,
                    PCWSTR::null(),
                    PCWSTR::null(),
                    PCWSTR::null(),
                    PCWSTR::null(),
                )
            };
            let prev_info = SERVICE_DELAYED_AUTO_START_INFO {
                fDelayedAutostart: prev_delayed.into(),
            };
            let _ = unsafe {
                ChangeServiceConfig2W(
                    svc_guard.0,
                    SERVICE_CONFIG_DELAYED_AUTO_START_INFO,
                    Some(&prev_info as *const _ as *const core::ffi::c_void),
                )
            };
            return Err(CoreError::Win32 {
                api: "ChangeServiceConfig2W(DELAYED_AUTO_START)",
                code: e.code().0 as u32,
                message: format!("更新延迟启动标记失败，已回滚原启动类型：{}", e.message()),
            });
        }
    }

    Ok(())
}

#[cfg(not(windows))]
pub(crate) fn enumerate_services() -> CoreResult<Vec<StartupItem>> {
    Ok(Vec::new())
}

#[cfg(not(windows))]
pub(crate) fn set_service_start_type_win32(
    _service_name: &str,
    _start_type: ServiceStartType,
) -> CoreResult<()> {
    Err(crate::error::CoreError::UnsupportedPlatform("Windows SCM"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn distinguishes_third_party_service_paths() {
        let mut env = crate::safety::MapEnvProvider::new();
        env.insert("SystemRoot", r"C:\Windows")
            .insert("WINDIR", r"C:\Windows")
            .insert("SystemDrive", "C:");

        for native in [
            r"C:\Windows\System32\svchost.exe -k netsvcs",
            r"%SystemRoot%\System32\svchost.exe -k netsvcs -p",
            r"%SystemRoot%\explorer.exe",
            r"%WINDIR%\SysWOW64\perfhost.exe",
            r"\SystemRoot\System32\drivers\tcpip.sys",
            r"\System32\foo.exe",
            r"\??\GlobalRoot\SystemRoot\System32\lsass.exe",
            r"\??\C:\Windows\System32\csrss.exe",
            r"C:\Windows\SystemApps\Microsoft.Windows.Search\SearchApp.exe",
            r"C:\Windows\ImmersiveControlPanel\SystemSettings.exe",
            r"C:\Windows\Microsoft.NET\Framework64\v4.0.30319\SMSvcHost.exe",
            r"C:\Windows\WinSxS\amd64_pkg\TiWorker.exe",
            r"C:\Windows\servicing\TrustedInstaller.exe",
            r"system32\wbem\wmiprvse.exe",
            r"rundll32.exe",
            r"spoolsv.exe",
            r"searchindexer.exe",
            r"C:\Program Files\Demo\..\Windows\System32\cmd.exe",
        ] {
            assert!(
                !is_third_party_service_path_with(native, &env),
                "expected OS native service path to be protected: {native}"
            );
        }

        assert!(is_third_party_service_path_with(
            r#""C:\Program Files\DemoApp\agent.exe" --service"#,
            &env
        ));
        assert!(is_third_party_service_path_with(
            r"D:\Tools\MyUpdater\updater.exe",
            &env
        ));
    }
}
