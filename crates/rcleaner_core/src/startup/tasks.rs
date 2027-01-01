use crate::error::CoreResult;
use crate::startup::StartupItem;

/// Builds a deterministic ID for a Windows Task Scheduler item.
pub fn make_task_startup_id(task_path: &str) -> String {
    format!("task:{}", task_path.replace('/', "\\"))
}

/// Inspects a scheduled task's author and ALL actions (including `IComHandlerAction`) to
/// determine its display command and whether it belongs to the Windows OS / protected set.
#[cfg(windows)]
fn inspect_task_actions_and_protection(
    task: &windows::Win32::System::TaskScheduler::IRegisteredTask,
    task_path: &str,
    name: &str,
) -> (Option<String>, Option<String>, bool) {
    use windows::core::{BSTR, Interface, PCWSTR};
    use windows::Win32::Foundation::ERROR_SUCCESS;
    use windows::Win32::System::Registry::{
        RegCloseKey, RegOpenKeyExW, RegQueryValueExW, HKEY, HKEY_CLASSES_ROOT, KEY_READ,
        KEY_WOW64_32KEY, KEY_WOW64_64KEY, REG_EXPAND_SZ, REG_SAM_FLAGS, REG_SZ, REG_VALUE_TYPE,
    };
    use windows::Win32::System::TaskScheduler::{IComHandlerAction, IExecAction};
    use crate::safety;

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

    fn is_system_com_clsid(clsid: &str) -> bool {
        use windows::Win32::Foundation::ERROR_MORE_DATA;
        let trimmed = clsid.trim();
        if trimmed.is_empty() {
            return false;
        }
        for sub_kind in ["InProcServer32", "LocalServer32"] {
            let key = format!(r"CLSID\{trimmed}\{sub_kind}");
            let w: Vec<u16> = key.encode_utf16().chain(std::iter::once(0)).collect();
            for wow in [KEY_WOW64_64KEY.0, KEY_WOW64_32KEY.0] {
                let mut hk = HKEY::default();
                if unsafe {
                    RegOpenKeyExW(
                        HKEY_CLASSES_ROOT,
                        PCWSTR(w.as_ptr()),
                        Some(0),
                        KEY_READ | REG_SAM_FLAGS(wow),
                        &mut hk,
                    )
                } != ERROR_SUCCESS
                {
                    continue;
                }
                let guard = KeyGuard(hk);
                let mut buf = vec![0u8; 1024];
                loop {
                    let mut len = buf.len() as u32;
                    let mut vt = REG_VALUE_TYPE::default();
                    let rc = unsafe {
                        RegQueryValueExW(
                            guard.0,
                            PCWSTR::null(),
                            None,
                            Some(&mut vt),
                            Some(buf.as_mut_ptr()),
                            Some(&mut len),
                        )
                    };
                    if rc == ERROR_MORE_DATA {
                        let next = (len as usize).max(buf.len().saturating_mul(2));
                        if next > 65_536 || next <= buf.len() {
                            break;
                        }
                        buf.resize(next, 0);
                        continue;
                    }
                    if rc == ERROR_SUCCESS && (vt == REG_SZ || vt == REG_EXPAND_SZ) {
                        let valid = (len as usize).min(buf.len());
                        let units: Vec<u16> = buf[..valid]
                            .as_chunks::<2>()
                            .0
                            .iter()
                            .map(|c| u16::from_le_bytes(*c))
                            .take_while(|&u| u != 0)
                            .collect();
                        let dll = String::from_utf16_lossy(&units);
                        let low = dll
                            .trim()
                            .trim_matches('"')
                            .replace('/', "\\")
                            .to_ascii_lowercase();
                        if low.starts_with("%systemroot%\\")
                            || low.starts_with("%windir%\\")
                            || low.starts_with("\\systemroot\\")
                            || low.contains("\\windows\\system32\\")
                            || low.contains("\\windows\\syswow64\\")
                            || low.contains("\\windows\\winsxs\\")
                            || low.contains("\\windows\\systemapps\\")
                        {
                            return true;
                        }
                    }
                    break;
                }
            }
        }
        false
    }

    let mut exec_cmd: Option<String> = None;
    let mut author: Option<String> = None;
    let mut protected = safety::is_protected_task_with_command(
        task_path,
        None,
        &safety::SystemEnvProvider,
    ) || safety::is_protected_startup(name, None);

    if let Ok(def) = unsafe { task.Definition() } {
        if let Ok(reg_info) = unsafe { def.RegistrationInfo() } {
            let mut author_bstr = BSTR::default();
            if unsafe { reg_info.Author(&mut author_bstr) }.is_ok() {
                let s = author_bstr.to_string();
                if !s.trim().is_empty() {
                    if s.trim_start()
                        .to_ascii_lowercase()
                        .starts_with("$(@%systemroot%")
                    {
                        protected = true;
                    }
                    author = Some(s);
                }
            }
        }
        if let Ok(actions) = unsafe { def.Actions() } {
            let mut acount = 0i32;
            if unsafe { actions.Count(&mut acount) }.is_ok() && acount > 0 {
                for idx in 1..=acount {
                    let Ok(action) = (unsafe { actions.get_Item(idx) }) else {
                        continue;
                    };
                    if let Ok(exec) = action.cast::<IExecAction>() {
                        let mut exe_bstr = BSTR::default();
                        let mut arg_bstr = BSTR::default();
                        let _ = unsafe { exec.Path(&mut exe_bstr) };
                        let _ = unsafe { exec.Arguments(&mut arg_bstr) };
                        let exe = exe_bstr.to_string();
                        let args = arg_bstr.to_string();
                        if !exe.trim().is_empty() {
                            let full_cmd = if args.trim().is_empty() {
                                exe
                            } else {
                                format!("{exe} {args}")
                            };
                            if safety::is_protected_task_with_command(
                                task_path,
                                Some(&full_cmd),
                                &safety::SystemEnvProvider,
                            ) || safety::is_protected_startup(name, Some(&full_cmd))
                            {
                                protected = true;
                            }
                            if exec_cmd.is_none() {
                                exec_cmd = Some(full_cmd);
                            }
                        }
                    } else if let Ok(com_handler) = action.cast::<IComHandlerAction>() {
                        let mut clsid_bstr = BSTR::default();
                        if unsafe { com_handler.ClassId(&mut clsid_bstr) }.is_ok() {
                            let clsid = clsid_bstr.to_string();
                            if is_system_com_clsid(&clsid) {
                                protected = true;
                            }
                        }
                    }
                }
            }
        }
    }

    (exec_cmd, author, protected)
}

/// Enumerates Windows scheduled tasks via Task Scheduler COM (`ITaskService`).
#[cfg(windows)]
pub(crate) fn enumerate_scheduled_tasks() -> CoreResult<Vec<StartupItem>> {
    use windows::core::BSTR;
    use windows::Win32::System::Com::{
        CoCreateInstance, CoInitializeEx, CoUninitialize, CLSCTX_INPROC_SERVER, COINIT_MULTITHREADED,
    };
    use windows::Win32::System::TaskScheduler::{ITaskFolder, ITaskService, TaskScheduler};
    use windows::Win32::System::Variant::VARIANT;
    use windows::Win32::Foundation::{RPC_E_CHANGED_MODE, S_FALSE, S_OK, VARIANT_FALSE};

    use crate::error::CoreError;
    use crate::models::StartupSourceKind;
    use crate::startup::registry::extract_executable_from_command;

    struct ComApartmentGuard {
        should_uninitialize: bool,
    }

    impl ComApartmentGuard {
        fn enter() -> CoreResult<Self> {
            // SAFETY: initializes COM on the calling thread; never calls CoUninitialize on RPC_E_CHANGED_MODE.
            let hr = unsafe { CoInitializeEx(None, COINIT_MULTITHREADED) };
            if hr == S_OK || hr == S_FALSE {
                Ok(Self {
                    should_uninitialize: true,
                })
            } else if hr == RPC_E_CHANGED_MODE {
                Ok(Self {
                    should_uninitialize: false,
                })
            } else {
                Err(CoreError::Com {
                    api: "CoInitializeEx",
                    hresult: hr.0 as u32,
                    message: hr.message(),
                })
            }
        }
    }

    impl Drop for ComApartmentGuard {
        fn drop(&mut self) {
            if self.should_uninitialize {
                // SAFETY: matches a successful `CoInitializeEx` on this exact thread.
                unsafe {
                    CoUninitialize();
                }
            }
        }
    }

    fn walk_folder(folder: &ITaskFolder, out: &mut Vec<StartupItem>) {
        // SAFETY: valid COM pointer returned by Task Scheduler.
        if let Ok(tasks) = unsafe { folder.GetTasks(0) } {
            let count = unsafe { tasks.Count() }.unwrap_or(0);
            for i in 1..=count {
                let idx = VARIANT::from(i);
                let Ok(task) = (unsafe { tasks.get_Item(&idx) }) else {
                    continue;
                };
                let name = unsafe { task.Name() }.map(|b| b.to_string()).unwrap_or_default();
                let path = unsafe { task.Path() }.map(|b| b.to_string()).unwrap_or_default();
                if path.trim().is_empty() {
                    continue;
                }
                let enabled = unsafe { task.Enabled() }
                    .map(|b| b != VARIANT_FALSE)
                    .unwrap_or(false);

                let (exec_cmd, author, protected) =
                    inspect_task_actions_and_protection(&task, &path, &name);
                let executable_path = exec_cmd
                    .as_deref()
                    .and_then(extract_executable_from_command);

                out.push(StartupItem {
                    id: make_task_startup_id(&path),
                    name,
                    source: StartupSourceKind::ScheduledTask,
                    command: exec_cmd,
                    executable_path,
                    publisher: author,
                    enabled,
                    protected,
                    hive: None,
                    view: None,
                    location: path,
                    service_start_type: None,
                    raw_approved_bytes: None,
                });
            }
        }

        if let Ok(subfolders) = unsafe { folder.GetFolders(0) } {
            let count = unsafe { subfolders.Count() }.unwrap_or(0);
            for i in 1..=count {
                let idx = VARIANT::from(i);
                if let Ok(sub) = unsafe { subfolders.get_Item(&idx) } {
                    walk_folder(&sub, out);
                }
            }
        }
    }

    let _com = ComApartmentGuard::enter()?;
    let mut items = Vec::new();
    // Explicit inner scope guarantees all COM interfaces release BEFORE `CoUninitialize`.
    {
        // SAFETY: COM apartment is initialized above and torn down after this block exits.
        let service: ITaskService =
            unsafe { CoCreateInstance(&TaskScheduler, None, CLSCTX_INPROC_SERVER) }.map_err(
                |e| CoreError::Com {
                    api: "CoCreateInstance(TaskScheduler)",
                    hresult: e.code().0 as u32,
                    message: e.message(),
                },
            )?;
        let empty = VARIANT::default();
        unsafe { service.Connect(&empty, &empty, &empty, &empty) }.map_err(|e| CoreError::Com {
            api: "ITaskService::Connect",
            hresult: e.code().0 as u32,
            message: e.message(),
        })?;
        let root_path = BSTR::from("\\");
        let root = unsafe { service.GetFolder(&root_path) }.map_err(|e| CoreError::Com {
            api: "ITaskService::GetFolder",
            hresult: e.code().0 as u32,
            message: e.message(),
        })?;

        walk_folder(&root, &mut items);
    }
    Ok(items)
}

#[cfg(windows)]
pub(crate) fn set_task_enabled(task_path: &str, enabled: bool) -> CoreResult<()> {
    use windows::core::BSTR;
    use windows::Win32::Foundation::{RPC_E_CHANGED_MODE, S_FALSE, S_OK, VARIANT_FALSE, VARIANT_TRUE};
    use windows::Win32::System::Com::{
        CoCreateInstance, CoInitializeEx, CoUninitialize, CLSCTX_INPROC_SERVER, COINIT_MULTITHREADED,
    };
    use windows::Win32::System::TaskScheduler::{ITaskService, TaskScheduler};
    use windows::Win32::System::Variant::VARIANT;

    use crate::error::CoreError;
    use crate::safety;

    if task_path.trim().is_empty() || safety::is_protected_task(task_path) {
        return Err(CoreError::ProtectedTarget {
            target: task_path.to_string(),
            reason: "受保护或路径为空的计划任务禁止修改".to_string(),
        });
    }

    struct ComGuard(bool);
    impl Drop for ComGuard {
        fn drop(&mut self) {
            if self.0 {
                // SAFETY: matches successful `CoInitializeEx` on this thread.
                unsafe {
                    CoUninitialize();
                }
            }
        }
    }

    let hr = unsafe { CoInitializeEx(None, COINIT_MULTITHREADED) };
    let _guard = if hr == S_OK || hr == S_FALSE {
        ComGuard(true)
    } else if hr == RPC_E_CHANGED_MODE {
        ComGuard(false)
    } else {
        return Err(CoreError::Com {
            api: "CoInitializeEx",
            hresult: hr.0 as u32,
            message: hr.message(),
        });
    };

    // Explicit inner scope guarantees all COM interfaces release BEFORE `CoUninitialize`.
    {
        let service: ITaskService =
            unsafe { CoCreateInstance(&TaskScheduler, None, CLSCTX_INPROC_SERVER) }.map_err(
                |e| CoreError::Com {
                    api: "CoCreateInstance(TaskScheduler)",
                    hresult: e.code().0 as u32,
                    message: e.message(),
                },
            )?;
        let empty = VARIANT::default();
        unsafe { service.Connect(&empty, &empty, &empty, &empty) }.map_err(|e| CoreError::Com {
            api: "ITaskService::Connect",
            hresult: e.code().0 as u32,
            message: e.message(),
        })?;
        let root_path = BSTR::from("\\");
        let root = unsafe { service.GetFolder(&root_path) }.map_err(|e| CoreError::Com {
            api: "ITaskService::GetFolder",
            hresult: e.code().0 as u32,
            message: e.message(),
        })?;
        let task_bstr = BSTR::from(task_path);
        let task = unsafe { root.GetTask(&task_bstr) }.map_err(|e| CoreError::Com {
            api: "ITaskFolder::GetTask",
            hresult: e.code().0 as u32,
            message: e.message(),
        })?;
        let task_name = unsafe { task.Name() }.map(|b| b.to_string()).unwrap_or_default();
        let (_, _, protected) = inspect_task_actions_and_protection(&task, task_path, &task_name);
        if protected {
            return Err(CoreError::ProtectedTarget {
                target: task_path.to_string(),
                reason: "protected scheduled task action/author cannot be modified".to_string(),
            });
        }
        let flag = if enabled { VARIANT_TRUE } else { VARIANT_FALSE };
        unsafe { task.SetEnabled(flag) }.map_err(|e| CoreError::Com {
            api: "IRegisteredTask::SetEnabled",
            hresult: e.code().0 as u32,
            message: e.message(),
        })?;
    }
    Ok(())
}

#[cfg(not(windows))]
pub(crate) fn enumerate_scheduled_tasks() -> CoreResult<Vec<StartupItem>> {
    Ok(Vec::new())
}

#[cfg(not(windows))]
pub(crate) fn set_task_enabled(_task_path: &str, _enabled: bool) -> CoreResult<()> {
    Err(crate::error::CoreError::UnsupportedPlatform("Task Scheduler COM"))
}

#[cfg(test)]
mod tests {
    use crate::safety;

    #[test]
    fn protects_microsoft_windows_native_tasks() {
        let mut env = crate::safety::MapEnvProvider::new();
        env.insert("SystemRoot", r"C:\Windows");
        assert!(safety::is_protected_task(
            r"\Microsoft\Windows\UpdateOrchestrator\Schedule Scan"
        ));
        assert!(safety::is_protected_task(r"\WorkFoldersLogonSynchronization"));
        assert!(safety::is_protected_task(
            r"\ActionCenterRefreshForExpirationTask-{12345678-1234-1234-1234-1234567890AB}"
        ));
        assert!(safety::is_protected_task("SoftLandingCreativeManagementTask"));
        assert!(safety::is_protected_task(
            r"\SoftLandingRefreshForExpirationTask-{12345678-1234-1234-1234-1234567890AB}"
        ));
        assert!(safety::is_protected_task_with_command(
            r"\CustomOsHelper",
            Some(r"%SystemRoot%\System32\rundll32.exe demo.dll,Run"),
            &env
        ));
        assert!(!safety::is_protected_task(r"\DemoVendor\Updater"));
        assert!(!safety::is_protected_task(
            r"\Microsoft\Office\Office Automatic Updates 2.0"
        ));
    }
}
