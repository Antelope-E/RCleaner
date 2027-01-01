//! Reusable Win32 uninstall execution engine with Job Object process-tree tracking,
//! suspended-launch fallback to ToolHelp PPID family tracking, interactive `runas` on
//! error `740`, and bounded MSI `1618` backoff retries.

use std::collections::HashSet;

use serde::{Deserialize, Serialize};

use crate::error::{CoreError, CoreResult};
use crate::progress::{CancelToken, ProgressEvent, ProgressReporter, ProgressStage};
use crate::safety::SystemEnvProvider;

use super::installer_detect::{
    build_uninstall_invocation, validate_and_normalize_uninstall_program_with_env,
};
use super::{InstalledApp, InstallerType, UninstallInvocation};

/// Win32 `ERROR_ELEVATION_REQUIRED`.
pub const ERROR_ELEVATION_REQUIRED_CODE: u32 = 740;
/// Win32 `ERROR_CANCELLED` (user dismissed UAC prompt).
pub const ERROR_CANCELLED_CODE: u32 = 1223;
/// MSI `ERROR_INSTALL_ALREADY_RUNNING`.
pub const ERROR_INSTALL_ALREADY_RUNNING_CODE: i32 = 1618;
/// MSI `ERROR_INSTALL_USEREXIT`.
pub const ERROR_INSTALL_USEREXIT_CODE: i32 = 1602;
/// MSI `ERROR_SUCCESS_REBOOT_REQUIRED`.
const ERROR_SUCCESS_REBOOT_REQUIRED_CODE: i32 = 3010;

/// Options controlling subprocess launch, elevation fallback, cancellation, and MSI retries.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UninstallExecOptions {
    pub prefer_quiet: bool,
    pub allow_interactive_runas_on_740: bool,
    pub terminate_tree_on_cancel: bool,
    pub max_msi_busy_retries: u32,
    pub msi_busy_retry_delay_ms: u64,
}

impl Default for UninstallExecOptions {
    fn default() -> Self {
        Self {
            prefer_quiet: false,
            allow_interactive_runas_on_740: true,
            terminate_tree_on_cancel: false,
            max_msi_busy_retries: 3,
            msi_busy_retry_delay_ms: 5_000,
        }
    }
}

/// Terminal wait outcome returned by `execute_uninstall_and_wait`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UninstallWaitOutcome {
    pub exited: bool,
    pub exit_code: Option<i32>,
    pub used_job_object: bool,
    pub used_elevated_runas: bool,
    pub msi_busy_retries: u32,
    pub cancelled: bool,
    pub terminated_on_cancel: bool,
}

/// Structured classification of an uninstaller exit or launch code.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum UninstallExitClassification {
    Success,
    MsiBusyRetryable,
    UserCancelled,
    ElevationRequired,
    Failed(i32),
}

/// Classifies a Win32/MSI exit code for retry, UAC prompt, or UI feedback.
pub fn classify_uninstall_exit_code(
    code: i32,
    installer_type: InstallerType,
) -> UninstallExitClassification {
    match code {
        0 | ERROR_SUCCESS_REBOOT_REQUIRED_CODE => UninstallExitClassification::Success,
        ERROR_INSTALL_ALREADY_RUNNING_CODE if installer_type == InstallerType::Msi => {
            UninstallExitClassification::MsiBusyRetryable
        }
        ERROR_INSTALL_USEREXIT_CODE => UninstallExitClassification::UserCancelled,
        c if c == ERROR_CANCELLED_CODE as i32 => UninstallExitClassification::UserCancelled,
        c if c == ERROR_ELEVATION_REQUIRED_CODE as i32 => {
            UninstallExitClassification::ElevationRequired
        }
        other => UninstallExitClassification::Failed(other),
    }
}

/// Quotes a single argument according to Windows `CommandLineToArgvW` escaping rules.
pub(crate) fn quote_windows_arg(arg: &str) -> String {
    if !arg.is_empty() && !arg.chars().any(|c| c.is_whitespace() || c == '"') {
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

/// Builds a quoted command-line string suitable for `CreateProcessW`.
pub(crate) fn build_windows_command_line(program: &str, args: &[String]) -> String {
    let mut cmd = quote_windows_arg(program);
    for arg in args {
        cmd.push(' ');
        cmd.push_str(&quote_windows_arg(arg));
    }
    cmd
}

/// Builds the arguments-only string suitable for `ShellExecuteExW.lpParameters`.
#[cfg(any(windows, test))]
pub(crate) fn build_windows_args_string(args: &[String]) -> String {
    args.iter()
        .map(|a| quote_windows_arg(a))
        .collect::<Vec<_>>()
        .join(" ")
}

/// Fixed-point expansion of a PID family across live `(pid, ppid)` edges.
///
/// Newly discovered descendants are inserted into `tracked_family` so grandchildren
/// remain tracked even after intermediate parent processes exit.
pub(crate) fn converge_process_family(
    tracked_family: &mut HashSet<u32>,
    live_edges: &[(u32, u32)],
) -> Vec<u32> {
    loop {
        let mut added = false;
        for &(pid, ppid) in live_edges {
            if pid == 0 || pid == 4 || ppid == 0 || ppid == 4 {
                continue;
            }
            if tracked_family.contains(&ppid) && tracked_family.insert(pid) {
                added = true;
            }
        }
        if !added {
            break;
        }
    }

    let mut live = Vec::new();
    for &(pid, _) in live_edges {
        if pid != 0 && pid != 4 && tracked_family.contains(&pid) {
            live.push(pid);
        }
    }
    live.sort_unstable();
    live.dedup();
    live
}

/// Builds an invocation for `app` and executes it under Job Object / PPID tree tracking.
pub fn execute_uninstall_and_wait(
    app: &InstalledApp,
    options: &UninstallExecOptions,
    cancel: &CancelToken,
    reporter: &dyn ProgressReporter,
) -> CoreResult<UninstallWaitOutcome> {
    let invocation = build_uninstall_invocation(app, options.prefer_quiet)?;
    execute_uninstall_invocation_and_wait(&invocation, options, cancel, reporter)
}

/// Executes a pre-built `UninstallInvocation` with Job Object tree tracking, `740` -> `runas`
/// interactive elevation fallback, and bounded MSI `1618` backoff retries.
pub fn execute_uninstall_invocation_and_wait(
    invocation: &UninstallInvocation,
    options: &UninstallExecOptions,
    cancel: &CancelToken,
    reporter: &dyn ProgressReporter,
) -> CoreResult<UninstallWaitOutcome> {
    cancel.check()?;
    let validated_program =
        validate_and_normalize_uninstall_program_with_env(&invocation.program, &SystemEnvProvider)?;

    #[cfg(not(windows))]
    {
        let _ = (validated_program, options, reporter);
        Err(CoreError::UnsupportedPlatform(
            "Win32 uninstall execution is only supported on Windows",
        ))
    }

    #[cfg(windows)]
    {
        win32_exec::run_with_msi_retries(
            &validated_program,
            invocation,
            options,
            cancel,
            reporter,
        )
    }
}

#[cfg(windows)]
mod win32_exec {
    use super::*;
    use std::ffi::c_void;
    use std::mem::size_of;
    use std::ptr::{null, null_mut};
    use std::thread;
    use std::time::Duration;

    const CREATE_NO_WINDOW: u32 = 0x0800_0000;
    const CREATE_SUSPENDED: u32 = 0x0000_0004;
    const WAIT_OBJECT_0: u32 = 0x0000_0000;
    const JOB_OBJECT_BASIC_ACCOUNTING_INFORMATION_CLASS: i32 = 1;
    const JOB_OBJECT_EXTENDED_LIMIT_INFORMATION_CLASS: i32 = 9;
    const JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE: u32 = 0x0000_2000;
    const SEE_MASK_NOCLOSEPROCESS: u32 = 0x0000_0040;
    const SEE_MASK_NOASYNC: u32 = 0x0000_0100;
    const SW_SHOWNORMAL: i32 = 1;
    const POLL_INTERVAL_MS: u64 = 200;
    const SETTLE_POLLS_AFTER_EXIT: u32 = 5;

    #[repr(C)]
    #[derive(Default)]
    pub(crate) struct StartupInfoW {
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
    pub(crate) struct ProcessInformation {
        pub h_process: isize,
        pub h_thread: isize,
        pub dw_process_id: u32,
        pub dw_thread_id: u32,
    }

    #[repr(C)]
    #[derive(Default)]
    pub(crate) struct JobObjectBasicAccountingInformation {
        pub total_user_time: i64,
        pub total_kernel_time: i64,
        pub this_period_total_user_time: i64,
        pub this_period_total_kernel_time: i64,
        pub total_page_fault_count: u32,
        pub total_processes: u32,
        pub active_processes: u32,
        pub total_terminated_processes: u32,
    }

    #[repr(C)]
    #[derive(Default)]
    pub(crate) struct JobObjectBasicLimitInformation {
        pub per_process_user_time_limit: i64,
        pub per_job_user_time_limit: i64,
        pub limit_flags: u32,
        pub minimum_working_set_size: usize,
        pub maximum_working_set_size: usize,
        pub active_process_limit: u32,
        pub affinity: usize,
        pub priority_class: u32,
        pub scheduling_class: u32,
    }

    #[repr(C)]
    #[derive(Default)]
    pub(crate) struct IoCounters {
        pub read_operation_count: u64,
        pub write_operation_count: u64,
        pub other_operation_count: u64,
        pub read_transfer_count: u64,
        pub write_transfer_count: u64,
        pub other_transfer_count: u64,
    }

    #[repr(C)]
    #[derive(Default)]
    pub(crate) struct JobObjectExtendedLimitInformation {
        pub basic_limit_information: JobObjectBasicLimitInformation,
        pub io_info: IoCounters,
        pub process_memory_limit: usize,
        pub job_memory_limit: usize,
        pub peak_process_memory_used: usize,
        pub peak_job_memory_used: usize,
    }

    #[repr(C)]
    pub(crate) struct ShellExecuteInfoW {
        pub cb_size: u32,
        pub f_mask: u32,
        pub hwnd: isize,
        pub lp_verb: *const u16,
        pub lp_file: *const u16,
        pub lp_parameters: *const u16,
        pub lp_directory: *const u16,
        pub n_show: i32,
        pub h_inst_app: isize,
        pub lp_id_list: *mut c_void,
        pub lp_class: *const u16,
        pub hkey_class: isize,
        pub dw_hot_key: u32,
        pub h_icon_or_monitor: isize,
        pub h_process: isize,
    }

    impl Default for ShellExecuteInfoW {
        fn default() -> Self {
            Self {
                cb_size: size_of::<Self>() as u32,
                f_mask: 0,
                hwnd: 0,
                lp_verb: null(),
                lp_file: null(),
                lp_parameters: null(),
                lp_directory: null(),
                n_show: SW_SHOWNORMAL,
                h_inst_app: 0,
                lp_id_list: null_mut(),
                lp_class: null(),
                hkey_class: 0,
                dw_hot_key: 0,
                h_icon_or_monitor: 0,
                h_process: 0,
            }
        }
    }

    #[link(name = "kernel32")]
    extern "system" {
        pub(crate) fn CreateJobObjectW(
            lp_job_attributes: *const c_void,
            lp_name: *const u16,
        ) -> *mut c_void;
        pub(crate) fn SetInformationJobObject(
            h_job: *mut c_void,
            job_object_information_class: i32,
            lp_job_object_information: *const c_void,
            cb_job_object_information_length: u32,
        ) -> i32;
        pub(crate) fn AssignProcessToJobObject(
            h_job: *mut c_void,
            h_process: *mut c_void,
        ) -> i32;
        pub(crate) fn QueryInformationJobObject(
            h_job: *mut c_void,
            job_object_information_class: i32,
            lp_job_object_information: *mut c_void,
            cb_job_object_information_length: u32,
            lp_return_length: *mut u32,
        ) -> i32;
        pub(crate) fn TerminateJobObject(h_job: *mut c_void, u_exit_code: u32) -> i32;
        fn CreateProcessW(
            lp_application_name: *const u16,
            lp_command_line: *mut u16,
            lp_process_attributes: *const c_void,
            lp_thread_attributes: *const c_void,
            b_inherit_handles: i32,
            dw_creation_flags: u32,
            lp_environment: *const c_void,
            lp_current_directory: *const u16,
            lp_startup_info: *const StartupInfoW,
            lp_process_information: *mut ProcessInformation,
        ) -> i32;
        fn ResumeThread(h_thread: isize) -> u32;
        fn WaitForSingleObject(h_handle: isize, dw_milliseconds: u32) -> u32;
        fn GetExitCodeProcess(h_process: isize, lp_exit_code: *mut u32) -> i32;
        fn GetProcessId(h_process: isize) -> u32;
        fn TerminateProcess(h_process: isize, u_exit_code: u32) -> i32;
        pub(crate) fn CloseHandle(h_object: isize) -> i32;
        fn GetLastError() -> u32;
    }

    #[link(name = "shell32")]
    extern "system" {
        fn ShellExecuteExW(p_exec_info: *mut ShellExecuteInfoW) -> i32;
    }

    /// RAII guard for raw Win32 `HANDLE` values.
    pub(crate) struct WinHandle(pub isize);

    impl WinHandle {
        pub fn is_valid(&self) -> bool {
            self.0 != 0 && self.0 != -1
        }
    }

    impl Drop for WinHandle {
        fn drop(&mut self) {
            if self.is_valid() {
                // SAFETY: `self.0` is exclusively owned and valid until drop.
                unsafe {
                    let _ = CloseHandle(self.0);
                }
            }
        }
    }

    fn to_wide(s: &str) -> Vec<u16> {
        s.encode_utf16().chain(std::iter::once(0)).collect()
    }

    fn snapshot_pid_ppid_edges() -> Vec<(u32, u32)> {
        use windows::Win32::Foundation::{CloseHandle as WinClose, HANDLE};
        use windows::Win32::System::Diagnostics::ToolHelp::{
            CreateToolhelp32Snapshot, Process32FirstW, Process32NextW, PROCESSENTRY32W,
            TH32CS_SNAPPROCESS,
        };

        struct SnapGuard(HANDLE);
        impl Drop for SnapGuard {
            fn drop(&mut self) {
                if !self.0.is_invalid() {
                    unsafe {
                        let _ = WinClose(self.0);
                    }
                }
            }
        }

        let mut edges = Vec::new();
        let Ok(snap) = (unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0) }) else {
            return edges;
        };
        let guard = SnapGuard(snap);
        let mut entry = PROCESSENTRY32W {
            dwSize: size_of::<PROCESSENTRY32W>() as u32,
            ..Default::default()
        };
        if unsafe { Process32FirstW(guard.0, &mut entry) }.is_ok() {
            loop {
                edges.push((entry.th32ProcessID, entry.th32ParentProcessID));
                if unsafe { Process32NextW(guard.0, &mut entry) }.is_err() {
                    break;
                }
            }
        }
        edges
    }

    fn query_job_active_processes(job_handle: isize) -> Option<u32> {
        let mut info = JobObjectBasicAccountingInformation::default();
        let mut ret_len = 0u32;
        // SAFETY: `info` matches `JobObjectBasicAccountingInformation` layout exactly.
        let ok = unsafe {
            QueryInformationJobObject(
                job_handle as *mut c_void,
                JOB_OBJECT_BASIC_ACCOUNTING_INFORMATION_CLASS,
                (&mut info as *mut JobObjectBasicAccountingInformation).cast::<c_void>(),
                size_of::<JobObjectBasicAccountingInformation>() as u32,
                &mut ret_len,
            )
        };
        (ok != 0).then_some(info.active_processes)
    }

    fn read_exit_code(h_process: isize) -> Option<i32> {
        let mut code = 0u32;
        let ok = unsafe { GetExitCodeProcess(h_process, &mut code) };
        (ok != 0).then_some(code as i32)
    }

    fn wait_process_tree(
        h_process: &WinHandle,
        root_pid: u32,
        job_handle: Option<&WinHandle>,
        used_elevated_runas: bool,
        msi_busy_retries: u32,
        terminate_tree_on_cancel: bool,
        cancel: &CancelToken,
    ) -> UninstallWaitOutcome {
        let used_job_object = job_handle.is_some();
        let mut primary_exited = false;
        let mut exit_code: Option<i32> = None;
        let mut tracked_family = HashSet::new();
        if root_pid != 0 {
            tracked_family.insert(root_pid);
        }
        let mut settle_remaining = SETTLE_POLLS_AFTER_EXIT;

        loop {
            if cancel.is_cancelled() {
                if terminate_tree_on_cancel {
                    if let Some(job) = job_handle {
                        unsafe {
                            let _ = TerminateJobObject(job.0 as *mut c_void, 1);
                        }
                    } else if h_process.is_valid() {
                        unsafe {
                            let _ = TerminateProcess(h_process.0, 1);
                        }
                    }
                }
                return UninstallWaitOutcome {
                    exited: false,
                    exit_code: None,
                    used_job_object,
                    used_elevated_runas,
                    msi_busy_retries,
                    cancelled: true,
                    terminated_on_cancel: terminate_tree_on_cancel,
                };
            }

            if !primary_exited {
                let wait = unsafe { WaitForSingleObject(h_process.0, 0) };
                if wait == WAIT_OBJECT_0 {
                    primary_exited = true;
                    exit_code = read_exit_code(h_process.0);
                }
            }

            let job_active = job_handle.and_then(|job| query_job_active_processes(job.0));
            if let Some(active) = job_active {
                if primary_exited && active == 0 {
                    break;
                }
            } else {
                let edges = snapshot_pid_ppid_edges();
                let live_family = converge_process_family(&mut tracked_family, &edges);
                if primary_exited {
                    if live_family.is_empty() {
                        if settle_remaining == 0 {
                            break;
                        }
                        settle_remaining -= 1;
                    } else {
                        settle_remaining = SETTLE_POLLS_AFTER_EXIT;
                    }
                }
            }

            thread::sleep(Duration::from_millis(POLL_INTERVAL_MS));
        }

        UninstallWaitOutcome {
            exited: true,
            exit_code,
            used_job_object,
            used_elevated_runas,
            msi_busy_retries,
            cancelled: false,
            terminated_on_cancel: false,
        }
    }

    fn run_elevated_runas(
        validated_program: &str,
        args: &[String],
        msi_busy_retries: u32,
        terminate_tree_on_cancel: bool,
        cancel: &CancelToken,
    ) -> CoreResult<UninstallWaitOutcome> {
        let verb_w = to_wide("runas");
        let file_w = to_wide(validated_program);
        let params_str = build_windows_args_string(args);
        let params_w = to_wide(&params_str);

        let mut sei = ShellExecuteInfoW {
            f_mask: SEE_MASK_NOCLOSEPROCESS | SEE_MASK_NOASYNC,
            lp_verb: verb_w.as_ptr(),
            lp_file: file_w.as_ptr(),
            lp_parameters: if args.is_empty() {
                null()
            } else {
                params_w.as_ptr()
            },
            n_show: SW_SHOWNORMAL,
            ..Default::default()
        };

        // SAFETY: all wide buffers outlive `ShellExecuteExW`.
        let ok = unsafe { ShellExecuteExW(&mut sei) };
        if ok == 0 {
            let err = unsafe { GetLastError() };
            if err == ERROR_CANCELLED_CODE {
                return Err(CoreError::Cancelled);
            }
            return Err(CoreError::Win32 {
                api: "ShellExecuteExW",
                code: err,
                message: format!("以管理员身份启动卸载程序失败（Win32 {err}）"),
            });
        }

        let proc_guard = WinHandle(sei.h_process);
        if !proc_guard.is_valid() {
            return Ok(UninstallWaitOutcome {
                exited: false,
                exit_code: None,
                used_job_object: false,
                used_elevated_runas: true,
                msi_busy_retries,
                cancelled: false,
                terminated_on_cancel: false,
            });
        }
        let pid = unsafe { GetProcessId(proc_guard.0) };
        Ok(wait_process_tree(
            &proc_guard,
            pid,
            None,
            true,
            msi_busy_retries,
            terminate_tree_on_cancel,
            cancel,
        ))
    }

    fn run_single_attempt(
        validated_program: &str,
        invocation: &UninstallInvocation,
        options: &UninstallExecOptions,
        msi_busy_retries: u32,
        cancel: &CancelToken,
    ) -> CoreResult<UninstallWaitOutcome> {
        let app_w = to_wide(validated_program);
        let cmd_str = build_windows_command_line(validated_program, &invocation.args);
        let mut cmd_w = to_wide(&cmd_str);

        let mut flags = CREATE_SUSPENDED;
        if invocation.is_quiet {
            flags |= CREATE_NO_WINDOW;
        }

        let startup = StartupInfoW {
            cb: size_of::<StartupInfoW>() as u32,
            ..Default::default()
        };
        let mut proc_info = ProcessInformation::default();

        // SAFETY: `app_w` and mutable `cmd_w` are NUL-terminated UTF-16 buffers valid for the call.
        let created = unsafe {
            CreateProcessW(
                app_w.as_ptr(),
                cmd_w.as_mut_ptr(),
                null(),
                null(),
                0,
                flags,
                null(),
                null(),
                &startup,
                &mut proc_info,
            )
        };

        if created == 0 {
            let err = unsafe { GetLastError() };
            if err == ERROR_ELEVATION_REQUIRED_CODE
                && !invocation.is_quiet
                && !options.prefer_quiet
                && options.allow_interactive_runas_on_740
            {
                return run_elevated_runas(
                    validated_program,
                    &invocation.args,
                    msi_busy_retries,
                    options.terminate_tree_on_cancel,
                    cancel,
                );
            }
            return Err(CoreError::Win32 {
                api: "CreateProcessW",
                code: err,
                message: if err == ERROR_ELEVATION_REQUIRED_CODE {
                    "卸载程序需要管理员权限，请以管理员身份或交互模式重试".to_string()
                } else {
                    format!("启动卸载程序失败（Win32 {err}）")
                },
            });
        }

        let proc_guard = WinHandle(proc_info.h_process);
        let thread_guard = WinHandle(proc_info.h_thread);

        // Attempt Job Object assignment; unconditionally resume thread afterwards even on failure
        // (e.g. restrictive nested job) so we never strand a suspended zombie process.
        let raw_job = unsafe { CreateJobObjectW(null(), null()) } as isize;
        let job_candidate = WinHandle(raw_job);
        let assigned_job = if job_candidate.is_valid() {
            if options.terminate_tree_on_cancel {
                let mut ext = JobObjectExtendedLimitInformation::default();
                ext.basic_limit_information.limit_flags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
                unsafe {
                    let _ = SetInformationJobObject(
                        job_candidate.0 as *mut c_void,
                        JOB_OBJECT_EXTENDED_LIMIT_INFORMATION_CLASS,
                        (&ext as *const JobObjectExtendedLimitInformation).cast::<c_void>(),
                        size_of::<JobObjectExtendedLimitInformation>() as u32,
                    );
                }
            }
            let ok = unsafe {
                AssignProcessToJobObject(job_candidate.0 as *mut c_void, proc_guard.0 as *mut c_void)
            };
            (ok != 0).then_some(job_candidate)
        } else {
            None
        };

        // SAFETY: thread handle is valid and owned by `thread_guard`.
        let _ = unsafe { ResumeThread(thread_guard.0) };
        drop(thread_guard);

        Ok(wait_process_tree(
            &proc_guard,
            proc_info.dw_process_id,
            assigned_job.as_ref(),
            false,
            msi_busy_retries,
            options.terminate_tree_on_cancel,
            cancel,
        ))
    }

    fn sleep_cancellable_ms(delay_ms: u64, cancel: &CancelToken) -> CoreResult<()> {
        let mut remaining = delay_ms;
        while remaining > 0 {
            cancel.check()?;
            let slice = remaining.min(100);
            thread::sleep(Duration::from_millis(slice));
            remaining -= slice;
        }
        cancel.check()
    }

    pub(crate) fn run_with_msi_retries(
        validated_program: &str,
        invocation: &UninstallInvocation,
        options: &UninstallExecOptions,
        cancel: &CancelToken,
        reporter: &dyn ProgressReporter,
    ) -> CoreResult<UninstallWaitOutcome> {
        let mut msi_busy_retries = 0u32;
        loop {
            cancel.check()?;
            let outcome = run_single_attempt(
                validated_program,
                invocation,
                options,
                msi_busy_retries,
                cancel,
            )?;
            let is_msi_busy = (invocation.installer_type == InstallerType::Msi
                || crate::uninstaller::installer_detect::is_msiexec_program(validated_program))
                && outcome.exited
                && !outcome.cancelled
                && outcome.exit_code == Some(ERROR_INSTALL_ALREADY_RUNNING_CODE);
            if is_msi_busy && msi_busy_retries < options.max_msi_busy_retries {
                msi_busy_retries += 1;
                reporter.report(ProgressEvent {
                    stage: ProgressStage::CleanerExecute,
                    processed_items: msi_busy_retries as u64,
                    estimated_total_items: Some(options.max_msi_busy_retries as u64),
                    scanned_bytes: 0,
                    current_path_summary: Some("另一项安装程序正在运行，等待重试...".to_string()),
                });
                sleep_cancellable_ms(options.msi_busy_retry_delay_ms, cancel)?;
                continue;
            }
            return Ok(outcome);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::uninstaller::installer_detect::split_windows_command_line;

    #[test]
    fn default_options_and_exit_code_classification() {
        let opts = UninstallExecOptions::default();
        assert!(!opts.prefer_quiet);
        assert!(opts.allow_interactive_runas_on_740);
        assert!(!opts.terminate_tree_on_cancel);
        assert_eq!(opts.max_msi_busy_retries, 3);
        assert_eq!(opts.msi_busy_retry_delay_ms, 5_000);

        assert_eq!(
            classify_uninstall_exit_code(0, InstallerType::Msi),
            UninstallExitClassification::Success
        );
        assert_eq!(
            classify_uninstall_exit_code(3010, InstallerType::Msi),
            UninstallExitClassification::Success
        );
        assert_eq!(
            classify_uninstall_exit_code(1618, InstallerType::Msi),
            UninstallExitClassification::MsiBusyRetryable
        );
        assert_eq!(
            classify_uninstall_exit_code(1618, InstallerType::Nsis),
            UninstallExitClassification::Failed(1618)
        );
        assert_eq!(
            classify_uninstall_exit_code(1602, InstallerType::Msi),
            UninstallExitClassification::UserCancelled
        );
        assert_eq!(
            classify_uninstall_exit_code(1223, InstallerType::Unknown),
            UninstallExitClassification::UserCancelled
        );
        assert_eq!(
            classify_uninstall_exit_code(740, InstallerType::Nsis),
            UninstallExitClassification::ElevationRequired
        );
        assert_eq!(
            classify_uninstall_exit_code(-1, InstallerType::Unknown),
            UninstallExitClassification::Failed(-1)
        );
    }

    #[test]
    fn ppid_family_convergence_tracks_multilevel_and_orphaned_grandchildren() {
        let mut family = HashSet::from([100u32]);
        // Root 100 spawns 200; 200 spawns 300; 300 spawns 400.
        let edges_1 = vec![(100, 10), (200, 100), (300, 200), (400, 300), (999, 10)];
        let live_1 = converge_process_family(&mut family, &edges_1);
        assert_eq!(live_1, vec![100, 200, 300, 400]);

        // Root 100 and child 200 exit; grandchild 300 and great-grandchild 400 stay tracked.
        let edges_2 = vec![(300, 200), (400, 300), (999, 10)];
        let live_2 = converge_process_family(&mut family, &edges_2);
        assert_eq!(live_2, vec![300, 400]);

        // All family processes exit.
        let edges_3 = vec![(999, 10)];
        let live_3 = converge_process_family(&mut family, &edges_3);
        assert!(live_3.is_empty());
    }

    #[test]
    fn command_line_quoting_round_trips_spaces_and_trailing_backslashes() {
        let prog = r"C:\Program Files\Demo App\unins000.exe";
        let args = vec![
            r"/DIR=C:\Program Files\Demo App\".to_string(),
            r#"/LABEL="alpha beta""#.to_string(),
            "/VERYSILENT".to_string(),
        ];
        let cmd = build_windows_command_line(prog, &args);
        let (parsed_prog, parsed_args) = split_windows_command_line(&cmd).unwrap();
        assert_eq!(parsed_prog, prog);
        assert_eq!(parsed_args, args);
    }

    #[cfg(all(windows, target_arch = "x86_64"))]
    #[test]
    fn win32_exec_abi_struct_sizes_and_job_object_raii_drop() {
        use std::ffi::c_void;
        use std::mem::size_of;
        use std::ptr::null;

        assert_eq!(size_of::<win32_exec::StartupInfoW>(), 104);
        assert_eq!(size_of::<win32_exec::ProcessInformation>(), 24);
        assert_eq!(
            size_of::<win32_exec::JobObjectBasicAccountingInformation>(),
            48
        );
        assert_eq!(
            size_of::<win32_exec::JobObjectExtendedLimitInformation>(),
            144
        );
        assert_eq!(size_of::<win32_exec::ShellExecuteInfoW>(), 112);

        // Harmless anonymous job object creation, query, and RAII close.
        let raw = unsafe { win32_exec::CreateJobObjectW(null(), null()) } as isize;
        let job = win32_exec::WinHandle(raw);
        assert!(job.is_valid());
        let mut info = win32_exec::JobObjectBasicAccountingInformation::default();
        let mut ret_len = 0u32;
        let ok = unsafe {
            win32_exec::QueryInformationJobObject(
                job.0 as *mut c_void,
                1,
                (&mut info as *mut win32_exec::JobObjectBasicAccountingInformation)
                    .cast::<c_void>(),
                size_of::<win32_exec::JobObjectBasicAccountingInformation>() as u32,
                &mut ret_len,
            )
        };
        assert_ne!(ok, 0);
        assert_eq!(info.active_processes, 0);
        drop(job);
    }
}
