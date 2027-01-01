use std::cmp::Ordering;
use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};

use crate::error::{CoreError, CoreResult};
use crate::progress::{CancelToken, ProgressEvent, ProgressReporter, ProgressStage};

/// Known WinGet exit code returned when no installed packages need upgrading.
pub const WINGET_EXIT_NO_UPDATES: i32 = -1_978_335_189; // 0x8A15002B

/// Known WinGet exit code returned when no applicable upgrade is available for the query/package.
pub const WINGET_EXIT_NO_APPLICABLE_UPGRADE: i32 = -1_978_335_216; // 0x8A150010

/// Known WinGet exit code indicating upgrade succeeded but a reboot is required to finish.
pub const WINGET_EXIT_REBOOT_REQUIRED: i32 = -1_978_335_160; // 0x8A150048

const WIN32_EXIT_REBOOT_REQUIRED: i32 = 3010;
const WIN32_EXIT_REBOOT_INITIATED: i32 = 1641;
const WIN32_EXIT_ELEVATION_REQUIRED: i32 = 740;
const WIN32_EXIT_USER_CANCELLED: i32 = 1602;
const WIN32_EXIT_UAC_CANCELLED: i32 = 1223;
const WIN32_EXIT_INSTALL_ALREADY_RUNNING: i32 = 1618;
const WINGET_EXIT_UPDATE_FAILED: i32 = -1_978_335_200; // 0x8A150020

const WINGET_LIST_TIMEOUT_SECS: u64 = 60;
const WINGET_UPGRADE_SILENT_TIMEOUT_SECS: u64 = 600;
const WINGET_UPGRADE_INTERACTIVE_TIMEOUT_SECS: u64 = 1800;
const WINGET_MAX_OUTPUT_BYTES: usize = 2 * 1024 * 1024;

fn upgrade_timeout_for_mode(silent: bool) -> Duration {
    if silent {
        Duration::from_secs(WINGET_UPGRADE_SILENT_TIMEOUT_SECS)
    } else {
        Duration::from_secs(WINGET_UPGRADE_INTERACTIVE_TIMEOUT_SECS)
    }
}

fn is_valid_winget_source(source: &str) -> bool {
    !source.is_empty()
        && source
            .as_bytes()
            .first()
            .is_some_and(u8::is_ascii_alphanumeric)
        && source
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
}

/// Command descriptor built for launching `winget upgrade`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WinGetCommandSpec {
    pub program: String,
    pub args: Vec<String>,
}

/// Builds the read-only `winget upgrade --accept-source-agreements` command invocation.
pub fn build_upgrade_list_command() -> WinGetCommandSpec {
    WinGetCommandSpec {
        program: "winget".to_string(),
        args: vec![
            "upgrade".to_string(),
            "--accept-source-agreements".to_string(),
        ],
    }
}

/// Builds a single-package upgrade command invocation with strict `--id` and `--exact` flags.
pub fn build_upgrade_package_command(package_id: &str, silent: bool) -> CoreResult<WinGetCommandSpec> {
    build_upgrade_package_command_with_source(package_id, silent, None)
}

/// Builds a single-package upgrade command invocation, optionally forwarding `--source` when valid.
pub fn build_upgrade_package_command_with_source(
    package_id: &str,
    silent: bool,
    source: Option<&str>,
) -> CoreResult<WinGetCommandSpec> {
    let id = package_id.trim();
    if id.is_empty() {
        return Err(CoreError::Other("WinGet 程序包 ID 不能为空".to_string()));
    }
    let first_ok = id
        .as_bytes()
        .first()
        .is_some_and(u8::is_ascii_alphanumeric);
    if !first_ok
        || !id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'+' | b'-'))
    {
        return Err(CoreError::Other(format!(
            "WinGet 程序包 ID「{id}」包含非法字符或无效起始字符"
        )));
    }
    let mut args = vec![
        "upgrade".to_string(),
        "--id".to_string(),
        id.to_string(),
        "--exact".to_string(),
        "--accept-package-agreements".to_string(),
        "--accept-source-agreements".to_string(),
    ];
    if let Some(src) = source.map(str::trim).filter(|s| is_valid_winget_source(s)) {
        args.push("--source".to_string());
        args.push(src.to_string());
    }
    if silent {
        args.push("--silent".to_string());
        args.push("--disable-interactivity".to_string());
    } else {
        args.push("--interactive".to_string());
    }
    Ok(WinGetCommandSpec {
        program: "winget".to_string(),
        args,
    })
}

/// Real-time stage parsed from incremental `winget upgrade` stdout output.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum WingetStreamStage {
    Preparing,
    Downloading { progress_text: String },
    Verifying,
    Installing,
    LogLine { text: String },
}

impl WingetStreamStage {
    /// Concise Chinese progress label suitable for live UI display.
    pub fn summary_zh(&self) -> String {
        match self {
            WingetStreamStage::Preparing => "正在准备软件源".to_string(),
            WingetStreamStage::Downloading { progress_text } => {
                if progress_text.trim().is_empty() {
                    "正在下载安装包".to_string()
                } else {
                    format!("正在下载 {progress_text}")
                }
            }
            WingetStreamStage::Verifying => "正在校验安装包哈希".to_string(),
            WingetStreamStage::Installing => "正在安装更新".to_string(),
            WingetStreamStage::LogLine { text } => text.clone(),
        }
    }

    fn stage_kind_id(&self) -> u8 {
        match self {
            WingetStreamStage::Preparing => 1,
            WingetStreamStage::Downloading { .. } => 2,
            WingetStreamStage::Verifying => 3,
            WingetStreamStage::Installing => 4,
            WingetStreamStage::LogLine { .. } => 5,
        }
    }
}

fn sanitize_stream_line(raw: &str) -> String {
    for segment in raw.rsplit('\r') {
        let stripped = strip_ansi_and_bom(segment);
        let mut out = String::with_capacity(stripped.len());
        for ch in stripped.chars() {
            if ch == '\x08' {
                out.pop();
            } else if ch == '\t' || !ch.is_control() {
                out.push(ch);
            }
        }
        let trimmed = out.trim();
        if !trimmed.is_empty() {
            return trimmed.to_string();
        }
    }
    String::new()
}

fn is_size_unit(token: &str) -> bool {
    matches!(
        token.to_ascii_lowercase().as_str(),
        "b" | "kb" | "mb" | "gb" | "tb" | "kib" | "mib" | "gib"
    )
}

fn parse_size_token_from_end(s: &str) -> Option<&str> {
    let trimmed = s.trim_end();
    if trimmed.is_empty() {
        return None;
    }
    let unit_start = trimmed
        .rfind(|c: char| !c.is_ascii_alphabetic())
        .map(|i| i + 1)
        .unwrap_or(0);
    let unit = &trimmed[unit_start..];
    if !is_size_unit(unit) {
        return None;
    }
    let before_unit = trimmed[..unit_start].trim_end();
    let num_start = before_unit
        .rfind(|c: char| !(c.is_ascii_digit() || c == '.'))
        .map(|i| i + 1)
        .unwrap_or(0);
    let num = &before_unit[num_start..];
    if num.is_empty() || !num.bytes().any(|b| b.is_ascii_digit()) {
        return None;
    }
    Some(&trimmed[num_start..])
}

fn parse_size_token_from_start(s: &str) -> Option<&str> {
    let trimmed = s.trim_start();
    if trimmed.is_empty() {
        return None;
    }
    let num_end = trimmed
        .find(|c: char| !(c.is_ascii_digit() || c == '.'))
        .unwrap_or(trimmed.len());
    let num = &trimmed[..num_end];
    if num.is_empty() || !num.bytes().any(|b| b.is_ascii_digit()) {
        return None;
    }
    let after_num = &trimmed[num_end..];
    let ws_len = after_num.len() - after_num.trim_start().len();
    let unit_slice = &after_num[ws_len..];
    let unit_end = unit_slice
        .find(|c: char| !c.is_ascii_alphabetic())
        .unwrap_or(unit_slice.len());
    let unit = &unit_slice[..unit_end];
    if !is_size_unit(unit) {
        return None;
    }
    Some(&trimmed[..num_end + ws_len + unit_end])
}

fn extract_download_progress(cleaned: &str) -> Option<String> {
    for (idx, ch) in cleaned.char_indices() {
        if ch == '/' {
            let left = &cleaned[..idx];
            let right = &cleaned[idx + 1..];
            if let (Some(l_tok), Some(r_tok)) = (
                parse_size_token_from_end(left),
                parse_size_token_from_start(right),
            ) {
                return Some(format!("{l_tok} / {r_tok}"));
            }
        }
    }
    for (idx, ch) in cleaned.char_indices() {
        if ch == '%' {
            let before = &cleaned[..idx];
            let start = before
                .rfind(|c: char| !(c.is_ascii_digit() || c == '.'))
                .map(|i| i + 1)
                .unwrap_or(0);
            let num = &before[start..];
            if !num.is_empty()
                && num.bytes().any(|b| b.is_ascii_digit())
                && num.parse::<f64>().is_ok_and(|v| (0.0..=100.0).contains(&v))
            {
                return Some(format!("{num}%"));
            }
        }
    }
    None
}

/// Parses a single cleaned or raw `\r`/`\n`-delimited `winget upgrade` output line into a stage.
pub fn parse_winget_stream_line(line: &str) -> Option<WingetStreamStage> {
    let cleaned = sanitize_stream_line(line);
    if cleaned.is_empty() {
        return None;
    }
    let low = cleaned.to_ascii_lowercase();

    if low.contains("verifying")
        || low.contains("verified installer hash")
        || cleaned.contains("正在验证")
        || cleaned.contains("正在校验")
        || cleaned.contains("验证安装程序")
        || cleaned.contains("校验安装程序")
        || cleaned.contains("ハッシュを確認")
        || cleaned.contains("インストーラー ハッシュ")
        || cleaned.contains("検証しています")
        || cleaned.contains("検証に成功")
    {
        return Some(WingetStreamStage::Verifying);
    }

    if low.contains("starting package install")
        || low.contains("installing")
        || low.contains("successfully installed")
        || cleaned.contains("正在启动程序包安装")
        || cleaned.contains("启动程序包安装")
        || cleaned.contains("正在安装")
        || cleaned.contains("已成功安装")
        || cleaned.contains("パッケージのインストールを開始")
        || cleaned.contains("インストールしています")
        || cleaned.contains("インストールに成功")
    {
        return Some(WingetStreamStage::Installing);
    }

    if let Some(progress_text) = extract_download_progress(&cleaned) {
        return Some(WingetStreamStage::Downloading { progress_text });
    }
    if low.starts_with("downloading")
        || low.contains("downloading ")
        || cleaned.contains("正在下载")
        || cleaned.contains("ダウンロード中")
        || cleaned.contains("をダウンロードしています")
    {
        return Some(WingetStreamStage::Downloading {
            progress_text: String::new(),
        });
    }

    if low.starts_with("found ")
        || low.contains("updating source")
        || low.contains("preparing")
        || cleaned.contains("已找到")
        || cleaned.starts_with("找到 ")
        || cleaned.contains("正在更新源")
        || cleaned.contains("正在准备")
        || cleaned.contains("見つかりました")
        || cleaned.contains("ソースを更新")
        || cleaned.contains("準備しています")
    {
        return Some(WingetStreamStage::Preparing);
    }

    if is_progress_or_spinner_line(&cleaned) {
        return None;
    }

    Some(WingetStreamStage::LogLine {
        text: cleaned.chars().take(160).collect(),
    })
}

/// Terminal outcome status for a single package inside `run_batch_upgrades`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PackageUpgradeStatus {
    Succeeded,
    Failed,
    Skipped,
    Cancelled,
}

/// Per-package outcome emitted by `run_batch_upgrades`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PackageUpgradeOutcome {
    pub package_id: String,
    pub status: PackageUpgradeStatus,
    pub exit_code: Option<i32>,
    pub detail: String,
}

/// Aggregated report for a sequential batch WinGet upgrade run.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BatchUpgradeReport {
    pub outcomes: Vec<PackageUpgradeOutcome>,
    pub succeeded_count: usize,
    pub failed_count: usize,
    pub skipped_count: usize,
    pub cancelled_count: usize,
}

/// Parsed row from `winget upgrade` output table.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WinGetUpgradeItem {
    pub name: String,
    pub id: String,
    pub current_version: String,
    pub available_version: String,
    pub source: Option<String>,
    #[serde(default)]
    pub detected_real_version: Option<String>,
    #[serde(default)]
    pub version_mismatch_note: Option<String>,
}

/// Output of a `winget upgrade` query.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WinGetUpgradeReport {
    pub items: Vec<WinGetUpgradeItem>,
    pub raw_line_count: usize,
    pub exit_code: i32,
    #[serde(default)]
    pub suppressed_up_to_date_count: usize,
}

/// Raw stdout/stderr/exit-code result returned by a `WinGetRunner`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WinGetRawOutput {
    pub exit_code: i32,
    pub stdout: String,
    pub stderr: String,
}

/// Trait abstracting `winget` subprocess execution (`Send + Sync`).
pub trait WinGetRunner: Send + Sync {
    fn run(&self, spec: &WinGetCommandSpec) -> CoreResult<WinGetRawOutput>;

    /// Upgrades a single package ID via `build_upgrade_package_command`.
    fn upgrade_package(&self, package_id: &str, silent: bool) -> CoreResult<WinGetRawOutput> {
        let spec = build_upgrade_package_command(package_id, silent)?;
        self.run(&spec)
    }

    /// Cancellable single-package upgrade (overridden by `SystemWinGetRunner` to kill child process tree).
    fn upgrade_package_cancellable(
        &self,
        package_id: &str,
        silent: bool,
        cancel: &CancelToken,
    ) -> CoreResult<WinGetRawOutput> {
        cancel.check()?;
        self.upgrade_package(package_id, silent)
    }

    /// Streaming cancellable single-package upgrade emitting real-time parsed stdout stages.
    fn upgrade_package_streaming(
        &self,
        package_id: &str,
        silent: bool,
        cancel: &CancelToken,
        on_stage: &(dyn Fn(WingetStreamStage) + Send + Sync),
    ) -> CoreResult<WinGetRawOutput> {
        let _ = on_stage;
        self.upgrade_package_cancellable(package_id, silent, cancel)
    }

    /// Cancellable upgrade list discovery (overridden by `SystemWinGetRunner` to drain pipes concurrently).
    fn list_available_upgrades_cancellable(
        &self,
        cancel: &CancelToken,
    ) -> CoreResult<WinGetRawOutput> {
        cancel.check()?;
        let spec = build_upgrade_list_command();
        self.run(&spec)
    }
}

fn align_utf8_head_boundary(buf: &mut Vec<u8>) {
    let mut skip = 0usize;
    while skip < buf.len() && skip < 3 && (buf[skip] & 0xC0) == 0x80 {
        skip += 1;
    }
    if skip > 0 {
        buf.drain(..skip);
    }
}

fn trim_incomplete_utf8_tail(buf: &mut Vec<u8>) {
    let len = buf.len();
    let max_back = len.min(3);
    for back in 1..=max_back {
        let idx = len - back;
        let b = buf[idx];
        if (b & 0xC0) == 0x80 {
            continue;
        }
        let expected_len = if b >= 0xF0 {
            4
        } else if b >= 0xE0 {
            3
        } else if b >= 0xC0 {
            2
        } else {
            1
        };
        if expected_len > back {
            buf.truncate(idx);
        }
        break;
    }
}

fn decode_winget_output_linewise(bytes: &[u8]) -> String {
    if let Ok(s) = std::str::from_utf8(bytes) {
        return s.to_string();
    }
    let mut out = String::with_capacity(bytes.len());
    for seg in bytes.split_inclusive(|&b| b == b'\n') {
        if let Ok(s) = std::str::from_utf8(seg) {
            out.push_str(s);
        } else {
            out.push_str(&crate::system_tools::decode_windows_console_output(seg));
        }
    }
    out
}

fn read_pipe_bounded(
    mut reader: impl std::io::Read,
    max_bytes: usize,
    keep_tail: bool,
) -> Vec<u8> {
    let mut buf = Vec::new();
    let mut chunk = [0u8; 8192];
    let mut truncated_tail = false;
    loop {
        match reader.read(&mut chunk) {
            Ok(0) => break,
            Ok(n) => {
                if keep_tail {
                    buf.extend_from_slice(&chunk[..n]);
                    if buf.len() > max_bytes.saturating_mul(2) {
                        let excess = buf.len() - max_bytes;
                        buf.drain(..excess);
                        align_utf8_head_boundary(&mut buf);
                    }
                } else if buf.len() < max_bytes {
                    let take = n.min(max_bytes - buf.len());
                    buf.extend_from_slice(&chunk[..take]);
                    if take < n {
                        truncated_tail = true;
                    }
                } else {
                    truncated_tail = true;
                }
            }
            Err(err) if err.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(_) => break,
        }
    }
    if keep_tail && buf.len() > max_bytes {
        let excess = buf.len() - max_bytes;
        buf.drain(..excess);
        align_utf8_head_boundary(&mut buf);
    } else if !keep_tail && truncated_tail {
        trim_incomplete_utf8_tail(&mut buf);
    }
    buf
}

fn read_pipe_streaming_with_throttle(
    mut reader: impl std::io::Read,
    max_bytes: usize,
    min_interval: Duration,
    on_stage: &(dyn Fn(WingetStreamStage) + Send + Sync),
) -> Vec<u8> {
    const MAX_LINE_BYTES: usize = 4096;
    let mut tail_buf = Vec::new();
    let mut pending_line = Vec::new();
    let mut chunk = [0u8; 4096];
    let mut last_emitted: Option<(Instant, u8)> = None;

    let mut flush_line = |line_bytes: &mut Vec<u8>| {
        if line_bytes.is_empty() {
            return;
        }
        let decoded = crate::system_tools::decode_windows_console_output(line_bytes);
        line_bytes.clear();
        let Some(stage) = parse_winget_stream_line(&decoded) else {
            return;
        };
        let now = Instant::now();
        let kind_id = stage.stage_kind_id();
        let should_emit = match last_emitted {
            None => true,
            Some((prev_time, prev_kind)) => {
                kind_id != prev_kind || now.duration_since(prev_time) >= min_interval
            }
        };
        if should_emit {
            last_emitted = Some((now, kind_id));
            on_stage(stage);
        }
    };

    loop {
        match reader.read(&mut chunk) {
            Ok(0) => break,
            Ok(n) => {
                let slice = &chunk[..n];
                tail_buf.extend_from_slice(slice);
                if tail_buf.len() > max_bytes.saturating_mul(2) {
                    let excess = tail_buf.len() - max_bytes;
                    tail_buf.drain(..excess);
                    align_utf8_head_boundary(&mut tail_buf);
                }
                for &b in slice {
                    if b == b'\r' || b == b'\n' {
                        flush_line(&mut pending_line);
                    } else if pending_line.len() < MAX_LINE_BYTES {
                        pending_line.push(b);
                    }
                }
            }
            Err(err) if err.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(_) => break,
        }
    }
    flush_line(&mut pending_line);
    if tail_buf.len() > max_bytes {
        let excess = tail_buf.len() - max_bytes;
        tail_buf.drain(..excess);
        align_utf8_head_boundary(&mut tail_buf);
    }
    tail_buf
}

#[cfg(windows)]
mod job_object {
    use std::ffi::c_void;
    use std::os::windows::io::AsRawHandle;

    type Handle = *mut c_void;

    const JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE: u32 = 0x0000_2000;
    const JOB_OBJECT_EXTENDED_LIMIT_INFORMATION_CLASS: i32 = 9;

    #[repr(C)]
    #[derive(Default)]
    struct JobObjectBasicLimitInformation {
        per_process_user_time_limit: i64,
        per_job_user_time_limit: i64,
        limit_flags: u32,
        minimum_working_set_size: usize,
        maximum_working_set_size: usize,
        active_process_limit: u32,
        affinity: usize,
        priority_class: u32,
        scheduling_class: u32,
    }

    #[repr(C)]
    #[derive(Default)]
    struct IoCounters {
        read_operation_count: u64,
        write_operation_count: u64,
        other_operation_count: u64,
        read_transfer_count: u64,
        write_transfer_count: u64,
        other_transfer_count: u64,
    }

    #[repr(C)]
    #[derive(Default)]
    struct JobObjectExtendedLimitInformation {
        basic_limit_information: JobObjectBasicLimitInformation,
        io_info: IoCounters,
        process_memory_limit: usize,
        job_memory_limit: usize,
        peak_process_memory_used: usize,
        peak_job_memory_used: usize,
    }

    #[link(name = "kernel32")]
    extern "system" {
        fn CreateJobObjectW(lp_job_attributes: *const c_void, lp_name: *const u16) -> Handle;
        fn SetInformationJobObject(
            h_job: Handle,
            job_object_information_class: i32,
            lp_job_object_information: *const c_void,
            cb_job_object_information_length: u32,
        ) -> i32;
        fn AssignProcessToJobObject(h_job: Handle, h_process: Handle) -> i32;
        fn TerminateJobObject(h_job: Handle, u_exit_code: u32) -> i32;
        fn CloseHandle(h_object: isize) -> i32;
    }

    pub(super) struct KillOnCloseJob(Handle);

    impl KillOnCloseJob {
        pub(super) fn attach(child: &std::process::Child) -> Option<Self> {
            unsafe {
                let job = CreateJobObjectW(std::ptr::null(), std::ptr::null());
                if job.is_null() {
                    return None;
                }
                let mut info = JobObjectExtendedLimitInformation::default();
                info.basic_limit_information.limit_flags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
                let ok_set = SetInformationJobObject(
                    job,
                    JOB_OBJECT_EXTENDED_LIMIT_INFORMATION_CLASS,
                    (&info as *const JobObjectExtendedLimitInformation).cast::<c_void>(),
                    std::mem::size_of::<JobObjectExtendedLimitInformation>() as u32,
                );
                if ok_set == 0 {
                    let _ = CloseHandle(job as isize);
                    return None;
                }
                let ok_assign = AssignProcessToJobObject(job, child.as_raw_handle().cast());
                if ok_assign == 0 {
                    let _ = CloseHandle(job as isize);
                    return None;
                }
                Some(Self(job))
            }
        }

        pub(super) fn terminate(&self) {
            unsafe {
                let _ = TerminateJobObject(self.0, 1);
            }
        }
    }

    impl Drop for KillOnCloseJob {
        fn drop(&mut self) {
            if !self.0.is_null() {
                unsafe {
                    let _ = CloseHandle(self.0 as isize);
                }
            }
        }
    }
}

fn recv_pipe_outputs_bounded(
    out_rx: std::sync::mpsc::Receiver<Vec<u8>>,
    err_rx: std::sync::mpsc::Receiver<Vec<u8>>,
    timeout: Duration,
) -> (Vec<u8>, Vec<u8>) {
    let deadline = Instant::now() + timeout;
    let recv_one = |rx: std::sync::mpsc::Receiver<Vec<u8>>| -> Vec<u8> {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            rx.try_recv().unwrap_or_default()
        } else {
            rx.recv_timeout(remaining).unwrap_or_default()
        }
    };
    let out_bytes = recv_one(out_rx);
    let err_bytes = recv_one(err_rx);
    (out_bytes, err_bytes)
}

/// Spawns a subprocess with null stdin, Job Object cleanup, dual-thread bounded stdout/stderr
/// draining (preventing pipe deadlock and unbounded memory), optional incremental stage parsing,
/// timeout, and cancellation kill.
fn run_command_cancellable(
    spec: &WinGetCommandSpec,
    cancel: &CancelToken,
    timeout: Duration,
    keep_tail: bool,
    on_stage: Option<&(dyn Fn(WingetStreamStage) + Send + Sync)>,
) -> CoreResult<WinGetRawOutput> {
    use std::process::Stdio;
    const PIPE_JOIN_TIMEOUT: Duration = Duration::from_millis(1500);

    cancel.check()?;
    let mut cmd = Command::new(&spec.program);
    cmd.args(&spec.args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    apply_no_window(&mut cmd);

    let mut child = cmd.spawn().map_err(|err| {
        if err.kind() == std::io::ErrorKind::NotFound {
            CoreError::WinGetNotFound
        } else {
            CoreError::Io(err)
        }
    })?;

    #[cfg(windows)]
    let mut job = job_object::KillOnCloseJob::attach(&child);

    let stdout_pipe = child.stdout.take();
    let stderr_pipe = child.stderr.take();
    let (out_tx, out_rx) = std::sync::mpsc::channel::<Vec<u8>>();
    let (err_tx, err_rx) = std::sync::mpsc::channel::<Vec<u8>>();
    let (stage_tx, mut stage_rx) = if on_stage.is_some() {
        let (tx, rx) = std::sync::mpsc::sync_channel::<WingetStreamStage>(128);
        (Some(tx), Some(rx))
    } else {
        (None, None)
    };

    std::thread::spawn(move || {
        let bytes = match (stdout_pipe, stage_tx) {
            (Some(out), Some(tx)) => {
                let forward = |stage: WingetStreamStage| {
                    let _ = tx.try_send(stage);
                };
                let data = read_pipe_streaming_with_throttle(
                    out,
                    WINGET_MAX_OUTPUT_BYTES,
                    Duration::from_millis(120),
                    &forward,
                );
                drop(tx);
                data
            }
            (Some(out), None) => read_pipe_bounded(out, WINGET_MAX_OUTPUT_BYTES, keep_tail),
            (None, _) => Vec::new(),
        };
        let _ = out_tx.send(bytes);
    });
    std::thread::spawn(move || {
        let bytes = stderr_pipe
            .map(|err| read_pipe_bounded(err, WINGET_MAX_OUTPUT_BYTES, true))
            .unwrap_or_default();
        let _ = err_tx.send(bytes);
    });

    let deadline = Instant::now() + timeout;
    let wait_res: CoreResult<std::process::ExitStatus> = loop {
        if let (Some(cb), Some(ref rx)) = (on_stage, &stage_rx) {
            while let Ok(stage) = rx.try_recv() {
                cb(stage);
            }
        }
        if cancel.is_cancelled() {
            #[cfg(windows)]
            if let Some(j) = job.take() {
                j.terminate();
                drop(j);
                let _ = child.kill();
                let _ = child.wait();
            } else {
                terminate_process_tree(&mut child);
            }
            #[cfg(not(windows))]
            terminate_process_tree(&mut child);
            break Err(CoreError::Cancelled);
        }
        if Instant::now() >= deadline {
            #[cfg(windows)]
            if let Some(j) = job.take() {
                j.terminate();
                drop(j);
                let _ = child.kill();
                let _ = child.wait();
            } else {
                terminate_process_tree(&mut child);
            }
            #[cfg(not(windows))]
            terminate_process_tree(&mut child);
            break Err(CoreError::Other(format!(
                "WinGet 命令执行超时（{} 秒），已终止相关进程",
                timeout.as_secs()
            )));
        }
        match child.try_wait() {
            Ok(Some(st)) => break Ok(st),
            Ok(None) => {
                if let (Some(cb), Some(rx)) = (on_stage, stage_rx.as_ref()) {
                    match rx.recv_timeout(Duration::from_millis(50)) {
                        Ok(stage) => cb(stage),
                        Err(std::sync::mpsc::RecvTimeoutError::Timeout) => {}
                        Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => {
                            stage_rx = None;
                            std::thread::sleep(Duration::from_millis(50));
                        }
                    }
                } else {
                    std::thread::sleep(Duration::from_millis(50));
                }
            }
            Err(err) => break Err(CoreError::Io(err)),
        }
    };

    let (stdout_bytes, stderr_bytes) = if wait_res.is_ok() {
        let outputs = recv_pipe_outputs_bounded(out_rx, err_rx, PIPE_JOIN_TIMEOUT);
        if let (Some(cb), Some(ref rx)) = (on_stage, &stage_rx) {
            while let Ok(stage) = rx.try_recv() {
                cb(stage);
            }
        }
        drop(stage_rx);
        outputs
    } else {
        drop(stage_rx);
        recv_pipe_outputs_bounded(out_rx, err_rx, PIPE_JOIN_TIMEOUT)
    };

    let status = wait_res?;
    Ok(WinGetRawOutput {
        exit_code: status.code().unwrap_or(-1),
        stdout: decode_winget_output_linewise(&stdout_bytes),
        stderr: decode_winget_output_linewise(&stderr_bytes),
    })
}

fn terminate_process_tree(child: &mut std::process::Child) {
    #[cfg(windows)]
    {
        let pid = child.id();
        let taskkill = std::env::var_os("SystemRoot")
            .or_else(|| std::env::var_os("WINDIR"))
            .map(|r| std::path::PathBuf::from(r).join("System32").join("taskkill.exe"))
            .unwrap_or_else(|| std::path::PathBuf::from("taskkill.exe"));
        let mut tk = Command::new(taskkill);
        tk.args(["/T", "/F", "/PID", &pid.to_string()]);
        apply_no_window(&mut tk);
        let _ = tk.status();
    }
    let _ = child.kill();
    let _ = child.wait();
}

/// Real subprocess runner invoking `winget` silently (`CREATE_NO_WINDOW`) and degrading cleanly.
#[derive(Debug, Default, Clone, Copy)]
pub struct SystemWinGetRunner;

#[cfg(windows)]
fn apply_no_window(cmd: &mut Command) {
    use std::os::windows::process::CommandExt;
    const CREATE_NO_WINDOW: u32 = 0x0800_0000;
    cmd.creation_flags(CREATE_NO_WINDOW);
}

#[cfg(not(windows))]
fn apply_no_window(_cmd: &mut Command) {}

impl WinGetRunner for SystemWinGetRunner {
    fn run(&self, spec: &WinGetCommandSpec) -> CoreResult<WinGetRawOutput> {
        let cancel = CancelToken::new();
        let is_list = !spec.args.iter().any(|a| a == "--id");
        let (timeout, keep_tail) = if is_list {
            (std::time::Duration::from_secs(WINGET_LIST_TIMEOUT_SECS), false)
        } else {
            let silent = !spec.args.iter().any(|a| a == "--interactive");
            (upgrade_timeout_for_mode(silent), true)
        };
        run_command_cancellable(spec, &cancel, timeout, keep_tail, None)
    }

    fn upgrade_package(&self, package_id: &str, silent: bool) -> CoreResult<WinGetRawOutput> {
        let spec = build_upgrade_package_command(package_id, silent)?;
        self.run(&spec)
    }

    fn upgrade_package_cancellable(
        &self,
        package_id: &str,
        silent: bool,
        cancel: &CancelToken,
    ) -> CoreResult<WinGetRawOutput> {
        let spec = build_upgrade_package_command(package_id, silent)?;
        run_command_cancellable(
            &spec,
            cancel,
            upgrade_timeout_for_mode(silent),
            true,
            None,
        )
    }

    fn upgrade_package_streaming(
        &self,
        package_id: &str,
        silent: bool,
        cancel: &CancelToken,
        on_stage: &(dyn Fn(WingetStreamStage) + Send + Sync),
    ) -> CoreResult<WinGetRawOutput> {
        let spec = build_upgrade_package_command(package_id, silent)?;
        run_command_cancellable(
            &spec,
            cancel,
            upgrade_timeout_for_mode(silent),
            true,
            Some(on_stage),
        )
    }

    fn list_available_upgrades_cancellable(
        &self,
        cancel: &CancelToken,
    ) -> CoreResult<WinGetRawOutput> {
        let spec = build_upgrade_list_command();
        run_command_cancellable(
            &spec,
            cancel,
            Duration::from_secs(WINGET_LIST_TIMEOUT_SECS),
            false,
            None,
        )
    }
}

/// In-memory mock runner for deterministic WinGet list and batch upgrade tests.
#[derive(Debug, Clone)]
pub struct MockWinGetRunner {
    pub response: Result<WinGetRawOutput, String>,
    pub not_found: bool,
    pub package_responses: HashMap<String, Result<WinGetRawOutput, String>>,
    pub cancel_after_package: Option<(String, CancelToken)>,
}

impl WinGetRunner for MockWinGetRunner {
    fn run(&self, _spec: &WinGetCommandSpec) -> CoreResult<WinGetRawOutput> {
        if self.not_found {
            return Err(CoreError::WinGetNotFound);
        }
        match &self.response {
            Ok(out) => Ok(out.clone()),
            Err(msg) => Err(CoreError::Other(msg.clone())),
        }
    }

    fn upgrade_package(&self, package_id: &str, silent: bool) -> CoreResult<WinGetRawOutput> {
        if self.not_found {
            return Err(CoreError::WinGetNotFound);
        }
        // Validate command construction identically to production.
        let _ = build_upgrade_package_command(package_id, silent)?;
        if let Some((ref trigger_id, ref token)) = self.cancel_after_package {
            if trigger_id == package_id {
                token.cancel();
            }
        }
        if let Some(resp) = self.package_responses.get(package_id) {
            return match resp {
                Ok(out) => Ok(out.clone()),
                Err(msg) => Err(CoreError::Other(msg.clone())),
            };
        }
        match &self.response {
            Ok(out) => Ok(out.clone()),
            Err(msg) => Err(CoreError::Other(msg.clone())),
        }
    }
}

/// Runs sequential package upgrades via `runner` with cooperative cancellation and progress events.
///
/// Failed packages are strictly recorded as `PackageUpgradeStatus::Failed` and NEVER counted as
/// `Succeeded`. Remaining packages after cancellation are recorded as `Cancelled` without invoking `runner`.
pub fn run_batch_upgrades(
    runner: &dyn WinGetRunner,
    package_ids: &[String],
    silent: bool,
    cancel: &CancelToken,
    reporter: &dyn ProgressReporter,
) -> CoreResult<BatchUpgradeReport> {
    let mut seen_ids = std::collections::HashSet::with_capacity(package_ids.len());
    let mut dedup_ids = Vec::with_capacity(package_ids.len());
    for pkg_id in package_ids {
        let trimmed = pkg_id.trim();
        if trimmed.is_empty() {
            dedup_ids.push(String::new());
            continue;
        }
        if seen_ids.insert(trimmed.to_ascii_lowercase()) {
            dedup_ids.push(trimmed.to_string());
        }
    }

    let total = dedup_ids.len() as u64;
    let mut outcomes = Vec::with_capacity(dedup_ids.len());
    let mut succeeded_count = 0usize;
    let mut failed_count = 0usize;
    let mut skipped_count = 0usize;
    let mut cancelled_count = 0usize;

    for (idx, pkg_id) in dedup_ids.iter().enumerate() {
        let trimmed = pkg_id.as_str();
        if cancel.is_cancelled() {
            cancelled_count += 1;
            outcomes.push(PackageUpgradeOutcome {
                package_id: trimmed.to_string(),
                status: PackageUpgradeStatus::Cancelled,
                exit_code: None,
                detail: "cancelled before starting package upgrade".to_string(),
            });
            continue;
        }
        if trimmed.is_empty() {
            skipped_count += 1;
            outcomes.push(PackageUpgradeOutcome {
                package_id: String::new(),
                status: PackageUpgradeStatus::Skipped,
                exit_code: None,
                detail: "empty package ID skipped".to_string(),
            });
            continue;
        }

        reporter.report(ProgressEvent {
            stage: ProgressStage::WinGetBatchUpgrade,
            processed_items: idx as u64,
            estimated_total_items: Some(total),
            scanned_bytes: 0,
            current_path_summary: Some(format!("{trimmed} · 正在准备升级")),
        });

        let stream_cb = |stage: WingetStreamStage| {
            reporter.report(ProgressEvent {
                stage: ProgressStage::WinGetBatchUpgrade,
                processed_items: idx as u64,
                estimated_total_items: Some(total),
                scanned_bytes: 0,
                current_path_summary: Some(format!("{trimmed} · {}", stage.summary_zh())),
            });
        };

        match runner.upgrade_package_streaming(trimmed, silent, cancel, &stream_cb) {
            Ok(raw) if raw.exit_code == 0 => {
                succeeded_count += 1;
                outcomes.push(PackageUpgradeOutcome {
                    package_id: trimmed.to_string(),
                    status: PackageUpgradeStatus::Succeeded,
                    exit_code: Some(0),
                    detail: "upgrade completed successfully".to_string(),
                });
            }
            Ok(raw)
                if matches!(
                    raw.exit_code,
                    WIN32_EXIT_REBOOT_REQUIRED
                        | WIN32_EXIT_REBOOT_INITIATED
                        | WINGET_EXIT_REBOOT_REQUIRED
                ) =>
            {
                succeeded_count += 1;
                outcomes.push(PackageUpgradeOutcome {
                    package_id: trimmed.to_string(),
                    status: PackageUpgradeStatus::Succeeded,
                    exit_code: Some(raw.exit_code),
                    detail: "已更新，部分更改可能需重启生效".to_string(),
                });
            }
            Ok(raw) if raw.exit_code == WINGET_EXIT_NO_UPDATES => {
                skipped_count += 1;
                outcomes.push(PackageUpgradeOutcome {
                    package_id: trimmed.to_string(),
                    status: PackageUpgradeStatus::Skipped,
                    exit_code: Some(raw.exit_code),
                    detail: "已是最新版本".to_string(),
                });
            }
            Ok(raw) if raw.exit_code == WINGET_EXIT_NO_APPLICABLE_UPGRADE => {
                skipped_count += 1;
                outcomes.push(PackageUpgradeOutcome {
                    package_id: trimmed.to_string(),
                    status: PackageUpgradeStatus::Skipped,
                    exit_code: Some(raw.exit_code),
                    detail: "当前无可适用的更新（可能已是最新或架构不匹配）".to_string(),
                });
            }
            Ok(raw)
                if matches!(
                    raw.exit_code,
                    WIN32_EXIT_USER_CANCELLED | WIN32_EXIT_UAC_CANCELLED
                ) =>
            {
                cancelled_count += 1;
                outcomes.push(PackageUpgradeOutcome {
                    package_id: trimmed.to_string(),
                    status: PackageUpgradeStatus::Cancelled,
                    exit_code: Some(raw.exit_code),
                    detail: if raw.exit_code == WIN32_EXIT_UAC_CANCELLED {
                        "用户取消了权限提升（错误码 1223）".to_string()
                    } else {
                        "安装已被用户取消（错误码 1602）".to_string()
                    },
                });
            }
            Ok(raw) => {
                failed_count += 1;
                let msg = extract_winget_error_detail(&raw.stdout, &raw.stderr, raw.exit_code);
                outcomes.push(PackageUpgradeOutcome {
                    package_id: trimmed.to_string(),
                    status: PackageUpgradeStatus::Failed,
                    exit_code: Some(raw.exit_code),
                    detail: msg,
                });
            }
            Err(CoreError::WinGetNotFound) => return Err(CoreError::WinGetNotFound),
            Err(CoreError::Cancelled) => {
                cancelled_count += 1;
                outcomes.push(PackageUpgradeOutcome {
                    package_id: trimmed.to_string(),
                    status: PackageUpgradeStatus::Cancelled,
                    exit_code: None,
                    detail: "cancelled during package upgrade".to_string(),
                });
            }
            Err(err) => {
                failed_count += 1;
                outcomes.push(PackageUpgradeOutcome {
                    package_id: trimmed.to_string(),
                    status: PackageUpgradeStatus::Failed,
                    exit_code: None,
                    detail: err.to_string(),
                });
            }
        }

        reporter.report(ProgressEvent {
            stage: ProgressStage::WinGetBatchUpgrade,
            processed_items: (idx + 1) as u64,
            estimated_total_items: Some(total),
            scanned_bytes: 0,
            current_path_summary: Some(trimmed.to_string()),
        });
    }

    Ok(BatchUpgradeReport {
        outcomes,
        succeeded_count,
        failed_count,
        skipped_count,
        cancelled_count,
    })
}

/// Cancellable alias of `run_batch_upgrades` emitting live parsed stream stages to `reporter`.
pub fn run_batch_upgrades_cancellable(
    runner: &dyn WinGetRunner,
    package_ids: &[String],
    silent: bool,
    cancel: &CancelToken,
    reporter: &dyn ProgressReporter,
) -> CoreResult<BatchUpgradeReport> {
    run_batch_upgrades(runner, package_ids, silent, cancel, reporter)
}

/// Executes `winget upgrade --accept-source-agreements` and parses the resulting table.
pub fn list_available_upgrades(runner: &dyn WinGetRunner) -> CoreResult<WinGetUpgradeReport> {
    let spec = build_upgrade_list_command();
    let raw = runner.run(&spec)?;
    if matches!(
        raw.exit_code,
        WINGET_EXIT_NO_UPDATES | WINGET_EXIT_NO_APPLICABLE_UPGRADE
    ) {
        return Ok(WinGetUpgradeReport {
            items: Vec::new(),
            raw_line_count: raw.stdout.lines().count(),
            exit_code: raw.exit_code,
            suppressed_up_to_date_count: 0,
        });
    }
    if raw.exit_code != 0 {
        return Err(CoreError::WinGetFailed {
            code: raw.exit_code,
            stderr: extract_winget_error_detail(&raw.stdout, &raw.stderr, raw.exit_code),
        });
    }
    let mut report = parse_winget_upgrade_output(&raw.stdout)?;
    report.exit_code = raw.exit_code;
    Ok(report)
}

/// Cancellable variant of `list_available_upgrades` supporting cooperative pipe drain & process kill.
pub fn list_available_upgrades_cancellable(
    runner: &dyn WinGetRunner,
    cancel: &CancelToken,
) -> CoreResult<WinGetUpgradeReport> {
    cancel.check()?;
    let raw = runner.list_available_upgrades_cancellable(cancel)?;
    if matches!(
        raw.exit_code,
        WINGET_EXIT_NO_UPDATES | WINGET_EXIT_NO_APPLICABLE_UPGRADE
    ) {
        return Ok(WinGetUpgradeReport {
            items: Vec::new(),
            raw_line_count: raw.stdout.lines().count(),
            exit_code: raw.exit_code,
            suppressed_up_to_date_count: 0,
        });
    }
    if raw.exit_code != 0 {
        return Err(CoreError::WinGetFailed {
            code: raw.exit_code,
            stderr: extract_winget_error_detail(&raw.stdout, &raw.stderr, raw.exit_code),
        });
    }
    let mut report = parse_winget_upgrade_output(&raw.stdout)?;
    report.exit_code = raw.exit_code;
    Ok(report)
}

// ---------------------------------------------------------------------------
// Loose version comparison, read-only PE FileVersion extraction, reconciliation
// ---------------------------------------------------------------------------

fn parse_loose_version(raw: &str) -> Option<(Vec<u64>, bool)> {
    let trimmed = raw.trim();
    let without_v = trimmed
        .strip_prefix('v')
        .or_else(|| trimmed.strip_prefix('V'))
        .unwrap_or(trimmed)
        .trim();
    if without_v.is_empty() {
        return None;
    }
    let normalized = if without_v.contains(',') {
        without_v
            .split(',')
            .map(str::trim)
            .collect::<Vec<_>>()
            .join(".")
    } else {
        without_v.to_string()
    };
    let core_with_pre = normalized
        .split(|c: char| c.is_whitespace() || c == '+')
        .next()
        .unwrap_or("")
        .trim();
    if core_with_pre.is_empty() {
        return None;
    }
    let (numeric_part, has_prerelease) = match core_with_pre.split_once('-') {
        Some((num, pre)) => (num.trim(), !pre.trim().is_empty()),
        None => (core_with_pre, false),
    };
    if numeric_part.is_empty() {
        return None;
    }
    let mut segments = Vec::new();
    for seg in numeric_part.split('.') {
        let s = seg.trim();
        if s.is_empty() || !s.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        let val = s.parse::<u64>().ok()?;
        segments.push(val);
    }
    if segments.is_empty() {
        return None;
    }
    Some((segments, has_prerelease))
}

/// Compares two loose dotted software versions numerically (stripping leading `v`/`V`).
pub fn compare_loose_versions(a: &str, b: &str) -> Option<Ordering> {
    let (pa, pre_a) = parse_loose_version(a)?;
    let (pb, pre_b) = parse_loose_version(b)?;
    let max_len = pa.len().max(pb.len());
    for i in 0..max_len {
        let va = pa.get(i).copied().unwrap_or(0);
        let vb = pb.get(i).copied().unwrap_or(0);
        match va.cmp(&vb) {
            Ordering::Equal => continue,
            other => return Some(other),
        }
    }
    Some(match (pre_a, pre_b) {
        (true, false) => Ordering::Less,
        (false, true) => Ordering::Greater,
        _ => Ordering::Equal,
    })
}

fn is_local_non_unc_non_device_exe(path: &Path) -> bool {
    if path.as_os_str().is_empty() {
        return false;
    }
    let raw = path.to_string_lossy().replace('/', "\\");
    if raw.starts_with(r"\\?\UNC\") || raw.starts_with(r"\\.\") || raw.starts_with(r"\??\") {
        return false;
    }
    if raw.starts_with(r"\\") {
        let Some(rest) = raw.strip_prefix(r"\\?\") else {
            return false;
        };
        let bytes = rest.as_bytes();
        let is_drive_long =
            bytes.len() >= 3 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' && bytes[2] == b'\\';
        if !is_drive_long {
            return false;
        }
    }
    path.extension()
        .and_then(|e| e.to_str())
        .is_some_and(|e| e.eq_ignore_ascii_case("exe"))
}

/// Reads the PE `FileVersion` / `ProductVersion` from an existing local non-UNC, non-reparse `.exe`.
pub fn read_pe_file_version(path: &Path) -> Option<String> {
    if !is_local_non_unc_non_device_exe(path) {
        return None;
    }
    let meta = fs::symlink_metadata(path).ok()?;
    if meta.file_type().is_symlink() || !meta.file_type().is_file() {
        return None;
    }
    if crate::safety::is_disallowed_reparse_point(path).unwrap_or(true)
        || crate::safety::has_disallowed_reparse_in_ancestor_chain(path).unwrap_or(true)
    {
        return None;
    }
    read_pe_file_version_platform(path)
}

#[cfg(windows)]
fn read_pe_file_version_platform(path: &Path) -> Option<String> {
    use core::ffi::c_void;
    use core::mem::size_of;
    use core::ptr::null_mut;

    const MAX_VER_INFO_BYTES: usize = 4 * 1024 * 1024;
    const VS_FFI_SIGNATURE: u32 = 0xFEEF_04BD;

    #[repr(C)]
    struct VsFixedFileInfo {
        dw_signature: u32,
        dw_struc_version: u32,
        dw_file_version_ms: u32,
        dw_file_version_ls: u32,
        dw_product_version_ms: u32,
        dw_product_version_ls: u32,
        dw_file_flags_mask: u32,
        dw_file_flags: u32,
        dw_file_os: u32,
        dw_file_type: u32,
        dw_file_subtype: u32,
        dw_file_date_ms: u32,
        dw_file_date_ls: u32,
    }

    #[link(name = "version")]
    extern "system" {
        fn GetFileVersionInfoSizeW(lptstr_filename: *const u16, lpdw_handle: *mut u32) -> u32;
        fn GetFileVersionInfoW(
            lptstr_filename: *const u16,
            dw_handle: u32,
            dw_len: u32,
            lp_data: *mut c_void,
        ) -> i32;
        fn VerQueryValueW(
            p_block: *const c_void,
            lp_sub_block: *const u16,
            lplp_buffer: *mut *mut c_void,
            pu_len: *mut u32,
        ) -> i32;
    }

    let to_wide_nul = |s: &str| -> Vec<u16> {
        s.encode_utf16().chain(std::iter::once(0)).collect()
    };

    let wide = to_wide_nul(&path.to_string_lossy());
    let mut handle = 0u32;
    let size = unsafe { GetFileVersionInfoSizeW(wide.as_ptr(), &mut handle) };
    if size == 0 || (size as usize) > MAX_VER_INFO_BYTES {
        return None;
    }

    let size_usize = size as usize;
    let mut aligned_buf: Vec<u64> = vec![0u64; size_usize.div_ceil(size_of::<u64>())];
    let buf_bytes_len = aligned_buf.len() * size_of::<u64>();
    let ok = unsafe {
        GetFileVersionInfoW(wide.as_ptr(), 0, size, aligned_buf.as_mut_ptr().cast())
    };
    if ok == 0 {
        return None;
    }

    let base_addr = aligned_buf.as_ptr() as usize;
    let end_addr = base_addr.checked_add(buf_bytes_len)?;

    // 1. Prefer fixed numeric `VS_FIXEDFILEINFO` root block.
    let root_block = to_wide_nul("\\");
    let mut ffi_ptr: *mut c_void = null_mut();
    let mut ffi_len = 0u32;
    if unsafe {
        VerQueryValueW(
            aligned_buf.as_ptr().cast(),
            root_block.as_ptr(),
            &mut ffi_ptr,
            &mut ffi_len,
        )
    } != 0
        && !ffi_ptr.is_null()
        && (ffi_len as usize) >= size_of::<VsFixedFileInfo>()
    {
        let p_addr = ffi_ptr as usize;
        if p_addr >= base_addr
            && p_addr
                .checked_add(size_of::<VsFixedFileInfo>())
                .is_some_and(|e| e <= end_addr)
        {
            let info = unsafe { core::ptr::read_unaligned(ffi_ptr.cast::<VsFixedFileInfo>()) };
            if info.dw_signature == VS_FFI_SIGNATURE {
                let (ms, ls) = if info.dw_file_version_ms != 0 || info.dw_file_version_ls != 0 {
                    (info.dw_file_version_ms, info.dw_file_version_ls)
                } else {
                    (info.dw_product_version_ms, info.dw_product_version_ls)
                };
                let major = ms >> 16;
                let minor = ms & 0xFFFF;
                let build = ls >> 16;
                let rev = ls & 0xFFFF;
                if major != 0 || minor != 0 || build != 0 || rev != 0 {
                    return Some(if rev == 0 {
                        format!("{major}.{minor}.{build}")
                    } else {
                        format!("{major}.{minor}.{build}.{rev}")
                    });
                }
            }
        }
    }

    // 2. Fallback to string table `ProductVersion` / `FileVersion`.
    let mut translations: Vec<(u16, u16)> = Vec::new();
    let trans_block = to_wide_nul(r"\VarFileInfo\Translation");
    let mut t_ptr: *mut c_void = null_mut();
    let mut t_len = 0u32;
    if unsafe {
        VerQueryValueW(
            aligned_buf.as_ptr().cast(),
            trans_block.as_ptr(),
            &mut t_ptr,
            &mut t_len,
        )
    } != 0
        && !t_ptr.is_null()
        && t_len >= 4
    {
        let p_addr = t_ptr as usize;
        let len_usize = t_len as usize;
        if p_addr >= base_addr
            && p_addr.checked_add(len_usize).is_some_and(|e| e <= end_addr)
            && p_addr.is_multiple_of(2)
        {
            let pair_count = len_usize / 4;
            let words = unsafe { core::slice::from_raw_parts(t_ptr.cast::<u16>(), pair_count * 2) };
            for pair in words.as_chunks::<2>().0 {
                let entry = (pair[0], pair[1]);
                if !translations.contains(&entry) {
                    translations.push(entry);
                }
            }
        }
    }
    for fallback in [
        (0x0804u16, 0x04B0u16),
        (0x0409, 0x04B0),
        (0x0409, 0x04E4),
        (0x0804, 0x03A8),
        (0x0000, 0x04B0),
    ] {
        if !translations.contains(&fallback) {
            translations.push(fallback);
        }
    }

    for field in ["ProductVersion", "FileVersion"] {
        for &(lang, cp) in &translations {
            let sub = to_wide_nul(&format!(r"\StringFileInfo\{lang:04x}{cp:04x}\{field}"));
            let mut val_ptr: *mut c_void = null_mut();
            let mut char_len = 0u32;
            if unsafe {
                VerQueryValueW(
                    aligned_buf.as_ptr().cast(),
                    sub.as_ptr(),
                    &mut val_ptr,
                    &mut char_len,
                )
            } == 0
                || val_ptr.is_null()
                || char_len == 0
            {
                continue;
            }
            let p_addr = val_ptr as usize;
            let Some(bytes_needed) = (char_len as usize).checked_mul(2) else {
                continue;
            };
            if p_addr < base_addr
                || !p_addr.is_multiple_of(2)
                || p_addr
                    .checked_add(bytes_needed)
                    .is_none_or(|e| e > end_addr)
            {
                continue;
            }
            let units =
                unsafe { core::slice::from_raw_parts(val_ptr.cast::<u16>(), char_len as usize) };
            let trimmed_len = units.iter().position(|&u| u == 0).unwrap_or(units.len());
            let candidate = String::from_utf16_lossy(&units[..trimmed_len])
                .replace(',', ".")
                .trim()
                .to_string();
            if compare_loose_versions(&candidate, "0").is_some() {
                return Some(candidate);
            }
        }
    }
    None
}

#[cfg(not(windows))]
fn read_pe_file_version_platform(_path: &Path) -> Option<String> {
    None
}

fn normalize_match_key(raw: &str) -> String {
    raw.trim()
        .chars()
        .filter(|c| c.is_alphanumeric())
        .flat_map(char::to_lowercase)
        .collect()
}

fn normalize_reconcile_name_key(raw: &str) -> String {
    let base = crate::uninstaller::normalize_app_name_tokens(raw);
    let mut tokens: Vec<&str> = base.split_whitespace().collect();
    while tokens.len() > 1 {
        let low = tokens[tokens.len() - 1].to_ascii_lowercase();
        if matches!(
            low.as_str(),
            "version" | "ver" | "edition" | "x64" | "x86" | "arm64" | "amd64" | "64bit" | "32bit"
        ) {
            tokens.pop();
        } else {
            break;
        }
    }
    normalize_match_key(&tokens.join(" "))
}

fn scan_dir_for_matching_exes(dir: &Path, target_keys: &[String]) -> Option<PathBuf> {
    if !dir.is_dir() || crate::safety::is_disallowed_reparse_point(dir).unwrap_or(true) {
        return None;
    }
    let mut matched = Vec::new();
    let rd = fs::read_dir(dir).ok()?;
    for entry in rd.flatten().take(256) {
        let path = entry.path();
        if !path.is_file() {
            continue;
        }
        let is_exe = path
            .extension()
            .and_then(|e| e.to_str())
            .is_some_and(|e| e.eq_ignore_ascii_case("exe"));
        if !is_exe {
            continue;
        }
        let stem = path
            .file_stem()
            .and_then(|s| s.to_str())
            .unwrap_or_default();
        let stem_low = stem.to_ascii_lowercase();
        if stem_low.is_empty() || is_helper_exe_stem(&stem_low) {
            continue;
        }
        let stem_key = normalize_match_key(stem);
        if target_keys.iter().any(|k| k == &stem_key) {
            matched.push(path);
        }
    }
    if matched.len() == 1 {
        matched.pop()
    } else {
        None
    }
}

fn is_helper_exe_stem(stem_lower: &str) -> bool {
    stem_lower.starts_with("unins")
        || stem_lower.contains("uninstall")
        || stem_lower == "setup"
        || stem_lower == "msiexec"
        || stem_lower == "update"
        || stem_lower == "updater"
        || stem_lower.starts_with("crash")
}

fn resolve_candidate_exes(app: &crate::InstalledApp, item: &WinGetUpgradeItem) -> Vec<PathBuf> {
    let mut candidates = Vec::new();
    if let Some(ref icon_raw) = app.display_icon {
        if let Some((icon_path, _)) = crate::context_menu::parse_icon_location(icon_raw) {
            let is_exe = icon_path
                .extension()
                .and_then(|e| e.to_str())
                .is_some_and(|e| e.eq_ignore_ascii_case("exe"));
            let stem_low = icon_path
                .file_stem()
                .and_then(|s| s.to_str())
                .map(str::to_ascii_lowercase)
                .unwrap_or_default();
            if is_exe && !stem_low.is_empty() && !is_helper_exe_stem(&stem_low) {
                candidates.push(icon_path);
            }
        }
    }

    if let Some(ref loc) = app.install_location {
        if loc.is_dir() && !crate::safety::is_disallowed_reparse_point(loc).unwrap_or(true) {
            let mut target_keys = Vec::new();
            for raw in [
                app.display_name.as_str(),
                item.name.as_str(),
                item.id.rsplit('.').next().unwrap_or(&item.id),
            ] {
                for key in [normalize_match_key(raw), normalize_reconcile_name_key(raw)] {
                    if key.len() >= 3 && !target_keys.contains(&key) {
                        target_keys.push(key);
                    }
                }
            }

            let mut found = scan_dir_for_matching_exes(loc, &target_keys);
            if found.is_none() {
                let mut app_ver_dirs: Vec<(String, PathBuf)> = Vec::new();
                let mut std_subdirs: Vec<PathBuf> = Vec::new();
                if let Ok(rd) = fs::read_dir(loc) {
                    for entry in rd.flatten().take(256) {
                        let sub = entry.path();
                        if !sub.is_dir()
                            || crate::safety::is_disallowed_reparse_point(&sub).unwrap_or(true)
                        {
                            continue;
                        }
                        let name_low = entry.file_name().to_string_lossy().to_ascii_lowercase();
                        if matches!(name_low.as_str(), "bin" | "application") {
                            std_subdirs.push(sub);
                        } else if let Some(ver) = name_low.strip_prefix("app-") {
                            if !ver.is_empty() {
                                app_ver_dirs.push((ver.to_string(), sub));
                            }
                        }
                    }
                }
                for sub in std_subdirs {
                    if let Some(exe) = scan_dir_for_matching_exes(&sub, &target_keys) {
                        found = Some(exe);
                        break;
                    }
                }
                if found.is_none() && !app_ver_dirs.is_empty() {
                    app_ver_dirs.sort_by(|a, b| {
                        compare_loose_versions(&b.0, &a.0)
                            .unwrap_or_else(|| b.0.cmp(&a.0))
                    });
                    found = scan_dir_for_matching_exes(&app_ver_dirs[0].1, &target_keys);
                }
            }

            if let Some(exe) = found {
                if !candidates.contains(&exe) {
                    candidates.push(exe);
                }
            }
        }
    }

    candidates
}

fn reconcile_winget_upgrade_versions_with<F>(
    report: &mut WinGetUpgradeReport,
    installed_apps: &[crate::InstalledApp],
    read_version: F,
) where
    F: Fn(&Path) -> Option<String>,
{
    let items = std::mem::take(&mut report.items);
    let mut kept = Vec::with_capacity(items.len());

    for mut item in items {
        let name_key = normalize_match_key(&item.name);
        let name_stripped_key = normalize_reconcile_name_key(&item.name);
        let id_tail = item.id.rsplit('.').next().unwrap_or(&item.id);
        let tail_key = normalize_match_key(id_tail);
        let id_key = normalize_match_key(&item.id);

        let mut matches: Vec<&crate::InstalledApp> = if !name_key.is_empty() {
            installed_apps
                .iter()
                .filter(|app| normalize_match_key(&app.display_name) == name_key)
                .collect()
        } else {
            Vec::new()
        };
        if matches.is_empty() && !name_stripped_key.is_empty() {
            matches = installed_apps
                .iter()
                .filter(|app| normalize_reconcile_name_key(&app.display_name) == name_stripped_key)
                .collect();
        }
        if matches.is_empty() && (tail_key.len() >= 4 || id_key.len() >= 4) {
            matches = installed_apps
                .iter()
                .filter(|app| {
                    let ak = normalize_match_key(&app.display_name);
                    let aks = normalize_reconcile_name_key(&app.display_name);
                    (tail_key.len() >= 4 && (ak == tail_key || aks == tail_key))
                        || (id_key.len() >= 4 && (ak == id_key || aks == id_key))
                })
                .collect();
        }

        if matches.len() == 1 {
            let candidates = resolve_candidate_exes(matches[0], &item);
            let detected = candidates.iter().find_map(|p| read_version(p));
            if let Some(pe_ver) = detected {
                match compare_loose_versions(&pe_ver, &item.available_version) {
                    Some(Ordering::Greater | Ordering::Equal) => {
                        report.suppressed_up_to_date_count += 1;
                        continue;
                    }
                    Some(Ordering::Less)
                        if compare_loose_versions(&pe_ver, &item.current_version)
                            == Some(Ordering::Greater) =>
                    {
                        item.version_mismatch_note = Some(format!(
                            "主程序实际版本为 {pe_ver}（系统登记为 {}，软件内置更新未同步注册表）",
                            item.current_version
                        ));
                        item.detected_real_version = Some(pe_ver);
                    }
                    _ => {}
                }
            }
        }
        kept.push(item);
    }

    report.items = kept;
}

/// Cross-verifies WinGet upgrade candidates against main executable PE versions to suppress
/// false-positive updates caused by self-updating apps that do not sync registry versions.
pub fn reconcile_winget_upgrade_versions(
    report: &mut WinGetUpgradeReport,
    installed_apps: &[crate::InstalledApp],
) {
    reconcile_winget_upgrade_versions_with(report, installed_apps, read_pe_file_version);
}

fn strip_ansi_and_bom(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut chars = input.chars().peekable();
    while let Some(ch) = chars.next() {
        if ch == '\u{FEFF}' {
            continue;
        }
        if ch == '\x1b' {
            match chars.peek().copied() {
                Some('[') => {
                    // CSI sequence: ESC [ ... <0x40..=0x7E>
                    let _ = chars.next();
                    for c in chars.by_ref() {
                        if ('@'..='~').contains(&c) {
                            break;
                        }
                    }
                    continue;
                }
                Some(']') => {
                    // OSC sequence: ESC ] ... (BEL or ESC \)
                    let _ = chars.next();
                    let mut prev_esc = false;
                    for c in chars.by_ref() {
                        if c == '\x07' || (prev_esc && c == '\\') {
                            break;
                        }
                        prev_esc = c == '\x1b';
                    }
                    continue;
                }
                Some(_) => {
                    let _ = chars.next();
                    continue;
                }
                None => break,
            }
        }
        out.push(ch);
    }
    out
}

fn is_progress_or_spinner_line(trimmed: &str) -> bool {
    if trimmed.is_empty() {
        return true;
    }
    let only_spinner = trimmed.chars().all(|c| {
        c.is_whitespace()
            || matches!(
                c,
                '-' | '\\' | '|' | '/' | '█' | '▒' | '░' | '▓' | '■' | '□' | '▪' | '▫' | '∙' | '.'
            )
    });
    if only_spinner {
        return true;
    }
    let low = trimmed.to_ascii_lowercase();
    (low.contains("kb /") || low.contains("mb /") || low.contains("gb /") || low.contains("b /"))
        && trimmed.chars().any(|c| matches!(c, '█' | '▒' | '░' | '▓'))
}

fn extract_winget_error_detail(stdout: &str, stderr: &str, exit_code: i32) -> String {
    let friendly = match exit_code {
        WINGET_EXIT_UPDATE_FAILED => {
            Some("安装器返回错误，未能完成更新（错误码 0x8A150020）")
        }
        WIN32_EXIT_INSTALL_ALREADY_RUNNING => {
            Some("另一个安装程序正在运行，请等待其完成后重试（错误码 1618）")
        }
        WIN32_EXIT_USER_CANCELLED => Some("安装已被用户取消（错误码 1602）"),
        WIN32_EXIT_UAC_CANCELLED => Some("用户取消了权限提升（错误码 1223）"),
        WIN32_EXIT_ELEVATION_REQUIRED => Some("需要管理员权限才能升级此程序（错误码 740）"),
        _ => None,
    };
    let clean_err = strip_ansi_and_bom(stderr).replace("\r\n", "\n");
    let meaningful_err: Vec<String> = clean_err
        .split('\n')
        .map(|line| line.rsplit('\r').next().unwrap_or(line).trim().to_string())
        .filter(|line| !is_progress_or_spinner_line(line))
        .collect();
    if !meaningful_err.is_empty() {
        let joined_err = meaningful_err.join(" | ");
        let err_limited: String = joined_err.chars().take(300).collect();
        return match friendly {
            Some(prefix) => format!("{prefix}：{err_limited}"),
            None => err_limited,
        };
    }
    let clean_out = strip_ansi_and_bom(stdout).replace("\r\n", "\n");
    let meaningful: Vec<String> = clean_out
        .split('\n')
        .map(|line| line.rsplit('\r').next().unwrap_or(line).trim().to_string())
        .filter(|line| !is_progress_or_spinner_line(line))
        .collect();
    if meaningful.is_empty() {
        return friendly
            .map(ToString::to_string)
            .unwrap_or_else(|| format!("WinGet 退出，错误码 {exit_code}"));
    }
    let start = meaningful.len().saturating_sub(2);
    let joined = meaningful[start..].join(" | ");
    let limited: String = joined.chars().take(300).collect();
    if limited.is_empty() {
        friendly
            .map(ToString::to_string)
            .unwrap_or_else(|| format!("WinGet 退出，错误码 {exit_code}"))
    } else {
        match friendly {
            Some(prefix) => format!("{prefix}：{limited}"),
            None => limited,
        }
    }
}

fn is_no_updates_message(line: &str) -> bool {
    let low = line.to_ascii_lowercase();
    low.contains("no installed package found matching input criteria")
        || low.contains("no available upgrade found")
        || low.contains("no applicable upgrade found")
        || low.contains("no upgrade available")
        || line.contains("找不到与输入条件匹配的已安装程序包")
        || line.contains("没有可用的升级")
        || line.contains("找不到可用的升级")
        || line.contains("没有可升级")
        || line.contains("找不到适用的升级")
        || line.contains("未找到可用升级")
        || line.contains("アップグレードが見つかりませんでした")
        || line.contains("一致するインストール済みパッケージが見つかりませんでした")
        || line.contains("利用可能なアップグレードはありません")
        || line.contains("適用可能なアップグレードが見つかりませんでした")
}

/// Parses `winget upgrade` output with CJK display-width column offset tracking.
pub fn parse_winget_upgrade_output(output: &str) -> CoreResult<WinGetUpgradeReport> {
    let sanitized = strip_ansi_and_bom(output);
    let cleaned_lines: Vec<String> = sanitized
        .replace("\r\n", "\n")
        .split('\n')
        .map(|line| {
            // Strip terminal spinner redraw segments before the final `\r`.
            line.rsplit('\r').next().unwrap_or(line).to_string()
        })
        .collect();

    let non_empty: Vec<&str> = cleaned_lines
        .iter()
        .map(|s| s.as_str())
        .filter(|s| !s.trim().is_empty())
        .collect();

    if non_empty.is_empty() {
        return Err(CoreError::WinGetParse(
            "empty or truncated WinGet output".to_string(),
        ));
    }

    let sep_idx = cleaned_lines.iter().position(|line| {
        let t = line.trim();
        t.len() >= 10 && t.chars().all(|c| c == '-')
    });

    // Check explicit English/Chinese "no applicable updates" responses when no table exists.
    let joined_lower = non_empty.join("\n").to_ascii_lowercase();
    if sep_idx.is_none() && non_empty.iter().any(|l| is_no_updates_message(l)) {
        return Ok(WinGetUpgradeReport {
            items: Vec::new(),
            raw_line_count: cleaned_lines.len(),
            exit_code: 0,
            suppressed_up_to_date_count: 0,
        });
    }

    let Some(sep_idx) = sep_idx else {
        return Err(CoreError::WinGetParse(format!(
            "missing table separator line in WinGet output (sample: {})",
            joined_lower.chars().take(80).collect::<String>()
        )));
    };
    if sep_idx == 0 {
        return Err(CoreError::WinGetParse(
            "separator line found without preceding header".to_string(),
        ));
    }

    let header = cleaned_lines[sep_idx - 1].as_str();
    let cols = detect_header_column_offsets(header)?;

    let mut items = Vec::new();
    for line in &cleaned_lines[sep_idx + 1..] {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        if is_footer_line(trimmed) {
            break;
        }

        let parse_row = |ellipsis_w: usize| -> (String, String, String, String, Option<String>) {
            let name = slice_by_display_width_with_ellipsis(line, cols[0], Some(cols[1]), ellipsis_w)
                .trim()
                .to_string();
            let id = slice_by_display_width_with_ellipsis(line, cols[1], Some(cols[2]), ellipsis_w)
                .trim()
                .to_string();
            let current_version =
                slice_by_display_width_with_ellipsis(line, cols[2], Some(cols[3]), ellipsis_w)
                    .trim()
                    .to_string();
            let (available_version, source) = if let Some(src_col) = cols.get(4).copied() {
                let avail =
                    slice_by_display_width_with_ellipsis(line, cols[3], Some(src_col), ellipsis_w)
                        .trim()
                        .to_string();
                let src = slice_by_display_width_with_ellipsis(line, src_col, None, ellipsis_w)
                    .trim()
                    .to_string();
                (avail, if src.is_empty() { None } else { Some(src) })
            } else {
                let avail = slice_by_display_width_with_ellipsis(line, cols[3], None, ellipsis_w)
                    .trim()
                    .to_string();
                (avail, None)
            };
            (name, id, current_version, available_version, source)
        };

        let row_score = |r: &(String, String, String, String, Option<String>), ellipsis_w: usize| -> i32 {
            let mut s = 0i32;
            if !r.0.is_empty() && !r.1.is_empty() && !r.2.is_empty() && !r.3.is_empty() {
                s += 10;
            }
            if !r.1.contains(' ') && !r.1.contains('…') {
                s += 5;
            }
            if col_starts_on_token_boundary(line, cols[1], ellipsis_w) {
                s += 4;
            }
            if col_starts_on_token_boundary(line, cols[2], ellipsis_w) {
                s += 2;
            }
            if col_starts_on_token_boundary(line, cols[3], ellipsis_w) {
                s += 2;
            }
            if !r.0.ends_with(|c: char| !c.is_whitespace() && c != '…' && r.1.starts_with(|x: char| x.is_ascii_alphanumeric())) {
                s += 3;
            }
            s
        };

        let mut row = parse_row(2);
        if line.contains('…') {
            let alt = parse_row(1);
            if row_score(&alt, 1) > row_score(&row, 2) {
                row = alt;
            }
        }
        let (name, id, current_version, available_version, source) = row;

        // Skip individual malformed rows and narrow-terminal truncated IDs containing `…`.
        if name.is_empty()
            || id.is_empty()
            || id.contains('…')
            || current_version.is_empty()
            || available_version.is_empty()
        {
            continue;
        }

        items.push(WinGetUpgradeItem {
            name,
            id,
            current_version,
            available_version,
            source,
            detected_real_version: None,
            version_mismatch_note: None,
        });
    }

    Ok(WinGetUpgradeReport {
        items,
        raw_line_count: cleaned_lines.len(),
        exit_code: 0,
        suppressed_up_to_date_count: 0,
    })
}

fn detect_header_column_offsets(header: &str) -> CoreResult<Vec<usize>> {
    let col_name = find_column_display_offset(header, &["Name", "名称", "名前"]);
    let col_id = find_column_display_offset(header, &["Id", "ID"]);
    let col_ver = find_column_display_offset(header, &["Version", "版本", "バージョン"]);
    let col_avail = find_column_display_offset(header, &["Available", "可用", "利用可能"]);
    let col_src = find_column_display_offset(header, &["Source", "源", "ソース"]);

    match (col_name, col_id, col_ver, col_avail) {
        (Some(n), Some(i), Some(v), Some(a)) if n < i && i < v && v < a => {
            let mut offsets = vec![n, i, v, a];
            if let Some(s) = col_src {
                if s > a {
                    offsets.push(s);
                }
            }
            Ok(offsets)
        }
        _ => Err(CoreError::WinGetParse(format!(
            "unrecognized WinGet table header: '{header}'"
        ))),
    }
}

fn find_column_display_offset(header: &str, labels: &[&str]) -> Option<usize> {
    let mut best: Option<usize> = None;
    for label in labels {
        if let Some(byte_idx) = header.find(label) {
            let width = display_width(&header[..byte_idx]);
            best = Some(match best {
                Some(prev) => prev.min(width),
                None => width,
            });
        }
    }
    best
}

fn is_footer_line(trimmed: &str) -> bool {
    let lower = trimmed.to_ascii_lowercase();
    if lower.starts_with("the following packages have an upgrade available")
        || trimmed.starts_with("以下程序包")
        || trimmed.starts_with("次のパッケージには")
        || trimmed.starts_with("パッケージには")
        || trimmed.starts_with("パッケージのバージョン")
    {
        return true;
    }
    let digit_end = trimmed
        .find(|c: char| !c.is_ascii_digit())
        .unwrap_or(trimmed.len());
    if digit_end == 0 {
        return false;
    }
    let after_digits = trimmed[digit_end..].trim_start();
    let after_low = after_digits.to_ascii_lowercase();
    after_low.starts_with("upgrade available")
        || after_low.starts_with("upgrades available")
        || after_low.starts_with("package(s) have version numbers")
        || after_low.starts_with("package(s) have pins")
        || after_digits.starts_with("个升级可用")
        || after_digits.starts_with("个可用升级")
        || after_digits.starts_with("个程序包")
        || after_digits.starts_with("件のアップグレード")
        || after_digits.starts_with("個のパッケージ")
        || after_digits.starts_with("パッケージには")
        || after_digits.starts_with("パッケージのバージョン")
}

fn col_starts_on_token_boundary(line: &str, start_col: usize, ellipsis_w: usize) -> bool {
    let mut col = 0usize;
    let mut prev_ch: Option<char> = None;
    for ch in line.chars() {
        let w = char_display_width_with_ellipsis(ch, ellipsis_w);
        if col >= start_col {
            return ch.is_whitespace() || prev_ch.is_some_and(|p| p.is_whitespace());
        }
        prev_ch = Some(ch);
        col += w;
    }
    false
}

/// Approximate terminal cell display width (zero-width = 0, ASCII = 1, CJK/wide/ellipsis = 2).
fn char_display_width(ch: char) -> usize {
    char_display_width_with_ellipsis(ch, 2)
}

fn char_display_width_with_ellipsis(ch: char, ellipsis_w: usize) -> usize {
    let cp = ch as u32;
    if matches!(cp, 0xFEFF | 0x200B..=0x200F) {
        return 0;
    }
    if ch == '…' {
        return ellipsis_w;
    }
    if matches!(
        cp,
        0x1100..=0x115F
            | 0x2E80..=0xA4CF
            | 0xAC00..=0xD7A3
            | 0xF900..=0xFAFF
            | 0xFE10..=0xFE19
            | 0xFE30..=0xFE6F
            | 0xFF00..=0xFF60
            | 0xFFE0..=0xFFE6
            | 0x20000..=0x2FFFD
            | 0x30000..=0x3FFFD
    ) {
        2
    } else {
        1
    }
}

fn display_width(s: &str) -> usize {
    s.chars().map(char_display_width).sum()
}

fn slice_by_display_width_with_ellipsis(
    s: &str,
    start_col: usize,
    end_col: Option<usize>,
    ellipsis_w: usize,
) -> String {
    let mut out = String::new();
    let mut col = 0usize;
    for ch in s.chars() {
        let w = char_display_width_with_ellipsis(ch, ellipsis_w);
        if let Some(end) = end_col {
            if col >= end {
                break;
            }
        }
        if col >= start_col {
            out.push(ch);
        }
        col += w;
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_english_winget_table() {
        let sample = "\r-\rName                  Id                         Version   Available Source\n\
                      ----------------------------------------------------------------------------\n\
                      Sample Editor         Acme.SampleEditor          1.2.0     1.4.1     winget\n\
                      Archive Tool          Demo.Archiver              2.0.1     2.1.0     winget\n\
                      2 upgrades available.\n";

        let report = parse_winget_upgrade_output(sample).unwrap();
        assert_eq!(report.items.len(), 2);
        assert_eq!(report.items[0].id, "Acme.SampleEditor");
        assert_eq!(report.items[0].current_version, "1.2.0");
        assert_eq!(report.items[0].available_version, "1.4.1");
        assert_eq!(report.items[0].source.as_deref(), Some("winget"));
    }

    #[test]
    fn parses_chinese_winget_table() {
        let sample = "名称                ID                       版本      可用      源\n\
                      -------------------------------------------------------------------\n\
                      示例编辑器          Acme.SampleEditor        1.0.0     1.2.3     winget\n\
                      1 个升级可用。\n";

        let report = parse_winget_upgrade_output(sample).unwrap();
        assert_eq!(report.items.len(), 1);
        assert_eq!(report.items[0].name, "示例编辑器");
        assert_eq!(report.items[0].id, "Acme.SampleEditor");
        assert_eq!(report.items[0].available_version, "1.2.3");
    }

    #[test]
    fn handles_no_updates_and_truncated_errors() {
        let no_updates = "No installed package found matching input criteria.\n";
        let ok = parse_winget_upgrade_output(no_updates).unwrap();
        assert!(ok.items.is_empty());

        // Missing separator line remains a parse error.
        assert!(matches!(
            parse_winget_upgrade_output("Unparseable garbage text"),
            Err(CoreError::WinGetParse(_))
        ));

        // A single malformed row is skipped without aborting valid rows.
        let mixed = "Name       Id             Version   Available\n\
                     ---------------------------------------------\n\
                     BrokenRow\n\
                     ValidApp   Acme.Valid     1.0.0     2.0.0\n";
        let rep = parse_winget_upgrade_output(mixed).unwrap();
        assert_eq!(rep.items.len(), 1);
        assert_eq!(rep.items[0].id, "Acme.Valid");
    }

    #[test]
    fn maps_missing_winget_to_not_found_error() {
        let runner = MockWinGetRunner {
            response: Err("unused".to_string()),
            not_found: true,
            package_responses: HashMap::new(),
            cancel_after_package: None,
        };
        assert!(matches!(
            list_available_upgrades(&runner),
            Err(CoreError::WinGetNotFound)
        ));
    }

    #[test]
    fn batch_upgrade_tracks_partial_failures_skips_and_cancellation() {
        let cancel = CancelToken::new();
        let mut responses = HashMap::new();
        responses.insert(
            "Acme.Ok".to_string(),
            Ok(WinGetRawOutput {
                exit_code: 0,
                stdout: "ok".to_string(),
                stderr: String::new(),
            }),
        );
        responses.insert(
            "Acme.UpToDate".to_string(),
            Ok(WinGetRawOutput {
                exit_code: WINGET_EXIT_NO_UPDATES,
                stdout: String::new(),
                stderr: String::new(),
            }),
        );
        responses.insert(
            "Acme.Fail".to_string(),
            Ok(WinGetRawOutput {
                exit_code: 1,
                stdout: String::new(),
                stderr: "installer error".to_string(),
            }),
        );
        responses.insert(
            "Acme.NeverRun".to_string(),
            Ok(WinGetRawOutput {
                exit_code: 0,
                stdout: "should not run".to_string(),
                stderr: String::new(),
            }),
        );

        let runner = MockWinGetRunner {
            response: Err("unused".to_string()),
            not_found: false,
            package_responses: responses,
            cancel_after_package: Some(("Acme.Fail".to_string(), cancel.child_clone())),
        };

        let report = run_batch_upgrades(
            &runner,
            &[
                "Acme.Ok".to_string(),
                "Acme.UpToDate".to_string(),
                "Acme.Fail".to_string(),
                "Acme.NeverRun".to_string(),
            ],
            true,
            &cancel,
            &crate::progress::NoopProgressReporter,
        )
        .unwrap();

        assert_eq!(report.succeeded_count, 1);
        assert_eq!(report.skipped_count, 1);
        assert_eq!(report.failed_count, 1);
        assert_eq!(report.cancelled_count, 1);
        assert_eq!(report.outcomes[2].status, PackageUpgradeStatus::Failed);
        assert_eq!(report.outcomes[3].status, PackageUpgradeStatus::Cancelled);

        let cmd = build_upgrade_package_command("Acme.Ok", true).unwrap();
        assert!(cmd.args.contains(&"--exact".to_string()));
        assert!(cmd.args.contains(&"--silent".to_string()));
        assert!(cmd.args.contains(&"--disable-interactivity".to_string()));
    }

    #[test]
    fn short_circuits_no_updates_exit_codes_with_empty_stdout() {
        for code in [WINGET_EXIT_NO_UPDATES, WINGET_EXIT_NO_APPLICABLE_UPGRADE] {
            let runner = MockWinGetRunner {
                response: Ok(WinGetRawOutput {
                    exit_code: code,
                    stdout: String::new(),
                    stderr: String::new(),
                }),
                not_found: false,
                package_responses: HashMap::new(),
                cancel_after_package: None,
            };
            let rep = list_available_upgrades(&runner).unwrap();
            assert!(rep.items.is_empty());
            assert_eq!(rep.exit_code, code);
            let rep_c = list_available_upgrades_cancellable(&runner, &CancelToken::new()).unwrap();
            assert!(rep_c.items.is_empty());
            assert_eq!(rep_c.exit_code, code);
        }
    }

    #[test]
    fn classifies_reboot_and_no_applicable_upgrade_and_extracts_stdout_error() {
        let mut responses = HashMap::new();
        responses.insert(
            "Acme.Reboot3010".to_string(),
            Ok(WinGetRawOutput {
                exit_code: 3010,
                stdout: String::new(),
                stderr: String::new(),
            }),
        );
        responses.insert(
            "Acme.RebootWinget".to_string(),
            Ok(WinGetRawOutput {
                exit_code: WINGET_EXIT_REBOOT_REQUIRED,
                stdout: String::new(),
                stderr: String::new(),
            }),
        );
        responses.insert(
            "Acme.NoApplicable".to_string(),
            Ok(WinGetRawOutput {
                exit_code: WINGET_EXIT_NO_APPLICABLE_UPGRADE,
                stdout: String::new(),
                stderr: String::new(),
            }),
        );
        responses.insert(
            "Acme.StdoutErr".to_string(),
            Ok(WinGetRawOutput {
                exit_code: 2,
                stdout: "██████████  100%\r\nInstaller failed with hash mismatch\n  \n".to_string(),
                stderr: "   ".to_string(),
            }),
        );
        let runner = MockWinGetRunner {
            response: Err("unused".to_string()),
            not_found: false,
            package_responses: responses,
            cancel_after_package: None,
        };
        let report = run_batch_upgrades(
            &runner,
            &[
                "Acme.Reboot3010".to_string(),
                "Acme.RebootWinget".to_string(),
                "Acme.NoApplicable".to_string(),
                "Acme.StdoutErr".to_string(),
            ],
            true,
            &CancelToken::new(),
            &crate::progress::NoopProgressReporter,
        )
        .unwrap();
        assert_eq!(report.succeeded_count, 2);
        assert_eq!(report.skipped_count, 1);
        assert_eq!(report.failed_count, 1);
        assert!(report.outcomes[0].detail.contains("重启"));
        assert!(report.outcomes[1].detail.contains("重启"));
        assert!(report.outcomes[2].detail.contains("最新"));
        assert!(report.outcomes[3].detail.contains("hash mismatch"));
    }

    #[test]
    fn parses_bom_ansi_ellipsis_and_extended_no_updates_phrases() {
        let sample = "\u{FEFF}\x1b[32mName                  Id                         Version   Available Source\x1b[0m\n\
                      ----------------------------------------------------------------------------\n\
                      Very Long Sample App… Acme.LongApp               1.0.0     2.0.0     winget\n\
                      1 upgrade available.\n";
        let report = parse_winget_upgrade_output(sample).unwrap();
        assert_eq!(report.items.len(), 1);
        assert_eq!(report.items[0].id, "Acme.LongApp");
        assert_eq!(report.items[0].available_version, "2.0.0");

        let zh_sample = "\u{FEFF}名称                ID                       版本      可用      源\n\
                         -------------------------------------------------------------------\n\
                         超长中文应用名称…   Acme.ZhLong              1.0.0     1.2.3     winget\n";
        let zh_rep = parse_winget_upgrade_output(zh_sample).unwrap();
        assert_eq!(zh_rep.items.len(), 1);
        assert_eq!(zh_rep.items[0].id, "Acme.ZhLong");
        assert_eq!(zh_rep.items[0].available_version, "1.2.3");

        for phrase in [
            "No applicable upgrade found.",
            "No upgrade available",
            "没有可升级的程序包",
            "找不到适用的升级。",
            "未找到可用升级",
            "アップグレードが見つかりませんでした。",
        ] {
            let rep = parse_winget_upgrade_output(phrase).unwrap();
            assert!(rep.items.is_empty(), "expected empty list for {phrase}");
        }
    }

    #[test]
    fn validates_package_ids_parses_ja_jp_skips_truncated_id_and_maps_exit_codes() {
        assert!(build_upgrade_package_command("--silent", true).is_err());
        assert!(build_upgrade_package_command("/force", true).is_err());
        assert!(build_upgrade_package_command("Acme App", true).is_err());
        assert!(build_upgrade_package_command("Acme.App+1_beta-2", true).is_ok());

        let ja = "名前                ID                       バージョン 利用可能  ソース\n\
                  ----------------------------------------------------------------------\n\
                  サンプルアプリ      Acme.JaSample            1.0.0      1.1.0     winget\n\
                  切り詰めアプリ      Acme.Truncated…          1.0.0      2.0.0     winget\n\
                  1 件のアップグレードが利用可能です。\n";
        let rep = parse_winget_upgrade_output(ja).unwrap();
        assert_eq!(rep.items.len(), 1);
        assert_eq!(rep.items[0].id, "Acme.JaSample");

        assert!(extract_winget_error_detail("", "", WINGET_EXIT_UPDATE_FAILED).contains("0x8A150020"));
        assert!(extract_winget_error_detail("", "", 1618).contains("1618"));
        assert!(extract_winget_error_detail("", "", 1602).contains("1602"));
        assert!(extract_winget_error_detail("", "", 740).contains("740"));

        // Verify both tight w=1 and w=2 ellipsis rows preserve Id first char and Version column.
        let ellipsis_w1 = "Name               Id              Version   Available Source\n\
                           -------------------------------------------------------------\n\
                           VeryLongAppName12… Acme.One        1.0.0     2.0.0     winget\n";
        let rep_w1 = parse_winget_upgrade_output(ellipsis_w1).unwrap();
        assert_eq!(rep_w1.items.len(), 1);
        assert_eq!(rep_w1.items[0].id, "Acme.One");
        assert_eq!(rep_w1.items[0].current_version, "1.0.0");

        let ellipsis_w2 = "Name               Id              Version   Available Source\n\
                           -------------------------------------------------------------\n\
                           VeryLongAppName1…  Acme.Two        3.0.0     4.0.0     winget\n";
        let rep_w2 = parse_winget_upgrade_output(ellipsis_w2).unwrap();
        assert_eq!(rep_w2.items.len(), 1);
        assert_eq!(rep_w2.items[0].id, "Acme.Two");
        assert_eq!(rep_w2.items[0].current_version, "3.0.0");
    }

    #[test]
    fn switches_interactive_and_silent_upgrade_flags() {
        let silent_cmd = build_upgrade_package_command("Acme.App", true).unwrap();
        assert!(silent_cmd.args.contains(&"--silent".to_string()));
        assert!(silent_cmd.args.contains(&"--disable-interactivity".to_string()));
        assert!(!silent_cmd.args.contains(&"--interactive".to_string()));

        let interactive_cmd = build_upgrade_package_command("Acme.App", false).unwrap();
        assert!(interactive_cmd.args.contains(&"--interactive".to_string()));
        assert!(!interactive_cmd.args.contains(&"--silent".to_string()));
        assert!(!interactive_cmd
            .args
            .contains(&"--disable-interactivity".to_string()));
    }

    #[test]
    fn parses_stream_stages_across_languages_and_sanitizes_redraws() {
        assert_eq!(
            parse_winget_stream_line("Found Demo App [Acme.Demo] Version 2.0.0"),
            Some(WingetStreamStage::Preparing)
        );
        assert_eq!(
            parse_winget_stream_line("已找到 示例应用 [Acme.Demo] 版本 2.0.0"),
            Some(WingetStreamStage::Preparing)
        );
        assert_eq!(
            parse_winget_stream_line("ソースを更新しています"),
            Some(WingetStreamStage::Preparing)
        );
        assert_eq!(
            parse_winget_stream_line("\x1b[32m  ██████░░░░  42.6 MB / 186 MB\x1b[0m"),
            Some(WingetStreamStage::Downloading {
                progress_text: "42.6 MB / 186 MB".to_string()
            })
        );
        assert_eq!(
            parse_winget_stream_line("spinner\r\x1b[2KbadX\x08 23%"),
            Some(WingetStreamStage::Downloading {
                progress_text: "23%".to_string()
            })
        );
        assert_eq!(
            parse_winget_stream_line("正在下载 https://example.invalid/demo.exe"),
            Some(WingetStreamStage::Downloading {
                progress_text: String::new()
            })
        );
        assert_eq!(
            parse_winget_stream_line("Successfully verified installer hash"),
            Some(WingetStreamStage::Verifying)
        );
        assert_eq!(
            parse_winget_stream_line("正在校验安装程序哈希"),
            Some(WingetStreamStage::Verifying)
        );
        assert_eq!(
            parse_winget_stream_line("インストーラー ハッシュを確認しています"),
            Some(WingetStreamStage::Verifying)
        );
        assert_eq!(
            parse_winget_stream_line("Starting package install..."),
            Some(WingetStreamStage::Installing)
        );
        assert_eq!(
            parse_winget_stream_line("正在启动程序包安装..."),
            Some(WingetStreamStage::Installing)
        );
        assert_eq!(
            parse_winget_stream_line("パッケージのインストールを開始しています..."),
            Some(WingetStreamStage::Installing)
        );
        assert_eq!(parse_winget_stream_line("   - \\ | /   "), None);
        assert_eq!(
            parse_winget_stream_line("Note: closing background helper"),
            Some(WingetStreamStage::LogLine {
                text: "Note: closing background helper".to_string()
            })
        );
    }

    #[test]
    fn streaming_pipe_reader_emits_stage_transitions_and_throttles_repeats() {
        use std::sync::{Arc, Mutex};
        let events = Arc::new(Mutex::new(Vec::<WingetStreamStage>::new()));
        let sink = Arc::clone(&events);
        let sample = b"Found Demo App [Acme.Demo]\r\n\
                       42.6 MB / 186 MB\r\
                       50.0 MB / 186 MB\r\
                       60.0 MB / 186 MB\r\n\
                       Successfully verified installer hash\n\
                       Starting package install...\n";
        let tail = read_pipe_streaming_with_throttle(
            std::io::Cursor::new(sample.as_slice()),
            1024,
            Duration::from_secs(60),
            &|st| sink.lock().unwrap().push(st),
        );
        assert!(!tail.is_empty());
        let captured = events.lock().unwrap();
        assert_eq!(captured[0], WingetStreamStage::Preparing);
        assert_eq!(
            captured[1],
            WingetStreamStage::Downloading {
                progress_text: "42.6 MB / 186 MB".to_string()
            }
        );
        // Repeated Download lines within throttle window are collapsed.
        assert_eq!(captured[2], WingetStreamStage::Verifying);
        assert_eq!(captured[3], WingetStreamStage::Installing);
        assert_eq!(captured.len(), 4);
    }

    #[test]
    fn compares_loose_versions_accurately() {
        assert_eq!(compare_loose_versions("8.10.5", "8.0.4"), Some(Ordering::Greater));
        assert_eq!(compare_loose_versions("8.11.7", "8.10.5"), Some(Ordering::Greater));
        assert_eq!(compare_loose_versions("v8.11.7.0", "8.11.7"), Some(Ordering::Equal));
        assert_eq!(compare_loose_versions("8, 11, 7, 0", "8.11.7"), Some(Ordering::Equal));
        assert_eq!(compare_loose_versions("2.0.0-beta.1", "2.0.0"), Some(Ordering::Less));
        assert_eq!(compare_loose_versions("1.2.3", "1.2.4"), Some(Ordering::Less));
        assert_eq!(compare_loose_versions("Unknown", "1.0.0"), None);
        assert_eq!(compare_loose_versions("< 1.0", "1.0.0"), None);
    }

    #[test]
    fn reconciles_winget_items_against_pe_versions() {
        use crate::models::{RegistryHive, RegistryView};
        use crate::uninstaller::{InstalledApp, InstallerType};

        let make_app = |name: &str, icon: &str| InstalledApp {
            id: format!("id:{name}"),
            display_name: name.to_string(),
            display_version: Some("8.0.0".to_string()),
            publisher: Some("Acme".to_string()),
            install_location: None,
            uninstall_string: None,
            quiet_uninstall_string: None,
            installer_type: InstallerType::Unknown,
            hive: RegistryHive::Hklm,
            view: RegistryView::Wow64_64,
            estimated_size_kb: None,
            display_icon: Some(icon.to_string()),
            install_date: None,
            install_date_unix: None,
            is_broken: false,
            install_location_inferred: false,
            is_windows_installer: false,
            url_info_about: None,
        };

        let apps = vec![
            make_app("SelfUpdateTool", r"C:\Apps\SelfUpdateTool\SelfUpdateTool.exe,0"),
            make_app("PartialTool", r"C:\Apps\PartialTool\PartialTool.exe"),
            make_app("AmbiguousApp", r"C:\Apps\A\AmbiguousApp.exe"),
            make_app("AmbiguousApp", r"C:\Apps\B\AmbiguousApp.exe"),
        ];

        let mut report = WinGetUpgradeReport {
            items: vec![
                WinGetUpgradeItem {
                    name: "SelfUpdateTool".to_string(),
                    id: "Acme.SelfUpdateTool".to_string(),
                    current_version: "8.0.4".to_string(),
                    available_version: "8.10.5".to_string(),
                    source: Some("winget".to_string()),
                    detected_real_version: None,
                    version_mismatch_note: None,
                },
                WinGetUpgradeItem {
                    name: "PartialTool".to_string(),
                    id: "Acme.PartialTool".to_string(),
                    current_version: "8.0.4".to_string(),
                    available_version: "8.11.7".to_string(),
                    source: Some("winget".to_string()),
                    detected_real_version: None,
                    version_mismatch_note: None,
                },
                WinGetUpgradeItem {
                    name: "AmbiguousApp".to_string(),
                    id: "Acme.AmbiguousApp".to_string(),
                    current_version: "1.0.0".to_string(),
                    available_version: "2.0.0".to_string(),
                    source: Some("winget".to_string()),
                    detected_real_version: None,
                    version_mismatch_note: None,
                },
            ],
            raw_line_count: 5,
            exit_code: 0,
            suppressed_up_to_date_count: 0,
        };

        reconcile_winget_upgrade_versions_with(&mut report, &apps, |p| {
            let s = p.to_string_lossy();
            if s.contains("SelfUpdateTool") || s.contains("PartialTool") {
                Some("8.10.5".to_string())
            } else {
                Some("9.9.9".to_string())
            }
        });

        assert_eq!(report.suppressed_up_to_date_count, 1);
        assert_eq!(report.items.len(), 2);
        let partial = report.items.iter().find(|i| i.id == "Acme.PartialTool").unwrap();
        assert_eq!(partial.detected_real_version.as_deref(), Some("8.10.5"));
        assert!(partial
            .version_mismatch_note
            .as_deref()
            .is_some_and(|n| n.contains("8.10.5") && n.contains("8.0.4")));
        let amb = report.items.iter().find(|i| i.id == "Acme.AmbiguousApp").unwrap();
        assert!(amb.detected_real_version.is_none());
    }

    #[cfg(windows)]
    #[test]
    fn reads_real_system_exe_pe_version_and_rejects_unc_or_non_exe() {
        assert!(read_pe_file_version(Path::new(r"\\server\share\app.exe")).is_none());
        assert!(read_pe_file_version(Path::new(r"\\?\UNC\server\share\app.exe")).is_none());
        assert!(read_pe_file_version(Path::new(r"C:\Windows\win.ini")).is_none());
        let sys_root = std::env::var_os("SystemRoot")
            .or_else(|| std::env::var_os("WINDIR"))
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from(r"C:\Windows"));
        let explorer = sys_root.join("explorer.exe");
        if explorer.is_file() {
            let ver = read_pe_file_version(&explorer);
            assert!(ver.is_some(), "expected readable PE version for explorer.exe");
            assert!(compare_loose_versions(ver.as_deref().unwrap(), "0").is_some());
        }
    }

    #[test]
    fn recv_pipe_outputs_bounded_returns_outputs_and_caps_leaked_senders() {
        let (out_tx, out_rx) = std::sync::mpsc::channel();
        let (err_tx, err_rx) = std::sync::mpsc::channel();
        out_tx.send(b"out-data".to_vec()).unwrap();
        err_tx.send(b"err-data".to_vec()).unwrap();
        let (out_b, err_b) = recv_pipe_outputs_bounded(out_rx, err_rx, Duration::from_millis(500));
        assert_eq!(out_b, b"out-data");
        assert_eq!(err_b, b"err-data");

        let (_held_out, hung_out_rx) = std::sync::mpsc::channel::<Vec<u8>>();
        let (_held_err, hung_err_rx) = std::sync::mpsc::channel::<Vec<u8>>();
        let started = Instant::now();
        let (hung_out, hung_err) =
            recv_pipe_outputs_bounded(hung_out_rx, hung_err_rx, Duration::from_millis(60));
        assert!(hung_out.is_empty());
        assert!(hung_err.is_empty());
        assert!(started.elapsed() < Duration::from_millis(400));
    }

    #[test]
    fn utf8_truncation_aligns_boundary_and_decodes_linewise_without_mojibake() {
        let mut payload = Vec::new();
        for _ in 0..80 {
            payload.extend_from_slice("中文升级输出测试\n".as_bytes());
        }
        // Choose a max_bytes that slices right inside a 3-byte Chinese UTF-8 character.
        let mut cut = 100usize;
        while cut < payload.len() && (payload[cut] & 0xC0) != 0x80 {
            cut += 1;
        }
        let max_bytes = payload.len() - cut;
        let tail = read_pipe_bounded(std::io::Cursor::new(payload.as_slice()), max_bytes, true);
        let decoded = decode_winget_output_linewise(&tail);
        assert!(!decoded.contains('\u{FFFD}'), "must not produce replacement chars");
        assert!(decoded.contains("中文升级输出测试"));

        let stream_tail = read_pipe_streaming_with_throttle(
            std::io::Cursor::new(payload.as_slice()),
            max_bytes,
            Duration::from_secs(60),
            &|_| {},
        );
        let stream_decoded = decode_winget_output_linewise(&stream_tail);
        assert!(!stream_decoded.contains('\u{FFFD}'));
        assert!(stream_decoded.contains("中文升级输出测试"));

        // Linewise fallback: one bad byte line must not corrupt valid UTF-8 lines.
        let mixed = b"\xe4\xb8\xad\xe6\x96\x87\n\xff\xfe\n\xe6\xb5\x8b\xe8\xaf\x95\n";
        let mixed_decoded = decode_winget_output_linewise(mixed);
        assert!(mixed_decoded.contains("中文"));
        assert!(mixed_decoded.contains("测试"));
    }

    #[test]
    fn cancel_codes_dedup_timeouts_source_flag_footer_and_reconcile_subdirs() {
        assert_eq!(upgrade_timeout_for_mode(true), Duration::from_secs(600));
        assert_eq!(upgrade_timeout_for_mode(false), Duration::from_secs(1800));

        let with_src =
            build_upgrade_package_command_with_source("Acme.App", true, Some("winget")).unwrap();
        assert!(with_src.args.windows(2).any(|w| w == ["--source", "winget"]));
        let bad_src =
            build_upgrade_package_command_with_source("Acme.App", true, Some("bad;src")).unwrap();
        assert!(!bad_src.args.iter().any(|a| a == "--source"));

        // 1602 & 1223 -> Cancelled; 0x8A150010 -> updated message; dedup preserves order.
        let mut responses = HashMap::new();
        responses.insert(
            "Acme.UserCancel".to_string(),
            Ok(WinGetRawOutput {
                exit_code: 1602,
                stdout: String::new(),
                stderr: String::new(),
            }),
        );
        responses.insert(
            "Acme.UacCancel".to_string(),
            Ok(WinGetRawOutput {
                exit_code: 1223,
                stdout: String::new(),
                stderr: String::new(),
            }),
        );
        responses.insert(
            "Acme.NoApplicable".to_string(),
            Ok(WinGetRawOutput {
                exit_code: WINGET_EXIT_NO_APPLICABLE_UPGRADE,
                stdout: String::new(),
                stderr: String::new(),
            }),
        );
        responses.insert(
            "Acme.SpinnerStderr".to_string(),
            Ok(WinGetRawOutput {
                exit_code: 5,
                stdout: "Real failure reason from stdout\n".to_string(),
                stderr: "   - \\ | /   \r\n   \n".to_string(),
            }),
        );
        let runner = MockWinGetRunner {
            response: Err("unused".to_string()),
            not_found: false,
            package_responses: responses,
            cancel_after_package: None,
        };
        let report = run_batch_upgrades(
            &runner,
            &[
                "Acme.UserCancel".to_string(),
                "acme.usercancel".to_string(),
                "Acme.UacCancel".to_string(),
                "Acme.NoApplicable".to_string(),
                "Acme.SpinnerStderr".to_string(),
            ],
            true,
            &CancelToken::new(),
            &crate::progress::NoopProgressReporter,
        )
        .unwrap();
        assert_eq!(report.outcomes.len(), 4);
        assert_eq!(report.cancelled_count, 2);
        assert_eq!(report.outcomes[0].status, PackageUpgradeStatus::Cancelled);
        assert_eq!(report.outcomes[1].status, PackageUpgradeStatus::Cancelled);
        assert_eq!(
            report.outcomes[2].detail,
            "当前无可适用的更新（可能已是最新或架构不匹配）"
        );
        assert!(report.outcomes[3].detail.contains("Real failure reason from stdout"));

        // Footer tightening: app names containing "upgrade available" / "升级可用" must NOT stop parsing.
        let tricky = "Name                        Id                Version Available Source\n\
                      ----------------------------------------------------------------------\n\
                      Upgrade Available Helper    Acme.UpHelper     1.0.0   2.0.0     winget\n\
                      系统升级可用工具            Acme.ZhHelper     1.0.0   1.2.0     winget\n\
                      2 upgrades available.\n";
        let rep = parse_winget_upgrade_output(tricky).unwrap();
        assert_eq!(rep.items.len(), 2);

        // Reconcile strips version/arch suffixes and probes `bin`, `Application`, and newest `app-*`.
        let dir = tempfile::tempdir().unwrap();
        let app_dir = dir.path().join("DemoChat");
        fs::create_dir_all(app_dir.join("app-1.0.0")).unwrap();
        fs::create_dir_all(app_dir.join("app-2.0.0")).unwrap();
        let old_exe = app_dir.join("app-1.0.0").join("DemoChat.exe");
        let new_exe = app_dir.join("app-2.0.0").join("DemoChat.exe");
        fs::write(&old_exe, b"old").unwrap();
        fs::write(&new_exe, b"new").unwrap();

        let bin_dir = dir.path().join("ZipRoot").join("bin");
        fs::create_dir_all(&bin_dir).unwrap();
        let zip_exe = bin_dir.join("7-Zip.exe");
        fs::write(&zip_exe, b"zip").unwrap();

        use crate::models::{RegistryHive, RegistryView};
        use crate::uninstaller::{InstalledApp, InstallerType};
        let apps = vec![
            InstalledApp {
                id: "id:zip".to_string(),
                display_name: "7-Zip 24.08 (x64)".to_string(),
                display_version: Some("24.08".to_string()),
                publisher: None,
                install_location: Some(dir.path().join("ZipRoot")),
                uninstall_string: None,
                quiet_uninstall_string: None,
                installer_type: InstallerType::Unknown,
                hive: RegistryHive::Hklm,
                view: RegistryView::Wow64_64,
                estimated_size_kb: None,
                display_icon: None,
                install_date: None,
                install_date_unix: None,
                is_broken: false,
                install_location_inferred: false,
                is_windows_installer: false,
                url_info_about: None,
            },
            InstalledApp {
                id: "id:chat".to_string(),
                display_name: "DemoChat".to_string(),
                display_version: Some("1.0.0".to_string()),
                publisher: None,
                install_location: Some(app_dir),
                uninstall_string: None,
                quiet_uninstall_string: None,
                installer_type: InstallerType::Unknown,
                hive: RegistryHive::Hkcu,
                view: RegistryView::Wow64_64,
                estimated_size_kb: None,
                display_icon: None,
                install_date: None,
                install_date_unix: None,
                is_broken: false,
                install_location_inferred: false,
                is_windows_installer: false,
                url_info_about: None,
            },
        ];
        let mut wg_rep = WinGetUpgradeReport {
            items: vec![
                WinGetUpgradeItem {
                    name: "7-Zip".to_string(),
                    id: "7zip.7zip".to_string(),
                    current_version: "24.08".to_string(),
                    available_version: "24.09".to_string(),
                    source: Some("winget".to_string()),
                    detected_real_version: None,
                    version_mismatch_note: None,
                },
                WinGetUpgradeItem {
                    name: "DemoChat".to_string(),
                    id: "Acme.DemoChat".to_string(),
                    current_version: "1.0.0".to_string(),
                    available_version: "2.0.0".to_string(),
                    source: Some("winget".to_string()),
                    detected_real_version: None,
                    version_mismatch_note: None,
                },
            ],
            raw_line_count: 4,
            exit_code: 0,
            suppressed_up_to_date_count: 0,
        };
        reconcile_winget_upgrade_versions_with(&mut wg_rep, &apps, |p| {
            if p == zip_exe {
                Some("24.09".to_string())
            } else if p == new_exe {
                Some("2.0.0".to_string())
            } else {
                Some("1.0.0".to_string())
            }
        });
        assert_eq!(wg_rep.suppressed_up_to_date_count, 2);
        assert!(wg_rep.items.is_empty());
    }
}
