//! Zero-dependency GitHub Release update checker backed by Windows `winhttp.dll`.
//!
//! Strictly read-only, 24-hour throttle on confirmed stable releases only (never throttles on
//! 404/no_release_yet, drafts, prereleases, or network failures), SemVer 2.0 comparison, and
//! strict GitHub repository URL allowlist validation before opening any link externally.

use std::cmp::Ordering;
use std::ffi::c_void;
use std::time::{Duration, Instant};

use rcleaner_core::{unix_timestamp_secs, CoreResult};
use serde::{Deserialize, Serialize};

use crate::app_prefs::{app_preferences_path, save_app_preferences_atomic};
use crate::state::AppState;

pub const GITHUB_REPO_URL: &str = "https://github.com/Antelope-E/RCleaner";
pub const GITHUB_API_HOST: &str = "api.github.com";
pub const GITHUB_API_PATH: &str = "/repos/Antelope-E/RCleaner/releases/latest";
pub const UPDATE_CHECK_INTERVAL_SECS: u64 = 86_400;

const MAX_RESPONSE_BYTES: usize = 512 * 1024;
const MAX_ERROR_BODY_BYTES: usize = 4 * 1024;
const READ_WALL_TIMEOUT: Duration = Duration::from_secs(15);

/// Structured update check outcome returned to the desktop UI.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AppUpdateCheckResult {
    /// `"up_to_date" | "update_available" | "no_release_yet" | "skipped_throttled" | "offline_or_error"`
    pub status: String,
    pub current_version: String,
    pub latest_version: Option<String>,
    pub release_url: Option<String>,
    pub release_notes: Option<String>,
    pub published_at: Option<String>,
    pub checked_at_unix_secs: u64,
    pub message: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum PreReleaseId {
    Numeric(u64),
    AlphaNum(String),
}

impl Ord for PreReleaseId {
    fn cmp(&self, other: &Self) -> Ordering {
        match (self, other) {
            (Self::Numeric(a), Self::Numeric(b)) => a.cmp(b),
            (Self::Numeric(_), Self::AlphaNum(_)) => Ordering::Less,
            (Self::AlphaNum(_), Self::Numeric(_)) => Ordering::Greater,
            (Self::AlphaNum(a), Self::AlphaNum(b)) => a.cmp(b),
        }
    }
}

impl PartialOrd for PreReleaseId {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct SemVer {
    major: u64,
    minor: u64,
    patch: u64,
    prerelease: Vec<PreReleaseId>,
}

impl Ord for SemVer {
    fn cmp(&self, other: &Self) -> Ordering {
        let core_cmp = (self.major, self.minor, self.patch).cmp(&(other.major, other.minor, other.patch));
        if core_cmp != Ordering::Equal {
            return core_cmp;
        }
        match (self.prerelease.is_empty(), other.prerelease.is_empty()) {
            (true, true) => Ordering::Equal,
            (true, false) => Ordering::Greater,
            (false, true) => Ordering::Less,
            (false, false) => {
                for (a, b) in self.prerelease.iter().zip(other.prerelease.iter()) {
                    let c = a.cmp(b);
                    if c != Ordering::Equal {
                        return c;
                    }
                }
                self.prerelease.len().cmp(&other.prerelease.len())
            }
        }
    }
}

impl PartialOrd for SemVer {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

fn parse_semver_full(s: &str) -> Option<SemVer> {
    let trimmed = s.trim();
    if trimmed.is_empty() {
        return None;
    }
    let without_v = trimmed
        .strip_prefix('v')
        .or_else(|| trimmed.strip_prefix('V'))
        .unwrap_or(trimmed);
    let without_build = without_v.split('+').next().unwrap_or("");
    let (core, pre_opt) = match without_build.split_once('-') {
        Some((c, p)) => (c, Some(p)),
        None => (without_build, None),
    };
    let mut parts = core.split('.');
    let major_s = parts.next()?;
    let minor_s = parts.next()?;
    let patch_s = parts.next()?;
    if parts.next().is_some()
        || major_s.is_empty()
        || minor_s.is_empty()
        || patch_s.is_empty()
        || !major_s.bytes().all(|b| b.is_ascii_digit())
        || !minor_s.bytes().all(|b| b.is_ascii_digit())
        || !patch_s.bytes().all(|b| b.is_ascii_digit())
    {
        return None;
    }
    let major = major_s.parse::<u64>().ok()?;
    let minor = minor_s.parse::<u64>().ok()?;
    let patch = patch_s.parse::<u64>().ok()?;

    let mut prerelease = Vec::new();
    if let Some(pre) = pre_opt {
        if pre.is_empty() {
            return None;
        }
        for ident in pre.split('.') {
            if ident.is_empty()
                || !ident
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-')
            {
                return None;
            }
            if ident.bytes().all(|b| b.is_ascii_digit()) {
                prerelease.push(PreReleaseId::Numeric(ident.parse::<u64>().ok()?));
            } else {
                prerelease.push(PreReleaseId::AlphaNum(ident.to_string()));
            }
        }
    }

    Some(SemVer {
        major,
        minor,
        patch,
        prerelease,
    })
}

/// Parses the core `(major, minor, patch)` triple of a semantic version string.
pub fn parse_semver(s: &str) -> Option<(u64, u64, u64)> {
    parse_semver_full(s).map(|v| (v.major, v.minor, v.patch))
}

/// Returns `true` strictly when `latest` compares higher than `current` under SemVer 2.0 rules
/// (including prerelease precedence: `1.0.0-beta.1 < 1.0.0`).
pub fn is_newer_version(current: &str, latest: &str) -> bool {
    match (parse_semver_full(current), parse_semver_full(latest)) {
        (Some(cur), Some(lat)) => lat > cur,
        _ => false,
    }
}

/// Strictly validates external URLs opened from RCleaner:
/// allows ONLY exact `GITHUB_REPO_URL`, exact `/releases`, or `/releases/tag/<safe_tag>`.
pub fn validate_github_release_url(url: &str) -> bool {
    let trimmed = url.trim();
    if trimmed.is_empty()
        || trimmed.bytes().any(|b| b <= 0x20 || b == 0x7F)
        || trimmed.contains('"')
        || trimmed.contains('\\')
        || trimmed.contains('@')
        || trimmed.contains("..")
        || trimmed.contains('?')
        || trimmed.contains('#')
    {
        return false;
    }
    let low = trimmed.to_ascii_lowercase();
    if low.contains("%2e")
        || low.contains("%5c")
        || low.contains("%0d")
        || low.contains("%0a")
        || low.contains("%2f")
    {
        return false;
    }
    if trimmed == GITHUB_REPO_URL || trimmed == "https://github.com/Antelope-E/RCleaner/releases" {
        return true;
    }
    if let Some(tag) = trimmed.strip_prefix("https://github.com/Antelope-E/RCleaner/releases/tag/")
    {
        if tag.is_empty() || tag.len() > 64 || tag.contains('/') || tag == "." || tag == ".." {
            return false;
        }
        return tag
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_' | b'+'));
    }
    false
}

#[derive(Debug, Deserialize)]
struct GithubLatestReleaseDto {
    tag_name: Option<String>,
    html_url: Option<String>,
    body: Option<String>,
    published_at: Option<String>,
    #[serde(default)]
    draft: Option<bool>,
    #[serde(default)]
    prerelease: Option<bool>,
}

mod winhttp_ffi {
    use super::c_void;

    pub const WINHTTP_ACCESS_TYPE_DEFAULT_PROXY: u32 = 0;
    pub const WINHTTP_ACCESS_TYPE_AUTOMATIC_PROXY: u32 = 4;
    pub const INTERNET_DEFAULT_HTTPS_PORT: u16 = 443;
    pub const WINHTTP_FLAG_SECURE: u32 = 0x0080_0000;
    pub const WINHTTP_QUERY_STATUS_CODE: u32 = 19;
    pub const WINHTTP_QUERY_FLAG_NUMBER: u32 = 0x2000_0000;

    #[link(name = "winhttp")]
    extern "system" {
        pub fn WinHttpOpen(
            psz_agent_w: *const u16,
            dw_access_type: u32,
            psz_proxy_w: *const u16,
            psz_proxy_bypass_w: *const u16,
            dw_flags: u32,
        ) -> *mut c_void;
        pub fn WinHttpSetTimeouts(
            h_internet: *mut c_void,
            n_resolve_timeout: i32,
            n_connect_timeout: i32,
            n_send_timeout: i32,
            n_receive_timeout: i32,
        ) -> i32;
        pub fn WinHttpConnect(
            h_session: *mut c_void,
            pswz_server_name: *const u16,
            n_server_port: u16,
            dw_reserved: u32,
        ) -> *mut c_void;
        pub fn WinHttpOpenRequest(
            h_connect: *mut c_void,
            pwsz_verb: *const u16,
            pwsz_object_name: *const u16,
            pwsz_version: *const u16,
            pwsz_referrer: *const u16,
            ppwsz_accept_types: *const *const u16,
            dw_flags: u32,
        ) -> *mut c_void;
        pub fn WinHttpSendRequest(
            h_request: *mut c_void,
            lpsz_headers: *const u16,
            dw_headers_length: u32,
            lp_optional: *const c_void,
            dw_optional_length: u32,
            dw_total_length: u32,
            dw_context: usize,
        ) -> i32;
        pub fn WinHttpReceiveResponse(h_request: *mut c_void, lp_reserved: *mut c_void) -> i32;
        pub fn WinHttpQueryHeaders(
            h_request: *mut c_void,
            dw_info_level: u32,
            pwsz_name: *const u16,
            lp_buffer: *mut c_void,
            lpdw_buffer_length: *mut u32,
            lpdw_index: *mut u32,
        ) -> i32;
        pub fn WinHttpQueryDataAvailable(
            h_request: *mut c_void,
            lpdw_number_of_bytes_available: *mut u32,
        ) -> i32;
        pub fn WinHttpReadData(
            h_request: *mut c_void,
            lp_buffer: *mut c_void,
            dw_number_of_bytes_to_read: u32,
            lpdw_number_of_bytes_read: *mut u32,
        ) -> i32;
        pub fn WinHttpCloseHandle(h_internet: *mut c_void) -> i32;
    }

    #[link(name = "kernel32")]
    extern "system" {
        pub fn GetLastError() -> u32;
    }
}

struct WinHttpHandle(*mut c_void);

impl Drop for WinHttpHandle {
    fn drop(&mut self) {
        if !self.0.is_null() {
            // SAFETY: sole owner of a handle created by WinHTTP.
            unsafe {
                let _ = winhttp_ffi::WinHttpCloseHandle(self.0);
            }
        }
    }
}

fn format_winhttp_error(prefix: &str, code: u32) -> String {
    match code {
        12002 => format!("{prefix}（连接超时）"),
        12007 => format!("{prefix}（无法解析服务器地址）"),
        12029 => format!("{prefix}（无法建立连接，请检查网络或代理）"),
        12015 | 12156 => format!("{prefix}（代理需要身份验证）"),
        _ if code != 0 => format!("{prefix}（错误码 {code}）"),
        _ => prefix.to_string(),
    }
}

fn send_once_with_access_type(
    ua_w: &[u16],
    host_w: &[u16],
    verb_w: &[u16],
    path_w: &[u16],
    headers_w: &[u16],
    access_type: u32,
) -> Result<(WinHttpHandle, WinHttpHandle, WinHttpHandle), (String, u32)> {
    use std::ptr::{null, null_mut};
    use winhttp_ffi::*;

    let h_session = unsafe { WinHttpOpen(ua_w.as_ptr(), access_type, null(), null(), 0) };
    if h_session.is_null() {
        let code = unsafe { GetLastError() };
        return Err((format_winhttp_error("未能初始化网络组件", code), code));
    }
    let session_guard = WinHttpHandle(h_session);

    unsafe {
        let _ = WinHttpSetTimeouts(session_guard.0, 5_000, 5_000, 5_000, 8_000);
    }

    let h_connect = unsafe {
        WinHttpConnect(
            session_guard.0,
            host_w.as_ptr(),
            INTERNET_DEFAULT_HTTPS_PORT,
            0,
        )
    };
    if h_connect.is_null() {
        let code = unsafe { GetLastError() };
        return Err((format_winhttp_error("未能连接到更新服务", code), code));
    }
    let connect_guard = WinHttpHandle(h_connect);

    let h_request = unsafe {
        WinHttpOpenRequest(
            connect_guard.0,
            verb_w.as_ptr(),
            path_w.as_ptr(),
            null(),
            null(),
            null(),
            WINHTTP_FLAG_SECURE,
        )
    };
    if h_request.is_null() {
        let code = unsafe { GetLastError() };
        return Err((format_winhttp_error("创建更新检查请求失败", code), code));
    }
    let req_guard = WinHttpHandle(h_request);

    let sent = unsafe {
        WinHttpSendRequest(
            req_guard.0,
            headers_w.as_ptr(),
            u32::MAX,
            null(),
            0,
            0,
            0,
        )
    };
    if sent == 0 {
        let code = unsafe { GetLastError() };
        return Err((
            format_winhttp_error("无法访问更新接口，请检查网络或代理", code),
            code,
        ));
    }

    if unsafe { WinHttpReceiveResponse(req_guard.0, null_mut()) } == 0 {
        let code = unsafe { GetLastError() };
        return Err((format_winhttp_error("更新服务未返回响应", code), code));
    }

    Ok((session_guard, connect_guard, req_guard))
}

pub(crate) fn should_fallback_to_default_proxy(error_code: u32) -> bool {
    matches!(
        error_code,
        87 | 12002 | 12007 | 12015 | 12029 | 12030 | 12156 | 12166 | 12167 | 12178 | 12180
    )
}

fn fetch_latest_release_json(user_agent: &str) -> Result<(u32, Vec<u8>), String> {
    use std::ptr::null;
    use winhttp_ffi::*;

    let ua_w: Vec<u16> = user_agent.encode_utf16().chain(std::iter::once(0)).collect();
    let host_w: Vec<u16> = GITHUB_API_HOST
        .encode_utf16()
        .chain(std::iter::once(0))
        .collect();
    let verb_w: Vec<u16> = "GET\0".encode_utf16().collect();
    let path_w: Vec<u16> = GITHUB_API_PATH
        .encode_utf16()
        .chain(std::iter::once(0))
        .collect();
    let headers_w: Vec<u16> = "Accept: application/vnd.github+json\r\n"
        .encode_utf16()
        .chain(std::iter::once(0))
        .collect();

    let (_session_guard, _connect_guard, req_guard) = match send_once_with_access_type(
        &ua_w,
        &host_w,
        &verb_w,
        &path_w,
        &headers_w,
        WINHTTP_ACCESS_TYPE_AUTOMATIC_PROXY,
    ) {
        Ok(handles) => handles,
        Err((_, code)) if should_fallback_to_default_proxy(code) => send_once_with_access_type(
            &ua_w,
            &host_w,
            &verb_w,
            &path_w,
            &headers_w,
            WINHTTP_ACCESS_TYPE_DEFAULT_PROXY,
        )
        .map_err(|(msg, _)| msg)?,
        Err((msg, _)) => return Err(msg),
    };

    let mut status_code: u32 = 0;
    let mut status_len: u32 = std::mem::size_of::<u32>() as u32;
    let mut index: u32 = 0;
    let q_ok = unsafe {
        WinHttpQueryHeaders(
            req_guard.0,
            WINHTTP_QUERY_STATUS_CODE | WINHTTP_QUERY_FLAG_NUMBER,
            null(),
            (&mut status_code as *mut u32).cast(),
            &mut status_len,
            &mut index,
        )
    };
    if q_ok == 0 {
        let code = unsafe { GetLastError() };
        return Err(format_winhttp_error("读取响应状态码失败", code));
    }

    let max_bytes = if status_code == 200 {
        MAX_RESPONSE_BYTES
    } else {
        MAX_ERROR_BODY_BYTES
    };
    let deadline = Instant::now() + READ_WALL_TIMEOUT;
    let mut body: Vec<u8> = Vec::new();
    let mut scratch = vec![0u8; 16 * 1024];

    loop {
        if Instant::now() >= deadline {
            if status_code != 200 {
                break;
            }
            return Err("读取更新响应超时，请稍后重试".to_string());
        }
        let mut avail: u32 = 0;
        if unsafe { WinHttpQueryDataAvailable(req_guard.0, &mut avail) } == 0 {
            if status_code != 200 {
                break;
            }
            let code = unsafe { GetLastError() };
            return Err(format_winhttp_error("读取更新数据失败", code));
        }
        if avail == 0 {
            break;
        }
        let room = max_bytes.saturating_sub(body.len());
        if room == 0 {
            if status_code != 200 {
                break;
            }
            return Err("更新响应体积超出安全上限".to_string());
        }
        let to_read = (avail as usize).min(room).min(scratch.len());
        let mut read: u32 = 0;
        if unsafe {
            WinHttpReadData(
                req_guard.0,
                scratch.as_mut_ptr().cast(),
                to_read as u32,
                &mut read,
            )
        } == 0
        {
            if status_code != 200 {
                break;
            }
            let code = unsafe { GetLastError() };
            return Err(format_winhttp_error("接收更新响应流中断", code));
        }
        if read == 0 {
            break;
        }
        body.extend_from_slice(&scratch[..read as usize]);
    }

    Ok((status_code, body))
}

/// Pure response evaluator (offline-unit-testable). Returns `(result, should_persist_throttle)`.
pub(crate) fn evaluate_release_response(
    current_version: &str,
    status_code: u32,
    body: &[u8],
    now: u64,
) -> (AppUpdateCheckResult, bool) {
    let make_err = |msg: String| {
        (
            AppUpdateCheckResult {
                status: "offline_or_error".to_string(),
                current_version: current_version.to_string(),
                latest_version: None,
                release_url: None,
                release_notes: None,
                published_at: None,
                checked_at_unix_secs: now,
                message: Some(msg),
            },
            false,
        )
    };

    if status_code == 404 {
        return (
            AppUpdateCheckResult {
                status: "no_release_yet".to_string(),
                current_version: current_version.to_string(),
                latest_version: None,
                release_url: None,
                release_notes: None,
                published_at: None,
                checked_at_unix_secs: now,
                message: Some("暂未检测到已发布的远端版本".to_string()),
            },
            false,
        );
    }

    if status_code == 403 {
        return make_err("更新接口触发访问频率限制（403），请稍后再试".to_string());
    }
    if status_code == 407 {
        return make_err("当前网络代理需要身份验证（407），请检查代理设置".to_string());
    }
    if status_code != 200 {
        return make_err(format!("更新服务返回状态码 {status_code}，请稍后再试"));
    }

    let dto: GithubLatestReleaseDto = match serde_json::from_slice(body) {
        Ok(parsed) => parsed,
        Err(_) => return make_err("解析版本信息失败，请稍后重试".to_string()),
    };

    if dto.draft == Some(true) || dto.prerelease == Some(true) {
        return (
            AppUpdateCheckResult {
                status: "no_release_yet".to_string(),
                current_version: current_version.to_string(),
                latest_version: None,
                release_url: None,
                release_notes: None,
                published_at: None,
                checked_at_unix_secs: now,
                message: Some("暂未检测到已发布的正式版本".to_string()),
            },
            false,
        );
    }

    let tag = dto.tag_name.unwrap_or_default().trim().to_string();
    let Some(parsed_latest) = parse_semver_full(&tag) else {
        return make_err("未获取到有效的远端版本号，请稍后重试".to_string());
    };
    if !parsed_latest.prerelease.is_empty() {
        return (
            AppUpdateCheckResult {
                status: "no_release_yet".to_string(),
                current_version: current_version.to_string(),
                latest_version: None,
                release_url: None,
                release_notes: None,
                published_at: None,
                checked_at_unix_secs: now,
                message: Some("暂未检测到已发布的正式版本".to_string()),
            },
            false,
        );
    }

    let clean_latest = tag
        .strip_prefix('v')
        .or_else(|| tag.strip_prefix('V'))
        .unwrap_or(&tag)
        .to_string();

    let safe_url = dto
        .html_url
        .filter(|u| validate_github_release_url(u))
        .unwrap_or_else(|| format!("{GITHUB_REPO_URL}/releases"));

    let has_update = is_newer_version(current_version, &tag);
    (
        AppUpdateCheckResult {
            status: if has_update {
                "update_available".to_string()
            } else {
                "up_to_date".to_string()
            },
            current_version: current_version.to_string(),
            latest_version: Some(clean_latest.clone()),
            release_url: Some(safe_url),
            release_notes: dto
                .body
                .map(|b| b.trim().to_string())
                .filter(|b| !b.is_empty()),
            published_at: dto.published_at,
            checked_at_unix_secs: now,
            message: Some(if has_update {
                format!("发现新版本 v{clean_latest}")
            } else {
                "当前已是最新版本".to_string()
            }),
        },
        true,
    )
}

fn persist_last_check(state: &AppState, timestamp: u64) {
    let _io_guard = state.lock_prefs_io();
    let mut prefs = state.get_app_preferences();
    prefs.last_update_check_unix_secs = timestamp;
    let path = app_preferences_path(&state.app_paths.root_dir);
    if let Ok(saved) = save_app_preferences_atomic(&path, &prefs) {
        state.set_app_preferences(saved);
    } else {
        state.set_app_preferences(prefs);
    }
}

/// Checks `api.github.com` latest release metadata using `winhttp.dll`.
/// Never panics and never throws on transient offline failures during background checks.
pub fn check_github_latest_release(
    state: &AppState,
    force: bool,
) -> CoreResult<AppUpdateCheckResult> {
    let current_version = env!("CARGO_PKG_VERSION").to_string();
    let now = unix_timestamp_secs();
    let prefs = state.get_app_preferences();

    if !force
        && (!prefs.auto_check_updates
            || now.saturating_sub(prefs.last_update_check_unix_secs) < UPDATE_CHECK_INTERVAL_SECS)
    {
        return Ok(AppUpdateCheckResult {
            status: "skipped_throttled".to_string(),
            current_version,
            latest_version: None,
            release_url: None,
            release_notes: None,
            published_at: None,
            checked_at_unix_secs: prefs.last_update_check_unix_secs,
            message: Some("距上次自动检查不足 24 小时，已跳过".to_string()),
        });
    }

    let user_agent = format!("RCleaner/{current_version}");
    let (status_code, body) = match fetch_latest_release_json(&user_agent) {
        Ok(res) => res,
        Err(msg) => {
            return Ok(AppUpdateCheckResult {
                status: "offline_or_error".to_string(),
                current_version,
                latest_version: None,
                release_url: None,
                release_notes: None,
                published_at: None,
                checked_at_unix_secs: now,
                message: Some(msg),
            });
        }
    };

    let (result, should_persist) = evaluate_release_response(&current_version, status_code, &body, now);
    if should_persist {
        persist_last_check(state, now);
    }
    Ok(result)
}
