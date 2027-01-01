//! Offline Windows system slimming tools:
//! - OEM/ACP-safe console output decoding (`MultiByteToWideChar` with `MB_ERR_INVALID_CHARS`)
//! - Pure-local `pnputil` old third-party driver analysis (all installed devices, composite
//!   version/date/OEM sorting, active/critical protection, NO `/force`, `CREATE_NO_WINDOW`)
//! - `Windows.db`/`Windows.edb` bloat detection (distinguishing `RequiresElevation` vs `NotFound`)
//!   and rollback-safe grouped rebuild state machine (+ real `#[cfg(windows)]` SCM backend)
//! - "This PC" (`MyComputer\NameSpace`) third-party icon governance (strict GUID subkey guard
//!   blocking `DelegateFolders`, legacy/Win11 protected CLSIDs, `HKCR\CLSID` DLL protection,
//!   64/32-bit dedup, RAII `KeyGuard`, and mandatory `.reg` backup of all subkey values)

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};

use crate::cleaner::{
    encode_reg_backup_utf16le_bom, format_reg_backup_value_line, format_reg_export_key_path,
    RegistryBackupValue,
};
use crate::error::{CoreError, CoreResult};
use crate::models::{unix_timestamp_secs, RegistryHive, RegistryView};
use crate::progress::{CancelToken, ProgressEvent, ProgressReporter, ProgressStage};
use crate::safety::{normalize_windows_like_path, EnvProvider, SystemEnvProvider};
use crate::storage::{atomic_write_bytes, is_search_db_backup_filename};
use crate::uninstaller::DeepRegistrySubkeyBackup;

/// Default bloat alert threshold for `Windows.db` / `Windows.edb` (1 GiB).
pub const DEFAULT_SEARCH_DB_BLOAT_THRESHOLD_BYTES: u64 = 1024 * 1024 * 1024;

/// Decodes Windows console bytes using UTF-8 first, falling back to Win32 `CP_OEMCP`/`CP_ACP`.
pub fn decode_windows_console_bytes(bytes: &[u8]) -> String {
    decode_windows_console_output(bytes)
}

/// Decodes Windows console bytes: strict UTF-8 -> `CP_OEMCP` (`MB_ERR_INVALID_CHARS`) ->
/// `CP_ACP` (`MB_ERR_INVALID_CHARS`) -> lenient `CP_OEMCP` -> lossy UTF-8.
pub fn decode_windows_console_output(bytes: &[u8]) -> String {
    if let Ok(utf8) = std::str::from_utf8(bytes) {
        return utf8.to_string();
    }
    #[cfg(windows)]
    {
        if bytes.len() <= i32::MAX as usize {
            if let Some(decoded) = decode_with_codepage(bytes, 1, true)
                .or_else(|| decode_with_codepage(bytes, 0, true))
                .or_else(|| decode_with_codepage(bytes, 1, false))
            {
                return decoded;
            }
        }
    }
    String::from_utf8_lossy(bytes).into_owned()
}

#[cfg(windows)]
fn decode_with_codepage(bytes: &[u8], codepage: u32, strict: bool) -> Option<String> {
    use windows::Win32::Globalization::{
        MultiByteToWideChar, MB_ERR_INVALID_CHARS, MULTI_BYTE_TO_WIDE_CHAR_FLAGS,
    };

    if bytes.is_empty() {
        return Some(String::new());
    }
    let flags = if strict {
        MB_ERR_INVALID_CHARS
    } else {
        MULTI_BYTE_TO_WIDE_CHAR_FLAGS(0)
    };
    let needed = unsafe { MultiByteToWideChar(codepage, flags, bytes, None) };
    if needed <= 0 {
        return None;
    }
    let mut wide = vec![0u16; needed as usize];
    let written = unsafe { MultiByteToWideChar(codepage, flags, bytes, Some(&mut wide)) };
    if written <= 0 {
        return None;
    }
    wide.truncate(written as usize);
    Some(String::from_utf16_lossy(&wide))
}

#[cfg(windows)]
fn apply_no_window(cmd: &mut Command) {
    use std::os::windows::process::CommandExt;
    const CREATE_NO_WINDOW: u32 = 0x0800_0000;
    cmd.creation_flags(CREATE_NO_WINDOW);
}

#[cfg(not(windows))]
fn apply_no_window(_cmd: &mut Command) {}

#[cfg(windows)]
fn locate_pnputil_exe() -> PathBuf {
    if let Some(sys_root) = std::env::var_os("SystemRoot").or_else(|| std::env::var_os("WINDIR")) {
        let candidate = PathBuf::from(sys_root).join("System32").join("pnputil.exe");
        if candidate.is_file() {
            return candidate;
        }
    }
    PathBuf::from("pnputil")
}

// ---------------------------------------------------------------------------
// Offline `pnputil` old third-party driver analysis (100% local, zero network)
// ---------------------------------------------------------------------------

/// External command specification generated for offline export/cleanup.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SystemCommandSpec {
    pub program: String,
    pub args: Vec<String>,
}

/// Parsed third-party OEM driver package from `pnputil /enum-drivers`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DriverPackageInfo {
    pub published_name: String,
    pub original_name: String,
    pub provider_name: String,
    pub class_name: String,
    #[serde(default)]
    pub class_guid: Option<String>,
    pub driver_version_raw: String,
    pub version_tuple: Vec<u32>,
    pub is_active: bool,
    pub is_critical_class: bool,
    #[serde(default)]
    pub estimated_bytes: u64,
    #[serde(default)]
    pub driver_store_dir: Option<String>,
}

/// Actionable offline old-driver candidate (guaranteed inactive and non-critical).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OldDriverCandidate {
    pub package: DriverPackageInfo,
    pub superseded_by: String,
    pub export_command: SystemCommandSpec,
    pub delete_command: SystemCommandSpec,
}

/// Summary report returned by `analyze_old_drivers`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DriverAnalysisReport {
    pub total_drivers: usize,
    pub active_driver_names: Vec<String>,
    pub all_drivers: Vec<DriverPackageInfo>,
    pub old_candidates: Vec<OldDriverCandidate>,
    #[serde(default)]
    pub warnings: Vec<String>,
}

/// Trait abstracting local `pnputil` read-only queries (`Send + Sync`).
pub trait PnpUtilRunner: Send + Sync {
    fn enum_drivers_output(&self) -> CoreResult<String>;
    fn enum_connected_devices_output(&self) -> CoreResult<String>;
}

/// Mock `pnputil` runner for deterministic unit tests.
#[derive(Debug, Clone, Default)]
pub struct MockPnpUtilRunner {
    pub drivers_output: String,
    pub connected_devices_output: String,
}

impl PnpUtilRunner for MockPnpUtilRunner {
    fn enum_drivers_output(&self) -> CoreResult<String> {
        Ok(self.drivers_output.clone())
    }

    fn enum_connected_devices_output(&self) -> CoreResult<String> {
        Ok(self.connected_devices_output.clone())
    }
}

/// Real read-only Windows `pnputil` runner querying ALL installed devices (not only connected),
/// running silently with `CREATE_NO_WINDOW`, and decoding stdout via `decode_windows_console_output`.
#[cfg(windows)]
#[derive(Debug, Default, Clone, Copy)]
pub struct SystemPnpUtilRunner;

#[cfg(windows)]
impl PnpUtilRunner for SystemPnpUtilRunner {
    fn enum_drivers_output(&self) -> CoreResult<String> {
        let mut cmd = Command::new(locate_pnputil_exe());
        cmd.arg("/enum-drivers");
        apply_no_window(&mut cmd);
        let out = cmd.output()?;
        if !out.status.success() {
            return Err(CoreError::Other(format!(
                "执行 pnputil /enum-drivers 失败（退出码 {:?}）",
                out.status.code()
            )));
        }
        Ok(decode_windows_console_output(&out.stdout))
    }

    fn enum_connected_devices_output(&self) -> CoreResult<String> {
        // Query ALL installed devices WITH bound base & extension drivers so DCH extension INFs stay protected.
        let mut cmd = Command::new(locate_pnputil_exe());
        cmd.args(["/enum-devices", "/drivers"]);
        apply_no_window(&mut cmd);
        let out = cmd.output()?;
        if !out.status.success() {
            return Err(CoreError::Other(format!(
                "执行 pnputil /enum-devices /drivers 失败（退出码 {:?}）",
                out.status.code()
            )));
        }
        Ok(decode_windows_console_output(&out.stdout))
    }
}

/// Strictly validates `^oem[0-9]+\.inf$` (ASCII case-insensitive) before export/delete commands.
pub fn is_valid_oem_inf_name(published_name: &str) -> bool {
    let lower = published_name.trim().to_ascii_lowercase();
    let Some(digits) = lower.strip_prefix("oem").and_then(|s| s.strip_suffix(".inf")) else {
        return false;
    };
    !digits.is_empty() && digits.bytes().all(|b| b.is_ascii_digit())
}

/// Validated variant of `build_driver_export_command` rejecting invalid `published_name`.
pub fn try_build_driver_export_command(
    published_name: &str,
    backup_dir: &Path,
) -> CoreResult<SystemCommandSpec> {
    let trimmed = published_name.trim();
    if !is_valid_oem_inf_name(trimmed) {
        return Err(CoreError::ProtectedTarget {
            target: trimmed.to_string(),
            reason: "驱动发布名称必须严格符合 oem<数字>.inf 格式".to_string(),
        });
    }
    Ok(build_driver_export_command(trimmed, backup_dir))
}

/// Validated variant of `build_driver_delete_command` rejecting invalid `published_name` (NO `/force`).
pub fn try_build_driver_delete_command(published_name: &str) -> CoreResult<SystemCommandSpec> {
    let trimmed = published_name.trim();
    if !is_valid_oem_inf_name(trimmed) {
        return Err(CoreError::ProtectedTarget {
            target: trimmed.to_string(),
            reason: "驱动发布名称必须严格符合 oem<数字>.inf 格式".to_string(),
        });
    }
    Ok(build_driver_delete_command(trimmed))
}

/// Builds `pnputil /export-driver <oem.inf> <backup_dir>`.
pub fn build_driver_export_command(published_name: &str, backup_dir: &Path) -> SystemCommandSpec {
    SystemCommandSpec {
        program: "pnputil".to_string(),
        args: vec![
            "/export-driver".to_string(),
            published_name.to_string(),
            backup_dir.to_string_lossy().into_owned(),
        ],
    }
}

/// Builds `pnputil /delete-driver <oem.inf>` WITHOUT `/force` (hard safety constraint).
pub fn build_driver_delete_command(published_name: &str) -> SystemCommandSpec {
    SystemCommandSpec {
        program: "pnputil".to_string(),
        args: vec!["/delete-driver".to_string(), published_name.to_string()],
    }
}

/// Returns `true` if a driver class represents critical boot/storage/system/HID/wireless hardware.
pub fn is_critical_driver_class(class_name: &str) -> bool {
    let low = class_name.trim().to_ascii_lowercase();
    const EN_CRITICAL: &[&str] = &[
        "system",
        "diskdrive",
        "hdc",
        "scsiadapter",
        "storage",
        "volume",
        "volumesnapshot",
        "processor",
        "firmware",
        "securitydevices",
        "keyboard",
        "mouse",
        "hidclass",
        "usb",
        "net",
        "bluetooth",
        "battery",
    ];
    if EN_CRITICAL.iter().any(|c| low == *c) {
        return true;
    }
    const ZH_CRITICAL: &[&str] = &[
        "系统设备",
        "磁盘驱动器",
        "存储控制器",
        "存储卷",
        "卷影副本",
        "卷",
        "处理器",
        "固件",
        "安全设备",
        "键盘",
        "鼠标",
        "人体学输入设备",
        "通用串行总线",
        "网络适配器",
        "蓝牙",
        "电池",
    ];
    ZH_CRITICAL.iter().any(|c| class_name.contains(c))
}

/// Language-independent protection check for core Windows Device Setup Class GUIDs.
pub fn is_critical_driver_class_guid(guid: &str) -> bool {
    let norm = guid.trim().to_ascii_lowercase();
    const CRITICAL_CLASS_GUIDS: &[&str] = &[
        "{4d36e97d-e325-11ce-bfc1-08002be10318}", // System
        "{4d36e967-e325-11ce-bfc1-08002be10318}", // DiskDrive
        "{4d36e96a-e325-11ce-bfc1-08002be10318}", // HDC
        "{4d36e97b-e325-11ce-bfc1-08002be10318}", // SCSIAdapter
        "{71a27cdd-812a-11d0-bec7-08002be2092f}", // Volume
        "{533c5b84-ec70-11d2-9505-00c04f79deaf}", // VolumeSnapshot
        "{50127dc3-0f36-415e-a6cc-4cb3be910b65}", // Processor
        "{f2e7dd72-6468-4e36-b6f1-6488f42c1b52}", // Firmware
        "{d94ee5d8-d189-4994-83d2-f68d7d41b0e6}", // SecurityDevices
        "{4d36e96b-e325-11ce-bfc1-08002be10318}", // Keyboard
        "{4d36e96f-e325-11ce-bfc1-08002be10318}", // Mouse
        "{745a17a0-74d3-11d0-b6fe-00a0c90f57da}", // HIDClass
        "{36fc9e60-c465-11cf-8056-444553540000}", // USB
        "{4d36e972-e325-11ce-bfc1-08002be10318}", // Net
        "{e0cbf06c-cd8b-4647-bb8a-263b43f0f974}", // Bluetooth
        "{72631e54-78a4-11d0-bcf7-00aa00b7b32a}", // Battery
    ];
    CRITICAL_CLASS_GUIDS.contains(&norm.as_str())
}

/// Extracts active base AND DCH extension `oem*.inf` names bound to installed devices.
pub fn parse_pnputil_active_drivers(output: &str) -> BTreeSet<String> {
    let mut active = BTreeSet::new();
    let mut in_extension_list = false;

    let collect_tokens = |text: &str, set: &mut BTreeSet<String>| {
        for tok in text.split([',', ';', ' ', '\t']) {
            let clean = tok.trim();
            if is_valid_oem_inf_name(clean) {
                set.insert(clean.to_ascii_lowercase());
            }
        }
    };

    for line in output.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            in_extension_list = false;
            continue;
        }
        if let Some((k, v)) = split_kv_line(trimmed) {
            if k.eq_ignore_ascii_case("Driver Name") || k == "驱动程序名称" {
                in_extension_list = false;
                collect_tokens(v, &mut active);
            } else if k.eq_ignore_ascii_case("Extension Driver Names")
                || k == "扩展驱动程序名称"
            {
                in_extension_list = true;
                collect_tokens(v, &mut active);
            } else {
                in_extension_list = false;
            }
        } else if in_extension_list {
            collect_tokens(trimmed, &mut active);
        }
    }
    active
}

/// Parses English or Chinese `pnputil /enum-drivers` output into `DriverPackageInfo` records.
pub fn parse_pnputil_drivers(output: &str, active_drivers: &BTreeSet<String>) -> Vec<DriverPackageInfo> {
    let mut drivers = Vec::new();
    let mut pub_name = String::new();
    let mut orig_name = String::new();
    let mut provider = String::new();
    let mut class_name = String::new();
    let mut class_guid: Option<String> = None;
    let mut version_raw = String::new();

    let flush = |drivers: &mut Vec<DriverPackageInfo>,
                 pub_name: &mut String,
                 orig_name: &mut String,
                 provider: &mut String,
                 class_name: &mut String,
                 class_guid: &mut Option<String>,
                 version_raw: &mut String| {
        if !pub_name.is_empty() {
            let key = pub_name.to_ascii_lowercase();
            let is_active = active_drivers.contains(&key);
            let guid_val = class_guid.take();
            let is_critical_class = is_critical_driver_class(class_name)
                || guid_val.as_deref().is_some_and(is_critical_driver_class_guid);
            let version_tuple = parse_driver_version_tuple(version_raw);
            drivers.push(DriverPackageInfo {
                published_name: std::mem::take(pub_name),
                original_name: std::mem::take(orig_name),
                provider_name: std::mem::take(provider),
                class_name: std::mem::take(class_name),
                class_guid: guid_val,
                driver_version_raw: std::mem::take(version_raw),
                version_tuple,
                is_active,
                is_critical_class,
                estimated_bytes: 0,
                driver_store_dir: None,
            });
        } else {
            orig_name.clear();
            provider.clear();
            class_name.clear();
            *class_guid = None;
            version_raw.clear();
        }
    };

    for line in output.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            flush(
                &mut drivers,
                &mut pub_name,
                &mut orig_name,
                &mut provider,
                &mut class_name,
                &mut class_guid,
                &mut version_raw,
            );
            continue;
        }
        let Some((key, val)) = split_kv_line(trimmed) else {
            continue;
        };
        if key.eq_ignore_ascii_case("Published Name") || key == "发布名称" {
            if !pub_name.is_empty() {
                flush(
                    &mut drivers,
                    &mut pub_name,
                    &mut orig_name,
                    &mut provider,
                    &mut class_name,
                    &mut class_guid,
                    &mut version_raw,
                );
            }
            pub_name = val.trim().to_string();
        } else if key.eq_ignore_ascii_case("Original Name") || key == "原始名称" {
            orig_name = val.trim().to_string();
        } else if key.eq_ignore_ascii_case("Provider Name") || key == "提供程序名称" {
            provider = val.trim().to_string();
        } else if key.eq_ignore_ascii_case("Class Name") || key == "类名" {
            class_name = val.trim().to_string();
        } else if key.eq_ignore_ascii_case("Class GUID")
            || key == "类 GUID"
            || key == "类GUID"
            || key == "クラス GUID"
            || key.eq_ignore_ascii_case("Klassenguid")
            || key.eq_ignore_ascii_case("Klassen-GUID")
        {
            let trimmed_guid = val.trim();
            if is_valid_braced_guid(trimmed_guid) {
                class_guid = Some(trimmed_guid.to_ascii_uppercase());
            }
        } else if key.eq_ignore_ascii_case("Driver Version") || key == "驱动程序版本" {
            version_raw = val.trim().to_string();
        }
    }
    flush(
        &mut drivers,
        &mut pub_name,
        &mut orig_name,
        &mut provider,
        &mut class_name,
        &mut class_guid,
        &mut version_raw,
    );

    drivers
}

fn split_kv_line(line: &str) -> Option<(&str, &str)> {
    let pos_ascii = line.find(':');
    let pos_full = line.find('：');
    let (idx, sep_len) = match (pos_ascii, pos_full) {
        (Some(a), Some(b)) if a <= b => (a, 1),
        (Some(_), Some(b)) => (b, '：'.len_utf8()),
        (Some(a), None) => (a, 1),
        (None, Some(b)) => (b, '：'.len_utf8()),
        (None, None) => return None,
    };
    Some((line[..idx].trim(), line[idx + sep_len..].trim()))
}

fn parse_driver_version_tuple(raw: &str) -> Vec<u32> {
    let ver_token = raw
        .split_whitespace()
        .rev()
        .find(|tok| tok.contains('.'))
        .unwrap_or(raw);
    let mut parts = Vec::new();
    for seg in ver_token.split('.') {
        let digits: String = seg.chars().take_while(|c| c.is_ascii_digit()).collect();
        if digits.is_empty() {
            return Vec::new();
        }
        match digits.parse::<u32>() {
            Ok(v) => parts.push(v),
            Err(_) => return Vec::new(),
        }
    }
    parts
}

fn parse_driver_date_yyyymmdd(raw: &str) -> u32 {
    // Supports `MM/DD/YYYY`, `YYYY/MM/DD`, and `YYYY-MM-DD` date formats emitted across Windows locales.
    for date_tok in raw.split_whitespace() {
        if date_tok.contains('/') {
            let parts: Vec<&str> = date_tok.split('/').collect();
            if parts.len() == 3 {
                if let (Ok(a), Ok(b), Ok(c)) = (
                    parts[0].parse::<u32>(),
                    parts[1].parse::<u32>(),
                    parts[2].parse::<u32>(),
                ) {
                    if a >= 1990 && (1..=12).contains(&b) && (1..=31).contains(&c) {
                        return a * 10_000 + b * 100 + c;
                    }
                    if c >= 1990 && (1..=12).contains(&a) && (1..=31).contains(&b) {
                        return c * 10_000 + a * 100 + b;
                    }
                }
            }
        } else if date_tok.contains('-') {
            let parts: Vec<&str> = date_tok.split('-').collect();
            if parts.len() == 3 {
                if let (Ok(yy), Ok(mm), Ok(dd)) = (
                    parts[0].parse::<u32>(),
                    parts[1].parse::<u32>(),
                    parts[2].parse::<u32>(),
                ) {
                    if yy >= 1990 && (1..=12).contains(&mm) && (1..=31).contains(&dd) {
                        return yy * 10_000 + mm * 100 + dd;
                    }
                }
            }
        }
    }
    0
}

fn parse_oem_numeric_id(published_name: &str) -> u64 {
    let lower = published_name.trim().to_ascii_lowercase();
    let num = lower
        .strip_prefix("oem")
        .and_then(|s| s.strip_suffix(".inf"))
        .unwrap_or("0");
    num.parse::<u64>().unwrap_or(0)
}

fn driver_sort_key(pkg: &DriverPackageInfo) -> ([u32; 4], u32, u64) {
    let mut padded = [0u32; 4];
    for (i, v) in pkg.version_tuple.iter().take(4).enumerate() {
        padded[i] = *v;
    }
    let date = parse_driver_date_yyyymmdd(&pkg.driver_version_raw);
    let oem_num = parse_oem_numeric_id(&pkg.published_name);
    (padded, date, oem_num)
}

/// Runs pure-local offline analysis identifying superseded, inactive, non-critical OEM drivers.
/// Conservatively emits ZERO candidates if `all_drivers` is non-empty but `active_set` is empty.
pub fn analyze_old_drivers(
    runner: &dyn PnpUtilRunner,
    backup_dir: &Path,
) -> CoreResult<DriverAnalysisReport> {
    let drivers_text = runner.enum_drivers_output()?;
    let devices_text = runner.enum_connected_devices_output()?;
    let active_set = parse_pnputil_active_drivers(&devices_text);
    let mut all_drivers = parse_pnputil_drivers(&drivers_text, &active_set);
    populate_driver_store_sizes(&mut all_drivers);
    let mut warnings = Vec::new();

    if !all_drivers.is_empty() && active_set.is_empty() {
        warnings.push(
            "active driver list is empty; conservatively refusing to suggest driver deletions"
                .to_string(),
        );
        return Ok(DriverAnalysisReport {
            total_drivers: all_drivers.len(),
            active_driver_names: Vec::new(),
            all_drivers,
            old_candidates: Vec::new(),
            warnings,
        });
    }

    let mut groups: BTreeMap<(String, String, String), Vec<&DriverPackageInfo>> = BTreeMap::new();
    for drv in &all_drivers {
        if !is_valid_oem_inf_name(&drv.published_name) {
            continue;
        }
        // Skip drivers whose version cannot be parsed deterministically.
        if drv.version_tuple.is_empty() {
            continue;
        }
        let class_key = drv
            .class_guid
            .as_deref()
            .map(|g| g.trim().to_ascii_lowercase())
            .filter(|g| !g.is_empty())
            .unwrap_or_else(|| drv.class_name.to_ascii_lowercase());
        let key = (
            drv.original_name.to_ascii_lowercase(),
            drv.provider_name.to_ascii_lowercase(),
            class_key,
        );
        groups.entry(key).or_default().push(drv);
    }

    let mut old_candidates = Vec::new();
    for mut list in groups.into_values() {
        if list.len() < 2 {
            continue;
        }
        list.sort_by_key(|pkg| std::cmp::Reverse(driver_sort_key(pkg)));
        let newest = list[0];
        for older in &list[1..] {
            if older.is_active || older.is_critical_class {
                continue;
            }
            old_candidates.push(OldDriverCandidate {
                package: (*older).clone(),
                superseded_by: newest.published_name.clone(),
                export_command: build_driver_export_command(&older.published_name, backup_dir),
                delete_command: build_driver_delete_command(&older.published_name),
            });
        }
    }

    old_candidates.sort_by_key(|a| parse_oem_numeric_id(&a.package.published_name));

    Ok(DriverAnalysisReport {
        total_drivers: all_drivers.len(),
        active_driver_names: active_set.into_iter().collect(),
        all_drivers,
        old_candidates,
        warnings,
    })
}

// ---------------------------------------------------------------------------
// Private Win32 Job Object subprocess runner (no window, bounded pipes, timeout)
// ---------------------------------------------------------------------------

#[cfg(windows)]
mod system_job_object {
    use std::ffi::c_void;
    use std::os::windows::io::AsRawHandle;

    type Handle = *mut c_void;

    const JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE: u32 = 0x0000_2000;
    const JOB_OBJECT_EXTENDED_LIMIT_INFORMATION_CLASS: i32 = 9;

    #[repr(C)]
    #[derive(Default)]
    struct JobObjectBasicLimitInformation {
        _per_process_user_time_limit: i64,
        _per_job_user_time_limit: i64,
        limit_flags: u32,
        _minimum_working_set_size: usize,
        _maximum_working_set_size: usize,
        _active_process_limit: u32,
        _affinity: usize,
        _priority_class: u32,
        _scheduling_class: u32,
    }

    #[repr(C)]
    #[derive(Default)]
    struct IoCounters {
        _read_operation_count: u64,
        _write_operation_count: u64,
        _other_operation_count: u64,
        _read_transfer_count: u64,
        _write_transfer_count: u64,
        _other_transfer_count: u64,
    }

    #[repr(C)]
    #[derive(Default)]
    struct JobObjectExtendedLimitInformation {
        basic_limit_information: JobObjectBasicLimitInformation,
        _io_info: IoCounters,
        _process_memory_limit: usize,
        _job_memory_limit: usize,
        _peak_process_memory_used: usize,
        _peak_job_memory_used: usize,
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

#[cfg(windows)]
fn locate_system32_exe(exe_name: &str) -> CoreResult<PathBuf> {
    let sys_root = std::env::var_os("SystemRoot")
        .or_else(|| std::env::var_os("WINDIR"))
        .ok_or_else(|| CoreError::NotFound(format!("未找到系统目录，无法定位 {exe_name}")))?;
    let candidate = PathBuf::from(sys_root).join("System32").join(exe_name);
    if !candidate.is_file() {
        return Err(CoreError::NotFound(format!(
            "系统工具不存在：{}",
            candidate.display()
        )));
    }
    Ok(candidate)
}

#[cfg(windows)]
struct SubprocessResult {
    exit_code: i32,
    stdout: String,
    stderr: String,
}

#[cfg(windows)]
fn read_sys_pipe_bounded(
    mut reader: impl std::io::Read,
    max_bytes: usize,
    on_line: Option<&(dyn Fn(&str) + Send + Sync)>,
) -> Vec<u8> {
    const MAX_LINE_BYTES: usize = 4096;
    let mut out = Vec::new();
    let mut pending_line = Vec::new();
    let mut chunk = [0u8; 4096];

    loop {
        match reader.read(&mut chunk) {
            Ok(0) => break,
            Ok(n) => {
                let slice = &chunk[..n];
                if out.len() < max_bytes {
                    let take = n.min(max_bytes - out.len());
                    out.extend_from_slice(&slice[..take]);
                }
                if let Some(cb) = on_line {
                    for &b in slice {
                        if b == b'\r' || b == b'\n' {
                            if !pending_line.is_empty() {
                                let line = decode_windows_console_output(&pending_line);
                                pending_line.clear();
                                cb(&line);
                            }
                        } else if pending_line.len() < MAX_LINE_BYTES {
                            pending_line.push(b);
                        }
                    }
                }
            }
            Err(err) if err.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(_) => break,
        }
    }
    if let Some(cb) = on_line {
        if !pending_line.is_empty() {
            let line = decode_windows_console_output(&pending_line);
            cb(&line);
        }
    }
    out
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
    let out_b = recv_one(out_rx);
    let err_b = recv_one(err_rx);
    (out_b, err_b)
}

#[cfg(windows)]
fn run_system_subprocess(
    api: &'static str,
    program: &Path,
    args: &[String],
    timeout: Duration,
    cancel: &CancelToken,
    on_stdout_line: Option<&(dyn Fn(&str) + Send + Sync)>,
) -> CoreResult<SubprocessResult> {
    use std::process::Stdio;
    const MAX_OUTPUT_BYTES: usize = 2 * 1024 * 1024;
    const PIPE_JOIN_TIMEOUT: Duration = Duration::from_millis(1500);

    cancel.check()?;
    let mut cmd = Command::new(program);
    cmd.args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    apply_no_window(&mut cmd);

    let mut child = cmd.spawn().map_err(|err| {
        if err.kind() == std::io::ErrorKind::PermissionDenied
            || matches!(err.raw_os_error(), Some(5) | Some(740))
        {
            CoreError::Win32 {
                api,
                code: 5,
                message: format!("需要管理员权限以运行 {api}：{err}"),
            }
        } else {
            CoreError::Io(err)
        }
    })?;

    let mut job = system_job_object::KillOnCloseJob::attach(&child);
    let stdout_pipe = child.stdout.take();
    let stderr_pipe = child.stderr.take();

    let (out_tx, out_rx) = std::sync::mpsc::channel::<Vec<u8>>();
    let (err_tx, err_rx) = std::sync::mpsc::channel::<Vec<u8>>();
    let (line_tx, mut line_rx) = if on_stdout_line.is_some() {
        let (tx, rx) = std::sync::mpsc::sync_channel::<String>(256);
        (Some(tx), Some(rx))
    } else {
        (None, None)
    };

    std::thread::spawn(move || {
        let bytes = match stdout_pipe {
            Some(pipe) => {
                if let Some(tx) = line_tx {
                    let forward = |line: &str| {
                        let _ = tx.try_send(line.to_string());
                    };
                    let data = read_sys_pipe_bounded(pipe, MAX_OUTPUT_BYTES, Some(&forward));
                    drop(tx);
                    data
                } else {
                    read_sys_pipe_bounded(pipe, MAX_OUTPUT_BYTES, None)
                }
            }
            None => Vec::new(),
        };
        let _ = out_tx.send(bytes);
    });
    std::thread::spawn(move || {
        let bytes = stderr_pipe
            .map(|p| read_sys_pipe_bounded(p, MAX_OUTPUT_BYTES, None))
            .unwrap_or_default();
        let _ = err_tx.send(bytes);
    });

    let deadline = Instant::now() + timeout;
    // `Ok(Some(status))` = exited; `Ok(None)` = timed out.
    let status_res: CoreResult<Option<std::process::ExitStatus>> = loop {
        if let (Some(cb), Some(ref rx)) = (on_stdout_line, &line_rx) {
            while let Ok(line) = rx.try_recv() {
                cb(&line);
            }
        }
        if cancel.is_cancelled() {
            if let Some(j) = job.take() {
                j.terminate();
                drop(j);
            }
            let _ = child.kill();
            let _ = child.wait();
            break Err(CoreError::Cancelled);
        }
        if Instant::now() >= deadline {
            if let Some(j) = job.take() {
                j.terminate();
                drop(j);
            }
            let _ = child.kill();
            let _ = child.wait();
            break Ok(None);
        }
        match child.try_wait() {
            Ok(Some(st)) => break Ok(Some(st)),
            Ok(None) => {
                if let (Some(cb), Some(rx)) = (on_stdout_line, line_rx.as_ref()) {
                    match rx.recv_timeout(Duration::from_millis(50)) {
                        Ok(line) => cb(&line),
                        Err(std::sync::mpsc::RecvTimeoutError::Timeout) => {}
                        Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => {
                            line_rx = None;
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

    let normal_exit = status_res.as_ref().is_ok_and(Option::is_some);
    let (stdout_bytes, stderr_bytes) = if normal_exit {
        let outputs = recv_pipe_outputs_bounded(out_rx, err_rx, PIPE_JOIN_TIMEOUT);
        if let (Some(cb), Some(ref rx)) = (on_stdout_line, &line_rx) {
            while let Ok(line) = rx.try_recv() {
                cb(&line);
            }
        }
        drop(line_rx);
        outputs
    } else {
        drop(line_rx);
        recv_pipe_outputs_bounded(out_rx, err_rx, PIPE_JOIN_TIMEOUT)
    };

    let stdout = decode_windows_console_bytes(&stdout_bytes);
    let stderr = decode_windows_console_bytes(&stderr_bytes);
    match status_res? {
        Some(status) => Ok(SubprocessResult {
            exit_code: status.code().unwrap_or(-1),
            stdout,
            stderr,
        }),
        None => {
            let tail = format_diagnostic_tail(&stdout, &stderr);
            let msg = if tail.is_empty() {
                format!("{api} 执行超时（{} 秒），已终止进程", timeout.as_secs())
            } else {
                format!(
                    "{api} 执行超时（{} 秒），已终止进程；尾部输出：{tail}",
                    timeout.as_secs()
                )
            };
            Err(CoreError::Other(msg))
        }
    }
}

fn text_indicates_elevation_required(text: &str) -> bool {
    let low = text.to_ascii_lowercase();
    low.contains("error: 740")
        || low.contains("requires elevation")
        || low.contains("elevated permissions")
        || low.contains("requires administrator")
        || low.contains("access is denied")
        || low.contains("privilege")
        || text.contains("需要提升")
        || text.contains("需要管理员")
        || text.contains("拒绝访问")
        || text.contains("提升的权限")
}

#[cfg(windows)]
fn resolve_system_drive() -> String {
    if let Some(val) = std::env::var_os("SystemDrive") {
        let s = val.to_string_lossy().trim().trim_end_matches('\\').to_string();
        if s.len() == 2 && s.as_bytes()[0].is_ascii_alphabetic() && s.as_bytes()[1] == b':' {
            return s.to_ascii_uppercase();
        }
    }
    if let Some(sys_root) = std::env::var_os("SystemRoot").or_else(|| std::env::var_os("WINDIR")) {
        let s = sys_root.to_string_lossy();
        let b = s.as_bytes();
        if b.len() >= 2 && b[0].is_ascii_alphabetic() && b[1] == b':' {
            return format!("{}:", (b[0] as char).to_ascii_uppercase());
        }
    }
    "C:".to_string()
}

// ---------------------------------------------------------------------------
// 1. Hibernation (`hiberfil.sys`) reversible inspection & toggling
// ---------------------------------------------------------------------------

/// Read-only status of Windows hibernation and `%SystemDrive%\hiberfil.sys`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HibernationStatus {
    pub enabled: bool,
    pub hiberfil_exists: bool,
    pub hiberfil_path: String,
    pub hiberfil_bytes: u64,
    pub hiber_type_percent: Option<u32>,
}

/// Outcome returned by `set_hibernation_enabled`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HibernationToggleReport {
    pub enabled: bool,
    pub before_bytes: u64,
    pub after_bytes: u64,
    pub freed_bytes: u64,
}

#[cfg(windows)]
fn query_hklm_dword(subkey: &str, value_name: &str) -> Option<u32> {
    use windows::core::PCWSTR;
    use windows::Win32::Foundation::ERROR_SUCCESS;
    use windows::Win32::System::Registry::{
        RegCloseKey, RegOpenKeyExW, RegQueryValueExW, HKEY, HKEY_LOCAL_MACHINE, KEY_READ,
        REG_DWORD, REG_VALUE_TYPE,
    };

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

    let sub_w: Vec<u16> = subkey.encode_utf16().chain(std::iter::once(0)).collect();
    let val_w: Vec<u16> = value_name.encode_utf16().chain(std::iter::once(0)).collect();
    let mut hkey = HKEY::default();
    if unsafe { RegOpenKeyExW(HKEY_LOCAL_MACHINE, PCWSTR(sub_w.as_ptr()), Some(0), KEY_READ, &mut hkey) }
        != ERROR_SUCCESS
    {
        return None;
    }
    let guard = KeyGuard(hkey);
    let mut data = [0u8; 4];
    let mut len = data.len() as u32;
    let mut vtype = REG_VALUE_TYPE::default();
    let rc = unsafe {
        RegQueryValueExW(
            guard.0,
            PCWSTR(val_w.as_ptr()),
            None,
            Some(&mut vtype),
            Some(data.as_mut_ptr()),
            Some(&mut len),
        )
    };
    if rc == ERROR_SUCCESS && vtype == REG_DWORD && len >= 4 {
        Some(u32::from_le_bytes(data))
    } else {
        None
    }
}

#[cfg(windows)]
#[repr(C)]
#[derive(Clone, Copy)]
struct Win32FileTime {
    _dw_low_date_time: u32,
    _dw_high_date_time: u32,
}

#[cfg(windows)]
#[repr(C)]
#[derive(Clone, Copy)]
struct Win32FindDataW {
    dw_file_attributes: u32,
    _ft_creation_time: Win32FileTime,
    _ft_last_access_time: Win32FileTime,
    _ft_last_write_time: Win32FileTime,
    n_file_size_high: u32,
    n_file_size_low: u32,
    dw_reserved0: u32,
    _dw_reserved1: u32,
    _c_file_name: [u16; 260],
    _c_alternate_file_name: [u16; 14],
}

#[cfg(windows)]
impl Default for Win32FindDataW {
    fn default() -> Self {
        Self {
            dw_file_attributes: 0,
            _ft_creation_time: Win32FileTime {
                _dw_low_date_time: 0,
                _dw_high_date_time: 0,
            },
            _ft_last_access_time: Win32FileTime {
                _dw_low_date_time: 0,
                _dw_high_date_time: 0,
            },
            _ft_last_write_time: Win32FileTime {
                _dw_low_date_time: 0,
                _dw_high_date_time: 0,
            },
            n_file_size_high: 0,
            n_file_size_low: 0,
            dw_reserved0: 0,
            _dw_reserved1: 0,
            _c_file_name: [0u16; 260],
            _c_alternate_file_name: [0u16; 14],
        }
    }
}

/// Read-only directory-entry file size probe bypassing kernel exclusive locks (`dwShareMode = 0`)
/// and hidden/system attributes by querying `FindFirstFileW` without opening the target file.
#[cfg(windows)]
pub fn probe_locked_file_size(path: &Path) -> Option<u64> {
    use std::os::windows::ffi::OsStrExt;

    const INVALID_HANDLE_VALUE: isize = -1;
    const FILE_ATTRIBUTE_DIRECTORY: u32 = 0x0000_0010;

    #[link(name = "kernel32")]
    extern "system" {
        fn FindFirstFileW(
            lp_file_name: *const u16,
            lp_find_file_data: *mut Win32FindDataW,
        ) -> isize;
        fn FindClose(h_find_file: isize) -> i32;
    }

    struct FindHandleGuard(isize);
    impl Drop for FindHandleGuard {
        fn drop(&mut self) {
            if self.0 != 0 && self.0 != INVALID_HANDLE_VALUE {
                // SAFETY: `self.0` is an owned search handle returned by `FindFirstFileW`.
                unsafe {
                    let _ = FindClose(self.0);
                }
            }
        }
    }

    if path.as_os_str().is_empty() {
        return None;
    }
    let raw = path.to_string_lossy();
    if raw.ends_with('\\') || raw.ends_with('/') {
        return None;
    }
    let file_name = path.file_name()?.to_string_lossy();
    if file_name.is_empty() || file_name.contains(['*', '?']) {
        return None;
    }
    let mut wide: Vec<u16> = path.as_os_str().encode_wide().collect();
    if wide.is_empty() || wide.contains(&0) {
        return None;
    }
    wide.push(0);

    let mut data = Win32FindDataW::default();
    // SAFETY: `wide` is NUL-terminated and `data` is a writable `WIN32_FIND_DATAW` buffer.
    let handle = unsafe { FindFirstFileW(wide.as_ptr(), &mut data) };
    let _guard = FindHandleGuard(handle);
    if handle == 0 || handle == INVALID_HANDLE_VALUE {
        return None;
    }
    if (data.dw_file_attributes & FILE_ATTRIBUTE_DIRECTORY) != 0 {
        return None;
    }
    Some((u64::from(data.n_file_size_high) << 32) | u64::from(data.n_file_size_low))
}

#[cfg(not(windows))]
pub fn probe_locked_file_size(path: &Path) -> Option<u64> {
    fs::metadata(path).ok().filter(|m| m.is_file()).map(|m| m.len())
}

/// Inspects hibernation configuration and `%SystemDrive%\hiberfil.sys` size strictly read-only.
#[cfg(windows)]
pub fn inspect_hibernation_status() -> CoreResult<HibernationStatus> {
    const POWER_KEY: &str = r"SYSTEM\CurrentControlSet\Control\Power";
    let reg_enabled = query_hklm_dword(POWER_KEY, "HibernateEnabled")
        .or_else(|| query_hklm_dword(POWER_KEY, "HibernateEnabledDefault"))
        .map(|v| v != 0);
    let hiber_type_percent = query_hklm_dword(POWER_KEY, "HiberFileSizePercent");
    let sys_drive = resolve_system_drive();
    let hiberfil_path = format!(r"{sys_drive}\hiberfil.sys");
    let (hiberfil_exists, hiberfil_bytes) = match probe_locked_file_size(Path::new(&hiberfil_path)) {
        Some(sz) => (true, sz),
        None => (false, 0),
    };
    Ok(HibernationStatus {
        enabled: reg_enabled.unwrap_or(hiberfil_exists),
        hiberfil_exists,
        hiberfil_path,
        hiberfil_bytes,
        hiber_type_percent,
    })
}

#[cfg(not(windows))]
pub fn inspect_hibernation_status() -> CoreResult<HibernationStatus> {
    Err(CoreError::UnsupportedPlatform("Windows hibernation inspection"))
}

/// Enables or disables Windows hibernation via `%SystemRoot%\System32\powercfg.exe /hibernate on|off`.
#[cfg(windows)]
pub fn set_hibernation_enabled(enabled: bool) -> CoreResult<HibernationToggleReport> {
    let before = inspect_hibernation_status()?;
    let powercfg = locate_system32_exe("powercfg.exe")?;
    let args = vec![
        "/hibernate".to_string(),
        if enabled { "on" } else { "off" }.to_string(),
    ];
    let cancel = CancelToken::new();
    let res = run_system_subprocess(
        "powercfg /hibernate",
        &powercfg,
        &args,
        Duration::from_secs(15),
        &cancel,
        None,
    )?;

    if res.exit_code != 0 {
        let combined = format!("{}\n{}", res.stderr.trim(), res.stdout.trim());
        let detail = if !res.stderr.trim().is_empty() {
            res.stderr.trim().to_string()
        } else if !res.stdout.trim().is_empty() {
            res.stdout.trim().to_string()
        } else {
            format!("powercfg 退出码 {}", res.exit_code)
        };
        if matches!(res.exit_code, 5 | 740) || text_indicates_elevation_required(&combined) {
            return Err(CoreError::Win32 {
                api: "powercfg /hibernate",
                code: 5,
                message: format!("需要管理员权限才能调整休眠设置：{detail}"),
            });
        }
        return Err(CoreError::Win32 {
            api: "powercfg /hibernate",
            code: res.exit_code.max(1) as u32,
            message: detail,
        });
    }

    let deadline = Instant::now() + Duration::from_secs(3);
    let mut after = inspect_hibernation_status()?;
    while Instant::now() < deadline {
        let settled = if enabled {
            after.hiberfil_exists && after.hiberfil_bytes > 0
        } else {
            !after.hiberfil_exists
        };
        if settled {
            break;
        }
        std::thread::sleep(Duration::from_millis(150));
        after = inspect_hibernation_status()?;
    }

    let freed_bytes = before.hiberfil_bytes.saturating_sub(after.hiberfil_bytes);
    Ok(HibernationToggleReport {
        enabled: after.enabled,
        before_bytes: before.hiberfil_bytes,
        after_bytes: after.hiberfil_bytes,
        freed_bytes,
    })
}

#[cfg(not(windows))]
pub fn set_hibernation_enabled(_enabled: bool) -> CoreResult<HibernationToggleReport> {
    Err(CoreError::UnsupportedPlatform("Windows hibernation management"))
}

// ---------------------------------------------------------------------------
// 2. WinSxS component store DISM analysis & safe cleanup
// ---------------------------------------------------------------------------

/// Parsed summary from `dism /english /online /cleanup-image /analyzecomponentstore`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WinSxSAnalysisReport {
    pub component_store_bytes: u64,
    pub shared_with_windows_bytes: u64,
    pub backups_and_disabled_bytes: u64,
    pub cache_and_temp_bytes: u64,
    pub reclaimable_packages: u32,
    pub cleanup_recommended: bool,
    pub analyzed_unix_secs: u64,
}

/// Outcome returned by `clean_winsxs_component_store`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WinSxSCleanReport {
    pub reset_base: bool,
    pub completed: bool,
    pub summary: String,
}

/// Time-to-live for locally cached WinSxS component store analysis results (24 hours).
pub const WINSXS_CACHE_TTL_SECS: u64 = 24 * 60 * 60;

/// Loads a locally cached `WinSxSAnalysisReport` if it exists, parses cleanly, and is within
/// `WINSXS_CACHE_TTL_SECS` of `now_unix_secs`. Corrupted or expired caches silently return `None`.
pub fn load_cached_winsxs_analysis(
    cache_path: &Path,
    now_unix_secs: u64,
) -> Option<WinSxSAnalysisReport> {
    let bytes = fs::read(cache_path).ok()?;
    let report: WinSxSAnalysisReport = serde_json::from_slice(&bytes).ok()?;
    if report.analyzed_unix_secs > now_unix_secs.saturating_add(300) {
        return None;
    }
    if now_unix_secs.saturating_sub(report.analyzed_unix_secs) <= WINSXS_CACHE_TTL_SECS {
        Some(report)
    } else {
        None
    }
}

/// Atomically persists a `WinSxSAnalysisReport` to `cache_path` via a same-directory `.tmp` file.
pub fn save_cached_winsxs_analysis(
    cache_path: &Path,
    report: &WinSxSAnalysisReport,
) -> CoreResult<()> {
    let bytes = serde_json::to_vec_pretty(report)?;
    atomic_write_bytes(cache_path, &bytes)
}

/// Removes the cached WinSxS analysis file if present; returns `Ok(())` when already absent.
pub fn invalidate_cached_winsxs_analysis(cache_path: &Path) -> CoreResult<()> {
    match fs::remove_file(cache_path) {
        Ok(()) => Ok(()),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(err) => Err(CoreError::Io(err)),
    }
}

/// Sanitizes console text and extracts up to the last 6 non-empty lines capped at 400 characters.
fn format_diagnostic_tail(stdout: &str, stderr: &str) -> String {
    const MAX_TAIL_LINES: usize = 6;
    const MAX_TAIL_CHARS: usize = 400;

    let mut lines = Vec::new();
    for src in [stdout, stderr] {
        for raw_line in src.lines() {
            let mut cleaned = String::with_capacity(raw_line.len());
            let mut prev_ws = false;
            for ch in raw_line.chars() {
                if ch.is_control() {
                    continue;
                }
                if ch.is_whitespace() {
                    if !prev_ws {
                        cleaned.push(' ');
                        prev_ws = true;
                    }
                } else {
                    cleaned.push(ch);
                    prev_ws = false;
                }
            }
            let trimmed = cleaned.trim();
            if !trimmed.is_empty() {
                lines.push(trimmed.to_string());
            }
        }
    }
    if lines.is_empty() {
        return String::new();
    }
    let start = lines.len().saturating_sub(MAX_TAIL_LINES);
    let joined = lines[start..].join(" | ");
    let char_count = joined.chars().count();
    if char_count <= MAX_TAIL_CHARS {
        return joined;
    }
    let keep = MAX_TAIL_CHARS.saturating_sub(3);
    let skip = char_count.saturating_sub(keep);
    let suffix: String = joined.chars().skip(skip).collect();
    format!("...{suffix}")
}

fn parse_dism_size_bytes(raw: &str) -> Option<u64> {
    let cleaned = raw.trim().replace([',', '，'], "");
    let mut split_idx = 0usize;
    for (i, ch) in cleaned.char_indices() {
        if ch.is_ascii_digit() || ch == '.' {
            split_idx = i + ch.len_utf8();
        } else {
            break;
        }
    }
    if split_idx == 0 {
        return None;
    }
    let number: f64 = cleaned[..split_idx].parse().ok()?;
    if !number.is_finite() || number < 0.0 {
        return None;
    }
    let unit = cleaned[split_idx..].trim().to_ascii_lowercase();
    let mult = match unit.as_str() {
        "tb" | "tib" => 1024.0 * 1024.0 * 1024.0 * 1024.0,
        "gb" | "gib" => 1024.0 * 1024.0 * 1024.0,
        "mb" | "mib" => 1024.0 * 1024.0,
        "kb" | "kib" => 1024.0,
        "bytes" | "byte" | "b" | "字节" => 1.0,
        _ => return None,
    };
    let bytes = number * mult;
    if !bytes.is_finite() || bytes < 0.0 {
        return None;
    }
    Some(bytes.min(u64::MAX as f64) as u64)
}

/// Extracts an integer percentage `0..=100` from a DISM progress line (e.g. `[=== 23.5% ===]`).
pub fn parse_dism_progress_percent(line: &str) -> Option<u8> {
    for (pct_pos, _) in line.match_indices('%') {
        let before = line[..pct_pos].trim_end();
        let start = before
            .char_indices()
            .rfind(|&(_, c)| !(c.is_ascii_digit() || c == '.'))
            .map(|(i, c)| i + c.len_utf8())
            .unwrap_or(0);
        if start > 0 && before.as_bytes().get(start - 1) == Some(&b'-') {
            continue;
        }
        let num_str = &before[start..];
        if num_str.is_empty() || !num_str.bytes().any(|b| b.is_ascii_digit()) {
            continue;
        }
        let Ok(val) = num_str.parse::<f64>() else {
            continue;
        };
        if !val.is_finite() || !(0.0..=100.0).contains(&val) {
            continue;
        }
        return Some((val.floor() as u8).min(100));
    }
    None
}

#[cfg(any(windows, test))]
fn advance_dism_progress_high_water(max_pct: &std::sync::atomic::AtomicU8, raw_pct: u8) -> u8 {
    let clamped = raw_pct.min(100);
    let prev = max_pct.fetch_max(clamped, std::sync::atomic::Ordering::Relaxed);
    prev.max(clamped)
}

/// Parses `/english` (and Chinese fallback) `dism /analyzecomponentstore` output.
pub fn parse_dism_component_store_output(stdout: &str) -> CoreResult<WinSxSAnalysisReport> {
    let mut actual_size: Option<u64> = None;
    let mut explorer_size: Option<u64> = None;
    let mut shared_size = 0u64;
    let mut backups_size = 0u64;
    let mut cache_size = 0u64;
    let mut reclaimable_packages = 0u32;
    let mut cleanup_recommended = false;

    for line in stdout.lines() {
        let trimmed = line.trim();
        let Some((key, val)) = split_kv_line(trimmed) else {
            continue;
        };
        let key_low = key.to_ascii_lowercase();
        if key_low == "actual size of component store" || key == "组件存储的实际大小" {
            actual_size = parse_dism_size_bytes(val);
        } else if key_low == "windows explorer reported size of component store"
            || key == "Windows 资源管理器报告的组件存储大小"
        {
            explorer_size = parse_dism_size_bytes(val);
        } else if key_low == "shared with windows"
            || key == "与 Windows 共享"
            || key == "与Windows共享"
        {
            if let Some(b) = parse_dism_size_bytes(val) {
                shared_size = b;
            }
        } else if key_low == "backups and disabled features"
            || key == "备份和禁用的功能"
            || key == "备份和已禁用的功能"
        {
            if let Some(b) = parse_dism_size_bytes(val) {
                backups_size = b;
            }
        } else if key_low == "cache and temporary data" || key == "缓存和临时数据" {
            if let Some(b) = parse_dism_size_bytes(val) {
                cache_size = b;
            }
        } else if key_low == "number of reclaimable packages"
            || key == "可回收的包数"
            || key == "可回收包数"
        {
            if let Ok(n) = val.trim().replace([',', '，'], "").parse::<u32>() {
                reclaimable_packages = n;
            }
        } else if key_low == "component store cleanup recommended"
            || key == "建议进行组件存储清理"
            || key == "建议清理组件存储"
        {
            let v_low = val.trim().to_ascii_lowercase();
            cleanup_recommended = matches!(v_low.as_str(), "yes" | "true") || val.trim() == "是";
        }
    }

    let Some(component_store_bytes) = actual_size.or(explorer_size) else {
        if text_indicates_elevation_required(stdout) {
            return Err(CoreError::Win32 {
                api: "dism.exe",
                code: 5,
                message: "需要管理员权限才能分析 WinSxS 组件存储".to_string(),
            });
        }
        let tail = format_diagnostic_tail(stdout, "");
        let msg = if tail.is_empty() {
            "无法解析 DISM 组件存储分析输出".to_string()
        } else {
            format!("无法解析 DISM 组件存储分析输出；尾部输出：{tail}")
        };
        return Err(CoreError::Other(msg));
    };

    Ok(WinSxSAnalysisReport {
        component_store_bytes,
        shared_with_windows_bytes: shared_size,
        backups_and_disabled_bytes: backups_size,
        cache_and_temp_bytes: cache_size,
        reclaimable_packages,
        cleanup_recommended,
        analyzed_unix_secs: unix_timestamp_secs(),
    })
}

/// Runs `dism.exe /english /online /cleanup-image /analyzecomponentstore` asynchronously with
/// Job Object lifetime binding, streaming percent progress, cancellation, and a 1200s timeout.
#[cfg(windows)]
pub fn analyze_winsxs_component_store(
    cancel: &CancelToken,
    reporter: &dyn ProgressReporter,
) -> CoreResult<WinSxSAnalysisReport> {
    let dism = locate_system32_exe("dism.exe")?;
    let args = vec![
        "/english".to_string(),
        "/online".to_string(),
        "/cleanup-image".to_string(),
        "/analyzecomponentstore".to_string(),
    ];
    let max_pct = std::sync::atomic::AtomicU8::new(0);
    let on_line = |line: &str| {
        if let Some(raw_pct) = parse_dism_progress_percent(line) {
            let pct = advance_dism_progress_high_water(&max_pct, raw_pct);
            let summary = if pct >= 95 {
                format!("正在汇总组件共享体积，95%～100% 阶段通常耗时数分钟，请耐心等待（{pct}%）")
            } else {
                format!("正在分析 WinSxS 组件存储（{pct}%）")
            };
            reporter.report(ProgressEvent {
                stage: ProgressStage::SystemToolsScan,
                processed_items: u64::from(pct),
                estimated_total_items: Some(100),
                scanned_bytes: 0,
                current_path_summary: Some(summary),
            });
        }
    };
    let res = run_system_subprocess(
        "dism /analyzecomponentstore",
        &dism,
        &args,
        Duration::from_secs(1200),
        cancel,
        Some(&on_line),
    )?;

    if res.exit_code != 0 {
        let combined = format!("{}\n{}", res.stderr.trim(), res.stdout.trim());
        let tail = format_diagnostic_tail(&res.stdout, &res.stderr);
        if matches!(res.exit_code, 5 | 740) || text_indicates_elevation_required(&combined) {
            let msg = if tail.is_empty() {
                "需要管理员权限才能分析 WinSxS 组件存储".to_string()
            } else {
                format!("需要管理员权限才能分析 WinSxS 组件存储；尾部输出：{tail}")
            };
            return Err(CoreError::Win32 {
                api: "dism.exe",
                code: 5,
                message: msg,
            });
        }
        let msg = if tail.is_empty() {
            format!("DISM 分析失败（退出码 {}）", res.exit_code)
        } else {
            format!("DISM 分析失败（退出码 {}）；尾部输出：{tail}", res.exit_code)
        };
        return Err(CoreError::Win32 {
            api: "dism.exe",
            code: res.exit_code.max(1) as u32,
            message: msg,
        });
    }

    parse_dism_component_store_output(&res.stdout)
}

#[cfg(not(windows))]
pub fn analyze_winsxs_component_store(
    _cancel: &CancelToken,
    _reporter: &dyn ProgressReporter,
) -> CoreResult<WinSxSAnalysisReport> {
    Err(CoreError::UnsupportedPlatform("DISM component store analysis"))
}

/// Runs `dism.exe /english /online /cleanup-image /startcomponentcleanup [/resetbase]` with
/// Job Object lifetime binding, streaming percent progress, cancellation, and a 900s timeout.
#[cfg(windows)]
pub fn clean_winsxs_component_store(
    reset_base: bool,
    cancel: &CancelToken,
    reporter: &dyn ProgressReporter,
) -> CoreResult<WinSxSCleanReport> {
    let dism = locate_system32_exe("dism.exe")?;
    let mut args = vec![
        "/english".to_string(),
        "/online".to_string(),
        "/cleanup-image".to_string(),
        "/startcomponentcleanup".to_string(),
    ];
    if reset_base {
        args.push("/resetbase".to_string());
    }
    let max_pct = std::sync::atomic::AtomicU8::new(0);
    let on_line = |line: &str| {
        if let Some(raw_pct) = parse_dism_progress_percent(line) {
            let pct = advance_dism_progress_high_water(&max_pct, raw_pct);
            let summary = if pct >= 95 {
                format!("正在汇总并完成 WinSxS 组件清理，95%～100% 阶段通常耗时数分钟，请耐心等待（{pct}%）")
            } else {
                format!("正在清理 WinSxS 组件存储（{pct}%）")
            };
            reporter.report(ProgressEvent {
                stage: ProgressStage::SystemToolsScan,
                processed_items: u64::from(pct),
                estimated_total_items: Some(100),
                scanned_bytes: 0,
                current_path_summary: Some(summary),
            });
        }
    };
    let res = run_system_subprocess(
        "dism /startcomponentcleanup",
        &dism,
        &args,
        Duration::from_secs(900),
        cancel,
        Some(&on_line),
    )?;

    if res.exit_code != 0 && res.exit_code != 3010 {
        let combined = format!("{}\n{}", res.stderr.trim(), res.stdout.trim());
        let tail = format_diagnostic_tail(&res.stdout, &res.stderr);
        if matches!(res.exit_code, 5 | 740) || text_indicates_elevation_required(&combined) {
            let msg = if tail.is_empty() {
                "需要管理员权限才能清理 WinSxS 组件存储".to_string()
            } else {
                format!("需要管理员权限才能清理 WinSxS 组件存储；尾部输出：{tail}")
            };
            return Err(CoreError::Win32 {
                api: "dism.exe",
                code: 5,
                message: msg,
            });
        }
        let msg = if tail.is_empty() {
            format!("DISM 组件清理失败（退出码 {}）", res.exit_code)
        } else {
            format!("DISM 组件清理失败（退出码 {}）；尾部输出：{tail}", res.exit_code)
        };
        return Err(CoreError::Win32 {
            api: "dism.exe",
            code: res.exit_code.max(1) as u32,
            message: msg,
        });
    }

    let summary = if res.exit_code == 3010 {
        "WinSxS 组件存储清理完成，重启系统后完全生效".to_string()
    } else if reset_base {
        "WinSxS 组件存储深度清理（ResetBase）已完成".to_string()
    } else {
        "WinSxS 组件存储清理已完成".to_string()
    };
    Ok(WinSxSCleanReport {
        reset_base,
        completed: true,
        summary,
    })
}

#[cfg(not(windows))]
pub fn clean_winsxs_component_store(
    _reset_base: bool,
    _cancel: &CancelToken,
    _reporter: &dyn ProgressReporter,
) -> CoreResult<WinSxSCleanReport> {
    Err(CoreError::UnsupportedPlatform("DISM component store cleanup"))
}

// ---------------------------------------------------------------------------
// 3. Legacy Windows installation read-only detection (NO direct deletion API)
// ---------------------------------------------------------------------------

/// Read-only size summary of a legacy Windows upgrade/installation folder.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LegacyWindowsDirEntry {
    pub name: String,
    pub path: String,
    pub total_bytes: u64,
    pub file_count: u64,
}

/// Aggregated read-only report of legacy Windows installation directories on `%SystemDrive%`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LegacyWindowsReport {
    pub system_drive: String,
    pub entries: Vec<LegacyWindowsDirEntry>,
    pub total_bytes: u64,
}

#[cfg(windows)]
fn query_reparse_tag_readonly(path: &Path) -> Option<u32> {
    const INVALID_HANDLE_VALUE: isize = -1;
    const FILE_ATTRIBUTE_DIRECTORY: u32 = 0x0000_0010;
    const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0000_0400;

    #[link(name = "kernel32")]
    extern "system" {
        fn FindFirstFileW(
            lp_file_name: *const u16,
            lp_find_file_data: *mut Win32FindDataW,
        ) -> isize;
        fn FindClose(h_find_file: isize) -> i32;
    }

    struct FindHandleGuard(isize);
    impl Drop for FindHandleGuard {
        fn drop(&mut self) {
            if self.0 != 0 && self.0 != INVALID_HANDLE_VALUE {
                unsafe {
                    let _ = FindClose(self.0);
                }
            }
        }
    }

    let wide = crate::safety::to_extended_wide_path(path);
    let mut data = Win32FindDataW::default();
    let handle = unsafe { FindFirstFileW(wide.as_ptr(), &mut data) };
    let _guard = FindHandleGuard(handle);
    if handle == 0 || handle == INVALID_HANDLE_VALUE {
        return None;
    }
    if (data.dw_file_attributes & FILE_ATTRIBUTE_DIRECTORY) != 0
        || (data.dw_file_attributes & FILE_ATTRIBUTE_REPARSE_POINT) == 0
    {
        return None;
    }
    Some(data.dw_reserved0)
}

fn measure_dir_readonly_bounded(
    root: &Path,
    max_depth: usize,
    max_files: u64,
    cancel: &CancelToken,
) -> CoreResult<(u64, u64)> {
    let mut total_bytes = 0u64;
    let mut file_count = 0u64;
    let mut seen = 0u64;
    let mut stack: Vec<(PathBuf, usize)> = vec![(root.to_path_buf(), 0)];

    while let Some((dir, depth)) = stack.pop() {
        seen = seen.saturating_add(1);
        if seen.is_multiple_of(256) {
            cancel.check()?;
        }
        let Ok(rd) = fs::read_dir(&dir) else {
            continue;
        };
        for item in rd.flatten() {
            seen = seen.saturating_add(1);
            if seen.is_multiple_of(256) {
                cancel.check()?;
            }
            let p = item.path();
            let Ok(meta) = fs::symlink_metadata(&p) else {
                continue;
            };
            if meta.file_type().is_symlink() {
                continue;
            }
            #[cfg(windows)]
            {
                use std::os::windows::fs::MetadataExt;
                const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0000_0400;
                const IO_REPARSE_TAG_WOF: u32 = 0x8000_0017;
                if (meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0 {
                    let is_wof_file = !meta.is_dir()
                        && query_reparse_tag_readonly(&p) == Some(IO_REPARSE_TAG_WOF);
                    if !is_wof_file {
                        continue;
                    }
                }
            }
            if meta.is_dir() {
                if depth < max_depth {
                    stack.push((p, depth + 1));
                }
            } else if meta.is_file() {
                total_bytes = total_bytes.saturating_add(meta.len());
                file_count = file_count.saturating_add(1);
                if file_count >= max_files {
                    return Ok((total_bytes, file_count));
                }
            }
        }
    }

    Ok((total_bytes, file_count))
}

fn inspect_legacy_windows_installations_in_root(
    root: &Path,
    system_drive: &str,
    cancel: &CancelToken,
) -> CoreResult<LegacyWindowsReport> {
    const LEGACY_NAMES: &[&str] = &["Windows.old", "$Windows.~BT", "$Windows.~WS", "$GetCurrent"];
    const MAX_SCAN_DEPTH: usize = 64;
    const MAX_FILES_PER_DIR: u64 = 500_000;

    let mut entries = Vec::new();
    let mut total_bytes = 0u64;
    for &name in LEGACY_NAMES {
        cancel.check()?;
        let candidate = root.join(name);
        let Ok(meta) = fs::symlink_metadata(&candidate) else {
            continue;
        };
        if meta.file_type().is_symlink() || is_reparse_or_symlink(&candidate) || !meta.is_dir() {
            continue;
        }
        let (bytes, count) =
            measure_dir_readonly_bounded(&candidate, MAX_SCAN_DEPTH, MAX_FILES_PER_DIR, cancel)?;
        total_bytes = total_bytes.saturating_add(bytes);
        entries.push(LegacyWindowsDirEntry {
            name: name.to_string(),
            path: candidate.to_string_lossy().into_owned(),
            total_bytes: bytes,
            file_count: count,
        });
    }

    Ok(LegacyWindowsReport {
        system_drive: system_drive.to_string(),
        entries,
        total_bytes,
    })
}

/// Scans `%SystemDrive%\` strictly read-only for legacy Windows upgrade folders so the UI
/// can guide users to launch Microsoft's official `cleanmgr.exe /d <SystemDrive>`.
#[cfg(windows)]
pub fn inspect_legacy_windows_installations(
    cancel: &CancelToken,
) -> CoreResult<LegacyWindowsReport> {
    let sys_drive = resolve_system_drive();
    let root = PathBuf::from(format!(r"{sys_drive}\"));
    inspect_legacy_windows_installations_in_root(&root, &sys_drive, cancel)
}

#[cfg(not(windows))]
pub fn inspect_legacy_windows_installations(
    _cancel: &CancelToken,
) -> CoreResult<LegacyWindowsReport> {
    Ok(LegacyWindowsReport {
        system_drive: String::new(),
        entries: Vec::new(),
        total_bytes: 0,
    })
}

// ---------------------------------------------------------------------------
// 4. DriverStore size estimation & safe `.inf` driver restore (NO `/force`)
// ---------------------------------------------------------------------------

#[cfg(windows)]
fn query_driver_store_folder_from_registry(published_name: &str) -> Option<String> {
    use windows::core::PCWSTR;
    use windows::Win32::Foundation::ERROR_SUCCESS;
    use windows::Win32::System::Registry::{
        RegCloseKey, RegOpenKeyExW, RegQueryValueExW, HKEY, HKEY_LOCAL_MACHINE, KEY_READ,
        REG_EXPAND_SZ, REG_SZ, REG_VALUE_TYPE,
    };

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

    if !is_valid_oem_inf_name(published_name) {
        return None;
    }
    let subkey = format!(
        r"SYSTEM\DriverDatabase\DriverInfFiles\{}",
        published_name.trim().to_ascii_lowercase()
    );
    let sub_w: Vec<u16> = subkey.encode_utf16().chain(std::iter::once(0)).collect();
    let mut hkey = HKEY::default();
    if unsafe { RegOpenKeyExW(HKEY_LOCAL_MACHINE, PCWSTR(sub_w.as_ptr()), Some(0), KEY_READ, &mut hkey) }
        != ERROR_SUCCESS
    {
        return None;
    }
    let guard = KeyGuard(hkey);
    let mut buf = vec![0u8; 512];
    let mut len = buf.len() as u32;
    let mut vtype = REG_VALUE_TYPE::default();
    let rc = unsafe {
        RegQueryValueExW(
            guard.0,
            PCWSTR::null(),
            None,
            Some(&mut vtype),
            Some(buf.as_mut_ptr()),
            Some(&mut len),
        )
    };
    if rc != ERROR_SUCCESS || (vtype != REG_SZ && vtype != REG_EXPAND_SZ) {
        return None;
    }
    let units: Vec<u16> = buf[..len as usize]
        .as_chunks::<2>()
        .0
        .iter()
        .map(|c| u16::from_le_bytes(*c))
        .take_while(|&u| u != 0)
        .collect();
    let val = String::from_utf16_lossy(&units).trim().to_string();
    if val.is_empty() || val.contains(['\\', '/', ':']) || val == "." || val == ".." {
        return None;
    }
    Some(val)
}

#[cfg(not(windows))]
fn query_driver_store_folder_from_registry(_published_name: &str) -> Option<String> {
    None
}

fn inf_file_matches_version(dir: &Path, original_name: &str, version_tuple: &[u32]) -> bool {
    if version_tuple.is_empty() {
        return false;
    }
    let inf_path = dir.join(original_name);
    let Ok(bytes) = fs::read(&inf_path) else {
        return false;
    };
    let slice = &bytes[..bytes.len().min(65_536)];
    let text = if slice.starts_with(&[0xFF, 0xFE]) {
        let units: Vec<u16> = slice[2..]
            .as_chunks::<2>()
            .0
            .iter()
            .map(|c| u16::from_le_bytes(*c))
            .collect();
        String::from_utf16_lossy(&units)
    } else {
        String::from_utf8_lossy(slice).into_owned()
    };
    for line in text.lines() {
        let trimmed = line.trim();
        let Some((k, v)) = trimmed.split_once('=') else {
            continue;
        };
        if !k.trim().eq_ignore_ascii_case("DriverVer") {
            continue;
        }
        let ver_part = v
            .split(',')
            .nth(1)
            .map(str::trim)
            .unwrap_or("")
            .split(';')
            .next()
            .unwrap_or("")
            .trim();
        let parsed = parse_driver_version_tuple(ver_part);
        if !parsed.is_empty() && parsed == version_tuple {
            return true;
        }
    }
    false
}

fn sum_driver_dir_bytes_readonly(dir: &Path) -> u64 {
    let cancel = CancelToken::new();
    measure_dir_readonly_bounded(dir, 16, 100_000, &cancel)
        .map(|(bytes, _)| bytes)
        .unwrap_or(0)
}

fn populate_driver_store_sizes_from_dir(
    drivers: &mut [DriverPackageInfo],
    file_repo_dir: &Path,
    use_registry: bool,
) {
    let Ok(rd) = fs::read_dir(file_repo_dir) else {
        return;
    };
    let mut dirs_by_prefix: HashMap<String, Vec<String>> = HashMap::new();
    for entry in rd.flatten() {
        let p = entry.path();
        let Ok(meta) = fs::symlink_metadata(&p) else {
            continue;
        };
        if meta.file_type().is_symlink() || is_reparse_or_symlink(&p) || !meta.is_dir() {
            continue;
        }
        let Some(fname) = p.file_name().and_then(|n| n.to_str()) else {
            continue;
        };
        let lower = fname.to_ascii_lowercase();
        if let Some(inf_pos) = lower.find(".inf_") {
            let prefix = lower[..inf_pos + 4].to_string();
            dirs_by_prefix.entry(prefix).or_default().push(fname.to_string());
        }
    }
    for list in dirs_by_prefix.values_mut() {
        list.sort();
    }

    let mut size_cache: HashMap<String, u64> = HashMap::new();
    for pkg in drivers.iter_mut() {
        let orig_lower = pkg.original_name.trim().to_ascii_lowercase();
        if orig_lower.is_empty() {
            continue;
        }
        let expected_prefix = format!("{orig_lower}_");
        let mut matched_folder: Option<String> = None;

        if use_registry {
            if let Some(reg_folder) = query_driver_store_folder_from_registry(&pkg.published_name) {
                if reg_folder.to_ascii_lowercase().starts_with(&expected_prefix) {
                    let cand_path = file_repo_dir.join(&reg_folder);
                    if cand_path.is_dir() && !is_reparse_or_symlink(&cand_path) {
                        matched_folder = Some(reg_folder);
                    }
                }
            }
        }

        if matched_folder.is_none() {
            if let Some(candidates) = dirs_by_prefix.get(&orig_lower) {
                if candidates.len() == 1 {
                    matched_folder = Some(candidates[0].clone());
                } else if !candidates.is_empty() {
                    matched_folder = candidates
                        .iter()
                        .find(|folder| {
                            inf_file_matches_version(
                                &file_repo_dir.join(folder),
                                &pkg.original_name,
                                &pkg.version_tuple,
                            )
                        })
                        .cloned();
                }
            }
        }

        if let Some(folder) = matched_folder {
            let bytes = *size_cache
                .entry(folder.clone())
                .or_insert_with(|| sum_driver_dir_bytes_readonly(&file_repo_dir.join(&folder)));
            pkg.estimated_bytes = bytes;
            pkg.driver_store_dir = Some(folder);
        }
    }
}

fn populate_driver_store_sizes(drivers: &mut [DriverPackageInfo]) {
    #[cfg(windows)]
    {
        if let Some(windir) =
            std::env::var_os("WINDIR").or_else(|| std::env::var_os("SystemRoot"))
        {
            let file_repo = PathBuf::from(windir)
                .join("System32")
                .join("DriverStore")
                .join("FileRepository");
            if file_repo.is_dir() {
                populate_driver_store_sizes_from_dir(drivers, &file_repo, true);
            }
        }
    }
    #[cfg(not(windows))]
    {
        let _ = drivers;
    }
}

fn validate_driver_inf_path(inf_path: &Path) -> CoreResult<PathBuf> {
    let raw = inf_path.to_string_lossy();
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(CoreError::UnsafePath {
            path: raw.into_owned(),
            reason: "驱动 INF 文件路径不能为空".to_string(),
        });
    }
    if trimmed.chars().any(|c| c == '\0' || (c as u32) < 0x20) {
        return Err(CoreError::UnsafePath {
            path: raw.into_owned(),
            reason: "驱动 INF 文件路径包含非法控制字符".to_string(),
        });
    }
    let slash_norm = trimmed.replace('/', "\\");
    if slash_norm.starts_with(r"\\") || slash_norm.starts_with(r"\??\") {
        return Err(CoreError::UnsafePath {
            path: raw.into_owned(),
            reason: "拒绝从 UNC 网络路径或设备路径恢复驱动".to_string(),
        });
    }
    if slash_norm.split('\\').any(|seg| seg.trim_end_matches(' ') == "..") {
        return Err(CoreError::UnsafePath {
            path: raw.into_owned(),
            reason: "驱动 INF 文件路径禁止包含 '..' 跳转".to_string(),
        });
    }
    let bytes = slash_norm.as_bytes();
    if bytes.len() < 4 || !bytes[0].is_ascii_alphabetic() || bytes[1] != b':' || bytes[2] != b'\\' {
        return Err(CoreError::UnsafePath {
            path: raw.into_owned(),
            reason: "驱动 INF 文件必须使用本地绝对路径".to_string(),
        });
    }
    if slash_norm[2..].contains(':') {
        return Err(CoreError::UnsafePath {
            path: raw.into_owned(),
            reason: "驱动 INF 文件路径不允许包含备用数据流冒号".to_string(),
        });
    }
    let file_name = slash_norm.rsplit('\\').next().unwrap_or("");
    if file_name.ends_with('.') || file_name.ends_with(' ') {
        return Err(CoreError::UnsafePath {
            path: raw.into_owned(),
            reason: "驱动 INF 文件名禁止以点或空格结尾".to_string(),
        });
    }
    let ext_ok = Path::new(file_name)
        .extension()
        .and_then(|e| e.to_str())
        .is_some_and(|e| e.eq_ignore_ascii_case("inf"));
    if !ext_ok {
        return Err(CoreError::UnsafePath {
            path: raw.into_owned(),
            reason: "仅允许从扩展名为 .inf 的备份文件恢复驱动".to_string(),
        });
    }

    let clean = PathBuf::from(&slash_norm);
    let meta = fs::symlink_metadata(&clean).map_err(|_| {
        CoreError::NotFound(format!("未找到驱动备份文件：{}", clean.display()))
    })?;
    if meta.file_type().is_symlink() || is_reparse_or_symlink(&clean) || !meta.is_file() {
        return Err(CoreError::ProtectedTarget {
            target: clean.to_string_lossy().into_owned(),
            reason: "拒绝使用符号链接、重解析点或非普通文件恢复驱动".to_string(),
        });
    }

    let mut cur = clean.parent();
    while let Some(ancestor) = cur {
        let s = ancestor.to_string_lossy();
        if s.len() <= 3 {
            break;
        }
        if is_reparse_or_symlink(ancestor) {
            return Err(CoreError::ProtectedTarget {
                target: ancestor.to_string_lossy().into_owned(),
                reason: "驱动备份路径祖先目录包含重解析点，已拒绝".to_string(),
            });
        }
        cur = ancestor.parent();
    }

    let canonical = fs::canonicalize(&clean)?;
    let canon_str = normalize_windows_like_path(&canonical.to_string_lossy());
    if canon_str.starts_with(r"\\") {
        return Err(CoreError::UnsafePath {
            path: canon_str,
            reason: "规范化后的驱动备份路径指向网络位置，已拒绝".to_string(),
        });
    }
    let canon_ext_ok = Path::new(&canon_str)
        .extension()
        .and_then(|e| e.to_str())
        .is_some_and(|e| e.eq_ignore_ascii_case("inf"));
    if !canon_ext_ok {
        return Err(CoreError::UnsafePath {
            path: canon_str,
            reason: "规范化后的驱动备份文件扩展名必须为 .inf".to_string(),
        });
    }
    Ok(PathBuf::from(canon_str))
}

/// Restores a backed-up local `.inf` driver via `%SystemRoot%\System32\pnputil.exe /add-driver <inf> /install`.
pub fn restore_backed_up_driver(inf_path: &Path) -> CoreResult<String> {
    let validated = validate_driver_inf_path(inf_path)?;

    #[cfg(not(windows))]
    {
        let _ = validated;
        Err(CoreError::UnsupportedPlatform("Windows driver restore"))
    }

    #[cfg(windows)]
    {
        let pnputil = locate_system32_exe("pnputil.exe")?;
        let args = vec![
            "/add-driver".to_string(),
            validated.to_string_lossy().into_owned(),
            "/install".to_string(),
        ];
        let cancel = CancelToken::new();
        let res = run_system_subprocess(
            "pnputil /add-driver",
            &pnputil,
            &args,
            Duration::from_secs(60),
            &cancel,
            None,
        )?;

        if res.exit_code != 0 && res.exit_code != 3010 {
            let combined = format!("{}\n{}", res.stderr.trim(), res.stdout.trim());
            let detail = if !res.stderr.trim().is_empty() {
                res.stderr.trim().to_string()
            } else if !res.stdout.trim().is_empty() {
                res.stdout.trim().to_string()
            } else {
                format!("pnputil 退出码 {}", res.exit_code)
            };
            if matches!(res.exit_code, 5 | 740) || text_indicates_elevation_required(&combined) {
                return Err(CoreError::Win32 {
                    api: "pnputil /add-driver",
                    code: 5,
                    message: format!("需要管理员权限才能恢复驱动：{detail}"),
                });
            }
            return Err(CoreError::Win32 {
                api: "pnputil /add-driver",
                code: res.exit_code.max(1) as u32,
                message: detail,
            });
        }

        let summary = res.stdout.trim();
        if summary.is_empty() {
            Ok(if res.exit_code == 3010 {
                "驱动已恢复安装，重启系统后完全生效".to_string()
            } else {
                "驱动已恢复安装".to_string()
            })
        } else {
            Ok(summary.to_string())
        }
    }
}

// ---------------------------------------------------------------------------
// `Windows.db` / `Windows.edb` bloat detection & safe grouped rebuild
// ---------------------------------------------------------------------------

/// Accessibility classification of the Windows Search database location.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SearchDbAccessStatus {
    Accessible,
    RequiresElevation,
    NotFound,
    Error,
}

/// Detected Windows Search database engine format.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SearchDbKind {
    WindowsDb,
    WindowsEdb,
    None,
}

/// Read-only inspection status of the Windows Search index database (`Windows.db` / `Windows.edb`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SearchDbStatus {
    pub path: PathBuf,
    pub exists: bool,
    pub size_bytes: u64,
    pub threshold_bytes: u64,
    pub is_bloated: bool,
    #[serde(default)]
    pub requires_elevation: bool,
    pub access_status: SearchDbAccessStatus,
    pub db_kind: SearchDbKind,
    #[serde(default)]
    pub detail: Option<String>,
    #[serde(default)]
    pub stale_backup_bytes: u64,
    #[serde(default)]
    pub stale_backup_count: usize,
}

fn count_stale_search_db_backups(dir: &Path) -> (usize, u64) {
    let Ok(rd) = fs::read_dir(dir) else {
        return (0, 0);
    };
    let mut count = 0usize;
    let mut bytes = 0u64;
    for entry in rd.flatten() {
        let p = entry.path();
        let Some(fname) = p.file_name().and_then(|n| n.to_str()) else {
            continue;
        };
        if !is_search_db_backup_filename(fname) {
            continue;
        }
        let Ok(meta) = fs::symlink_metadata(&p) else {
            continue;
        };
        if meta.file_type().is_symlink() {
            continue;
        }
        #[cfg(windows)]
        {
            use std::os::windows::fs::MetadataExt;
            const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0000_0400;
            if (meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0 {
                continue;
            }
        }
        if meta.is_file() {
            count = count.saturating_add(1);
            bytes = bytes.saturating_add(meta.len());
        }
    }
    (count, bytes)
}

/// Inspects `%PROGRAMDATA%\Microsoft\Search\Data\Applications\Windows\{Windows.db|Windows.edb}`
/// read-only, explicitly distinguishing `PermissionDenied` (`RequiresElevation`) from `NotFound`.
pub fn inspect_windows_search_db(env: &dyn EnvProvider, threshold_bytes: u64) -> SearchDbStatus {
    let base = env
        .get_var("PROGRAMDATA")
        .unwrap_or_else(|| r"C:\ProgramData".to_string());
    let dir = PathBuf::from(base)
        .join("Microsoft")
        .join("Search")
        .join("Data")
        .join("Applications")
        .join("Windows");
    let db_path = dir.join("Windows.db");
    let edb_path = dir.join("Windows.edb");

    // Check directory accessibility first so ACL denial under ProgramData is surfaced clearly.
    match fs::read_dir(&dir) {
        Err(err) if err.kind() == std::io::ErrorKind::PermissionDenied => {
            return SearchDbStatus {
                path: db_path,
                exists: false,
                size_bytes: 0,
                threshold_bytes,
                is_bloated: false,
                requires_elevation: true,
                access_status: SearchDbAccessStatus::RequiresElevation,
                db_kind: SearchDbKind::None,
                detail: Some(err.to_string()),
                stale_backup_bytes: 0,
                stale_backup_count: 0,
            };
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            return SearchDbStatus {
                path: db_path,
                exists: false,
                size_bytes: 0,
                threshold_bytes,
                is_bloated: false,
                requires_elevation: false,
                access_status: SearchDbAccessStatus::NotFound,
                db_kind: SearchDbKind::None,
                detail: None,
                stale_backup_bytes: 0,
                stale_backup_count: 0,
            };
        }
        Err(err) => {
            return SearchDbStatus {
                path: db_path,
                exists: false,
                size_bytes: 0,
                threshold_bytes,
                is_bloated: false,
                requires_elevation: false,
                access_status: SearchDbAccessStatus::Error,
                db_kind: SearchDbKind::None,
                detail: Some(err.to_string()),
                stale_backup_bytes: 0,
                stale_backup_count: 0,
            };
        }
        Ok(_) => {}
    }

    let (stale_backup_count, stale_backup_bytes) = count_stale_search_db_backups(&dir);

    // Prefer modern Win11 `Windows.db` (+ SQLite companions), fallback to legacy `Windows.edb`.
    match fs::metadata(&db_path) {
        Ok(m) if m.is_file() => {
            let mut total = m.len();
            for companion in [
                "Windows.db-wal",
                "Windows.db-shm",
                "Windows-usn.db",
                "Windows-usn.db-wal",
                "Windows-usn.db-shm",
                "Windows-gather.db",
                "Windows-gather.db-wal",
                "Windows-gather.db-shm",
            ] {
                if let Ok(cm) = fs::metadata(dir.join(companion)) {
                    if cm.is_file() {
                        total = total.saturating_add(cm.len());
                    }
                }
            }
            return SearchDbStatus {
                path: db_path,
                exists: true,
                size_bytes: total,
                threshold_bytes,
                is_bloated: total >= threshold_bytes,
                requires_elevation: false,
                access_status: SearchDbAccessStatus::Accessible,
                db_kind: SearchDbKind::WindowsDb,
                detail: None,
                stale_backup_bytes,
                stale_backup_count,
            };
        }
        Err(err) if err.kind() == std::io::ErrorKind::PermissionDenied => {
            return SearchDbStatus {
                path: db_path,
                exists: false,
                size_bytes: 0,
                threshold_bytes,
                is_bloated: false,
                requires_elevation: true,
                access_status: SearchDbAccessStatus::RequiresElevation,
                db_kind: SearchDbKind::WindowsDb,
                detail: Some(err.to_string()),
                stale_backup_bytes,
                stale_backup_count,
            };
        }
        _ => {}
    }

    match fs::metadata(&edb_path) {
        Ok(m) if m.is_file() => SearchDbStatus {
            path: edb_path,
            exists: true,
            size_bytes: m.len(),
            threshold_bytes,
            is_bloated: m.len() >= threshold_bytes,
            requires_elevation: false,
            access_status: SearchDbAccessStatus::Accessible,
            db_kind: SearchDbKind::WindowsEdb,
            detail: None,
            stale_backup_bytes,
            stale_backup_count,
        },
        Err(err) if err.kind() == std::io::ErrorKind::PermissionDenied => SearchDbStatus {
            path: edb_path,
            exists: false,
            size_bytes: 0,
            threshold_bytes,
            is_bloated: false,
            requires_elevation: true,
            access_status: SearchDbAccessStatus::RequiresElevation,
            db_kind: SearchDbKind::WindowsEdb,
            detail: Some(err.to_string()),
            stale_backup_bytes,
            stale_backup_count,
        },
        _ => SearchDbStatus {
            path: db_path,
            exists: false,
            size_bytes: 0,
            threshold_bytes,
            is_bloated: false,
            requires_elevation: false,
            access_status: SearchDbAccessStatus::NotFound,
            db_kind: SearchDbKind::None,
            detail: None,
            stale_backup_bytes,
            stale_backup_count,
        },
    }
}

/// Validates that `db_path` strictly equals
/// `%PROGRAMDATA%\Microsoft\Search\Data\Applications\Windows\{Windows.db|Windows.edb}`
/// with no traversal segments.
pub fn is_valid_search_db_path_with(db_path: &Path, env: &dyn EnvProvider) -> bool {
    let raw = db_path.to_string_lossy();
    if raw.trim().is_empty() || raw.split(['\\', '/']).any(|seg| seg == "..") {
        return false;
    }
    let norm = normalize_windows_like_path(&raw).to_ascii_lowercase();
    let base = env
        .get_var("PROGRAMDATA")
        .unwrap_or_else(|| r"C:\ProgramData".to_string());
    let dir = PathBuf::from(base)
        .join("Microsoft")
        .join("Search")
        .join("Data")
        .join("Applications")
        .join("Windows");
    let ok_db = normalize_windows_like_path(&dir.join("Windows.db").to_string_lossy())
        .to_ascii_lowercase();
    let ok_edb = normalize_windows_like_path(&dir.join("Windows.edb").to_string_lossy())
        .to_ascii_lowercase();
    norm == ok_db || norm == ok_edb
}

/// Backend isolating `WSearch` service start/stop and `Windows.db` atomic rename (`Send + Sync`).
pub trait SearchIndexRebuildBackend: Send + Sync {
    /// Returns `true` when `WSearch` is configured as `Disabled` (rebuild must refuse safely).
    fn is_wsearch_disabled(&self) -> CoreResult<bool> {
        Ok(false)
    }
    fn stop_wsearch_service(&self) -> CoreResult<()>;
    fn start_wsearch_service(&self) -> CoreResult<()>;
    fn rename_search_db(&self, from: &Path, to: &Path) -> CoreResult<()>;

    /// Removes a newly created `.bak` file after `WSearch` has restarted cleanly, returning freed bytes.
    fn remove_backup_file(&self, path: &Path) -> CoreResult<u64> {
        let meta = fs::symlink_metadata(path)?;
        if meta.file_type().is_symlink() {
            return Err(CoreError::ProtectedTarget {
                target: path.to_string_lossy().into_owned(),
                reason: "拒绝删除符号链接备份文件".to_string(),
            });
        }
        #[cfg(windows)]
        {
            use std::os::windows::fs::MetadataExt;
            const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0000_0400;
            if (meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0 {
                return Err(CoreError::ProtectedTarget {
                    target: path.to_string_lossy().into_owned(),
                    reason: "拒绝删除重解析点备份文件".to_string(),
                });
            }
        }
        if !meta.is_file() {
            return Err(CoreError::UnsafePath {
                path: path.to_string_lossy().into_owned(),
                reason: "备份目标不是普通文件".to_string(),
            });
        }
        let len = meta.len();
        fs::remove_file(path)?;
        Ok(len)
    }
}

/// Real elevated Windows SCM backend for stopping/starting `WSearch` and renaming `Windows.db`.
#[cfg(windows)]
#[derive(Debug, Default, Clone, Copy)]
pub struct WindowsSearchIndexRebuildBackend;

#[cfg(windows)]
impl SearchIndexRebuildBackend for WindowsSearchIndexRebuildBackend {
    fn is_wsearch_disabled(&self) -> CoreResult<bool> {
        use windows::core::PCWSTR;
        use windows::Win32::Foundation::ERROR_INSUFFICIENT_BUFFER;
        use windows::Win32::System::Services::{
            CloseServiceHandle, OpenSCManagerW, OpenServiceW, QueryServiceConfigW,
            QUERY_SERVICE_CONFIGW, SC_HANDLE, SC_MANAGER_CONNECT, SERVICE_DISABLED,
            SERVICE_QUERY_CONFIG,
        };

        struct ScGuard(SC_HANDLE);
        impl Drop for ScGuard {
            fn drop(&mut self) {
                if !self.0.is_invalid() {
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
        let svc_w: Vec<u16> = "WSearch".encode_utf16().chain(std::iter::once(0)).collect();
        let svc = unsafe { OpenServiceW(scm_guard.0, PCWSTR(svc_w.as_ptr()), SERVICE_QUERY_CONFIG) }
            .map_err(|e| CoreError::Win32 {
                api: "OpenServiceW(WSearch)",
                code: e.code().0 as u32,
                message: e.message(),
            })?;
        let svc_guard = ScGuard(svc);

        let mut needed = 0u32;
        let _ = unsafe { QueryServiceConfigW(svc_guard.0, None, 0, &mut needed) };
        if needed == 0 {
            return Ok(false);
        }
        let mut aligned: Vec<u64> = vec![0; (needed as usize).div_ceil(8) + 8];
        for _ in 0..3 {
            let cap = (aligned.len() * std::mem::size_of::<u64>()) as u32;
            match unsafe {
                QueryServiceConfigW(
                    svc_guard.0,
                    Some(aligned.as_mut_ptr() as *mut QUERY_SERVICE_CONFIGW),
                    cap,
                    &mut needed,
                )
            } {
                Ok(()) => {
                    let cfg = unsafe { &*(aligned.as_ptr() as *const QUERY_SERVICE_CONFIGW) };
                    return Ok(cfg.dwStartType == SERVICE_DISABLED);
                }
                Err(err) => {
                    let code = (err.code().0 as u32) & 0xFFFF;
                    if code == ERROR_INSUFFICIENT_BUFFER.0 && needed > 0 {
                        aligned.resize((needed as usize).div_ceil(8) + 8, 0);
                        continue;
                    }
                    return Err(CoreError::Win32 {
                        api: "QueryServiceConfigW(WSearch)",
                        code: err.code().0 as u32,
                        message: err.message(),
                    });
                }
            }
        }
        Ok(false)
    }

    fn stop_wsearch_service(&self) -> CoreResult<()> {
        use std::time::{Duration, Instant};
        use windows::core::PCWSTR;
        use windows::Win32::Foundation::{
            ERROR_SERVICE_CANNOT_ACCEPT_CTRL, ERROR_SERVICE_NOT_ACTIVE,
        };
        use windows::Win32::System::Services::{
            CloseServiceHandle, ControlService, OpenSCManagerW, OpenServiceW, QueryServiceStatus,
            SC_HANDLE, SC_MANAGER_CONNECT, SERVICE_CONTROL_STOP, SERVICE_QUERY_STATUS,
            SERVICE_STATUS, SERVICE_STOP, SERVICE_STOPPED, SERVICE_STOP_PENDING,
        };

        struct ScGuard(SC_HANDLE);
        impl Drop for ScGuard {
            fn drop(&mut self) {
                if !self.0.is_invalid() {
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
        let svc_w: Vec<u16> = "WSearch".encode_utf16().chain(std::iter::once(0)).collect();
        let svc = unsafe {
            OpenServiceW(
                scm_guard.0,
                PCWSTR(svc_w.as_ptr()),
                SERVICE_STOP | SERVICE_QUERY_STATUS,
            )
        }
        .map_err(|e| CoreError::Win32 {
            api: "OpenServiceW(WSearch)",
            code: e.code().0 as u32,
            message: e.message(),
        })?;
        let svc_guard = ScGuard(svc);

        let mut st = SERVICE_STATUS::default();
        unsafe { QueryServiceStatus(svc_guard.0, &mut st) }.map_err(|e| CoreError::Win32 {
            api: "QueryServiceStatus(WSearch)",
            code: e.code().0 as u32,
            message: e.message(),
        })?;
        if st.dwCurrentState == SERVICE_STOPPED {
            return Ok(());
        }

        if let Err(err) = unsafe { ControlService(svc_guard.0, SERVICE_CONTROL_STOP, &mut st) } {
            let code = (err.code().0 as u32) & 0xFFFF;
            if code == ERROR_SERVICE_NOT_ACTIVE.0 {
                return Ok(());
            }
            if code == ERROR_SERVICE_CANNOT_ACCEPT_CTRL.0 {
                unsafe { QueryServiceStatus(svc_guard.0, &mut st) }.map_err(|e| {
                    CoreError::Win32 {
                        api: "QueryServiceStatus(WSearch)",
                        code: e.code().0 as u32,
                        message: e.message(),
                    }
                })?;
                if st.dwCurrentState == SERVICE_STOPPED {
                    return Ok(());
                }
                if st.dwCurrentState != SERVICE_STOP_PENDING {
                    return Err(CoreError::Win32 {
                        api: "ControlService(WSearch, STOP)",
                        code: err.code().0 as u32,
                        message: err.message(),
                    });
                }
            } else {
                // Fast-fail immediately instead of waiting 15 seconds on AccessDenied / fatal SCM errors.
                return Err(CoreError::Win32 {
                    api: "ControlService(WSearch, STOP)",
                    code: err.code().0 as u32,
                    message: err.message(),
                });
            }
        }

        let deadline = Instant::now() + Duration::from_secs(15);
        while Instant::now() < deadline {
            unsafe { QueryServiceStatus(svc_guard.0, &mut st) }.map_err(|e| CoreError::Win32 {
                api: "QueryServiceStatus(WSearch)",
                code: e.code().0 as u32,
                message: e.message(),
            })?;
            if st.dwCurrentState == SERVICE_STOPPED {
                return Ok(());
            }
            std::thread::sleep(Duration::from_millis(200));
        }
        Err(CoreError::Other("等待搜索服务（WSearch）停止超时".to_string()))
    }

    fn start_wsearch_service(&self) -> CoreResult<()> {
        use std::time::{Duration, Instant};
        use windows::core::PCWSTR;
        use windows::Win32::Foundation::ERROR_SERVICE_ALREADY_RUNNING;
        use windows::Win32::System::Services::{
            CloseServiceHandle, OpenSCManagerW, OpenServiceW, QueryServiceStatus, StartServiceW,
            SC_HANDLE, SC_MANAGER_CONNECT, SERVICE_QUERY_STATUS, SERVICE_RUNNING, SERVICE_START,
            SERVICE_STATUS, SERVICE_STOPPED,
        };

        struct ScGuard(SC_HANDLE);
        impl Drop for ScGuard {
            fn drop(&mut self) {
                if !self.0.is_invalid() {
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
        let svc_w: Vec<u16> = "WSearch".encode_utf16().chain(std::iter::once(0)).collect();
        let svc = unsafe {
            OpenServiceW(
                scm_guard.0,
                PCWSTR(svc_w.as_ptr()),
                SERVICE_START | SERVICE_QUERY_STATUS,
            )
        }
        .map_err(|e| CoreError::Win32 {
            api: "OpenServiceW(WSearch)",
            code: e.code().0 as u32,
            message: e.message(),
        })?;
        let svc_guard = ScGuard(svc);
        if let Err(e) = unsafe { StartServiceW(svc_guard.0, None) } {
            let code = (e.code().0 as u32) & 0xFFFF;
            if code != ERROR_SERVICE_ALREADY_RUNNING.0 {
                return Err(CoreError::Win32 {
                    api: "StartServiceW(WSearch)",
                    code: e.code().0 as u32,
                    message: e.message(),
                });
            }
        }
        let deadline = Instant::now() + Duration::from_secs(15);
        let mut st = SERVICE_STATUS::default();
        loop {
            unsafe { QueryServiceStatus(svc_guard.0, &mut st) }.map_err(|e| CoreError::Win32 {
                api: "QueryServiceStatus(WSearch)",
                code: e.code().0 as u32,
                message: e.message(),
            })?;
            if st.dwCurrentState == SERVICE_RUNNING {
                return Ok(());
            }
            if st.dwCurrentState == SERVICE_STOPPED {
                return Err(CoreError::Other("搜索服务（WSearch）启动后立即停止".to_string()));
            }
            if Instant::now() >= deadline {
                return Err(CoreError::Other(format!(
                    "等待搜索服务（WSearch）进入运行状态超时（当前状态码 {}）",
                    st.dwCurrentState.0
                )));
            }
            std::thread::sleep(Duration::from_millis(150));
        }
    }

    fn rename_search_db(&self, from: &Path, to: &Path) -> CoreResult<()> {
        fs::rename(from, to)?;
        Ok(())
    }
}

/// Options controlling `rebuild_windows_search_index_with_options`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct SearchIndexRebuildOptions {
    pub delete_backup_after_restart: bool,
}

impl Default for SearchIndexRebuildOptions {
    fn default() -> Self {
        Self {
            delete_backup_after_restart: true,
        }
    }
}

/// Result of running `rebuild_windows_search_index` or `rebuild_windows_search_index_with_options`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SearchIndexRebuildReport {
    pub original_path: PathBuf,
    pub backup_path: PathBuf,
    pub rebuilt: bool,
    pub service_restarted: bool,
    pub error: Option<String>,
    #[serde(default)]
    pub backup_deleted: bool,
    #[serde(default)]
    pub backup_freed_bytes: u64,
}

/// Validates `timestamp_tag` contains only `[A-Za-z0-9_-]`.
fn is_safe_timestamp_tag(tag: &str) -> bool {
    !tag.is_empty()
        && tag
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
}

/// Deterministic `Windows.db` rebuild state machine using `SystemEnvProvider`.
pub fn rebuild_windows_search_index(
    backend: &dyn SearchIndexRebuildBackend,
    db_path: &Path,
    timestamp_tag: &str,
) -> CoreResult<SearchIndexRebuildReport> {
    rebuild_windows_search_index_with_env(backend, db_path, timestamp_tag, &SystemEnvProvider)
}

fn error_indicates_permission_denied(err: &CoreError) -> bool {
    if err.is_permission_denied() {
        return true;
    }
    let low = err.to_string().to_ascii_lowercase();
    low.contains("permission_denied")
        || low.contains("access is denied")
        || low.contains("拒绝访问")
        || low.contains("0x80070005")
        || low.contains("0x800702e4")
        || low.contains("code 5:")
        || low.contains("code 740:")
        || low.contains("win32 5")
        || low.contains("win32 740")
}

/// Environment-injectable `Windows.db` / `Windows.edb` rebuild state machine (preserves `.bak`
/// backups for backwards compatibility with legacy callers).
pub fn rebuild_windows_search_index_with_env(
    backend: &dyn SearchIndexRebuildBackend,
    db_path: &Path,
    timestamp_tag: &str,
    env: &dyn EnvProvider,
) -> CoreResult<SearchIndexRebuildReport> {
    rebuild_windows_search_index_inner(
        backend,
        db_path,
        timestamp_tag,
        env,
        SearchIndexRebuildOptions {
            delete_backup_after_restart: false,
        },
    )
}

/// Rebuilds `Windows.db` / `Windows.edb` with explicit post-restart `.bak` cleanup policy.
/// Always renames primary + companion files to `.bak` first so `start_wsearch_service()` failures
/// still roll back 100%; only deletes `.bak` files after `WSearch` restarts successfully.
pub fn rebuild_windows_search_index_with_options(
    backend: &dyn SearchIndexRebuildBackend,
    env: &dyn EnvProvider,
    db_path: &Path,
    options: SearchIndexRebuildOptions,
) -> CoreResult<SearchIndexRebuildReport> {
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::time::{SystemTime, UNIX_EPOCH};

    static SEARCH_BAK_SEQ: AtomicU64 = AtomicU64::new(0);
    let millis = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis())
        .unwrap_or(unix_timestamp_secs() as u128 * 1000);
    let seq = SEARCH_BAK_SEQ.fetch_add(1, Ordering::Relaxed);
    let tag = format!("{millis}{seq}");
    rebuild_windows_search_index_inner(backend, db_path, &tag, env, options)
}

fn is_reparse_or_symlink(path: &Path) -> bool {
    let Ok(meta) = fs::symlink_metadata(path) else {
        return false;
    };
    if meta.file_type().is_symlink() {
        return true;
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0000_0400;
        if (meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0 {
            return true;
        }
    }
    false
}

fn rebuild_windows_search_index_inner(
    backend: &dyn SearchIndexRebuildBackend,
    db_path: &Path,
    timestamp_tag: &str,
    env: &dyn EnvProvider,
    options: SearchIndexRebuildOptions,
) -> CoreResult<SearchIndexRebuildReport> {
    if !is_valid_search_db_path_with(db_path, env) {
        return Err(CoreError::ProtectedTarget {
            target: db_path.to_string_lossy().into_owned(),
            reason: "索引文件路径不符合系统 Windows Search 数据库规范位置".to_string(),
        });
    }
    let tag = timestamp_tag.trim();
    if !is_safe_timestamp_tag(tag) {
        return Err(CoreError::UnsafePath {
            path: tag.to_string(),
            reason: "备份时间戳标签仅允许包含字母、数字、下划线和连字符".to_string(),
        });
    }
    if is_reparse_or_symlink(db_path) {
        return Err(CoreError::ProtectedTarget {
            target: db_path.to_string_lossy().into_owned(),
            reason: "拒绝操作符号链接或重解析点索引文件".to_string(),
        });
    }
    if backend.is_wsearch_disabled()? {
        return Err(CoreError::Other(
            "搜索服务（WSearch）已禁用，已拒绝重建搜索索引".to_string(),
        ));
    }

    let base_name = db_path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("Windows.db");
    let backup_path = db_path.with_file_name(format!("{base_name}.{tag}.bak"));
    let companions: &[&str] = if base_name.eq_ignore_ascii_case("Windows.db") {
        &[
            "Windows.db-wal",
            "Windows.db-shm",
            "Windows-usn.db",
            "Windows-usn.db-wal",
            "Windows-usn.db-shm",
            "Windows-gather.db",
            "Windows-gather.db-wal",
            "Windows-gather.db-shm",
        ]
    } else {
        &["Windows.edb-wal", "Windows.edb-shm"]
    };

    backend.stop_wsearch_service()?;
    let mut moved: Vec<(PathBuf, PathBuf)> = Vec::new();
    match backend.rename_search_db(db_path, &backup_path) {
        Ok(()) => {
            moved.push((db_path.to_path_buf(), backup_path.clone()));
            for comp_name in companions {
                let comp_src = db_path.with_file_name(comp_name);
                if comp_src.exists() {
                    if is_reparse_or_symlink(&comp_src) {
                        for (orig, bak) in moved.into_iter().rev() {
                            let _ = backend.rename_search_db(&bak, &orig);
                        }
                        let _ = backend.start_wsearch_service();
                        return Err(CoreError::ProtectedTarget {
                            target: comp_src.to_string_lossy().into_owned(),
                            reason: "拒绝重命名符号链接或重解析点索引伴随文件".to_string(),
                        });
                    }
                    let comp_dst = db_path.with_file_name(format!("{comp_name}.{tag}.bak"));
                    if let Err(err) = backend.rename_search_db(&comp_src, &comp_dst) {
                        for (orig, bak) in moved.into_iter().rev() {
                            let _ = backend.rename_search_db(&bak, &orig);
                        }
                        let restart_res = backend.start_wsearch_service();
                        if error_indicates_permission_denied(&err) {
                            return Err(CoreError::Win32 {
                                api: "rebuild_windows_search_index",
                                code: 5,
                                message: format!("需要管理员权限才能重建搜索索引（伴随文件重命名被拒绝）：{err}"),
                            });
                        }
                        return Ok(SearchIndexRebuildReport {
                            original_path: db_path.to_path_buf(),
                            backup_path,
                            rebuilt: false,
                            service_restarted: restart_res.is_ok(),
                            error: Some(format!("伴随文件重命名失败：{err}")),
                            backup_deleted: false,
                            backup_freed_bytes: 0,
                        });
                    }
                    moved.push((comp_src, comp_dst));
                }
            }
            if let Err(restart_err) = backend.start_wsearch_service() {
                // Roll back all renamed primary + companion files if WSearch fails to restart.
                let mut rollback_errs = Vec::new();
                for (orig, bak) in moved.into_iter().rev() {
                    if let Err(re) = backend.rename_search_db(&bak, &orig) {
                        rollback_errs.push(format!("{}: {re}", orig.display()));
                    }
                }
                if error_indicates_permission_denied(&restart_err) {
                    return Err(CoreError::Win32 {
                        api: "rebuild_windows_search_index",
                        code: 5,
                        message: format!("需要管理员权限才能重启搜索服务：{restart_err}"),
                    });
                }
                let detail = if rollback_errs.is_empty() {
                    format!("搜索服务重启失败（已完整恢复原索引文件）：{restart_err}")
                } else {
                    format!(
                        "搜索服务重启失败：{restart_err}；恢复异常：{}",
                        rollback_errs.join("；")
                    )
                };
                return Err(CoreError::Other(detail));
            }
            let mut backup_deleted = false;
            let mut backup_freed_bytes = 0u64;
            let mut cleanup_note: Option<String> = None;
            if options.delete_backup_after_restart {
                let mut del_errs = Vec::new();
                for (_, bak) in &moved {
                    match backend.remove_backup_file(bak) {
                        Ok(freed) => {
                            backup_freed_bytes = backup_freed_bytes.saturating_add(freed);
                        }
                        Err(e) => {
                            del_errs.push(format!("{}: {e}", bak.display()));
                        }
                    }
                }
                if del_errs.is_empty() {
                    backup_deleted = true;
                } else {
                    cleanup_note = Some(format!(
                        "索引已重建并重启，但部分备份文件未能自动释放：{}",
                        del_errs.join("；")
                    ));
                }
            }
            Ok(SearchIndexRebuildReport {
                original_path: db_path.to_path_buf(),
                backup_path,
                rebuilt: true,
                service_restarted: true,
                error: cleanup_note,
                backup_deleted,
                backup_freed_bytes,
            })
        }
        Err(rename_err) => {
            let restart_res = backend.start_wsearch_service();
            if error_indicates_permission_denied(&rename_err) {
                return Err(CoreError::Win32 {
                    api: "rebuild_windows_search_index",
                    code: 5,
                    message: format!("需要管理员权限才能重建搜索索引：{rename_err}"),
                });
            }
            Ok(SearchIndexRebuildReport {
                original_path: db_path.to_path_buf(),
                backup_path,
                rebuilt: false,
                service_restarted: restart_res.is_ok(),
                error: Some(match restart_res {
                    Ok(()) => format!("重命名索引文件失败（已恢复搜索服务）：{rename_err}"),
                    Err(e) => format!("重命名索引文件失败：{rename_err}；重启搜索服务失败：{e}"),
                }),
                backup_deleted: false,
                backup_freed_bytes: 0,
            })
        }
    }
}

// ---------------------------------------------------------------------------
// "This PC" (`MyComputer\NameSpace`) third-party shell icon governance
// ---------------------------------------------------------------------------

/// Built-in Windows shell namespace CLSIDs (including legacy aliases, Win11 Home/Gallery, WSL, OneDrive).
pub const PROTECTED_THIS_PC_CLSIDS: &[&str] = &[
    "{B4BFCC3A-DB2C-424C-B029-7FE99A87C641}", // Desktop
    "{D3162B92-9365-467A-956B-92703ACA08AF}", // Documents
    "{088E3905-0323-4B02-9826-5D99428E115F}", // Downloads
    "{3DFDF296-DBEC-4FB4-81D1-6A3438BCF4DE}", // Music
    "{24AD3AD4-A569-4530-98E1-AB02F9417AA8}", // Pictures
    "{F86FA3AB-70D2-4FC7-9C99-FCBF05467F3A}", // Videos
    "{0DB7E03F-FC29-4DC6-9020-FF41B59E513A}", // 3D Objects
    "{645FF040-5081-101B-9F08-00AA002F954E}", // Recycle Bin
    "{F02C1A0D-BE21-4350-88B0-7367FC96EF3C}", // Network
    "{20D04FE0-3AEA-1069-A2D8-08002B30309D}", // This PC
    "{26EE0668-A00A-44D7-9371-BEB064C98683}", // Control Panel
    // 5+ legacy/Win10/11 Windows user folder aliases
    "{1CF1260C-F11D-479D-A5D5-47B34420124F}", // Music (legacy alias)
    "{1CF1260C-4DD0-4EBB-811F-33C572699FDE}", // Music (Win10/11)
    "{754AC886-DF64-4CBA-86B5-F7FBF4FBCEF5}", // Desktop (shell alias)
    "{374DE290-123F-4565-9164-39C4925E467B}", // Downloads (legacy)
    "{3ADD1653-EB32-4CB0-BBD7-DFA0ABB5ACCA}", // Pictures (legacy)
    "{A0953C92-50DC-43BF-BE83-3742FED03C9C}", // Videos (legacy)
    "{A8CDFF1C-4878-43BE-B5FD-F8091C1C60D0}", // Documents (legacy)
    // Win11 Home, Gallery, WSL, OneDrive
    "{F874310E-B6B7-47DC-BC84-B9E6B38F5903}", // Win11 Home
    "{E88865EA-0E1C-4E20-9AA6-EDCD0212C87C}", // Win11 Gallery
    "{B2B4A4D1-2754-4140-A2EB-9A76D9D7CDC6}", // Linux / WSL
    "{018D5C66-4533-4307-9B53-224DE2ED1FE6}", // OneDrive
];

/// Validates strict `{8-4-4-4-12}` braced GUID format.
pub fn is_valid_braced_guid(input: &str) -> bool {
    let s = input.trim();
    if s.len() != 38 || !s.starts_with('{') || !s.ends_with('}') {
        return false;
    }
    let inner = &s[1..37];
    let parts: Vec<&str> = inner.split('-').collect();
    if parts.len() != 5 {
        return false;
    }
    let expected = [8usize, 4, 4, 4, 12];
    parts
        .iter()
        .zip(expected)
        .all(|(p, len)| p.len() == len && p.bytes().all(|b| b.is_ascii_hexdigit()))
}

/// Strict whitelist validation ensuring `subkey` is a direct `{GUID}` child of
/// `Explorer\MyComputer\NameSpace` (never `DelegateFolders` or any other key).
fn is_valid_this_pc_namespace_subkey(subkey: &str, clsid: &str) -> bool {
    if !is_valid_braced_guid(clsid) {
        return false;
    }
    let norm = subkey.trim_matches('\\').to_ascii_lowercase();
    if norm.contains("delegatefolders") {
        return false;
    }
    let suffix = format!(
        r"\microsoft\windows\currentversion\explorer\mycomputer\namespace\{}",
        clsid.trim().to_ascii_lowercase()
    );
    norm == format!("software{suffix}")
}

pub fn is_protected_this_pc_clsid(clsid: &str) -> bool {
    let norm = clsid.trim().to_ascii_uppercase();
    PROTECTED_THIS_PC_CLSIDS.iter().any(|p| p.eq_ignore_ascii_case(&norm))
}

/// Generic Windows shell proxy DLLs often referenced by named third-party cloud/storage icons.
const GENERIC_THIS_PC_PROXY_DLLS: &[&str] = &[
    "shell32.dll",
    "shdocvw.dll",
    "explorerframe.dll",
    "windows.storage.dll",
];

/// Classifies whether a `MyComputer\NameSpace` entry is a built-in OS namespace entry.
///
/// Named third-party extensions delegating `InProcServer32` to generic shell proxy DLLs
/// (e.g., `shell32.dll`, `shdocvw.dll`, `explorerframe.dll`, `windows.storage.dll`) are
/// NOT locked as OS-built-in entries.
pub fn is_system_this_pc_entry(
    clsid: &str,
    raw_display_name: &str,
    inproc_dlls: &[String],
) -> bool {
    if is_protected_this_pc_clsid(clsid) {
        return true;
    }
    let trimmed = raw_display_name.trim();
    if trimmed.to_ascii_lowercase().starts_with("clsid_thispc") {
        return true;
    }
    let has_name = !trimmed.is_empty();
    inproc_dlls.iter().any(|dll| {
        let low = dll
            .trim()
            .trim_matches('"')
            .replace('/', "\\")
            .to_ascii_lowercase();
        let is_sys_dir = low.contains("\\system32\\")
            || low.contains("\\syswow64\\")
            || low.starts_with("%systemroot%\\system32\\")
            || low.starts_with("%systemroot%\\syswow64\\")
            || low.starts_with("%windir%\\system32\\")
            || low.starts_with("%windir%\\syswow64\\");
        if !is_sys_dir {
            return false;
        }
        let file_name = low.rsplit('\\').next().unwrap_or(&low);
        let is_generic_proxy = GENERIC_THIS_PC_PROXY_DLLS.contains(&file_name);
        !is_generic_proxy || !has_name
    })
}

/// Maps known Windows built-in "This PC" CLSIDs and internal `CLSID_ThisPC*` names to clean Chinese labels.
pub fn resolve_this_pc_display_name(clsid: &str, raw_display_name: &str) -> String {
    let norm = clsid.trim().to_ascii_uppercase();
    let by_clsid = match norm.as_str() {
        "{B4BFCC3A-DB2C-424C-B029-7FE99A87C641}" | "{754AC886-DF64-4CBA-86B5-F7FBF4FBCEF5}" => {
            Some("桌面")
        }
        "{D3162B92-9365-467A-956B-92703ACA08AF}" => Some("文档（本地）"),
        "{A8CDFF1C-4878-43BE-B5FD-F8091C1C60D0}" => Some("文档"),
        "{088E3905-0323-4B02-9826-5D99428E115F}" => Some("下载（本地）"),
        "{374DE290-123F-4565-9164-39C4925E467B}" => Some("下载"),
        "{3DFDF296-DBEC-4FB4-81D1-6A3438BCF4DE}" => Some("音乐（本地）"),
        "{1CF1260C-F11D-479D-A5D5-47B34420124F}" | "{1CF1260C-4DD0-4EBB-811F-33C572699FDE}" => {
            Some("音乐")
        }
        "{24AD3AD4-A569-4530-98E1-AB02F9417AA8}" => Some("图片（本地）"),
        "{3ADD1653-EB32-4CB0-BBD7-DFA0ABB5ACCA}" => Some("图片"),
        "{F86FA3AB-70D2-4FC7-9C99-FCBF05467F3A}" => Some("视频（本地）"),
        "{A0953C92-50DC-43BF-BE83-3742FED03C9C}" => Some("视频"),
        "{0DB7E03F-FC29-4DC6-9020-FF41B59E513A}" => Some("3D 对象"),
        "{645FF040-5081-101B-9F08-00AA002F954E}" => Some("回收站"),
        "{F02C1A0D-BE21-4350-88B0-7367FC96EF3C}" => Some("网络"),
        "{20D04FE0-3AEA-1069-A2D8-08002B30309D}" => Some("此电脑"),
        "{26EE0668-A00A-44D7-9371-BEB064C98683}" => Some("控制面板"),
        "{F874310E-B6B7-47DC-BC84-B9E6B38F5903}" => Some("主页"),
        "{E88865EA-0E1C-4E20-9AA6-EDCD0212C87C}" => Some("图库"),
        "{B2B4A4D1-2754-4140-A2EB-9A76D9D7CDC6}" => Some("Linux (WSL)"),
        "{018D5C66-4533-4307-9B53-224DE2ED1FE6}" => Some("OneDrive"),
        _ => None,
    };
    if let Some(label) = by_clsid {
        return label.to_string();
    }

    let trimmed = raw_display_name.trim();
    let by_raw = match trimmed.to_ascii_lowercase().as_str() {
        "clsid_thispcdesktopregfolder" => Some("桌面"),
        "clsid_thispclocaldesktopregfolder" => Some("桌面（本地）"),
        "clsid_thispcdocumentsregfolder" => Some("文档"),
        "clsid_thispclocaldocumentsregfolder" => Some("文档（本地）"),
        "clsid_thispcdownloadsregfolder" => Some("下载"),
        "clsid_thispclocaldownloadsregfolder" => Some("下载（本地）"),
        "clsid_thispcmymusicregfolder" | "clsid_thispcmusicregfolder" => Some("音乐"),
        "clsid_thispclocalmusicregfolder" => Some("音乐（本地）"),
        "clsid_thispcmypicturesregfolder" | "clsid_thispcpicturesregfolder" => Some("图片"),
        "clsid_thispclocalpicturesregfolder" => Some("图片（本地）"),
        "clsid_thispcmyvideosregfolder" | "clsid_thispcvideosregfolder" => Some("视频"),
        "clsid_thispclocalvideosregfolder" => Some("视频（本地）"),
        "clsid_thispc3dobjectsregfolder" => Some("3D 对象"),
        _ => None,
    };
    if let Some(label) = by_raw {
        return label.to_string();
    }

    if trimmed.is_empty() {
        norm
    } else {
        trimmed.to_string()
    }
}

/// Backup values and nested subkeys captured specifically for an alternate registry view.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ThisPcAlternateViewBackup {
    pub view: RegistryView,
    #[serde(default)]
    pub backup_values: Vec<(Option<String>, RegistryBackupValue)>,
    #[serde(default)]
    pub backup_subkeys: Vec<DeepRegistrySubkeyBackup>,
}

/// Entry registered under `Explorer\MyComputer\NameSpace`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ThisPcNamespaceEntry {
    pub hive: RegistryHive,
    pub view: RegistryView,
    pub subkey: String,
    pub clsid: String,
    pub display_name: String,
    pub protected: bool,
    #[serde(default)]
    pub backup_values: Vec<(Option<String>, RegistryBackupValue)>,
    #[serde(default)]
    pub backup_subkeys: Vec<DeepRegistrySubkeyBackup>,
    #[serde(default)]
    pub alternate_views: Vec<RegistryView>,
    #[serde(default)]
    pub alternate_view_backups: Vec<ThisPcAlternateViewBackup>,
}

/// Backend isolating `MyComputer\NameSpace` enumeration and controlled disabling (`Send + Sync`).
pub trait ThisPcNamespaceBackend: Send + Sync {
    fn enumerate_entries(&self) -> CoreResult<Vec<ThisPcNamespaceEntry>>;
    fn disable_entry(&self, entry: &ThisPcNamespaceEntry) -> CoreResult<()>;
}

/// Result returned by `disable_this_pc_entries_with_backup`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ThisPcDisableReport {
    pub backup_path: PathBuf,
    pub backup_bytes: u64,
    pub disabled_count: usize,
    pub failed_count: usize,
    pub errors: Vec<String>,
}

/// Transactional disabling of third-party "This PC" namespace icons:
/// 1) validates strict `Explorer\MyComputer\NameSpace\{GUID}` subkey & rejects protected CLSIDs;
/// 2) atomically writes and validates a non-empty `.reg` backup of ALL subkey values;
/// 3) only then invokes `backend.disable_entry`.
pub fn disable_this_pc_entries_with_backup(
    backend: &dyn ThisPcNamespaceBackend,
    entries: &[ThisPcNamespaceEntry],
    backup_path: &Path,
) -> CoreResult<ThisPcDisableReport> {
    if entries.is_empty() {
        return Err(CoreError::Snapshot {
            path: backup_path.to_path_buf(),
            reason: "未提供待处理的「此电脑」图标条目".to_string(),
        });
    }
    for entry in entries {
        if !is_valid_this_pc_namespace_subkey(&entry.subkey, &entry.clsid) {
            return Err(CoreError::ProtectedTarget {
                target: entry.subkey.clone(),
                reason: "目标注册表路径不符合「此电脑」命名空间规范".to_string(),
            });
        }
        if entry.protected || is_protected_this_pc_clsid(&entry.clsid) {
            return Err(CoreError::ProtectedTarget {
                target: entry.clsid.clone(),
                reason: "系统内置「此电脑」图标受保护，不可隐藏".to_string(),
            });
        }
    }

    let mut reg_text = String::from("Windows Registry Editor Version 5.00\r\n\r\n");
    for e in entries {
        let key_header = format_reg_export_key_path(e.hive, e.view, &e.subkey);
        reg_text.push_str(&format!("[{key_header}]\r\n"));
        // Export ONLY actual values present in the primary view (never fabricate `@="<display_name>"`).
        for (vname, val) in &e.backup_values {
            reg_text.push_str(&format_reg_backup_value_line(vname.as_deref(), val));
        }
        reg_text.push_str("\r\n");
        for sub in &e.backup_subkeys {
            let rel = sub.relative_subkey.trim_matches('\\');
            if rel.is_empty() {
                continue;
            }
            reg_text.push_str(&format!("[{key_header}\\{rel}]\r\n"));
            for (vname, val) in &sub.values {
                reg_text.push_str(&format_reg_backup_value_line(vname.as_deref(), val));
            }
            reg_text.push_str("\r\n");
        }
        // Export alternate registry views exclusively from their own captured backup data.
        for alt_bak in &e.alternate_view_backups {
            if alt_bak.view == e.view {
                continue;
            }
            let alt_header = format_reg_export_key_path(e.hive, alt_bak.view, &e.subkey);
            reg_text.push_str(&format!("[{alt_header}]\r\n"));
            for (vname, val) in &alt_bak.backup_values {
                reg_text.push_str(&format_reg_backup_value_line(vname.as_deref(), val));
            }
            reg_text.push_str("\r\n");
            for sub in &alt_bak.backup_subkeys {
                let rel = sub.relative_subkey.trim_matches('\\');
                if rel.is_empty() {
                    continue;
                }
                reg_text.push_str(&format!("[{alt_header}\\{rel}]\r\n"));
                for (vname, val) in &sub.values {
                    reg_text.push_str(&format_reg_backup_value_line(vname.as_deref(), val));
                }
                reg_text.push_str("\r\n");
            }
        }
    }

    if !reg_text.starts_with("Windows Registry Editor Version 5.00\r\n")
        || !reg_text.contains("[HKEY_")
    {
        return Err(CoreError::Snapshot {
            path: backup_path.to_path_buf(),
            reason: "生成的「此电脑」备份文件校验失败".to_string(),
        });
    }
    let reg_bytes = encode_reg_backup_utf16le_bom(&reg_text);
    atomic_write_bytes(backup_path, &reg_bytes)?;
    let meta = fs::metadata(backup_path).map_err(|e| CoreError::Snapshot {
        path: backup_path.to_path_buf(),
        reason: e.to_string(),
    })?;
    if meta.len() == 0 {
        return Err(CoreError::Snapshot {
            path: backup_path.to_path_buf(),
            reason: "备份文件为空".to_string(),
        });
    }

    let mut disabled_count = 0usize;
    let mut failed_count = 0usize;
    let mut permission_denied_count = 0usize;
    let mut errors = Vec::new();
    for entry in entries {
        match backend.disable_entry(entry) {
            Ok(()) => disabled_count += 1,
            Err(err) => {
                if error_indicates_permission_denied(&err) {
                    permission_denied_count += 1;
                }
                failed_count += 1;
                errors.push(format!("{}: {err}", entry.clsid));
            }
        }
    }

    if disabled_count == 0 && failed_count > 0 && permission_denied_count > 0 {
        return Err(CoreError::Win32 {
            api: "disable_this_pc_entries_with_backup",
            code: 5,
            message: format!(
                "需要管理员权限才能隐藏选中的 {failed_count} 个「此电脑」图标"
            ),
        });
    }

    Ok(ThisPcDisableReport {
        backup_path: backup_path.to_path_buf(),
        backup_bytes: meta.len(),
        disabled_count,
        failed_count,
        errors,
    })
}

/// Real Windows backend for read-only `MyComputer\NameSpace` enumeration (deduplicated across
/// 64/32 views with `HKCR\CLSID` display name & `System32` DLL protection) and guarded disabling.
#[cfg(windows)]
#[derive(Debug, Default, Clone, Copy)]
pub struct WindowsThisPcNamespaceBackend;

#[cfg(windows)]
impl ThisPcNamespaceBackend for WindowsThisPcNamespaceBackend {
    fn enumerate_entries(&self) -> CoreResult<Vec<ThisPcNamespaceEntry>> {
        use windows::core::{PCWSTR, PWSTR};
        use windows::Win32::Foundation::{ERROR_MORE_DATA, ERROR_NO_MORE_ITEMS, ERROR_SUCCESS};
        use windows::Win32::System::Registry::{
            RegCloseKey, RegEnumKeyExW, RegEnumValueW, RegOpenKeyExW, RegQueryValueExW, HKEY,
            HKEY_CLASSES_ROOT, HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE, KEY_READ, KEY_WOW64_32KEY,
            KEY_WOW64_64KEY, REG_DWORD, REG_EXPAND_SZ, REG_MULTI_SZ, REG_QWORD, REG_SAM_FLAGS,
            REG_SZ, REG_VALUE_TYPE,
        };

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

        fn to_wide(s: &str) -> Vec<u16> {
            s.encode_utf16().chain(std::iter::once(0)).collect()
        }

        fn decode_utf16_bytes(slice: &[u8]) -> String {
            let units: Vec<u16> = slice
                .as_chunks::<2>()
                .0
                .iter()
                .map(|c| u16::from_le_bytes(*c))
                .take_while(|&u| u != 0)
                .collect();
            String::from_utf16_lossy(&units)
        }

        fn decode_multi_sz_bytes(slice: &[u8]) -> Vec<String> {
            let units: Vec<u16> = slice
                .as_chunks::<2>()
                .0
                .iter()
                .map(|c| u16::from_le_bytes(*c))
                .collect();
            let mut out = Vec::new();
            for seg in units.split(|&u| u == 0) {
                if seg.is_empty() {
                    break;
                }
                out.push(String::from_utf16_lossy(seg));
            }
            out
        }

        fn enum_key_values(
            hkey: HKEY,
        ) -> (Vec<(Option<String>, RegistryBackupValue)>, Option<String>) {
            let mut values = Vec::new();
            let mut default_str = None;
            let mut vidx = 0u32;
            let mut vnbuf = vec![0u16; 256];
            let mut dbuf = vec![0u8; 1024];
            let mut retries = 0u8;
            loop {
                let mut vnlen = vnbuf.len() as u32;
                let mut dlen = dbuf.len() as u32;
                let mut vtype = 0u32;
                let vr = unsafe {
                    RegEnumValueW(
                        hkey,
                        vidx,
                        Some(PWSTR(vnbuf.as_mut_ptr())),
                        &mut vnlen,
                        None,
                        Some(&mut vtype),
                        Some(dbuf.as_mut_ptr()),
                        Some(&mut dlen),
                    )
                };
                if vr == ERROR_NO_MORE_ITEMS {
                    break;
                }
                if vr == ERROR_MORE_DATA {
                    if retries < 4 {
                        retries += 1;
                        if vnbuf.len() < 16_384 && vnlen as usize + 2 >= vnbuf.len() {
                            vnbuf.resize((vnbuf.len() * 2).min(16_384), 0);
                        }
                        let next_data = (dlen as usize)
                            .max(dbuf.len().saturating_mul(2))
                            .min(1024 * 1024);
                        if next_data > dbuf.len() {
                            dbuf.resize(next_data, 0);
                        }
                        continue;
                    }
                    retries = 0;
                    vidx += 1;
                    continue;
                }
                if vr != ERROR_SUCCESS {
                    break;
                }
                retries = 0;
                vidx += 1;
                let vname = String::from_utf16_lossy(&vnbuf[..vnlen as usize]);
                let vslice = &dbuf[..dlen as usize];
                let bv = match REG_VALUE_TYPE(vtype) {
                    REG_SZ => {
                        let s = decode_utf16_bytes(vslice);
                        if vname.is_empty() && !s.is_empty() {
                            default_str = Some(s.clone());
                        }
                        RegistryBackupValue::String(s)
                    }
                    REG_EXPAND_SZ => {
                        let s = decode_utf16_bytes(vslice);
                        if vname.is_empty() && !s.is_empty() {
                            default_str = Some(s.clone());
                        }
                        RegistryBackupValue::ExpandString(s)
                    }
                    REG_MULTI_SZ => RegistryBackupValue::MultiString(decode_multi_sz_bytes(vslice)),
                    REG_DWORD if vslice.len() >= 4 => RegistryBackupValue::Dword(
                        u32::from_le_bytes([vslice[0], vslice[1], vslice[2], vslice[3]]),
                    ),
                    REG_QWORD if vslice.len() >= 8 => RegistryBackupValue::Qword(u64::from_le_bytes([
                        vslice[0], vslice[1], vslice[2], vslice[3], vslice[4], vslice[5],
                        vslice[6], vslice[7],
                    ])),
                    _ => RegistryBackupValue::Binary(vslice.to_vec()),
                };
                values.push((if vname.is_empty() { None } else { Some(vname) }, bv));
            }
            (values, default_str)
        }

        fn collect_subkeys_recursive(
            hkey: HKEY,
            prefix: &str,
            depth: usize,
            out: &mut Vec<DeepRegistrySubkeyBackup>,
        ) {
            if depth >= 16 || out.len() >= 512 {
                return;
            }
            let mut idx = 0u32;
            loop {
                if out.len() >= 512 {
                    break;
                }
                let mut nbuf = vec![0u16; 256];
                let mut nlen = nbuf.len() as u32;
                let rc = unsafe {
                    RegEnumKeyExW(
                        hkey,
                        idx,
                        Some(PWSTR(nbuf.as_mut_ptr())),
                        &mut nlen,
                        None,
                        None,
                        None,
                        None,
                    )
                };
                if rc == ERROR_NO_MORE_ITEMS || rc != ERROR_SUCCESS {
                    break;
                }
                idx += 1;
                let child = String::from_utf16_lossy(&nbuf[..nlen as usize]);
                if child.is_empty() {
                    continue;
                }
                let cw = to_wide(&child);
                let mut ch = HKEY::default();
                if unsafe { RegOpenKeyExW(hkey, PCWSTR(cw.as_ptr()), Some(0), KEY_READ, &mut ch) }
                    != ERROR_SUCCESS
                {
                    continue;
                }
                let guard = KeyGuard(ch);
                let rel = if prefix.is_empty() {
                    child
                } else {
                    format!("{prefix}\\{child}")
                };
                let (values, _) = enum_key_values(guard.0);
                out.push(DeepRegistrySubkeyBackup {
                    relative_subkey: rel.clone(),
                    values,
                });
                collect_subkeys_recursive(guard.0, &rel, depth + 1, out);
            }
        }

        fn query_hkcr_default_str_views(subkey: &str) -> Vec<String> {
            let w = to_wide(subkey);
            let mut found = Vec::new();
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
                let rc = if rc == ERROR_MORE_DATA && (len as usize) <= 65_536 {
                    buf.resize(len as usize, 0);
                    unsafe {
                        RegQueryValueExW(
                            guard.0,
                            PCWSTR::null(),
                            None,
                            Some(&mut vt),
                            Some(buf.as_mut_ptr()),
                            Some(&mut len),
                        )
                    }
                } else {
                    rc
                };
                if rc == ERROR_SUCCESS && (vt == REG_SZ || vt == REG_EXPAND_SZ) {
                    let s = decode_utf16_bytes(&buf[..len as usize]).trim().to_string();
                    if !s.is_empty() && !found.contains(&s) {
                        found.push(s);
                    }
                }
            }
            found
        }

        let roots: &[(RegistryHive, HKEY, RegistryView, u32, &str)] = &[
            (
                RegistryHive::Hklm,
                HKEY_LOCAL_MACHINE,
                RegistryView::Wow64_64,
                KEY_WOW64_64KEY.0,
                r"SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\MyComputer\NameSpace",
            ),
            (
                RegistryHive::Hklm,
                HKEY_LOCAL_MACHINE,
                RegistryView::Wow64_32,
                KEY_WOW64_32KEY.0,
                r"SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\MyComputer\NameSpace",
            ),
            (
                RegistryHive::Hkcu,
                HKEY_CURRENT_USER,
                RegistryView::Wow64_64,
                KEY_WOW64_64KEY.0,
                r"Software\Microsoft\Windows\CurrentVersion\Explorer\MyComputer\NameSpace",
            ),
        ];

        let mut index_by_key: BTreeMap<(RegistryHive, String), usize> = BTreeMap::new();
        let mut entries: Vec<ThisPcNamespaceEntry> = Vec::new();
        for &(hive, root, view, wow, base_key) in roots {
            let base_w = to_wide(base_key);
            let mut hkey = HKEY::default();
            if unsafe {
                RegOpenKeyExW(
                    root,
                    PCWSTR(base_w.as_ptr()),
                    Some(0),
                    KEY_READ | REG_SAM_FLAGS(wow),
                    &mut hkey,
                )
            } != ERROR_SUCCESS
            {
                continue;
            }
            let guard = KeyGuard(hkey);
            let mut index = 0u32;
            loop {
                let mut name_buf = vec![0u16; 256];
                let mut name_len = name_buf.len() as u32;
                let rc = unsafe {
                    RegEnumKeyExW(
                        guard.0,
                        index,
                        Some(PWSTR(name_buf.as_mut_ptr())),
                        &mut name_len,
                        None,
                        None,
                        None,
                        None,
                    )
                };
                if rc == ERROR_NO_MORE_ITEMS || rc != ERROR_SUCCESS {
                    break;
                }
                index += 1;
                let clsid = String::from_utf16_lossy(&name_buf[..name_len as usize]);
                if !is_valid_braced_guid(&clsid) {
                    continue;
                }
                let upper = clsid.to_ascii_uppercase();
                let child_subkey = format!("{base_key}\\{clsid}");
                let child_w = to_wide(&child_subkey);
                let mut display_name = String::new();
                let mut backup_values = Vec::new();
                let mut backup_subkeys = Vec::new();
                let mut child_hkey = HKEY::default();
                if unsafe {
                    RegOpenKeyExW(
                        root,
                        PCWSTR(child_w.as_ptr()),
                        Some(0),
                        KEY_READ | REG_SAM_FLAGS(wow),
                        &mut child_hkey,
                    )
                } == ERROR_SUCCESS
                {
                    let cguard = KeyGuard(child_hkey);
                    let (vals, def_opt) = enum_key_values(cguard.0);
                    backup_values = vals;
                    if let Some(d) = def_opt {
                        display_name = d;
                    }
                    collect_subkeys_recursive(cguard.0, "", 0, &mut backup_subkeys);
                }

                // Capture alternate 32-bit view's own values/subkeys instead of copying 64-bit data.
                if let Some(&pos) = index_by_key.get(&(hive, upper.clone())) {
                    if entries[pos].view != view && !entries[pos].alternate_views.contains(&view) {
                        entries[pos].alternate_views.push(view);
                        entries[pos]
                            .alternate_view_backups
                            .push(ThisPcAlternateViewBackup {
                                view,
                                backup_values,
                                backup_subkeys,
                            });
                    }
                    continue;
                }

                // Fallback lookup against HKCR\CLSID\{GUID} (64 & 32 views) for display name & DLL protection.
                if display_name.is_empty() {
                    if let Some(name) = query_hkcr_default_str_views(&format!(r"CLSID\{clsid}"))
                        .into_iter()
                        .next()
                    {
                        display_name = name;
                    }
                }
                let inproc_dlls =
                    query_hkcr_default_str_views(&format!(r"CLSID\{clsid}\InProcServer32"));
                let protected = is_system_this_pc_entry(&upper, &display_name, &inproc_dlls);
                let display_name = resolve_this_pc_display_name(&upper, &display_name);

                index_by_key.insert((hive, upper.clone()), entries.len());
                entries.push(ThisPcNamespaceEntry {
                    hive,
                    view,
                    subkey: child_subkey,
                    protected,
                    clsid: upper,
                    display_name,
                    backup_values,
                    backup_subkeys,
                    alternate_views: Vec::new(),
                    alternate_view_backups: Vec::new(),
                });
            }
        }
        Ok(entries)
    }

    fn disable_entry(&self, entry: &ThisPcNamespaceEntry) -> CoreResult<()> {
        use windows::core::PCWSTR;
        use windows::Win32::Foundation::{ERROR_FILE_NOT_FOUND, ERROR_SUCCESS};
        use windows::Win32::Storage::FileSystem::DELETE;
        use windows::Win32::System::Registry::{
            RegCloseKey, RegDeleteTreeW, RegOpenKeyExW, HKEY, HKEY_CURRENT_USER,
            HKEY_LOCAL_MACHINE, KEY_WOW64_32KEY, KEY_WOW64_64KEY, KEY_WRITE, REG_SAM_FLAGS,
        };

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

        if !is_valid_this_pc_namespace_subkey(&entry.subkey, &entry.clsid) {
            return Err(CoreError::ProtectedTarget {
                target: entry.subkey.clone(),
                reason: "目标注册表路径不符合「此电脑」命名空间规范".to_string(),
            });
        }
        if entry.protected || is_protected_this_pc_clsid(&entry.clsid) {
            return Err(CoreError::ProtectedTarget {
                target: entry.clsid.clone(),
                reason: "系统内置「此电脑」图标受保护，不可隐藏".to_string(),
            });
        }
        let root = match entry.hive {
            RegistryHive::Hkcu => HKEY_CURRENT_USER,
            RegistryHive::Hklm => HKEY_LOCAL_MACHINE,
            RegistryHive::Hkcr => {
                return Err(CoreError::ProtectedTarget {
                    target: entry.clsid.clone(),
                    reason: "不支持直接修改根视图中的「此电脑」图标".to_string(),
                });
            }
        };
        let (parent, child) = entry
            .subkey
            .trim_matches('\\')
            .rsplit_once('\\')
            .ok_or_else(|| CoreError::ProtectedTarget {
                target: entry.subkey.clone(),
                reason: "无效的命名空间注册表路径".to_string(),
            })?;
        let parent_w: Vec<u16> = parent.encode_utf16().chain(std::iter::once(0)).collect();
        let child_w: Vec<u16> = child.encode_utf16().chain(std::iter::once(0)).collect();

        let mut views = vec![entry.view];
        for &alt in &entry.alternate_views {
            if !views.contains(&alt) {
                views.push(alt);
            }
        }
        let mut deleted_any = false;
        let mut first_err: Option<CoreError> = None;
        for view in views {
            let wow = match view {
                RegistryView::Wow64_64 => KEY_WOW64_64KEY.0,
                RegistryView::Wow64_32 => KEY_WOW64_32KEY.0,
            };
            let mut hparent = HKEY::default();
            let rc = unsafe {
                RegOpenKeyExW(
                    root,
                    PCWSTR(parent_w.as_ptr()),
                    Some(0),
                    REG_SAM_FLAGS(KEY_WRITE.0 | DELETE.0 | wow),
                    &mut hparent,
                )
            };
            if rc == ERROR_FILE_NOT_FOUND {
                continue;
            }
            if rc != ERROR_SUCCESS {
                if first_err.is_none() {
                    first_err = Some(CoreError::Win32 {
                        api: "RegOpenKeyExW",
                        code: rc.0,
                        message: format!("无法打开注册表键「{parent}」"),
                    });
                }
                continue;
            }
            let guard = KeyGuard(hparent);
            let drc = unsafe { RegDeleteTreeW(guard.0, PCWSTR(child_w.as_ptr())) };
            if drc == ERROR_SUCCESS {
                deleted_any = true;
            } else if drc != ERROR_FILE_NOT_FOUND && first_err.is_none() {
                first_err = Some(CoreError::Win32 {
                    api: "RegDeleteTreeW",
                    code: drc.0,
                    message: format!("无法隐藏「此电脑」图标「{child}」"),
                });
            }
        }
        resolve_dual_view_delete_outcome(deleted_any, first_err, child)
    }
}

#[cfg(any(windows, test))]
fn resolve_dual_view_delete_outcome(
    deleted_any: bool,
    first_err: Option<CoreError>,
    child: &str,
) -> CoreResult<()> {
    // Surface non-NotFound errors even if the opposite registry view deleted cleanly.
    if let Some(err) = first_err {
        return Err(err);
    }
    if deleted_any {
        return Ok(());
    }
    Err(CoreError::Win32 {
        api: "RegDeleteTreeW",
        code: 2,
        message: format!("未找到命名空间键「{child}」"),
    })
}

/// In-memory mock backend for "This PC" namespace testing.
#[derive(Debug, Default, Clone)]
pub struct MockThisPcNamespaceBackend {
    pub entries: Vec<ThisPcNamespaceEntry>,
    pub disabled: std::sync::Arc<std::sync::Mutex<Vec<String>>>,
}

impl MockThisPcNamespaceBackend {
    pub fn disabled_count(&self) -> usize {
        self.disabled.lock().unwrap_or_else(|e| e.into_inner()).len()
    }
}

impl ThisPcNamespaceBackend for MockThisPcNamespaceBackend {
    fn enumerate_entries(&self) -> CoreResult<Vec<ThisPcNamespaceEntry>> {
        Ok(self.entries.clone())
    }

    fn disable_entry(&self, entry: &ThisPcNamespaceEntry) -> CoreResult<()> {
        if !is_valid_this_pc_namespace_subkey(&entry.subkey, &entry.clsid)
            || entry.protected
            || is_protected_this_pc_clsid(&entry.clsid)
        {
            return Err(CoreError::ProtectedTarget {
                target: entry.clsid.clone(),
                reason: "protected or invalid subkey".to_string(),
            });
        }
        self.disabled
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .push(entry.clsid.clone());
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::safety::MapEnvProvider;
    use std::sync::{Arc, Mutex};

    #[test]
    fn analyzes_bilingual_pnputil_with_oem_numeric_sort_and_empty_active_guard() {
        let drivers_zh = "\
发布名称:     oem9.inf
原始名称:     gpu.inf
提供程序名称: SampleGPU
类名:         Display
驱动程序版本: 01/01/2024 31.0.2.0

发布名称:     oem10.inf
原始名称:     gpu.inf
提供程序名称: SampleGPU
类名:         Display
驱动程序版本: 01/01/2024 31.0.2.0

发布名称:     oem3.inf
原始名称:     gpu.inf
提供程序名称: SampleGPU
类名:         Display
驱动程序版本: 03/03/2022 29.0.1.0

发布名称:     oem4.inf
原始名称:     hid.inf
提供程序名称: SampleHID
类名:         人体学输入设备
驱动程序版本: 01/01/2020 1.0.0.0

发布名称:     oem5.inf
原始名称:     hid.inf
提供程序名称: SampleHID
类名:         人体学输入设备
驱动程序版本: 01/01/2024 2.0.0.0
";
        // Active set empty -> conservatively returns 0 candidates.
        let empty_rep = analyze_old_drivers(
            &MockPnpUtilRunner {
                drivers_output: drivers_zh.to_string(),
                connected_devices_output: String::new(),
            },
            Path::new(r"C:\Backups"),
        )
        .unwrap();
        assert!(empty_rep.old_candidates.is_empty());
        assert!(!empty_rep.warnings.is_empty());

        // With active driver oem10.inf: oem10.inf > oem9.inf numerically; oem9.inf and oem3.inf superseded.
        let rep = analyze_old_drivers(
            &MockPnpUtilRunner {
                drivers_output: drivers_zh.to_string(),
                connected_devices_output: "Driver Name: oem10.inf\n".to_string(),
            },
            Path::new(r"C:\Backups"),
        )
        .unwrap();
        assert_eq!(rep.old_candidates.len(), 2);
        assert!(rep
            .old_candidates
            .iter()
            .all(|c| c.superseded_by == "oem10.inf"));
        assert!(rep
            .old_candidates
            .iter()
            .all(|c| c.delete_command.args.len() == 2));
    }

    struct MockSearchBackend {
        events: Arc<Mutex<Vec<String>>>,
        fail_rename: bool,
        fail_start: bool,
        disabled: bool,
    }

    impl SearchIndexRebuildBackend for MockSearchBackend {
        fn is_wsearch_disabled(&self) -> CoreResult<bool> {
            Ok(self.disabled)
        }
        fn stop_wsearch_service(&self) -> CoreResult<()> {
            self.events.lock().unwrap().push("stop".to_string());
            Ok(())
        }
        fn start_wsearch_service(&self) -> CoreResult<()> {
            self.events.lock().unwrap().push("start".to_string());
            if self.fail_start {
                Err(CoreError::Other("start denied".to_string()))
            } else {
                Ok(())
            }
        }
        fn rename_search_db(&self, from: &Path, to: &Path) -> CoreResult<()> {
            self.events.lock().unwrap().push(format!(
                "rename:{}->{}",
                from.file_name().unwrap().to_string_lossy(),
                to.file_name().unwrap().to_string_lossy()
            ));
            if self.fail_rename {
                Err(CoreError::Other("file locked".to_string()))
            } else {
                Ok(())
            }
        }
    }

    #[test]
    fn windows_db_inspection_and_rebuild_handle_not_found_edb_and_bad_tag() {
        let dir = tempfile::tempdir().unwrap();
        let mut env = MapEnvProvider::new();
        env.insert("PROGRAMDATA", dir.path().to_string_lossy().into_owned());
        let missing = inspect_windows_search_db(&env, 1024);
        assert_eq!(missing.access_status, SearchDbAccessStatus::NotFound);
        assert!(!missing.requires_elevation);

        let search_dir = dir
            .path()
            .join("Microsoft")
            .join("Search")
            .join("Data")
            .join("Applications")
            .join("Windows");
        fs::create_dir_all(&search_dir).unwrap();
        let edb = search_dir.join("Windows.edb");
        fs::write(&edb, vec![0u8; 2048]).unwrap();
        let st = inspect_windows_search_db(&env, 1024);
        assert_eq!(st.access_status, SearchDbAccessStatus::Accessible);
        assert_eq!(st.db_kind, SearchDbKind::WindowsEdb);
        assert!(st.is_bloated);

        // Non-whitelisted path must be rejected.
        let ev = Arc::new(Mutex::new(Vec::new()));
        assert!(matches!(
            rebuild_windows_search_index_with_env(
                &MockSearchBackend {
                    events: Arc::clone(&ev),
                    fail_rename: false,
                    fail_start: false,
                    disabled: false,
                },
                &dir.path().join("fake.db"),
                "20261225_01",
                &env,
            ),
            Err(CoreError::ProtectedTarget { .. })
        ));

        // Disabled WSearch must refuse rebuild.
        assert!(rebuild_windows_search_index_with_env(
            &MockSearchBackend {
                events: Arc::clone(&ev),
                fail_rename: false,
                fail_start: false,
                disabled: true,
            },
            &edb,
            "20261225_01",
            &env,
        )
        .is_err());

        // Bad timestamp tag with path separator must fail before touching service.
        assert!(rebuild_windows_search_index_with_env(
            &MockSearchBackend {
                events: Arc::clone(&ev),
                fail_rename: false,
                fail_start: false,
                disabled: false,
            },
            &edb,
            "../evil",
            &env,
        )
        .is_err());
        assert!(ev.lock().unwrap().is_empty());

        let fail_rep = rebuild_windows_search_index_with_env(
            &MockSearchBackend {
                events: Arc::clone(&ev),
                fail_rename: true,
                fail_start: false,
                disabled: false,
            },
            &edb,
            "20261225_01",
            &env,
        )
        .unwrap();
        assert!(!fail_rep.rebuilt && fail_rep.service_restarted);
        assert_eq!(ev.lock().unwrap()[0], "stop");
        assert!(ev.lock().unwrap()[1].starts_with("rename:"));
        assert_eq!(ev.lock().unwrap()[2], "start");

        // Windows.db rebuild covers USN & gather companions and rolls ALL back if WSearch start fails.
        let win_db = search_dir.join("Windows.db");
        let usn_db = search_dir.join("Windows-usn.db");
        let gather_db = search_dir.join("Windows-gather.db");
        fs::write(&win_db, b"main").unwrap();
        fs::write(&usn_db, b"usn").unwrap();
        fs::write(&gather_db, b"gather").unwrap();
        let rb_ev = Arc::new(Mutex::new(Vec::new()));
        let start_fail = rebuild_windows_search_index_with_env(
            &MockSearchBackend {
                events: Arc::clone(&rb_ev),
                fail_rename: false,
                fail_start: true,
                disabled: false,
            },
            &win_db,
            "20261225_02",
            &env,
        );
        assert!(start_fail.is_err());
        let trace = rb_ev.lock().unwrap().clone();
        assert!(trace.iter().any(|e| e == "rename:Windows-usn.db->Windows-usn.db.20261225_02.bak"));
        assert!(trace.iter().any(|e| e == "rename:Windows-gather.db->Windows-gather.db.20261225_02.bak"));
        assert!(trace.iter().any(|e| e == "rename:Windows.db.20261225_02.bak->Windows.db"));
        assert!(trace.iter().any(|e| e == "rename:Windows-usn.db.20261225_02.bak->Windows-usn.db"));
        assert!(trace.iter().any(|e| e == "rename:Windows-gather.db.20261225_02.bak->Windows-gather.db"));
    }

    #[test]
    fn pnputil_protects_extension_drivers_parses_iso_dates_and_validates_oem_name() {
        let devices = "\
Instance ID: PCI\\VEN_1234&DEV_5678\\1
Driver Name: oem12.inf
Extension Driver Names: oem34.inf, oem56.inf
                        oem78.inf
";
        let active = parse_pnputil_active_drivers(devices);
        assert!(active.contains("oem12.inf"));
        assert!(active.contains("oem34.inf"));
        assert!(active.contains("oem56.inf"));
        assert!(active.contains("oem78.inf"));

        assert_eq!(parse_driver_date_yyyymmdd("2025/04/15 10.0.1.0"), 20250415);
        assert_eq!(parse_driver_date_yyyymmdd("2025-04-15 10.0.1.0"), 20250415);
        assert_eq!(parse_driver_date_yyyymmdd("04/15/2025 10.0.1.0"), 20250415);
        assert!(is_valid_oem_inf_name("oem42.inf"));
        assert!(is_valid_oem_inf_name("OEM9.INF"));
        assert!(!is_valid_oem_inf_name("oem.inf"));
        assert!(!is_valid_oem_inf_name("oem1.inf /force"));
        assert!(try_build_driver_delete_command("oem1.inf /force").is_err());
        assert!(try_build_driver_export_command("bad.inf", Path::new(r"C:\B")).is_err());
    }

    #[test]
    fn this_pc_rejects_delegate_folders_protects_aliases_and_requires_backup() {
        let dir = tempfile::tempdir().unwrap();
        let backend = MockThisPcNamespaceBackend::default();

        // Reject DelegateFolders even with valid GUID.
        let delegate = ThisPcNamespaceEntry {
            hive: RegistryHive::Hklm,
            view: RegistryView::Wow64_64,
            subkey: r"SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\MyComputer\NameSpace\DelegateFolders\{11111111-2222-3333-4444-555555555555}".to_string(),
            clsid: "{11111111-2222-3333-4444-555555555555}".to_string(),
            display_name: "Delegate".to_string(),
            protected: false,
            backup_values: Vec::new(),
            backup_subkeys: Vec::new(),
            alternate_views: Vec::new(),
            alternate_view_backups: Vec::new(),
        };
        assert!(matches!(
            disable_this_pc_entries_with_backup(
                &backend,
                std::slice::from_ref(&delegate),
                &dir.path().join("d.reg")
            ),
            Err(CoreError::ProtectedTarget { .. })
        ));
        assert!(is_protected_this_pc_clsid("{F874310E-B6B7-47DC-BC84-B9E6B38F5903}")); // Win11 Home
        assert!(is_protected_this_pc_clsid("{374DE290-123F-4565-9164-39C4925E467B}")); // Legacy Downloads
        assert_eq!(backend.disabled_count(), 0);

        // Verify UTF-16LE BOM output, WOW6432Node export, recursive subkey, and NO fake `@="<display_name>"`.
        let custom = ThisPcNamespaceEntry {
            hive: RegistryHive::Hklm,
            view: RegistryView::Wow64_32,
            subkey: r"SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\MyComputer\NameSpace\{22222222-3333-4444-8555-666666666666}".to_string(),
            clsid: "{22222222-3333-4444-8555-666666666666}".to_string(),
            display_name: "FakeDisplayName".to_string(),
            protected: false,
            backup_values: Vec::new(),
            backup_subkeys: vec![DeepRegistrySubkeyBackup {
                relative_subkey: "Nested".to_string(),
                values: vec![(Some("Flag".to_string()), RegistryBackupValue::Dword(7))],
            }],
            alternate_views: Vec::new(),
            alternate_view_backups: Vec::new(),
        };
        let bak_path = dir.path().join("thispc.reg");
        let rep = disable_this_pc_entries_with_backup(&backend, &[custom], &bak_path).unwrap();
        assert_eq!(rep.disabled_count, 1);
        let raw = fs::read(&bak_path).unwrap();
        assert!(raw.starts_with(&[0xFF, 0xFE]));
        let u16s: Vec<u16> = raw[2..]
            .as_chunks::<2>()
            .0
            .iter()
            .map(|c| u16::from_le_bytes(*c))
            .collect();
        let text = String::from_utf16(&u16s).unwrap();
        assert!(text.contains(r"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Explorer\MyComputer\NameSpace\{22222222-3333-4444-8555-666666666666}"));
        assert!(text.contains(r"Nested]"));
        assert!(text.contains("\"Flag\"=dword:00000007"));
        assert!(!text.contains("FakeDisplayName"));
    }

    #[test]
    fn this_pc_unlocks_proxy_dll_third_party_and_localizes_builtin_names() {
        let proxy_shell32 = vec![r"%SystemRoot%\System32\shell32.dll".to_string()];
        // Table-driven check across every DLL in `GENERIC_THIS_PC_PROXY_DLLS`.
        let proxy_cases: &[(&str, &str, &str)] = &[
            (
                "{11111111-2222-4333-8444-555555555555}",
                "DemoDriveA",
                r"%SystemRoot%\System32\shell32.dll",
            ),
            (
                "{22222222-3333-4444-8555-666666666666}",
                "DemoDriveB",
                r"C:\Windows\system32\shdocvw.dll",
            ),
            (
                "{33333333-4444-4555-8666-777777777777}",
                "DemoDriveC",
                r"%WINDIR%\SysWOW64\explorerframe.dll",
            ),
            (
                "{44444444-5555-4666-8777-888888888888}",
                "DemoDriveD",
                r"C:\Windows\System32\windows.storage.dll",
            ),
        ];
        for &(clsid, name, dll) in proxy_cases {
            assert!(
                !is_system_this_pc_entry(clsid, name, &[dll.to_string()]),
                "named third-party entry using proxy DLL '{dll}' should remain unlocked"
            );
            assert!(
                is_system_this_pc_entry(clsid, "", &[dll.to_string()]),
                "unnamed entry using proxy DLL '{dll}' must stay protected"
            );
        }
        // Dedicated system DLL remains protected.
        assert!(is_system_this_pc_entry(
            "{99999999-2222-4333-8444-555555555555}",
            "CustomCore",
            &[r"C:\Windows\System32\customcore.dll".to_string()]
        ));

        // Built-in CLSIDs and internal names map to clean Chinese labels.
        assert!(is_system_this_pc_entry(
            "{088E3905-0323-4B02-9826-5D99428E115F}",
            "CLSID_ThisPCLocalDownloadsRegFolder",
            &proxy_shell32
        ));
        assert_eq!(
            resolve_this_pc_display_name(
                "{088E3905-0323-4B02-9826-5D99428E115F}",
                "CLSID_ThisPCLocalDownloadsRegFolder"
            ),
            "下载（本地）"
        );
        assert!(is_system_this_pc_entry(
            "{1CF1260C-4DD0-4EBB-811F-33C572699FDE}",
            "CLSID_ThisPCMyMusicRegFolder",
            &proxy_shell32
        ));
        assert_eq!(
            resolve_this_pc_display_name(
                "{1CF1260C-4DD0-4EBB-811F-33C572699FDE}",
                "CLSID_ThisPCMyMusicRegFolder"
            ),
            "音乐"
        );
        assert_eq!(
            resolve_this_pc_display_name(
                "{99999999-0000-4000-8000-000000000000}",
                "CLSID_ThisPCLocalDownloadsRegFolder"
            ),
            "下载（本地）"
        );
        assert_eq!(
            resolve_this_pc_display_name(
                "{33333333-4444-4555-8666-777777777777}",
                "DemoDriveC"
            ),
            "DemoDriveC"
        );
    }

    #[test]
    fn surfaces_permission_denied_for_this_pc_search_rebuild_and_dual_view_failure() {
        // 1. Dual-view deletion must NOT swallow a non-NotFound error when the other view succeeded.
        let dual_err = resolve_dual_view_delete_outcome(
            true,
            Some(CoreError::Win32 {
                api: "RegDeleteTreeW",
                code: 5,
                message: "Access is denied".to_string(),
            }),
            "{22222222-3333-4444-8555-666666666666}",
        )
        .unwrap_err();
        assert_eq!(dual_err.code(), "PERMISSION_DENIED");
        assert!(resolve_dual_view_delete_outcome(true, None, "{A}").is_ok());

        // 2. `disable_this_pc_entries_with_backup` returns PERMISSION_DENIED when all fail with E_ACCESSDENIED.
        struct DeniedThisPcBackend;
        impl ThisPcNamespaceBackend for DeniedThisPcBackend {
            fn enumerate_entries(&self) -> CoreResult<Vec<ThisPcNamespaceEntry>> {
                Ok(Vec::new())
            }
            fn disable_entry(&self, _entry: &ThisPcNamespaceEntry) -> CoreResult<()> {
                Err(CoreError::Win32 {
                    api: "RegOpenKeyExW",
                    code: 5,
                    message: "Access is denied".to_string(),
                })
            }
        }
        let dir = tempfile::tempdir().unwrap();
        let entry = ThisPcNamespaceEntry {
            hive: RegistryHive::Hklm,
            view: RegistryView::Wow64_64,
            subkey: r"SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\MyComputer\NameSpace\{22222222-3333-4444-8555-666666666666}".to_string(),
            clsid: "{22222222-3333-4444-8555-666666666666}".to_string(),
            display_name: "DemoIcon".to_string(),
            protected: false,
            backup_values: Vec::new(),
            backup_subkeys: Vec::new(),
            alternate_views: Vec::new(),
            alternate_view_backups: Vec::new(),
        };
        let tp_err = disable_this_pc_entries_with_backup(
            &DeniedThisPcBackend,
            &[entry],
            &dir.path().join("tp_denied.reg"),
        )
        .unwrap_err();
        assert_eq!(tp_err.code(), "PERMISSION_DENIED");

        // 3. `rebuild_windows_search_index_with_env` surfaces PERMISSION_DENIED on denied rename.
        struct DeniedSearchBackend;
        impl SearchIndexRebuildBackend for DeniedSearchBackend {
            fn is_wsearch_disabled(&self) -> CoreResult<bool> {
                Ok(false)
            }
            fn stop_wsearch_service(&self) -> CoreResult<()> {
                Ok(())
            }
            fn start_wsearch_service(&self) -> CoreResult<()> {
                Ok(())
            }
            fn rename_search_db(&self, _from: &Path, _to: &Path) -> CoreResult<()> {
                Err(CoreError::Win32 {
                    api: "MoveFileExW",
                    code: 5,
                    message: "Access is denied".to_string(),
                })
            }
        }
        let mut env = MapEnvProvider::new();
        env.insert("PROGRAMDATA", dir.path().to_string_lossy().into_owned());
        let search_dir = dir
            .path()
            .join("Microsoft")
            .join("Search")
            .join("Data")
            .join("Applications")
            .join("Windows");
        fs::create_dir_all(&search_dir).unwrap();
        let db = search_dir.join("Windows.db");
        fs::write(&db, b"data").unwrap();
        let sb_err = rebuild_windows_search_index_with_env(
            &DeniedSearchBackend,
            &db,
            "20261231_01",
            &env,
        )
        .unwrap_err();
        assert_eq!(sb_err.code(), "PERMISSION_DENIED");
    }

    #[test]
    fn search_db_counts_stale_baks_and_rebuild_options_cleanup_after_restart() {
        struct FsMockSearchBackend {
            fail_start: bool,
            fail_delete_contains: Option<&'static str>,
        }
        impl SearchIndexRebuildBackend for FsMockSearchBackend {
            fn stop_wsearch_service(&self) -> CoreResult<()> {
                Ok(())
            }
            fn start_wsearch_service(&self) -> CoreResult<()> {
                if self.fail_start {
                    Err(CoreError::Other("restart failed".to_string()))
                } else {
                    Ok(())
                }
            }
            fn rename_search_db(&self, from: &Path, to: &Path) -> CoreResult<()> {
                fs::rename(from, to)?;
                Ok(())
            }
            fn remove_backup_file(&self, path: &Path) -> CoreResult<u64> {
                if let Some(needle) = self.fail_delete_contains {
                    if path.to_string_lossy().contains(needle) {
                        return Err(CoreError::Other("locked backup".to_string()));
                    }
                }
                let len = fs::metadata(path)?.len();
                fs::remove_file(path)?;
                Ok(len)
            }
        }

        let dir = tempfile::tempdir().unwrap();
        let mut env = MapEnvProvider::new();
        env.insert("PROGRAMDATA", dir.path().to_string_lossy().into_owned());
        let search_dir = dir
            .path()
            .join("Microsoft")
            .join("Search")
            .join("Data")
            .join("Applications")
            .join("Windows");
        fs::create_dir_all(&search_dir).unwrap();
        let db = search_dir.join("Windows.db");
        let usn = search_dir.join("Windows-usn.db");
        let stale = search_dir.join("Windows.db.1700000000.bak");
        fs::write(&db, vec![1u8; 400]).unwrap();
        fs::write(&usn, vec![2u8; 100]).unwrap();
        fs::write(&stale, vec![3u8; 250]).unwrap();

        let status = inspect_windows_search_db(&env, 1024);
        assert_eq!(status.stale_backup_count, 1);
        assert_eq!(status.stale_backup_bytes, 250);
        assert_eq!(status.size_bytes, 500);

        // Restart failure rolls back and keeps original files intact.
        let fail_res = rebuild_windows_search_index_with_options(
            &FsMockSearchBackend {
                fail_start: true,
                fail_delete_contains: None,
            },
            &env,
            &db,
            SearchIndexRebuildOptions::default(),
        );
        assert!(fail_res.is_err());
        assert!(db.is_file());
        assert!(usn.is_file());

        // Partial .bak delete failure keeps rebuild succeeded with backup_deleted=false.
        let partial = rebuild_windows_search_index_with_options(
            &FsMockSearchBackend {
                fail_start: false,
                fail_delete_contains: Some("Windows-usn.db"),
            },
            &env,
            &db,
            SearchIndexRebuildOptions::default(),
        )
        .unwrap();
        assert!(partial.rebuilt);
        assert!(partial.service_restarted);
        assert!(!partial.backup_deleted);
        assert_eq!(partial.backup_freed_bytes, 400);
        assert!(partial.error.is_some());

        // Clean restart with delete_backup_after_restart=true removes .bak and reports freed bytes.
        fs::write(&db, vec![4u8; 320]).unwrap();
        let ok = rebuild_windows_search_index_with_options(
            &FsMockSearchBackend {
                fail_start: false,
                fail_delete_contains: None,
            },
            &env,
            &db,
            SearchIndexRebuildOptions {
                delete_backup_after_restart: true,
            },
        )
        .unwrap();
        assert!(ok.rebuilt);
        assert!(ok.service_restarted);
        assert!(ok.backup_deleted);
        assert_eq!(ok.backup_freed_bytes, 320);
        assert!(!ok.backup_path.exists());
        assert!(ok.error.is_none());
    }

    #[test]
    fn protects_driver_by_class_guid_and_keeps_alternate_this_pc_backup_separate() {
        let foreign_drivers = "\
Published Name: oem20.inf
Original Name: custom_storage.inf
Provider Name: VendorX
Class Name: Laufwerke
Class GUID: {4d36e967-e325-11ce-bfc1-08002be10318}
Driver Version: 01/01/2024 1.0.0.0
";
        let parsed = parse_pnputil_drivers(foreign_drivers, &BTreeSet::new());
        assert_eq!(parsed.len(), 1);
        assert!(parsed[0].is_critical_class);
        assert_eq!(
            parsed[0].class_guid.as_deref(),
            Some("{4D36E967-E325-11CE-BFC1-08002BE10318}")
        );

        let dir = tempfile::tempdir().unwrap();
        let backend = MockThisPcNamespaceBackend::default();
        let entry = ThisPcNamespaceEntry {
            hive: RegistryHive::Hklm,
            view: RegistryView::Wow64_64,
            subkey: r"SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\MyComputer\NameSpace\{33333333-4444-4555-8666-777777777777}".to_string(),
            clsid: "{33333333-4444-4555-8666-777777777777}".to_string(),
            display_name: "Demo".to_string(),
            protected: false,
            backup_values: vec![(
                Some("Only64".to_string()),
                RegistryBackupValue::String("bit64".to_string()),
            )],
            backup_subkeys: Vec::new(),
            alternate_views: vec![RegistryView::Wow64_32],
            alternate_view_backups: vec![ThisPcAlternateViewBackup {
                view: RegistryView::Wow64_32,
                backup_values: vec![(
                    Some("Only32".to_string()),
                    RegistryBackupValue::String("bit32".to_string()),
                )],
                backup_subkeys: Vec::new(),
            }],
        };
        let bak_path = dir.path().join("dual_view.reg");
        disable_this_pc_entries_with_backup(&backend, &[entry], &bak_path).unwrap();
        let raw = fs::read(&bak_path).unwrap();
        let u16s: Vec<u16> = raw[2..]
            .as_chunks::<2>()
            .0
            .iter()
            .map(|c| u16::from_le_bytes(*c))
            .collect();
        let text = String::from_utf16(&u16s).unwrap();
        let (_, wow32_part) = text.split_once("WOW6432Node").unwrap();
        assert!(wow32_part.contains("Only32"));
        assert!(!wow32_part.contains("Only64"));
    }

    #[test]
    fn parses_dism_component_store_output_and_progress_percent() {
        let sample = "\
Deployment Image Servicing and Management tool
Version: 10.0.22631.1

Component Store (WinSxS) information:

    Windows Explorer Reported Size of Component Store : 9.82 GB

    Actual Size of Component Store : 8.50 GB

    Shared with Windows : 6.10 GB
    Backups and Disabled Features : 2.15 GB
    Cache and Temporary Data : 256.5 MB

    Number of Reclaimable Packages : 3
    Component Store Cleanup Recommended : Yes

The operation completed successfully.
";
        let report = parse_dism_component_store_output(sample).unwrap();
        assert_eq!(report.component_store_bytes, (8.50 * 1024.0 * 1024.0 * 1024.0) as u64);
        assert_eq!(report.shared_with_windows_bytes, (6.10 * 1024.0 * 1024.0 * 1024.0) as u64);
        assert_eq!(
            report.backups_and_disabled_bytes,
            (2.15 * 1024.0 * 1024.0 * 1024.0) as u64
        );
        assert_eq!(report.cache_and_temp_bytes, (256.5 * 1024.0 * 1024.0) as u64);
        assert_eq!(report.reclaimable_packages, 3);
        assert!(report.cleanup_recommended);

        let err740 = parse_dism_component_store_output("Error: 740\r\nElevated permissions are required to run DISM.\r\n").unwrap_err();
        assert_eq!(err740.code(), "PERMISSION_DENIED");
        assert!(parse_dism_component_store_output("unexpected output").is_err());

        let kb_and_bytes = "\
    Actual Size of Component Store : 1,024 KB
    Shared with Windows : 512 Bytes
    Backups and Disabled Features : 0 B
    Cache and Temporary Data : 2 MB
    Number of Reclaimable Packages : 0
    Component Store Cleanup Recommended : No
";
        let rep2 = parse_dism_component_store_output(kb_and_bytes).unwrap();
        assert_eq!(rep2.component_store_bytes, 1024 * 1024);
        assert_eq!(rep2.shared_with_windows_bytes, 512);
        assert_eq!(rep2.backups_and_disabled_bytes, 0);
        assert_eq!(rep2.cache_and_temp_bytes, 2 * 1024 * 1024);
        assert!(!rep2.cleanup_recommended);

        assert_eq!(parse_dism_progress_percent("[==   4.0%             ]"), Some(4));
        assert_eq!(parse_dism_progress_percent("[======= 23.9%        ]"), Some(23));
        assert_eq!(parse_dism_progress_percent("[=============100.0%==]"), Some(100));
        assert_eq!(parse_dism_progress_percent("Processing component store..."), None);
        assert_eq!(parse_dism_progress_percent("-5.0%"), None);
        assert_eq!(parse_dism_progress_percent("105.0%"), None);
    }

    #[test]
    fn legacy_windows_scan_counts_files_and_skips_reparse_points() {
        let dir = tempfile::tempdir().unwrap();
        let win_old = dir.path().join("Windows.old");
        let bt = dir.path().join("$Windows.~BT");
        let external = dir.path().join("Outside");
        fs::create_dir_all(win_old.join("Sub")).unwrap();
        fs::create_dir_all(&bt).unwrap();
        fs::create_dir_all(&external).unwrap();
        fs::write(win_old.join("a.bin"), vec![1u8; 100]).unwrap();
        fs::write(win_old.join("Sub").join("b.bin"), vec![2u8; 250]).unwrap();
        fs::write(bt.join("c.bin"), vec![3u8; 50]).unwrap();
        fs::write(external.join("secret.bin"), vec![4u8; 999]).unwrap();

        #[cfg(windows)]
        {
            let junction = win_old.join("LinkedOutside");
            let status = Command::new("cmd")
                .args([
                    "/C",
                    "mklink",
                    "/J",
                    &junction.to_string_lossy(),
                    &external.to_string_lossy(),
                ])
                .output();
            if let Ok(out) = status {
                assert!(out.status.success());
            }
        }

        let report =
            inspect_legacy_windows_installations_in_root(dir.path(), "C:", &CancelToken::new())
                .unwrap();
        assert_eq!(report.system_drive, "C:");
        assert_eq!(report.entries.len(), 2);
        let win_old_entry = report
            .entries
            .iter()
            .find(|e| e.name == "Windows.old")
            .unwrap();
        assert_eq!(win_old_entry.total_bytes, 350);
        assert_eq!(win_old_entry.file_count, 2);
        assert_eq!(report.total_bytes, 400);
    }

    #[test]
    fn restore_backed_up_driver_rejects_invalid_and_unc_paths() {
        let dir = tempfile::tempdir().unwrap();
        let exe = dir.path().join("bad.exe");
        let fake_inf = dir.path().join("drv.inf.exe");
        let no_ext = dir.path().join("drv");
        let missing_inf = dir.path().join("missing.inf");
        fs::write(&exe, b"nope").unwrap();
        fs::write(&fake_inf, b"nope").unwrap();
        fs::write(&no_ext, b"nope").unwrap();

        assert!(restore_backed_up_driver(&exe).is_err());
        assert!(restore_backed_up_driver(&fake_inf).is_err());
        assert!(restore_backed_up_driver(&no_ext).is_err());
        assert!(restore_backed_up_driver(&missing_inf).is_err());
        assert!(restore_backed_up_driver(Path::new(r"\\server\share\drv.inf")).is_err());
        assert!(restore_backed_up_driver(Path::new(r"\\?\UNC\server\share\drv.inf")).is_err());
        assert!(restore_backed_up_driver(Path::new(r"C:\Backups\..\other\drv.inf")).is_err());
    }

    #[test]
    fn populates_driver_store_sizes_from_repository_directory() {
        let dir = tempfile::tempdir().unwrap();
        let v1_dir = dir.path().join("video.inf_amd64_1111111111111111");
        let v2_dir = dir.path().join("video.inf_amd64_2222222222222222");
        fs::create_dir_all(&v1_dir).unwrap();
        fs::create_dir_all(&v2_dir).unwrap();
        let inf_v1 = "[Version]\r\nDriverVer = 01/01/2023,1.0.0.0\r\n";
        let inf_v2 = "[Version]\r\nDriverVer = 01/01/2024,2.0.0.0\r\n";
        fs::write(v1_dir.join("video.inf"), inf_v1).unwrap();
        fs::write(v1_dir.join("payload.bin"), vec![1u8; 500]).unwrap();
        fs::write(v2_dir.join("video.inf"), inf_v2).unwrap();
        fs::write(v2_dir.join("payload.bin"), vec![2u8; 1200]).unwrap();

        let mut drivers = vec![
            DriverPackageInfo {
                published_name: "oem1.inf".to_string(),
                original_name: "video.inf".to_string(),
                provider_name: "Demo".to_string(),
                class_name: "Display".to_string(),
                class_guid: None,
                driver_version_raw: "01/01/2023 1.0.0.0".to_string(),
                version_tuple: vec![1, 0, 0, 0],
                is_active: false,
                is_critical_class: false,
                estimated_bytes: 0,
                driver_store_dir: None,
            },
            DriverPackageInfo {
                published_name: "oem2.inf".to_string(),
                original_name: "video.inf".to_string(),
                provider_name: "Demo".to_string(),
                class_name: "Display".to_string(),
                class_guid: None,
                driver_version_raw: "01/01/2024 2.0.0.0".to_string(),
                version_tuple: vec![2, 0, 0, 0],
                is_active: true,
                is_critical_class: false,
                estimated_bytes: 0,
                driver_store_dir: None,
            },
            DriverPackageInfo {
                published_name: "oem3.inf".to_string(),
                original_name: "missing.inf".to_string(),
                provider_name: "Demo".to_string(),
                class_name: "MEDIA".to_string(),
                class_guid: None,
                driver_version_raw: "01/01/2024 1.0.0.0".to_string(),
                version_tuple: vec![1, 0, 0, 0],
                is_active: false,
                is_critical_class: false,
                estimated_bytes: 0,
                driver_store_dir: None,
            },
        ];

        populate_driver_store_sizes_from_dir(&mut drivers, dir.path(), false);
        assert_eq!(
            drivers[0].driver_store_dir.as_deref(),
            Some("video.inf_amd64_1111111111111111")
        );
        assert_eq!(drivers[0].estimated_bytes, 500 + inf_v1.len() as u64);
        assert_eq!(
            drivers[1].driver_store_dir.as_deref(),
            Some("video.inf_amd64_2222222222222222")
        );
        assert_eq!(drivers[1].estimated_bytes, 1200 + inf_v2.len() as u64);
        assert_eq!(drivers[2].driver_store_dir, None);
        assert_eq!(drivers[2].estimated_bytes, 0);

        // Mismatched version with multiple candidates must NOT blindly fall back to candidates[0].
        let mut mismatch = vec![DriverPackageInfo {
            published_name: "oem9.inf".to_string(),
            original_name: "video.inf".to_string(),
            provider_name: "Demo".to_string(),
            class_name: "Display".to_string(),
            class_guid: None,
            driver_version_raw: "01/01/2025 9.9.9.9".to_string(),
            version_tuple: vec![9, 9, 9, 9],
            is_active: false,
            is_critical_class: false,
            estimated_bytes: 0,
            driver_store_dir: None,
        }];
        populate_driver_store_sizes_from_dir(&mut mismatch, dir.path(), false);
        assert_eq!(mismatch[0].driver_store_dir, None);
        assert_eq!(mismatch[0].estimated_bytes, 0);

        // DISM progress parsing with preceding `%`, TB/TiB units, and monotonic high-water mark.
        assert_eq!(parse_dism_progress_percent("%SystemRoot% [=== 45.5% ===]"), Some(45));
        assert_eq!(parse_dism_progress_percent("Progress (%): 88.2%"), Some(88));
        assert_eq!(parse_dism_progress_percent("进度75.0%"), Some(75));
        assert_eq!(parse_dism_size_bytes("1.50 TB"), Some(1_649_267_441_664));
        assert_eq!(parse_dism_size_bytes("2 TiB"), Some(2_199_023_255_552));

        let max_pct = std::sync::atomic::AtomicU8::new(0);
        let observed: Vec<u8> = [10u8, 60, 20, 95, 50, 100]
            .into_iter()
            .map(|p| advance_dism_progress_high_water(&max_pct, p))
            .collect();
        assert_eq!(observed, vec![10, 60, 60, 95, 95, 100]);

        // Driver grouping prefers `class_guid` even when localized `class_name` differs.
        let mock_runner = MockPnpUtilRunner {
            drivers_output: "Published Name : oem10.inf\n\
                             Original Name : audio.inf\n\
                             Provider Name : DemoVendor\n\
                             Class Name : Sound\n\
                             Class GUID : {4d36e96c-e325-11ce-bfc1-08002be10318}\n\
                             Driver Version : 01/01/2023 1.0.0.0\n\n\
                             Published Name : oem11.inf\n\
                             Original Name : audio.inf\n\
                             Provider Name : DemoVendor\n\
                             Class Name : 声音、视频和游戏控制器\n\
                             Class GUID : {4d36e96c-e325-11ce-bfc1-08002be10318}\n\
                             Driver Version : 01/01/2024 2.0.0.0\n"
                .to_string(),
            connected_devices_output: "Driver Name : oem11.inf\n".to_string(),
        };
        let report = analyze_old_drivers(&mock_runner, dir.path()).unwrap();
        assert_eq!(report.old_candidates.len(), 1);
        assert_eq!(report.old_candidates[0].package.published_name, "oem10.inf");
        assert_eq!(report.old_candidates[0].superseded_by, "oem11.inf");
    }

    #[cfg(windows)]
    #[test]
    fn find_data_w_layout_and_probe_locked_file_size_bypass_exclusive_lock() {
        use std::ffi::c_void;
        use std::mem::{offset_of, size_of};
        use std::os::windows::ffi::OsStrExt;

        assert_eq!(size_of::<Win32FindDataW>(), 592);
        assert_eq!(offset_of!(Win32FindDataW, n_file_size_high), 28);
        assert_eq!(offset_of!(Win32FindDataW, n_file_size_low), 32);

        const GENERIC_READ: u32 = 0x8000_0000;
        const GENERIC_WRITE: u32 = 0x4000_0000;
        const OPEN_EXISTING: u32 = 3;
        const INVALID_HANDLE_VALUE: isize = -1;

        #[link(name = "kernel32")]
        extern "system" {
            fn CreateFileW(
                lp_file_name: *const u16,
                dw_desired_access: u32,
                dw_share_mode: u32,
                lp_security_attributes: *const c_void,
                dw_creation_disposition: u32,
                dw_flags_and_attributes: u32,
                h_template_file: isize,
            ) -> isize;
            fn CloseHandle(h_object: isize) -> i32;
        }

        let dir = tempfile::tempdir().unwrap();
        let locked_path = dir.path().join("exclusive_locked.bin");
        let payload = vec![0x5Au8; 4096 + 137];
        fs::write(&locked_path, &payload).unwrap();

        let wide: Vec<u16> = locked_path
            .as_os_str()
            .encode_wide()
            .chain(std::iter::once(0))
            .collect();
        // Open with dwShareMode = 0 (strictly exclusive kernel lock).
        let handle = unsafe {
            CreateFileW(
                wide.as_ptr(),
                GENERIC_READ | GENERIC_WRITE,
                0,
                std::ptr::null(),
                OPEN_EXISTING,
                0,
                0,
            )
        };
        assert_ne!(handle, INVALID_HANDLE_VALUE);
        let probed = probe_locked_file_size(&locked_path);
        unsafe {
            let _ = CloseHandle(handle);
        }

        assert_eq!(probed, Some(payload.len() as u64));
        assert_eq!(probe_locked_file_size(&dir.path().join("does_not_exist.bin")), None);
        assert_eq!(probe_locked_file_size(dir.path()), None);
        assert_eq!(probe_locked_file_size(&dir.path().join("*.bin")), None);
    }

    #[test]
    fn dism_parser_handles_zh_fullwidth_diagnostics_and_console_decoding() {
        let zh_sample = "\
部署映像服务和管理工具
版本：10.0.26100.1

组件存储 (WinSxS) 信息：

    Windows 资源管理器报告的组件存储大小：11.20 GB
    组件存储的实际大小：9.50 GB
    与 Windows 共享：6.25 GB
    备份和禁用的功能：2.00 GB
    缓存和临时数据：1,024 字节
    可回收的包数：4
    建议进行组件存储清理：是
";
        let rep = parse_dism_component_store_output(zh_sample).unwrap();
        assert_eq!(rep.component_store_bytes, (9.50 * 1024.0 * 1024.0 * 1024.0) as u64);
        assert_eq!(rep.shared_with_windows_bytes, (6.25 * 1024.0 * 1024.0 * 1024.0) as u64);
        assert_eq!(rep.backups_and_disabled_bytes, (2.00 * 1024.0 * 1024.0 * 1024.0) as u64);
        assert_eq!(rep.cache_and_temp_bytes, 1024);
        assert_eq!(rep.reclaimable_packages, 4);
        assert!(rep.cleanup_recommended);

        let zh_no = "\
    组件存储的实际大小：1.0 GB
    建议进行组件存储清理：否
";
        let rep_no = parse_dism_component_store_output(zh_no).unwrap();
        assert!(!rep_no.cleanup_recommended);

        let noisy_bad = "line1\n\x07line2\nline3\nline4\nline5\nline6\nline7\nline8_final_err\n";
        let err_msg = parse_dism_component_store_output(noisy_bad).unwrap_err().to_string();
        assert!(err_msg.contains("line8_final_err"));
        assert!(err_msg.contains("line3"));
        assert!(!err_msg.contains("line1"));
        assert!(!err_msg.contains('\x07'));

        let long_bad = (0..10).map(|i| format!("err_{i}_") + &"x".repeat(80)).collect::<Vec<_>>().join("\n");
        let tail = format_diagnostic_tail(&long_bad, "");
        assert!(tail.chars().count() <= 400);
        assert!(tail.starts_with("..."));

        assert_eq!(decode_windows_console_bytes("中文输出 ok".as_bytes()), "中文输出 ok");
        let invalid_utf8 = [0x61u8, 0x62, 0xFF, 0x63];
        assert!(!decode_windows_console_bytes(&invalid_utf8).is_empty());
    }

    #[test]
    fn winsxs_cache_supports_save_hit_expiry_corrupt_and_invalidate() {
        let dir = tempfile::tempdir().unwrap();
        let cache_path = dir.path().join("nested").join("winsxs_cache.json");
        let now = 1_750_000_000u64;
        let sample = WinSxSAnalysisReport {
            component_store_bytes: 8_000_000_000,
            shared_with_windows_bytes: 5_000_000_000,
            backups_and_disabled_bytes: 2_000_000_000,
            cache_and_temp_bytes: 500_000_000,
            reclaimable_packages: 2,
            cleanup_recommended: true,
            analyzed_unix_secs: now,
        };

        assert!(load_cached_winsxs_analysis(&cache_path, now).is_none());
        save_cached_winsxs_analysis(&cache_path, &sample).unwrap();
        assert_eq!(
            load_cached_winsxs_analysis(&cache_path, now + WINSXS_CACHE_TTL_SECS),
            Some(sample.clone())
        );
        assert!(load_cached_winsxs_analysis(&cache_path, now + WINSXS_CACHE_TTL_SECS + 1).is_none());

        // Clock rollback / future timestamp guard (> now + 300s rejected).
        let mut future_ok = sample.clone();
        future_ok.analyzed_unix_secs = now + 300;
        save_cached_winsxs_analysis(&cache_path, &future_ok).unwrap();
        assert_eq!(load_cached_winsxs_analysis(&cache_path, now), Some(future_ok));

        let mut future_bad = sample.clone();
        future_bad.analyzed_unix_secs = now + 301;
        save_cached_winsxs_analysis(&cache_path, &future_bad).unwrap();
        assert!(load_cached_winsxs_analysis(&cache_path, now).is_none());

        future_bad.analyzed_unix_secs = now + 3600;
        save_cached_winsxs_analysis(&cache_path, &future_bad).unwrap();
        assert!(load_cached_winsxs_analysis(&cache_path, now).is_none());

        fs::write(&cache_path, b"{corrupt json").unwrap();
        assert!(load_cached_winsxs_analysis(&cache_path, now).is_none());

        invalidate_cached_winsxs_analysis(&cache_path).unwrap();
        assert!(!cache_path.exists());
        invalidate_cached_winsxs_analysis(&cache_path).unwrap();
    }

    #[test]
    fn recv_pipe_outputs_bounded_returns_fast_and_caps_hung_senders() {
        let (out_tx, out_rx) = std::sync::mpsc::channel();
        let (err_tx, err_rx) = std::sync::mpsc::channel();
        out_tx.send(b"stdout-ok".to_vec()).unwrap();
        err_tx.send(b"stderr-ok".to_vec()).unwrap();
        let (out_b, err_b) = recv_pipe_outputs_bounded(out_rx, err_rx, Duration::from_millis(500));
        assert_eq!(out_b, b"stdout-ok");
        assert_eq!(err_b, b"stderr-ok");

        let (_held_out, hung_out_rx) = std::sync::mpsc::channel::<Vec<u8>>();
        let (_held_err, hung_err_rx) = std::sync::mpsc::channel::<Vec<u8>>();
        let started = Instant::now();
        let (hung_out, hung_err) =
            recv_pipe_outputs_bounded(hung_out_rx, hung_err_rx, Duration::from_millis(60));
        assert!(hung_out.is_empty());
        assert!(hung_err.is_empty());
        assert!(started.elapsed() < Duration::from_millis(400));
    }
}
