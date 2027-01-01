//! Four-view Win32 `Uninstall` registry enumeration, date normalization with
//! `ftLastWriteTime` fallback, dual-channel `InstallLocation` inference (MSI component
//! table + uninstall/icon parent dir), broken-entry detection, and transactional removal.

use std::collections::{HashMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};

use crate::cleaner::encode_reg_backup_utf16le_bom;
use crate::context_menu::metadata::parse_icon_location_with;
use crate::error::{CoreError, CoreResult};
use crate::models::{format_utc_iso8601, RegistryHive, RegistryView};
use crate::safety::{
    normalize_windows_like_path, EnvProvider, SafetyContext, SystemEnvProvider,
};
use crate::storage::atomic_write_bytes;

use super::installer_detect::{
    detect_installer_type_for_entry, is_absolute_local_drive_path, is_uninstall_executable_missing,
    uninstall_exe_parent_dir,
};
use super::leftover::{
    export_deep_leftover_reg_backup, is_exclusive_install_location, is_generic_install_dir,
    is_shared_publisher_name, is_sufficiently_distinctive_token, normalize_app_name_tokens,
    normalize_publisher_name,
};
use super::{
    DeepRegistryLeftover, DeepRegistryLeftoverKind, DeepRegistrySubkeyBackup, InstalledApp,
    LeftoverConfidence, LeftoverEvidenceKind, UninstallBackend,
};

const FILETIME_UNIX_EPOCH_TICKS: u64 = 116_444_736_000_000_000;
const FILETIME_TICKS_PER_SEC: u64 = 10_000_000;

/// Compresses a standard GUID (`{XXXXXXXX-XXXX-XXXX-XXXX-XXXXXXXXXXXX}` or unbraced)
/// into the 32-character uppercase Windows Installer packed ProductCode format.
pub fn compress_msi_guid(guid: &str) -> Option<String> {
    let inner = guid
        .trim()
        .strip_prefix('{')
        .and_then(|s| s.strip_suffix('}'))
        .unwrap_or_else(|| guid.trim());
    let parts: Vec<&str> = inner.split('-').collect();
    if parts.len() != 5 {
        return None;
    }
    let expected = [8usize, 4, 4, 4, 12];
    for (part, &len) in parts.iter().zip(&expected) {
        if part.len() != len || !part.bytes().all(|b| b.is_ascii_hexdigit()) {
            return None;
        }
    }

    let mut out = String::with_capacity(32);
    // Reverse first three fields completely.
    for part in &parts[0..3] {
        for b in part.bytes().rev() {
            out.push((b as char).to_ascii_uppercase());
        }
    }
    // Swap nibble pairs within the last two fields.
    for part in &parts[3..5] {
        for pair in part.as_bytes().as_chunks::<2>().0 {
            out.push((pair[1] as char).to_ascii_uppercase());
            out.push((pair[0] as char).to_ascii_uppercase());
        }
    }
    Some(out)
}

pub(crate) fn should_skip_uninstall_entry(
    system_component: Option<u32>,
    parent_key_name: Option<&str>,
    release_type: Option<&str>,
) -> bool {
    if system_component == Some(1) {
        return true;
    }
    if parent_key_name.is_some_and(|p| !p.trim().is_empty()) {
        return true;
    }
    if let Some(rt) = release_type {
        let low = rt.trim().to_ascii_lowercase();
        if matches!(low.as_str(), "update" | "hotfix" | "security update") {
            return true;
        }
    }
    false
}

fn is_leap_year(y: u32) -> bool {
    (y.is_multiple_of(4) && !y.is_multiple_of(100)) || y.is_multiple_of(400)
}

fn days_in_month(y: u32, m: u32) -> u32 {
    match m {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 if is_leap_year(y) => 29,
        2 => 28,
        _ => 0,
    }
}

/// Howard Hinnant civil-date-to-days conversion for UTC `YYYY-MM-DD` -> Unix seconds.
fn ymd_to_unix_secs(year: u32, month: u32, day: u32) -> Option<u64> {
    if !(1970..=2100).contains(&year) || !(1..=12).contains(&month) {
        return None;
    }
    let dim = days_in_month(year, month);
    if day < 1 || day > dim {
        return None;
    }
    let y = year as i64 - i64::from(month <= 2);
    let era = y.div_euclid(400);
    let yoe = (y - era * 400) as u64;
    let m = month as u64;
    let d = day as u64;
    let doy = (153 * (if m > 2 { m - 3 } else { m + 9 }) + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let days = era * 146_097 + doe as i64 - 719_468;
    if days < 0 {
        return None;
    }
    Some((days as u64) * 86_400)
}

/// Converts a Win32 `FILETIME` (100ns ticks since 1601-01-01 UTC) to Unix epoch seconds.
pub(crate) fn filetime_to_unix_secs(ft: u64) -> Option<u64> {
    if ft <= FILETIME_UNIX_EPOCH_TICKS {
        return None;
    }
    let secs = (ft - FILETIME_UNIX_EPOCH_TICKS) / FILETIME_TICKS_PER_SEC;
    let year_check = format_utc_iso8601(secs);
    let year: u32 = year_check.get(0..4)?.parse().ok()?;
    (1970..=2100).contains(&year).then_some(secs)
}

fn parse_explicit_install_date(raw: &str) -> Option<(String, u64)> {
    let t = raw.trim();
    if t.is_empty() {
        return None;
    }
    let (y, m, d) = if t.len() == 8 && t.bytes().all(|b| b.is_ascii_digit()) {
        (
            t[0..4].parse::<u32>().ok()?,
            t[4..6].parse::<u32>().ok()?,
            t[6..8].parse::<u32>().ok()?,
        )
    } else if t.len() == 10 {
        let sep = t.as_bytes()[4];
        if matches!(sep, b'-' | b'/' | b'.') && t.as_bytes()[7] == sep {
            (
                t[0..4].parse::<u32>().ok()?,
                t[5..7].parse::<u32>().ok()?,
                t[8..10].parse::<u32>().ok()?,
            )
        } else if t.as_bytes()[2] == b'/' && t.as_bytes()[5] == b'/' {
            // Common locale format MM/DD/YYYY.
            (
                t[6..10].parse::<u32>().ok()?,
                t[0..2].parse::<u32>().ok()?,
                t[3..5].parse::<u32>().ok()?,
            )
        } else {
            return None;
        }
    } else {
        return None;
    };
    let unix = ymd_to_unix_secs(y, m, d)?;
    Some((format!("{y:04}-{m:02}-{d:02}"), unix))
}

/// Normalizes registry `InstallDate` to `(YYYY-MM-DD, unix_secs)`, falling back to
/// `RegQueryInfoKeyW` `ftLastWriteTime` whenever missing or invalid.
pub(crate) fn parse_install_date(
    raw: Option<&str>,
    last_write_ft: Option<u64>,
) -> (Option<String>, Option<u64>) {
    if let Some(s) = raw {
        if let Some((norm, unix)) = parse_explicit_install_date(s) {
            return (Some(norm), Some(unix));
        }
    }
    if let Some(ft) = last_write_ft {
        if let Some(unix) = filetime_to_unix_secs(ft) {
            let iso = format_utc_iso8601(unix);
            if let Some(date) = iso.get(0..10) {
                return (Some(date.to_string()), Some(unix));
            }
        }
    }
    (None, None)
}

pub(crate) fn normalize_uninstall_string_for_dedup(raw: Option<&str>) -> String {
    let Some(s) = raw else {
        return String::new();
    };
    let cleaned = s.replace('"', "").replace('/', "\\").to_ascii_lowercase();
    cleaned.split_whitespace().collect::<Vec<_>>().join(" ")
}

/// Deduplicates installed Win32 applications by normalized `(display_name, display_version,
/// uninstall_string)`, keeping the entry with richer metadata (`Wow64_64` and `Hklm` win ties).
pub fn deduplicate_installed_apps(apps: Vec<InstalledApp>) -> Vec<InstalledApp> {
    fn completeness(app: &InstalledApp) -> u8 {
        let mut score = 0u8;
        if app.publisher.is_some() {
            score += 2;
        }
        if app.install_location.is_some() {
            score += if app.install_location_inferred { 1 } else { 3 };
        }
        if app.quiet_uninstall_string.is_some() {
            score += 2;
        }
        if app.display_icon.is_some() {
            score += 1;
        }
        if app.install_date.is_some() {
            score += 1;
        }
        if app.estimated_size_kb.is_some() {
            score += 1;
        }
        if !app.is_broken {
            score += 1;
        }
        if app.view == RegistryView::Wow64_64 {
            score += 1;
        }
        if app.hive == RegistryHive::Hklm {
            score += 1;
        }
        score
    }

    let mut chosen: HashMap<(String, String, String), InstalledApp> = HashMap::new();
    for app in apps {
        let key = (
            app.display_name.trim().to_ascii_lowercase(),
            app.display_version
                .as_deref()
                .unwrap_or("")
                .trim()
                .to_ascii_lowercase(),
            normalize_uninstall_string_for_dedup(app.uninstall_string.as_deref()),
        );
        match chosen.get(&key) {
            Some(existing) if completeness(existing) >= completeness(&app) => {}
            _ => {
                chosen.insert(key, app);
            }
        }
    }
    chosen.into_values().collect()
}

pub(crate) fn is_disallowed_inferred_root(path: &Path, safety: &SafetyContext) -> bool {
    let raw = path.to_string_lossy();
    let norm = normalize_windows_like_path(&raw);
    if !is_absolute_local_drive_path(&norm) {
        return true;
    }
    if is_generic_install_dir(path) || safety.validate_deletable_target(path).is_err() {
        return true;
    }
    let low = norm.to_ascii_lowercase();
    let after_drive = low.get(2..).unwrap_or("");
    let has_explicit_temp = safety.get_var("TEMP").is_some() || safety.get_var("TMP").is_some();
    if after_drive == "\\windows"
        || after_drive.starts_with("\\windows\\")
        || after_drive == "\\program files\\common files"
        || after_drive.starts_with("\\program files\\common files\\")
        || after_drive == "\\program files (x86)\\common files"
        || after_drive.starts_with("\\program files (x86)\\common files\\")
        || (!has_explicit_temp && after_drive.contains("\\appdata\\local\\temp"))
    {
        return true;
    }
    for exact_var in ["LOCALAPPDATA", "APPDATA", "PROGRAMDATA", "USERPROFILE"] {
        if let Some(val) = safety.get_var(exact_var) {
            let vnorm = normalize_windows_like_path(val).to_ascii_lowercase();
            if low == vnorm {
                return true;
            }
            if exact_var == "LOCALAPPDATA" && low == format!("{vnorm}\\programs") {
                return true;
            }
        }
    }
    for temp_var in ["TEMP", "TMP"] {
        if let Some(val) = safety.get_var(temp_var) {
            let vnorm = normalize_windows_like_path(val).to_ascii_lowercase();
            if low == vnorm || low.starts_with(&format!("{vnorm}\\")) {
                return true;
            }
        }
    }
    false
}

pub(crate) fn compute_common_parent_dir(paths: &[PathBuf]) -> Option<PathBuf> {
    let mut split_paths: Vec<Vec<String>> = Vec::with_capacity(paths.len());
    for p in paths {
        let norm = normalize_windows_like_path(&p.to_string_lossy());
        if !is_absolute_local_drive_path(&norm) {
            continue;
        }
        let segs: Vec<String> = norm
            .split('\\')
            .filter(|s| !s.is_empty())
            .map(|s| s.to_string())
            .collect();
        if segs.len() >= 2 {
            split_paths.push(segs);
        }
    }
    let first = split_paths.first()?;
    let mut common_len = first.len();
    for segs in &split_paths[1..] {
        if !segs[0].eq_ignore_ascii_case(&first[0]) {
            return None;
        }
        let max_cmp = common_len.min(segs.len());
        let mut matched = 0usize;
        for i in 0..max_cmp {
            if first[i].eq_ignore_ascii_case(&segs[i]) {
                matched += 1;
            } else {
                break;
            }
        }
        common_len = matched;
        if common_len < 2 {
            return None;
        }
    }
    let joined = first[..common_len].join("\\");
    Some(PathBuf::from(joined))
}

fn dir_segment_matches_exact(seg: &str, target: &str) -> bool {
    let s = seg.trim().to_ascii_lowercase();
    let t = target.trim().to_ascii_lowercase();
    if s.is_empty() || t.is_empty() {
        return false;
    }
    if s == t {
        return true;
    }
    let s_compact: String = s.chars().filter(|c| c.is_alphanumeric()).collect();
    let t_compact: String = t.chars().filter(|c| c.is_alphanumeric()).collect();
    s_compact.chars().count() >= 3 && s_compact == t_compact
}

pub(crate) fn dir_name_matches_app_or_publisher(
    dir: &Path,
    display_name: &str,
    publisher: Option<&str>,
) -> bool {
    let norm = normalize_windows_like_path(&dir.to_string_lossy());
    let Some(leaf) = norm.rsplit('\\').next() else {
        return false;
    };
    let leaf_norm = normalize_app_name_tokens(leaf);
    if !is_sufficiently_distinctive_token(&leaf_norm) {
        return false;
    }

    let app_norm = normalize_app_name_tokens(display_name);
    if !app_norm.is_empty()
        && (dir_segment_matches_exact(leaf, display_name)
            || dir_segment_matches_exact(leaf, &app_norm)
            || dir_segment_matches_exact(&leaf_norm, &app_norm))
    {
        return true;
    }

    if let Some(pub_raw) = publisher {
        let pub_norm = normalize_publisher_name(pub_raw);
        let parent_leaf = Path::new(&norm)
            .parent()
            .and_then(|p| p.file_name())
            .and_then(|n| n.to_str())
            .unwrap_or("");
        if !pub_norm.is_empty() {
            // Match `<Publisher>\<AppWithoutPublisherPrefix>` (e.g. `DemoVendor\SubApp`).
            let app_low = app_norm.to_ascii_lowercase();
            let pub_low = pub_norm.to_ascii_lowercase();
            if let Some(stripped) = app_low
                .strip_prefix(&pub_low)
                .map(|s| s.trim_start_matches([' ', '-', '_']))
            {
                if stripped.chars().count() >= 3
                    && (dir_segment_matches_exact(leaf, stripped)
                        || dir_segment_matches_exact(&leaf_norm, stripped))
                    && (dir_segment_matches_exact(parent_leaf, pub_raw)
                        || dir_segment_matches_exact(parent_leaf, &pub_norm))
                {
                    return true;
                }
            }
            if !is_shared_publisher_name(&pub_norm)
                && pub_norm.chars().count() >= 4
                && (dir_segment_matches_exact(leaf, pub_raw)
                    || dir_segment_matches_exact(leaf, &pub_norm))
            {
                return true;
            }
        }
    }
    false
}

pub(crate) fn infer_install_location_channel1_from_paths(
    component_paths: &[PathBuf],
    other_apps: &[InstalledApp],
    safety: &SafetyContext,
) -> Option<PathBuf> {
    let mut dir_candidates = Vec::new();
    for raw in component_paths {
        let raw_s = raw.to_string_lossy();
        let trimmed = raw_s.trim().trim_matches('"');
        if trimmed.is_empty() {
            continue;
        }
        let is_dir_entry = trimmed.ends_with(['\\', '/']);
        let norm = normalize_windows_like_path(trimmed);
        if !is_absolute_local_drive_path(&norm) {
            continue;
        }
        let dir = if is_dir_entry {
            PathBuf::from(&norm)
        } else {
            match Path::new(&norm).parent() {
                Some(p) => p.to_path_buf(),
                None => continue,
            }
        };
        if is_disallowed_inferred_root(&dir, safety) {
            continue;
        }
        dir_candidates.push(dir);
    }
    let common = compute_common_parent_dir(&dir_candidates)?;
    if is_disallowed_inferred_root(&common, safety) {
        return None;
    }
    if !is_exclusive_install_location(&common, other_apps, safety) {
        return None;
    }
    Some(common)
}

fn display_icon_exe_parent_dir(raw_icon: &str, env: &dyn EnvProvider) -> Option<PathBuf> {
    let (path, _) = parse_icon_location_with(raw_icon, env)?;
    let norm = normalize_windows_like_path(&path.to_string_lossy());
    if !is_absolute_local_drive_path(&norm) {
        return None;
    }
    let ext = Path::new(&norm)
        .extension()
        .and_then(|e| e.to_str())
        .map(|s| s.to_ascii_lowercase())
        .unwrap_or_default();
    if ext != "exe" {
        return None;
    }
    Path::new(&norm).parent().map(Path::to_path_buf)
}

pub(crate) fn infer_install_location_channel2(
    app: &InstalledApp,
    other_apps: &[InstalledApp],
    env: &dyn EnvProvider,
    safety: &SafetyContext,
) -> Option<PathBuf> {
    let mut candidates = Vec::new();
    for cmd in [
        app.uninstall_string.as_deref(),
        app.quiet_uninstall_string.as_deref(),
    ]
    .into_iter()
    .flatten()
    {
        if let Some(parent) = uninstall_exe_parent_dir(cmd, safety) {
            candidates.push(parent);
        }
    }
    if let Some(ref icon) = app.display_icon {
        if let Some(parent) = display_icon_exe_parent_dir(icon, env) {
            candidates.push(parent);
        }
    }
    for cand in candidates {
        if is_disallowed_inferred_root(&cand, safety) {
            continue;
        }
        if !dir_name_matches_app_or_publisher(&cand, &app.display_name, app.publisher.as_deref()) {
            continue;
        }
        if !is_exclusive_install_location(&cand, other_apps, safety) {
            continue;
        }
        return Some(cand);
    }
    None
}

pub(crate) fn compute_is_broken(app: &InstalledApp, env: &dyn EnvProvider) -> bool {
    if app.is_windows_installer {
        return false;
    }
    let Some(ref uninst) = app.uninstall_string else {
        return false;
    };
    if !is_uninstall_executable_missing(uninst, env) {
        return false;
    }
    if let Some(ref quiet) = app.quiet_uninstall_string {
        if !is_uninstall_executable_missing(quiet, env) {
            return false;
        }
    }
    app.install_location
        .as_ref()
        .map(|p| !p.exists())
        .unwrap_or(true)
}

/// Parses and validates an `InstalledApp.id` (`<hive>:<view>:<key_name>`) into one of the
/// four whitelisted Uninstall registry parent subkeys and leaf key name.
pub(crate) fn resolve_whitelisted_uninstall_target(
    app: &InstalledApp,
) -> CoreResult<(&'static str, String)> {
    let mut parts = app.id.splitn(3, ':');
    let hive_str = parts.next().unwrap_or("");
    let view_str = parts.next().unwrap_or("");
    let key_name = parts.next().unwrap_or("");

    let hive_matches = matches!(
        (app.hive, hive_str),
        (RegistryHive::Hklm, "hklm") | (RegistryHive::Hkcu, "hkcu")
    );
    let view_matches = matches!(
        (app.view, view_str),
        (RegistryView::Wow64_64, "64") | (RegistryView::Wow64_32, "32")
    );
    if !hive_matches || !view_matches {
        return Err(CoreError::ProtectedTarget {
            target: app.id.clone(),
            reason: "卸载条目标识与注册表根键或视图不一致，已拒绝移除".to_string(),
        });
    }
    if key_name.is_empty()
        || key_name == "."
        || key_name == ".."
        || key_name
            .chars()
            .any(|c| c == '\\' || c == '/' || c == '\0' || c.is_control())
    {
        return Err(CoreError::ProtectedTarget {
            target: app.id.clone(),
            reason: "卸载子键名非法，已拒绝移除".to_string(),
        });
    }

    let parent_subkey = match (app.hive, app.view) {
        (RegistryHive::Hklm, RegistryView::Wow64_64 | RegistryView::Wow64_32) => {
            r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall"
        }
        (RegistryHive::Hkcu, RegistryView::Wow64_64) => {
            r"Software\Microsoft\Windows\CurrentVersion\Uninstall"
        }
        (RegistryHive::Hkcu, RegistryView::Wow64_32) => {
            r"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall"
        }
        (RegistryHive::Hkcr, _) => {
            return Err(CoreError::ProtectedTarget {
                target: app.id.clone(),
                reason: "不支持移除该根键下的卸载项".to_string(),
            });
        }
    };
    Ok((parent_subkey, key_name.to_string()))
}

pub(crate) struct UninstallKeySnapshot {
    pub app_state: InstalledApp,
    pub backup_values: Vec<(Option<String>, crate::cleaner::RegistryBackupValue)>,
    pub backup_subkeys: Vec<DeepRegistrySubkeyBackup>,
}

pub(crate) trait BrokenUninstallKeyBackend {
    fn read_snapshot(
        &self,
        app: &InstalledApp,
        parent_subkey: &str,
        key_name: &str,
    ) -> CoreResult<UninstallKeySnapshot>;

    fn delete_uninstall_key(
        &self,
        hive: RegistryHive,
        view: RegistryView,
        parent_subkey: &str,
        key_name: &str,
    ) -> CoreResult<()>;
}

pub(crate) fn remove_broken_uninstall_entry_with_backend(
    app: &InstalledApp,
    backup_path: &Path,
    env: &dyn EnvProvider,
    backend: &dyn BrokenUninstallKeyBackend,
) -> CoreResult<PathBuf> {
    let (parent_subkey, key_name) = resolve_whitelisted_uninstall_target(app)?;

    if !app.is_broken || !compute_is_broken(app, env) {
        return Err(CoreError::ProtectedTarget {
            target: app.id.clone(),
            reason: "该软件卸载入口仍然有效，严禁直接移除其卸载登记项".to_string(),
        });
    }

    let snap = backend.read_snapshot(app, parent_subkey, &key_name)?;
    if !compute_is_broken(&snap.app_state, env) {
        return Err(CoreError::ProtectedTarget {
            target: app.id.clone(),
            reason: "实时复核发现该卸载项仍存在有效程序或目录，已中止移除".to_string(),
        });
    }

    let full_subkey = format!(r"{parent_subkey}\{key_name}");
    let backup_item = DeepRegistryLeftover {
        id: format!("reg:broken_uninst:{}", app.id),
        hive: app.hive,
        view: app.view,
        subkey: full_subkey,
        value_name: None,
        kind: DeepRegistryLeftoverKind::UninstallKey,
        confidence: LeftoverConfidence::VeryHigh,
        risk_note_zh: "失效卸载登记项移除前备份".to_string(),
        default_visible: true,
        default_selected: true,
        allow_select_all: true,
        backup_values: snap.backup_values,
        backup_subkeys: snap.backup_subkeys,
        evidence_kind: Some(LeftoverEvidenceKind::UninstallRegistry),
        evidence_detail: "失效卸载登记项".to_string(),
    };

    let reg_text = export_deep_leftover_reg_backup(&[&backup_item]);
    if !reg_text.starts_with("Windows Registry Editor Version 5.00\r\n")
        || !reg_text.contains("[HKEY_")
    {
        return Err(CoreError::Snapshot {
            path: backup_path.to_path_buf(),
            reason: "生成的失效卸载项 .reg 备份内容校验失败".to_string(),
        });
    }
    let payload = encode_reg_backup_utf16le_bom(&reg_text);
    if payload.len() <= 2 {
        return Err(CoreError::Snapshot {
            path: backup_path.to_path_buf(),
            reason: "生成的失效卸载项 .reg 备份为空".to_string(),
        });
    }
    atomic_write_bytes(backup_path, &payload)?;
    let meta = fs::metadata(backup_path).map_err(|e| CoreError::Snapshot {
        path: backup_path.to_path_buf(),
        reason: format!("校验 .reg 备份文件失败: {e}"),
    })?;
    if meta.len() <= 2 {
        return Err(CoreError::Snapshot {
            path: backup_path.to_path_buf(),
            reason: "写入的 .reg 备份文件为空".to_string(),
        });
    }
    let header = fs::read(backup_path).map_err(|e| CoreError::Snapshot {
        path: backup_path.to_path_buf(),
        reason: format!("回读校验 .reg 备份文件失败: {e}"),
    })?;
    if !header.starts_with(&[0xFF, 0xFE]) {
        return Err(CoreError::Snapshot {
            path: backup_path.to_path_buf(),
            reason: ".reg 备份文件缺少 UTF-16LE BOM 签名".to_string(),
        });
    }

    backend.delete_uninstall_key(app.hive, app.view, parent_subkey, &key_name)?;
    Ok(backup_path.to_path_buf())
}

/// Safely removes a verified broken `Uninstall` registry entry after atomically exporting
/// and verifying a UTF-16LE BOM `.reg` backup file.
///
/// Re-verifies on the backend that the target resides inside one of the four whitelisted
/// `Uninstall` roots and is STILL broken (non-MSI, uninstall binary missing, and
/// `InstallLocation` empty or missing). Propagates `CoreError::Win32 { code: 5, .. }`
/// verbatim when elevation is required.
pub fn remove_broken_uninstall_entry_with_backup(
    app: &InstalledApp,
    backup_path: &Path,
) -> CoreResult<PathBuf> {
    #[cfg(not(windows))]
    {
        let _ = (app, backup_path);
        Err(CoreError::UnsupportedPlatform(
            "remove_broken_uninstall_entry_with_backup is only supported on Windows",
        ))
    }

    #[cfg(windows)]
    {
        remove_broken_uninstall_entry_with_backend(
            app,
            backup_path,
            &SystemEnvProvider,
            &win32_inventory::WindowsBrokenUninstallKeyBackend,
        )
    }
}

/// Real read-only Windows backend enumerating all 4 physical `Uninstall` views in one pass.
#[cfg(windows)]
#[derive(Debug, Default, Clone, Copy)]
pub struct WindowsUninstallBackend;

#[cfg(windows)]
impl UninstallBackend for WindowsUninstallBackend {
    fn enumerate_installed_apps(&self) -> CoreResult<Vec<InstalledApp>> {
        win32_inventory::enumerate_all_four_views()
    }
}

#[cfg(windows)]
mod win32_inventory {
    use super::*;
    use std::ffi::c_void;
    use std::mem::size_of;
    use std::ptr::{null, null_mut};

    use windows::core::{PCWSTR, PWSTR};
    use windows::Win32::Foundation::{
        ERROR_MORE_DATA, ERROR_NO_MORE_ITEMS, ERROR_SUCCESS, FILETIME,
    };
    use windows::Win32::System::Registry::{
        RegCloseKey, RegDeleteTreeW, RegEnumKeyExW, RegEnumValueW, RegOpenKeyExW,
        RegQueryInfoKeyW, RegQueryValueExW, HKEY, HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE, KEY_READ,
        KEY_WOW64_32KEY, KEY_WOW64_64KEY, KEY_WRITE, REG_DWORD, REG_EXPAND_SZ, REG_SAM_FLAGS,
        REG_SZ, REG_VALUE_TYPE,
    };

    use crate::uninstaller::leftover::win32_reg_helpers::{
        read_all_reg_values, read_recursive_reg_subkeys,
    };

    const TOKEN_QUERY: u32 = 0x0008;
    const TOKEN_USER_CLASS: u32 = 1;

    #[repr(C)]
    struct SidAndAttributes {
        sid: *mut c_void,
        attributes: u32,
    }

    #[repr(C)]
    struct TokenUser {
        user: SidAndAttributes,
    }

    #[link(name = "kernel32")]
    extern "system" {
        fn GetCurrentProcess() -> isize;
        fn CloseHandle(h_object: isize) -> i32;
        fn LocalFree(h_mem: *mut c_void) -> *mut c_void;
    }

    #[link(name = "advapi32")]
    extern "system" {
        fn OpenProcessToken(
            process_handle: isize,
            desired_access: u32,
            token_handle: *mut isize,
        ) -> i32;
        fn GetTokenInformation(
            token_handle: isize,
            token_information_class: u32,
            token_information: *mut c_void,
            token_information_length: u32,
            return_length: *mut u32,
        ) -> i32;
        fn ConvertSidToStringSidW(sid: *mut c_void, string_sid: *mut *mut u16) -> i32;
    }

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

    struct HandleGuard(isize);
    impl Drop for HandleGuard {
        fn drop(&mut self) {
            if self.0 != 0 && self.0 != -1 {
                unsafe {
                    let _ = CloseHandle(self.0);
                }
            }
        }
    }

    struct LocalAllocGuard(*mut u16);
    impl Drop for LocalAllocGuard {
        fn drop(&mut self) {
            if !self.0.is_null() {
                unsafe {
                    let _ = LocalFree(self.0.cast::<c_void>());
                }
            }
        }
    }

    fn to_wide(s: &str) -> Vec<u16> {
        s.encode_utf16().chain(std::iter::once(0)).collect()
    }

    fn read_string(hkey: HKEY, name: &str) -> Option<String> {
        const MAX_UNINSTALL_STR_BYTES: usize = 64 * 1024;
        let name_w = to_wide(name);
        let mut buf = vec![0u8; 512];
        loop {
            let mut len = buf.len() as u32;
            let mut vtype = REG_VALUE_TYPE::default();
            let rc = unsafe {
                RegQueryValueExW(
                    hkey,
                    PCWSTR(name_w.as_ptr()),
                    None,
                    Some(&mut vtype),
                    Some(buf.as_mut_ptr()),
                    Some(&mut len),
                )
            };
            if rc == ERROR_MORE_DATA {
                let next = (len as usize).max(buf.len().saturating_mul(2));
                if next > MAX_UNINSTALL_STR_BYTES || next <= buf.len() {
                    return None;
                }
                buf.resize(next, 0);
                continue;
            }
            if rc != ERROR_SUCCESS || (vtype != REG_SZ && vtype != REG_EXPAND_SZ) {
                return None;
            }
            let valid = (len as usize).min(buf.len());
            let units: Vec<u16> = buf[..valid]
                .as_chunks::<2>()
                .0
                .iter()
                .map(|c| u16::from_le_bytes(*c))
                .take_while(|&u| u != 0)
                .collect();
            let raw = String::from_utf16_lossy(&units);
            let expanded = if vtype == REG_EXPAND_SZ {
                crate::context_menu::metadata::expand_env_vars_with(&raw, &SystemEnvProvider)
            } else {
                raw
            };
            let s = expanded.trim().to_string();
            return (!s.is_empty()).then_some(s);
        }
    }

    fn read_dword(hkey: HKEY, name: &str) -> Option<u32> {
        let name_w = to_wide(name);
        let mut buf = [0u8; 4];
        let mut len = 4u32;
        let mut vtype = REG_VALUE_TYPE::default();
        let rc = unsafe {
            RegQueryValueExW(
                hkey,
                PCWSTR(name_w.as_ptr()),
                None,
                Some(&mut vtype),
                Some(buf.as_mut_ptr()),
                Some(&mut len),
            )
        };
        if rc == ERROR_SUCCESS && vtype == REG_DWORD && len == 4 {
            Some(u32::from_le_bytes(buf))
        } else {
            None
        }
    }

    fn read_last_write_filetime(hkey: HKEY) -> Option<u64> {
        let mut ft = FILETIME::default();
        let rc = unsafe {
            RegQueryInfoKeyW(
                hkey,
                None,
                None,
                None,
                None,
                None,
                None,
                None,
                None,
                None,
                None,
                Some(&mut ft),
            )
        };
        if rc == ERROR_SUCCESS {
            Some(((ft.dwHighDateTime as u64) << 32) | (ft.dwLowDateTime as u64))
        } else {
            None
        }
    }

    fn current_user_sid_string() -> Option<String> {
        let mut raw_token = 0isize;
        let opened = unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut raw_token) };
        if opened == 0 {
            return None;
        }
        let token = HandleGuard(raw_token);
        let mut needed = 0u32;
        let _ = unsafe {
            GetTokenInformation(token.0, TOKEN_USER_CLASS, null_mut(), 0, &mut needed)
        };
        if needed < size_of::<TokenUser>() as u32 || needed > 4096 {
            return None;
        }
        let mut buf = vec![0u8; needed as usize];
        let ok = unsafe {
            GetTokenInformation(
                token.0,
                TOKEN_USER_CLASS,
                buf.as_mut_ptr().cast::<c_void>(),
                needed,
                &mut needed,
            )
        };
        if ok == 0 {
            return None;
        }
        // SAFETY: buffer is sized per `GetTokenInformation` for `TokenUser`.
        let sid_ptr = unsafe { (*(buf.as_ptr().cast::<TokenUser>())).user.sid };
        if sid_ptr.is_null() {
            return None;
        }
        let mut wide_ptr: *mut u16 = null_mut();
        let conv = unsafe { ConvertSidToStringSidW(sid_ptr, &mut wide_ptr) };
        if conv == 0 || wide_ptr.is_null() {
            return None;
        }
        let _guard = LocalAllocGuard(wide_ptr);
        let mut len = 0usize;
        unsafe {
            while len < 256 && *wide_ptr.add(len) != 0 {
                len += 1;
            }
            let slice = std::slice::from_raw_parts(wide_ptr, len);
            let s = String::from_utf16_lossy(slice);
            (!s.is_empty()).then_some(s)
        }
    }

    fn collect_exclusive_msi_component_paths(
        needed_codes: &HashSet<String>,
    ) -> HashMap<String, Vec<PathBuf>> {
        let mut result: HashMap<String, Vec<PathBuf>> = HashMap::new();
        if needed_codes.is_empty() {
            return result;
        }

        let mut sids = vec!["S-1-5-18".to_string()];
        if let Some(user_sid) = current_user_sid_string() {
            if !user_sid.eq_ignore_ascii_case("S-1-5-18") {
                sids.push(user_sid);
            }
        }

        for sid in sids {
            let comp_root = format!(
                r"SOFTWARE\Microsoft\Windows\CurrentVersion\Installer\UserData\{sid}\Components"
            );
            let comp_root_w = to_wide(&comp_root);
            let mut hroot = HKEY::default();
            if unsafe {
                RegOpenKeyExW(
                    HKEY_LOCAL_MACHINE,
                    PCWSTR(comp_root_w.as_ptr()),
                    Some(0),
                    KEY_READ | KEY_WOW64_64KEY,
                    &mut hroot,
                )
            } != ERROR_SUCCESS
            {
                continue;
            }
            let root_guard = KeyGuard(hroot);
            let mut idx = 0u32;
            let mut name_buf = vec![0u16; 260];
            let mut consecutive_errs = 0u32;
            loop {
                let mut name_len = name_buf.len() as u32;
                let rc = unsafe {
                    RegEnumKeyExW(
                        root_guard.0,
                        idx,
                        Some(PWSTR(name_buf.as_mut_ptr())),
                        &mut name_len,
                        None,
                        None,
                        None,
                        None,
                    )
                };
                if rc == ERROR_NO_MORE_ITEMS {
                    break;
                }
                if rc == ERROR_MORE_DATA {
                    if name_buf.len() >= 1024 {
                        idx += 1;
                        consecutive_errs = 0;
                        continue;
                    }
                    name_buf.resize(name_buf.len().saturating_mul(2).min(1024), 0);
                    continue;
                }
                if rc != ERROR_SUCCESS {
                    consecutive_errs += 1;
                    if consecutive_errs >= 64 {
                        break;
                    }
                    idx += 1;
                    continue;
                }
                consecutive_errs = 0;
                idx += 1;
                let comp_code = String::from_utf16_lossy(&name_buf[..name_len as usize]);
                if comp_code.is_empty() {
                    continue;
                }
                let cw = to_wide(&comp_code);
                let mut hcomp = HKEY::default();
                if unsafe {
                    RegOpenKeyExW(
                        root_guard.0,
                        PCWSTR(cw.as_ptr()),
                        Some(0),
                        KEY_READ | KEY_WOW64_64KEY,
                        &mut hcomp,
                    )
                } != ERROR_SUCCESS
                {
                    continue;
                }
                let comp_guard = KeyGuard(hcomp);

                // Shared components have >1 product-code values; inspect up to 2 values so we
                // immediately skip any shared component without truncating long paths.
                let mut v0_name = vec![0u16; 260];
                let mut v0_data = vec![0u8; 4096];
                let mut v0_len;
                let mut v0_dlen;
                let mut v0_type = 0u32;
                let r0 = loop {
                    v0_len = v0_name.len() as u32;
                    v0_dlen = v0_data.len() as u32;
                    let rc0 = unsafe {
                        RegEnumValueW(
                            comp_guard.0,
                            0,
                            Some(PWSTR(v0_name.as_mut_ptr())),
                            &mut v0_len,
                            None,
                            Some(&mut v0_type),
                            Some(v0_data.as_mut_ptr()),
                            Some(&mut v0_dlen),
                        )
                    };
                    if rc0 == ERROR_MORE_DATA {
                        const MAX_COMP_DATA_BYTES: usize = 64 * 1024;
                        let need_data = v0_dlen as usize;
                        if need_data > v0_data.len() && v0_data.len() < MAX_COMP_DATA_BYTES {
                            let next = need_data
                                .max(v0_data.len().saturating_mul(2))
                                .min(MAX_COMP_DATA_BYTES);
                            v0_data.resize(next, 0);
                            continue;
                        }
                        if v0_name.len() < 1024 {
                            let next_name = v0_name.len().saturating_mul(2).min(1024);
                            v0_name.resize(next_name, 0);
                            continue;
                        }
                    }
                    break rc0;
                };
                if r0 != ERROR_SUCCESS {
                    continue;
                }

                // Skip shared component if a second value exists.
                let mut v1_name = vec![0u16; 260];
                let mut v1_len = v1_name.len() as u32;
                let r1 = unsafe {
                    RegEnumValueW(
                        comp_guard.0,
                        1,
                        Some(PWSTR(v1_name.as_mut_ptr())),
                        &mut v1_len,
                        None,
                        None,
                        None,
                        None,
                    )
                };
                if r1 != ERROR_NO_MORE_ITEMS {
                    continue;
                }

                let prod_code =
                    String::from_utf16_lossy(&v0_name[..v0_len as usize]).to_ascii_uppercase();
                if !needed_codes.contains(&prod_code) {
                    continue;
                }
                if REG_VALUE_TYPE(v0_type) != REG_SZ && REG_VALUE_TYPE(v0_type) != REG_EXPAND_SZ {
                    continue;
                }
                let valid = (v0_dlen as usize).min(v0_data.len());
                let units: Vec<u16> = v0_data[..valid]
                    .as_chunks::<2>()
                    .0
                    .iter()
                    .map(|c| u16::from_le_bytes(*c))
                    .take_while(|&u| u != 0)
                    .collect();
                let raw_path = String::from_utf16_lossy(&units);
                let expanded_path = if REG_VALUE_TYPE(v0_type) == REG_EXPAND_SZ {
                    crate::context_menu::metadata::expand_env_vars_with(
                        &raw_path,
                        &SystemEnvProvider,
                    )
                } else {
                    raw_path
                };
                let path_str = expanded_path.trim().to_string();
                if is_absolute_local_drive_path(&path_str) {
                    result
                        .entry(prod_code)
                        .or_default()
                        .push(PathBuf::from(path_str));
                }
            }
        }
        let _ = null::<u8>();
        result
    }

    fn read_app_from_open_key(
        hkey: HKEY,
        hive: RegistryHive,
        view: RegistryView,
        key_name: &str,
        skip_filtered: bool,
    ) -> Option<InstalledApp> {
        let system_component = read_dword(hkey, "SystemComponent");
        let parent_key_name = read_string(hkey, "ParentKeyName");
        let release_type = read_string(hkey, "ReleaseType");
        if skip_filtered
            && should_skip_uninstall_entry(
                system_component,
                parent_key_name.as_deref(),
                release_type.as_deref(),
            )
        {
            return None;
        }
        let display_name = read_string(hkey, "DisplayName")?;
        let display_version = read_string(hkey, "DisplayVersion");
        let publisher = read_string(hkey, "Publisher");
        let uninstall_string = read_string(hkey, "UninstallString");
        let quiet_uninstall_string = read_string(hkey, "QuietUninstallString");
        let install_location = read_string(hkey, "InstallLocation").map(PathBuf::from);
        let display_icon = read_string(hkey, "DisplayIcon");
        let raw_install_date = read_string(hkey, "InstallDate");
        let last_write_ft = read_last_write_filetime(hkey);
        let (install_date, install_date_unix) =
            parse_install_date(raw_install_date.as_deref(), last_write_ft);
        let estimated_size_kb = read_dword(hkey, "EstimatedSize").map(u64::from);
        let is_windows_installer = read_dword(hkey, "WindowsInstaller") == Some(1);
        let url_info_about = read_string(hkey, "URLInfoAbout");

        let installer_type = detect_installer_type_for_entry(
            is_windows_installer,
            uninstall_string.as_deref(),
            quiet_uninstall_string.as_deref(),
            key_name,
            &SystemEnvProvider,
        );

        let id = format!(
            "{}:{}:{key_name}",
            match hive {
                RegistryHive::Hkcu => "hkcu",
                RegistryHive::Hklm => "hklm",
                RegistryHive::Hkcr => "hkcr",
            },
            match view {
                RegistryView::Wow64_64 => "64",
                RegistryView::Wow64_32 => "32",
            }
        );

        Some(InstalledApp {
            id,
            display_name,
            display_version,
            publisher,
            install_location,
            uninstall_string,
            quiet_uninstall_string,
            installer_type,
            hive,
            view,
            estimated_size_kb,
            display_icon,
            install_date,
            install_date_unix,
            is_broken: false,
            install_location_inferred: false,
            is_windows_installer,
            url_info_about,
        })
    }

    pub(crate) fn enumerate_all_four_views() -> CoreResult<Vec<InstalledApp>> {
        let roots: &[(RegistryHive, HKEY, RegistryView, u32, &str)] = &[
            (
                RegistryHive::Hklm,
                HKEY_LOCAL_MACHINE,
                RegistryView::Wow64_64,
                KEY_WOW64_64KEY.0,
                r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall",
            ),
            (
                RegistryHive::Hklm,
                HKEY_LOCAL_MACHINE,
                RegistryView::Wow64_32,
                KEY_WOW64_32KEY.0,
                r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall",
            ),
            (
                RegistryHive::Hkcu,
                HKEY_CURRENT_USER,
                RegistryView::Wow64_64,
                KEY_WOW64_64KEY.0,
                r"Software\Microsoft\Windows\CurrentVersion\Uninstall",
            ),
            (
                RegistryHive::Hkcu,
                HKEY_CURRENT_USER,
                RegistryView::Wow64_32,
                KEY_WOW64_64KEY.0,
                r"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall",
            ),
        ];

        let mut apps = Vec::new();
        for &(hive, root, view, wow, subkey) in roots {
            let subkey_w = to_wide(subkey);
            let mut hkey = HKEY::default();
            let rc = unsafe {
                RegOpenKeyExW(
                    root,
                    PCWSTR(subkey_w.as_ptr()),
                    Some(0),
                    KEY_READ | REG_SAM_FLAGS(wow),
                    &mut hkey,
                )
            };
            if rc != ERROR_SUCCESS {
                continue;
            }
            let guard = KeyGuard(hkey);

            let mut index = 0u32;
            let mut name_buf = vec![0u16; 256];
            let mut consecutive_errs = 0u32;
            loop {
                let mut name_len = name_buf.len() as u32;
                let erc = unsafe {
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
                if erc == ERROR_NO_MORE_ITEMS {
                    break;
                }
                if erc == ERROR_MORE_DATA {
                    if name_buf.len() >= 1024 {
                        index += 1;
                        consecutive_errs = 0;
                        continue;
                    }
                    name_buf.resize(name_buf.len().saturating_mul(2).min(1024), 0);
                    continue;
                }
                if erc != ERROR_SUCCESS {
                    consecutive_errs += 1;
                    if consecutive_errs >= 64 {
                        break;
                    }
                    index += 1;
                    continue;
                }
                consecutive_errs = 0;
                index += 1;
                let key_name = String::from_utf16_lossy(&name_buf[..name_len as usize]);
                let child_subkey = to_wide(&format!("{subkey}\\{key_name}"));
                let mut child_hkey = HKEY::default();
                let crc = unsafe {
                    RegOpenKeyExW(
                        root,
                        PCWSTR(child_subkey.as_ptr()),
                        Some(0),
                        KEY_READ | REG_SAM_FLAGS(wow),
                        &mut child_hkey,
                    )
                };
                if crc != ERROR_SUCCESS {
                    continue;
                }
                let child_guard = KeyGuard(child_hkey);
                if let Some(app) = read_app_from_open_key(child_guard.0, hive, view, &key_name, true)
                {
                    apps.push(app);
                }
            }
        }

        let mut apps = deduplicate_installed_apps(apps);
        let safety = SafetyContext::from_system();

        // Channel 1: MSI component table inference for missing InstallLocation.
        let mut needed_msi_codes = HashSet::new();
        let mut idx_to_compressed: HashMap<usize, String> = HashMap::new();
        for (i, app) in apps.iter().enumerate() {
            if app.install_location.is_some() {
                continue;
            }
            let key_name = app.id.splitn(3, ':').nth(2).unwrap_or("");
            if let Some(code) = compress_msi_guid(key_name) {
                if app.is_windows_installer || key_name.trim().starts_with('{') {
                    needed_msi_codes.insert(code.clone());
                    idx_to_compressed.insert(i, code);
                }
            }
        }

        if !needed_msi_codes.is_empty() {
            let comp_map = collect_exclusive_msi_component_paths(&needed_msi_codes);
            let snapshot = apps.clone();
            for (i, code) in idx_to_compressed {
                if let Some(paths) = comp_map.get(&code) {
                    let others: Vec<InstalledApp> = snapshot
                        .iter()
                        .enumerate()
                        .filter(|(j, _)| *j != i)
                        .map(|(_, a)| a.clone())
                        .collect();
                    if let Some(inferred) =
                        infer_install_location_channel1_from_paths(paths, &others, &safety)
                    {
                        if inferred.is_dir() {
                            apps[i].install_location = Some(inferred);
                            apps[i].install_location_inferred = true;
                        }
                    }
                }
            }
        }

        // Channel 2: Non-MSI uninstall / DisplayIcon parent dir inference.
        let snapshot_after_c1 = apps.clone();
        for (i, app) in apps.iter_mut().enumerate() {
            if app.install_location.is_some() {
                continue;
            }
            let others: Vec<InstalledApp> = snapshot_after_c1
                .iter()
                .enumerate()
                .filter(|(j, _)| *j != i)
                .map(|(_, a)| a.clone())
                .collect();
            if let Some(inferred) =
                infer_install_location_channel2(app, &others, &SystemEnvProvider, &safety)
            {
                if inferred.is_dir() {
                    app.install_location = Some(inferred);
                    app.install_location_inferred = true;
                }
            }
        }

        for app in &mut apps {
            app.is_broken = compute_is_broken(app, &SystemEnvProvider);
        }

        apps.sort_by(|a, b| {
            a.display_name
                .to_ascii_lowercase()
                .cmp(&b.display_name.to_ascii_lowercase())
                .then_with(|| a.id.cmp(&b.id))
        });
        Ok(apps)
    }

    pub(crate) struct WindowsBrokenUninstallKeyBackend;

    impl BrokenUninstallKeyBackend for WindowsBrokenUninstallKeyBackend {
        fn read_snapshot(
            &self,
            app: &InstalledApp,
            parent_subkey: &str,
            key_name: &str,
        ) -> CoreResult<UninstallKeySnapshot> {
            let root = match app.hive {
                RegistryHive::Hkcu => HKEY_CURRENT_USER,
                RegistryHive::Hklm => HKEY_LOCAL_MACHINE,
                RegistryHive::Hkcr => {
                    return Err(CoreError::ProtectedTarget {
                        target: app.id.clone(),
                        reason: "不支持的注册表根键".to_string(),
                    });
                }
            };
            let wow = match (app.hive, app.view) {
                (RegistryHive::Hklm, RegistryView::Wow64_32) => KEY_WOW64_32KEY.0,
                _ => KEY_WOW64_64KEY.0,
            };
            let full_sub = format!(r"{parent_subkey}\{key_name}");
            let sw = to_wide(&full_sub);
            let mut hkey = HKEY::default();
            let rc = unsafe {
                RegOpenKeyExW(
                    root,
                    PCWSTR(sw.as_ptr()),
                    Some(0),
                    KEY_READ | REG_SAM_FLAGS(wow),
                    &mut hkey,
                )
            };
            if rc != ERROR_SUCCESS {
                return Err(CoreError::Win32 {
                    api: "RegOpenKeyExW",
                    code: rc.0,
                    message: format!("打开失效卸载项「{key_name}」失败"),
                });
            }
            let guard = KeyGuard(hkey);
            let app_state = read_app_from_open_key(guard.0, app.hive, app.view, key_name, false)
                .ok_or_else(|| {
                    CoreError::NotFound(format!("未读取到卸载项「{key_name}」的 DisplayName"))
                })?;
            let backup_values = read_all_reg_values(guard.0)?;
            let mut backup_subkeys = Vec::new();
            read_recursive_reg_subkeys(guard.0, "", 0, wow, &mut backup_subkeys)?;
            Ok(UninstallKeySnapshot {
                app_state,
                backup_values,
                backup_subkeys,
            })
        }

        fn delete_uninstall_key(
            &self,
            hive: RegistryHive,
            view: RegistryView,
            parent_subkey: &str,
            key_name: &str,
        ) -> CoreResult<()> {
            let root = match hive {
                RegistryHive::Hkcu => HKEY_CURRENT_USER,
                RegistryHive::Hklm => HKEY_LOCAL_MACHINE,
                RegistryHive::Hkcr => {
                    return Err(CoreError::ProtectedTarget {
                        target: key_name.to_string(),
                        reason: "不支持的注册表根键".to_string(),
                    });
                }
            };
            let wow = match (hive, view) {
                (RegistryHive::Hklm, RegistryView::Wow64_32) => KEY_WOW64_32KEY.0,
                _ => KEY_WOW64_64KEY.0,
            };
            let pw = to_wide(parent_subkey);
            let mut hparent = HKEY::default();
            let rc = unsafe {
                RegOpenKeyExW(
                    root,
                    PCWSTR(pw.as_ptr()),
                    Some(0),
                    KEY_WRITE | REG_SAM_FLAGS(wow),
                    &mut hparent,
                )
            };
            if rc != ERROR_SUCCESS {
                return Err(CoreError::Win32 {
                    api: "RegOpenKeyExW",
                    code: rc.0,
                    message: format!("打开卸载注册表父键失败（Win32 {}）", rc.0),
                });
            }
            let guard = KeyGuard(hparent);
            let cw = to_wide(key_name);
            let drc = unsafe { RegDeleteTreeW(guard.0, PCWSTR(cw.as_ptr())) };
            if drc != ERROR_SUCCESS {
                return Err(CoreError::Win32 {
                    api: "RegDeleteTreeW",
                    code: drc.0,
                    message: format!("删除失效卸载子键「{key_name}」失败（Win32 {}）", drc.0),
                });
            }
            Ok(())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cleaner::RegistryBackupValue;
    use crate::safety::MapEnvProvider;
    use crate::uninstaller::InstallerType;
    use std::sync::{Arc, Mutex};

    fn make_app(id: &str, name: &str, hive: RegistryHive, view: RegistryView) -> InstalledApp {
        InstalledApp {
            id: id.to_string(),
            display_name: name.to_string(),
            display_version: Some("1.0.0".to_string()),
            publisher: None,
            install_location: None,
            uninstall_string: None,
            quiet_uninstall_string: None,
            installer_type: InstallerType::Unknown,
            hive,
            view,
            estimated_size_kb: None,
            display_icon: None,
            install_date: None,
            install_date_unix: None,
            is_broken: false,
            install_location_inferred: false,
            is_windows_installer: false,
            url_info_about: None,
        }
    }

    #[test]
    fn compresses_standard_msi_guids_and_rejects_invalid_inputs() {
        assert_eq!(
            compress_msi_guid("{90160000-0011-0000-0000-0000000FF1CE}").as_deref(),
            Some("00006109110000000000000000F01FEC")
        );
        assert_eq!(
            compress_msi_guid("{12345678-9abc-def0-1234-56789abcdef0}").as_deref(),
            Some("87654321CBA90FED21436587A9CBED0F")
        );
        assert_eq!(
            compress_msi_guid("12345678-9ABC-DEF0-1234-56789ABCDEF0").as_deref(),
            Some("87654321CBA90FED21436587A9CBED0F")
        );
        assert!(compress_msi_guid("not-a-guid").is_none());
        assert!(compress_msi_guid("{12345678-9ABC-DEF0-1234-ZZZZZZZZZZZZ}").is_none());
    }

    #[test]
    fn filters_system_components_and_patch_updates() {
        assert!(should_skip_uninstall_entry(Some(1), None, None));
        assert!(should_skip_uninstall_entry(Some(0), Some("ParentSuite"), None));
        assert!(should_skip_uninstall_entry(None, None, Some("Update")));
        assert!(should_skip_uninstall_entry(None, None, Some("hotfix")));
        assert!(should_skip_uninstall_entry(None, None, Some("Security Update")));
        assert!(!should_skip_uninstall_entry(Some(0), Some("  "), Some("Application")));
    }

    #[test]
    fn normalizes_install_date_and_falls_back_to_filetime() {
        assert_eq!(
            parse_install_date(Some("20250315"), None),
            (Some("2025-03-15".to_string()), ymd_to_unix_secs(2025, 3, 15))
        );
        assert_eq!(
            parse_install_date(Some("2024-02-29"), None),
            (Some("2024-02-29".to_string()), ymd_to_unix_secs(2024, 2, 29))
        );
        // Invalid calendar date (2023 is not a leap year) falls back to `ftLastWriteTime`.
        let sample_unix = ymd_to_unix_secs(2026, 1, 10).unwrap();
        let sample_ft = FILETIME_UNIX_EPOCH_TICKS + sample_unix * FILETIME_TICKS_PER_SEC;
        assert_eq!(
            parse_install_date(Some("20230229"), Some(sample_ft)),
            (Some("2026-01-10".to_string()), Some(sample_unix))
        );
        assert_eq!(
            parse_install_date(Some("invalid"), Some(sample_ft)),
            (Some("2026-01-10".to_string()), Some(sample_unix))
        );
        assert_eq!(parse_install_date(None, None), (None, None));
    }

    #[test]
    fn deduplicates_four_views_with_normalized_uninstall_string() {
        let mut a32 = make_app("hkcu:32:demo", "DemoTool", RegistryHive::Hkcu, RegistryView::Wow64_32);
        a32.uninstall_string = Some(r#"  "C:/Apps/Demo/uninst.exe"   /S  "#.to_string());

        let mut a64 = make_app("hklm:64:demo", "DemoTool", RegistryHive::Hklm, RegistryView::Wow64_64);
        a64.uninstall_string = Some(r"C:\Apps\Demo\uninst.exe /s".to_string());
        a64.publisher = Some("DemoCorp".to_string());
        a64.install_location = Some(PathBuf::from(r"C:\Apps\Demo"));
        a64.quiet_uninstall_string = Some(r"C:\Apps\Demo\uninst.exe /S".to_string());
        a64.estimated_size_kb = Some(1024);

        let dedup = deduplicate_installed_apps(vec![a32, a64.clone()]);
        assert_eq!(dedup.len(), 1);
        assert_eq!(dedup[0].id, a64.id);
    }

    #[test]
    fn never_infers_generic_or_system_roots_and_infers_exclusive_app_dirs() {
        let dir = tempfile::tempdir().unwrap();
        let pf = dir.path().join("Program Files");
        let app_dir = pf.join("UniqueSuite");
        let temp_dir = dir.path().join("Temp");
        let temp_sub = temp_dir.join("UniqueSuite");
        fs::create_dir_all(&app_dir).unwrap();
        fs::create_dir_all(&temp_sub).unwrap();

        let mut env = MapEnvProvider::new();
        env.insert("TEMP", temp_dir.to_string_lossy().into_owned())
            .insert("TMP", temp_dir.to_string_lossy().into_owned());
        let safety = SafetyContext::from_env(&env);

        // Generic `Program Files` must NEVER be inferred from Channel 1.
        assert!(infer_install_location_channel1_from_paths(
            &[pf.join("a.exe"), pf.join("b.exe")],
            &[],
            &safety
        )
        .is_none());
        assert!(infer_install_location_channel1_from_paths(
            &[PathBuf::from(r"C:\Program Files\foo.exe")],
            &[],
            &safety
        )
        .is_none());
        // Temp dir must NEVER be inferred (both explicit %TEMP% and fallback AppData\Local\Temp).
        assert!(infer_install_location_channel1_from_paths(
            &[temp_sub.join("a.exe")],
            &[],
            &safety
        )
        .is_none());
        let empty_env_safety = SafetyContext::from_env(&MapEnvProvider::new());
        assert!(infer_install_location_channel1_from_paths(
            &[app_dir.join("a.exe")],
            &[],
            &empty_env_safety
        )
        .is_none());
        // Exclusive app dir IS inferred via Channel 1.
        let inferred_c1 = infer_install_location_channel1_from_paths(
            &[
                app_dir.join("bin").join("app.exe"),
                app_dir.join("lib").join("core.dll"),
            ],
            &[],
            &safety,
        );
        assert_eq!(inferred_c1, Some(app_dir.clone()));

        // Channel 2 matches dir name against normalized app name and blocks generic/shared dirs.
        let mut app = make_app(
            "hklm:64:UniqueSuite",
            "UniqueSuite 2.4.0 (x64)",
            RegistryHive::Hklm,
            RegistryView::Wow64_64,
        );
        app.uninstall_string = Some(format!(
            r#""{}" /S"#,
            app_dir.join("uninst.exe").display()
        ));
        assert_eq!(
            infer_install_location_channel2(&app, &[], &env, &safety),
            Some(app_dir.clone())
        );

        let mut generic_app = app.clone();
        generic_app.uninstall_string = Some(r#""C:\Program Files\uninst.exe" /S"#.to_string());
        assert!(infer_install_location_channel2(&generic_app, &[], &env, &safety).is_none());

        // Shared with another app -> rejected.
        let mut sibling = make_app("hklm:64:Sib", "Sibling", RegistryHive::Hklm, RegistryView::Wow64_64);
        sibling.install_location = Some(app_dir);
        assert!(infer_install_location_channel2(&app, &[sibling], &env, &safety).is_none());
    }

    #[test]
    fn remove_broken_entry_rejects_healthy_apps_backs_up_reg_and_propagates_code5() {
        struct MockBrokenBackend {
            live_app: InstalledApp,
            deleted: Arc<Mutex<Vec<String>>>,
            fail_code5: bool,
        }
        impl BrokenUninstallKeyBackend for MockBrokenBackend {
            fn read_snapshot(
                &self,
                _app: &InstalledApp,
                _parent_subkey: &str,
                _key_name: &str,
            ) -> CoreResult<UninstallKeySnapshot> {
                Ok(UninstallKeySnapshot {
                    app_state: self.live_app.clone(),
                    backup_values: vec![(
                        Some("DisplayName".to_string()),
                        RegistryBackupValue::String(self.live_app.display_name.clone()),
                    )],
                    backup_subkeys: Vec::new(),
                })
            }
            fn delete_uninstall_key(
                &self,
                _hive: RegistryHive,
                _view: RegistryView,
                parent_subkey: &str,
                key_name: &str,
            ) -> CoreResult<()> {
                if self.fail_code5 {
                    return Err(CoreError::Win32 {
                        api: "RegDeleteTreeW",
                        code: 5,
                        message: "Access is denied".to_string(),
                    });
                }
                self.deleted
                    .lock()
                    .unwrap()
                    .push(format!(r"{parent_subkey}\{key_name}"));
                Ok(())
            }
        }

        let dir = tempfile::tempdir().unwrap();
        let live_exe = dir.path().join("still_here.exe");
        fs::write(&live_exe, b"exe").unwrap();
        let env = MapEnvProvider::new();

        // 1. Healthy installed app MUST be rejected even if caller sets `is_broken = true`.
        let mut healthy = make_app(
            "hkcu:64:Healthy",
            "Healthy",
            RegistryHive::Hkcu,
            RegistryView::Wow64_64,
        );
        healthy.uninstall_string = Some(live_exe.to_string_lossy().into_owned());
        healthy.is_broken = true;
        let mock_healthy = MockBrokenBackend {
            live_app: healthy.clone(),
            deleted: Arc::new(Mutex::new(Vec::new())),
            fail_code5: false,
        };
        let bak_healthy = dir.path().join("healthy.reg");
        assert!(matches!(
            remove_broken_uninstall_entry_with_backend(&healthy, &bak_healthy, &env, &mock_healthy),
            Err(CoreError::ProtectedTarget { .. })
        ));
        assert!(!bak_healthy.exists());
        assert!(mock_healthy.deleted.lock().unwrap().is_empty());

        // 2. Broken HKCU-32 entry exports valid UTF-16LE BOM backup before deleting.
        let mut broken = make_app(
            "hkcu:32:GhostApp",
            "GhostApp",
            RegistryHive::Hkcu,
            RegistryView::Wow64_32,
        );
        broken.uninstall_string = Some(
            dir.path()
                .join("missing_uninst.exe")
                .to_string_lossy()
                .into_owned(),
        );
        broken.is_broken = true;
        let deleted_log = Arc::new(Mutex::new(Vec::new()));
        let mock_broken = MockBrokenBackend {
            live_app: broken.clone(),
            deleted: Arc::clone(&deleted_log),
            fail_code5: false,
        };
        let bak_ok = dir.path().join("ghost.reg");
        let out = remove_broken_uninstall_entry_with_backend(&broken, &bak_ok, &env, &mock_broken)
            .unwrap();
        assert_eq!(out, bak_ok);
        let raw = fs::read(&bak_ok).unwrap();
        assert!(raw.starts_with(&[0xFF, 0xFE]));
        let text = String::from_utf16_lossy(
            &raw[2..]
                .as_chunks::<2>()
                .0
                .iter()
                .map(|c| u16::from_le_bytes(*c))
                .collect::<Vec<_>>(),
        );
        assert!(text.contains(
            r"[HKEY_CURRENT_USER\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\GhostApp]"
        ));
        assert_eq!(
            *deleted_log.lock().unwrap(),
            vec![r"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\GhostApp"]
        );

        // 3. Access denied propagates `Win32 { code: 5 }`.
        let mock_denied = MockBrokenBackend {
            live_app: broken.clone(),
            deleted: Arc::new(Mutex::new(Vec::new())),
            fail_code5: true,
        };
        let err = remove_broken_uninstall_entry_with_backend(
            &broken,
            &dir.path().join("denied.reg"),
            &env,
            &mock_denied,
        )
        .unwrap_err();
        assert!(matches!(err, CoreError::Win32 { code: 5, .. }));
        assert_eq!(err.code(), "PERMISSION_DENIED");
    }
}
