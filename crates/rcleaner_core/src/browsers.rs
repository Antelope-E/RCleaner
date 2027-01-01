//! Strictly read-only Chromium browser extension inventory and running-state detection.
//!
//! This module intentionally exposes no mutation capabilities for browser preferences,
//! integrity MACs, enterprise policies, or extension files.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::error::CoreResult;

/// Supported Chromium-family browser identifiers.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BrowserKind {
    Chrome,
    Edge,
    Brave,
    ChromiumOther(String),
}

impl BrowserKind {
    pub fn executable_names(&self) -> Vec<&str> {
        match self {
            BrowserKind::Chrome => vec!["chrome.exe"],
            BrowserKind::Edge => vec!["msedge.exe"],
            BrowserKind::Brave => vec!["brave.exe"],
            BrowserKind::ChromiumOther(name) => match name.trim().to_ascii_lowercase().as_str() {
                "firefox" | "firefox.exe" | "mozilla firefox" => vec!["firefox.exe"],
                "opera" | "opera.exe" | "opera gx" | "opera stable" | "opera gx stable" => {
                    vec!["opera.exe"]
                }
                "vivaldi" | "vivaldi.exe" => vec!["vivaldi.exe"],
                "qqbrowser" | "qqbrowser.exe" | "qq浏览器" | "qq 浏览器" => vec!["qqbrowser.exe"],
                "360se" | "360se.exe" | "360se6" | "360安全浏览器" => vec!["360se.exe"],
                "360chrome" | "360chrome.exe" | "360chromex" | "360chromex.exe"
                | "360极速浏览器" => vec!["360chrome.exe", "360chromex.exe"],
                "sogouexplorer" | "sogouexplorer.exe" | "搜狗浏览器" | "搜狗高速浏览器" => {
                    vec!["sogouexplorer.exe"]
                }
                _ => vec![name.as_str()],
            },
        }
    }

    pub fn display_name(&self) -> &str {
        match self {
            BrowserKind::Chrome => "Google Chrome",
            BrowserKind::Edge => "Microsoft Edge",
            BrowserKind::Brave => "Brave",
            BrowserKind::ChromiumOther(name) => match name.trim().to_ascii_lowercase().as_str() {
                "firefox" | "firefox.exe" | "mozilla firefox" => "Mozilla Firefox",
                "opera" | "opera.exe" | "opera gx" | "opera stable" | "opera gx stable" => "Opera",
                "vivaldi" | "vivaldi.exe" => "Vivaldi",
                "qqbrowser" | "qqbrowser.exe" | "qq浏览器" | "qq 浏览器" => "QQBrowser",
                "360se" | "360se.exe" | "360se6" | "360安全浏览器" => "360安全浏览器",
                "360chrome" | "360chrome.exe" | "360chromex" | "360chromex.exe"
                | "360极速浏览器" => "360极速浏览器",
                "sogouexplorer" | "sogouexplorer.exe" | "搜狗浏览器" | "搜狗高速浏览器" => {
                    "搜狗浏览器"
                }
                _ => name.as_str(),
            },
        }
    }

    /// Returns the full list of supported desktop browser kinds for running-state checks.
    pub fn all_running_check_kinds() -> Vec<BrowserKind> {
        vec![
            BrowserKind::Chrome,
            BrowserKind::Edge,
            BrowserKind::Brave,
            BrowserKind::ChromiumOther("Firefox".to_string()),
            BrowserKind::ChromiumOther("Opera".to_string()),
            BrowserKind::ChromiumOther("Vivaldi".to_string()),
            BrowserKind::ChromiumOther("QQBrowser".to_string()),
            BrowserKind::ChromiumOther("360se".to_string()),
            BrowserKind::ChromiumOther("360chrome".to_string()),
            BrowserKind::ChromiumOther("SogouExplorer".to_string()),
        ]
    }
}

/// Read-only metadata extracted for a single installed Chromium extension.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExtensionInfo {
    pub browser: BrowserKind,
    pub id: String,
    pub name: String,
    pub version: String,
    pub enabled: bool,
    pub disable_reasons: u64,
    pub path: PathBuf,
    pub manifest_missing: bool,
    pub warning: Option<String>,
}

/// Snapshot of whether a browser executable is currently running.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BrowserRunningStatus {
    pub browser: BrowserKind,
    pub is_running: bool,
    pub matched_process_names: Vec<String>,
}

/// Read-only process list query trait used to detect running browser executables.
pub trait BrowserProcessInspector: Send + Sync {
    fn list_running_process_names(&self) -> CoreResult<Vec<String>>;
}

/// In-memory mock process inspector for tests.
#[derive(Debug, Default, Clone)]
pub struct MockBrowserProcessInspector {
    pub process_names: Vec<String>,
}

impl BrowserProcessInspector for MockBrowserProcessInspector {
    fn list_running_process_names(&self) -> CoreResult<Vec<String>> {
        Ok(self.process_names.clone())
    }
}

/// Read-only Windows process enumerator backed by `CreateToolhelp32Snapshot`.
#[cfg(windows)]
#[derive(Debug, Default, Clone, Copy)]
pub struct WindowsBrowserProcessInspector;

#[cfg(windows)]
impl BrowserProcessInspector for WindowsBrowserProcessInspector {
    fn list_running_process_names(&self) -> CoreResult<Vec<String>> {
        use windows::Win32::Foundation::{CloseHandle, HANDLE};
        use windows::Win32::System::Diagnostics::ToolHelp::{
            CreateToolhelp32Snapshot, Process32FirstW, Process32NextW, PROCESSENTRY32W,
            TH32CS_SNAPPROCESS,
        };

        struct SnapshotGuard(HANDLE);
        impl Drop for SnapshotGuard {
            fn drop(&mut self) {
                if !self.0.is_invalid() {
                    // SAFETY: valid snapshot handle owned by this guard.
                    unsafe {
                        let _ = CloseHandle(self.0);
                    }
                }
            }
        }

        // SAFETY: creating a read-only process snapshot with pid 0.
        let handle = unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0) }.map_err(|e| {
            crate::error::CoreError::Win32 {
                api: "CreateToolhelp32Snapshot",
                code: e.code().0 as u32,
                message: e.message(),
            }
        })?;
        let guard = SnapshotGuard(handle);

        let mut names = Vec::new();
        let mut entry = PROCESSENTRY32W {
            dwSize: std::mem::size_of::<PROCESSENTRY32W>() as u32,
            ..Default::default()
        };

        // SAFETY: `dwSize` is initialized and `guard.0` is a valid snapshot handle.
        let first_ok = unsafe { Process32FirstW(guard.0, &mut entry) }.is_ok();
        if first_ok {
            loop {
                let len = entry
                    .szExeFile
                    .iter()
                    .position(|&u| u == 0)
                    .unwrap_or(entry.szExeFile.len());
                names.push(String::from_utf16_lossy(&entry.szExeFile[..len]));
                // SAFETY: iterating within the valid snapshot handle.
                if unsafe { Process32NextW(guard.0, &mut entry) }.is_err() {
                    break;
                }
            }
        }

        Ok(names)
    }
}

/// High-level read-only browser inspector interface.
pub trait BrowserInspector: Send + Sync {
    fn inspect_profile(
        &self,
        browser: BrowserKind,
        profile_dir: &Path,
    ) -> CoreResult<Vec<ExtensionInfo>>;

    fn running_status(&self, browsers: &[BrowserKind]) -> CoreResult<Vec<BrowserRunningStatus>>;
}

/// Default read-only inspector implementation parameterized over a process enumerator.
#[derive(Debug, Clone)]
pub struct DefaultBrowserInspector<P> {
    process_inspector: P,
}

impl<P: BrowserProcessInspector> DefaultBrowserInspector<P> {
    pub fn new(process_inspector: P) -> Self {
        Self { process_inspector }
    }
}

impl<P: BrowserProcessInspector> BrowserInspector for DefaultBrowserInspector<P> {
    fn inspect_profile(
        &self,
        browser: BrowserKind,
        profile_dir: &Path,
    ) -> CoreResult<Vec<ExtensionInfo>> {
        inspect_chromium_profile(browser, profile_dir)
    }

    fn running_status(&self, browsers: &[BrowserKind]) -> CoreResult<Vec<BrowserRunningStatus>> {
        detect_browser_running_status(browsers, &self.process_inspector)
    }
}

/// Checks whether each requested browser has any running matching executable.
pub fn detect_browser_running_status(
    browsers: &[BrowserKind],
    inspector: &dyn BrowserProcessInspector,
) -> CoreResult<Vec<BrowserRunningStatus>> {
    let running = inspector.list_running_process_names()?;
    let running_lower: BTreeSet<String> =
        running.into_iter().map(|n| n.to_ascii_lowercase()).collect();

    Ok(browsers
        .iter()
        .map(|browser| {
            let matched_process_names: Vec<String> = browser
                .executable_names()
                .into_iter()
                .filter(|exe| {
                    let low = exe.to_ascii_lowercase();
                    running_lower.contains(&low)
                        || (!low.ends_with(".exe") && running_lower.contains(&format!("{low}.exe")))
                })
                .map(|s| s.to_string())
                .collect();
            BrowserRunningStatus {
                browser: browser.clone(),
                is_running: !matched_process_names.is_empty(),
                matched_process_names,
            }
        })
        .collect())
}

#[derive(Debug, Default)]
struct PrefExtensionState {
    state_val: Option<i64>,
    enabled: bool,
    disable_reasons: u64,
    relative_or_abs_path: Option<String>,
    inline_name: Option<String>,
    inline_version: Option<String>,
}

const MAX_MANIFEST_JSON_BYTES: u64 = 2 * 1024 * 1024;
const MAX_PREFERENCES_JSON_BYTES: u64 = 16 * 1024 * 1024;

fn has_parent_traversal(path: &Path) -> bool {
    path.components()
        .any(|c| matches!(c, std::path::Component::ParentDir))
        || path
            .to_string_lossy()
            .split(['\\', '/'])
            .any(|seg| seg == "..")
}

/// Strictly read-only parser for Chromium `Preferences`, `Secure Preferences`, and `Extensions/<id>/<ver>/manifest.json`.
pub fn inspect_chromium_profile(
    browser: BrowserKind,
    profile_dir: &Path,
) -> CoreResult<Vec<ExtensionInfo>> {
    let mut states: BTreeMap<String, PrefExtensionState> = BTreeMap::new();

    for pref_name in ["Preferences", "Secure Preferences"] {
        let pref_path = profile_dir.join(pref_name);
        if !pref_path.is_file() {
            continue;
        }
        if let Ok(json) = read_json_lenient(&pref_path) {
            merge_extension_settings(&json, &mut states);
        }
    }

    // Collect extension IDs from preferences and from disk so orphaned extension dirs are also reported.
    let ext_root = profile_dir.join("Extensions");
    let mut all_ids: BTreeSet<String> = states.keys().cloned().collect();
    if ext_root.is_dir() {
        if let Ok(entries) = fs::read_dir(&ext_root) {
            for entry in entries.flatten() {
                if entry.file_type().map(|t| t.is_dir()).unwrap_or(false) {
                    let name = entry.file_name().to_string_lossy().into_owned();
                    if !name.eq_ignore_ascii_case("Temp") && !name.is_empty() {
                        all_ids.insert(name);
                    }
                }
            }
        }
    }

    let mut extensions = Vec::with_capacity(all_ids.len());
    for id in all_ids {
        let pref = states.get(&id);
        let enabled = pref.map(|s| s.enabled).unwrap_or(true);
        let disable_reasons = pref.map(|s| s.disable_reasons).unwrap_or(0);

        let version_dir = resolve_extension_version_dir(&ext_root, &id, pref);
        let manifest_path = version_dir.as_ref().map(|d| d.join("manifest.json"));

        let mut warnings = Vec::new();
        let mut manifest_missing = false;
        let mut name = pref.and_then(|p| p.inline_name.clone()).unwrap_or_default();
        let mut version = pref
            .and_then(|p| p.inline_version.clone())
            .unwrap_or_default();

        match manifest_path {
            Some(ref mpath) if has_parent_traversal(mpath) => {
                manifest_missing = true;
                warnings.push("manifest path contains disallowed traversal".to_string());
            }
            Some(ref mpath) if mpath.is_file() => match read_json_lenient_capped(mpath, MAX_MANIFEST_JSON_BYTES) {
                Ok(manifest) => {
                    let raw_name = manifest
                        .get("name")
                        .and_then(Value::as_str)
                        .unwrap_or("")
                        .trim();
                    let default_locale = manifest
                        .get("default_locale")
                        .and_then(Value::as_str)
                        .unwrap_or("en");

                    if !raw_name.is_empty() {
                        let (resolved, warn) = resolve_localized_message(
                            raw_name,
                            version_dir.as_deref().unwrap_or(profile_dir),
                            default_locale,
                            &id,
                        );
                        name = resolved;
                        if let Some(w) = warn {
                            warnings.push(w);
                        }
                    }
                    if let Some(v) = manifest.get("version").and_then(Value::as_str) {
                        version = v.to_string();
                    }
                }
                Err(err) => {
                    manifest_missing = true;
                    warnings.push(format!("failed to parse manifest.json: {err}"));
                }
            },
            _ => {
                manifest_missing = true;
                warnings.push("manifest.json missing".to_string());
            }
        }

        if name.trim().is_empty() {
            name = id.clone();
        }
        if version.trim().is_empty() {
            version = version_dir
                .as_ref()
                .and_then(|d| d.file_name())
                .map(|n| n.to_string_lossy().into_owned())
                .unwrap_or_else(|| "unknown".to_string());
        }

        let path = version_dir.unwrap_or_else(|| ext_root.join(&id));
        let warning = if warnings.is_empty() {
            None
        } else {
            Some(warnings.join("; "))
        };

        extensions.push(ExtensionInfo {
            browser: browser.clone(),
            id,
            name,
            version,
            enabled,
            disable_reasons,
            path,
            manifest_missing,
            warning,
        });
    }

    Ok(extensions)
}

fn read_json_lenient(path: &Path) -> CoreResult<Value> {
    read_json_lenient_capped(path, MAX_PREFERENCES_JSON_BYTES)
}

fn read_json_lenient_capped(path: &Path, max_bytes: u64) -> CoreResult<Value> {
    use std::io::Read;

    if has_parent_traversal(path) {
        return Err(crate::error::CoreError::UnsafePath {
            path: path.to_string_lossy().into_owned(),
            reason: "disallowed parent directory traversal in browser metadata path".to_string(),
        });
    }
    if crate::safety::has_disallowed_reparse_in_ancestor_chain(path).unwrap_or(true) {
        return Err(crate::error::CoreError::ProtectedTarget {
            target: path.to_string_lossy().into_owned(),
            reason: "browser metadata path or ancestor is a reparse point".to_string(),
        });
    }
    let meta = fs::symlink_metadata(path)?;
    if meta.file_type().is_symlink() {
        return Err(crate::error::CoreError::ProtectedTarget {
            target: path.to_string_lossy().into_owned(),
            reason: "browser metadata path is a symbolic link".to_string(),
        });
    }
    if meta.len() > max_bytes {
        return Err(crate::error::CoreError::Other(format!(
            "JSON metadata exceeds {max_bytes} byte safety limit ({} bytes)",
            meta.len()
        )));
    }
    let file = fs::File::open(path)?;
    let mut buf = Vec::new();
    file.take(max_bytes.saturating_add(1)).read_to_end(&mut buf)?;
    if buf.len() as u64 > max_bytes {
        return Err(crate::error::CoreError::Other(format!(
            "JSON metadata exceeds {max_bytes} byte safety limit ({} bytes)",
            buf.len()
        )));
    }
    let text = String::from_utf8(buf).map_err(|e| {
        crate::error::CoreError::Io(std::io::Error::new(std::io::ErrorKind::InvalidData, e))
    })?;
    let trimmed = text.strip_prefix('\u{feff}').unwrap_or(&text);
    Ok(serde_json::from_str(trimmed)?)
}

fn merge_extension_settings(root: &Value, states: &mut BTreeMap<String, PrefExtensionState>) {
    let Some(settings) = root
        .get("extensions")
        .and_then(|e| e.get("settings"))
        .and_then(Value::as_object)
    else {
        return;
    };

    for (id, entry) in settings {
        let Some(obj) = entry.as_object() else {
            continue;
        };
        let state_val = obj.get("state").and_then(Value::as_i64);
        // Support legacy integer bitmask AND Chrome 130+ array-form `disable_reasons`.
        let disable_reasons = match obj.get("disable_reasons") {
            Some(Value::Number(n)) => Some(n.as_u64().unwrap_or(0)),
            Some(Value::Array(arr)) => Some(if arr.is_empty() {
                0
            } else {
                arr.iter().fold(0u64, |acc, v| match v.as_u64() {
                    Some(bit) if bit < 64 => acc | (1u64 << bit),
                    _ => acc.max(1),
                })
            }),
            _ => None,
        };
        let relative_or_abs_path = obj
            .get("path")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
            .map(|s| s.to_string());
        let inline_name = obj
            .get("manifest")
            .and_then(|m| m.get("name"))
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
            .map(|s| s.to_string());
        let inline_version = obj
            .get("manifest")
            .and_then(|m| m.get("version"))
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
            .map(|s| s.to_string());

        // Field-level merge so `Secure Preferences` preserves missing fields from `Preferences`.
        let slot = states.entry(id.clone()).or_default();
        if let Some(s) = state_val {
            slot.state_val = Some(s);
        }
        if let Some(dr) = disable_reasons {
            slot.disable_reasons = dr;
        }
        if let Some(p) = relative_or_abs_path {
            slot.relative_or_abs_path = Some(p);
        }
        if let Some(name) = inline_name {
            slot.inline_name = Some(name);
        }
        if let Some(version) = inline_version {
            slot.inline_version = Some(version);
        }
        slot.enabled = match slot.state_val {
            Some(0) => false,
            Some(1) => slot.disable_reasons == 0,
            _ => slot.disable_reasons == 0,
        };
    }
}

fn resolve_extension_version_dir(
    ext_root: &Path,
    id: &str,
    pref: Option<&PrefExtensionState>,
) -> Option<PathBuf> {
    if has_parent_traversal(Path::new(id)) {
        return None;
    }
    if let Some(p) = pref.and_then(|s| s.relative_or_abs_path.as_deref()) {
        let candidate = Path::new(p);
        if has_parent_traversal(candidate) {
            return None;
        }
        if candidate.is_absolute() && candidate.is_dir() {
            return Some(candidate.to_path_buf());
        }
        let joined = ext_root.join(candidate);
        if joined.is_dir() {
            return Some(joined);
        }
    }

    let id_dir = ext_root.join(id);
    if !id_dir.is_dir() {
        return None;
    }

    let mut versions: Vec<(Vec<u32>, String, PathBuf)> = Vec::new();
    if let Ok(entries) = fs::read_dir(&id_dir) {
        for entry in entries.flatten() {
            if entry.file_type().map(|t| t.is_dir()).unwrap_or(false) {
                let name = entry.file_name().to_string_lossy().into_owned();
                let parsed = parse_version_tuple(&name);
                versions.push((parsed, name, entry.path()));
            }
        }
    }

    versions.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.cmp(&b.1)));
    versions.pop().map(|(_, _, path)| path)
}

fn parse_version_tuple(raw: &str) -> Vec<u32> {
    raw.split(['.', '_', '-'])
        .filter_map(|seg| seg.parse::<u32>().ok())
        .collect()
}

fn resolve_localized_message(
    raw_name: &str,
    ext_version_dir: &Path,
    default_locale: &str,
    ext_id: &str,
) -> (String, Option<String>) {
    let Some(msg_key) = raw_name
        .strip_prefix("__MSG_")
        .and_then(|s| s.strip_suffix("__"))
    else {
        return (raw_name.to_string(), None);
    };

    let locales_dir = ext_version_dir.join("_locales");
    let mut candidate_locales = vec![default_locale.to_string()];
    if !default_locale.eq_ignore_ascii_case("en") {
        candidate_locales.push("en".to_string());
    }
    if !default_locale.eq_ignore_ascii_case("en_US") {
        candidate_locales.push("en_US".to_string());
    }

    for loc in candidate_locales {
        if has_parent_traversal(Path::new(&loc)) {
            continue;
        }
        let msg_file = locales_dir.join(&loc).join("messages.json");
        if !msg_file.is_file() {
            continue;
        }
        if let Ok(json) = read_json_lenient_capped(&msg_file, MAX_MANIFEST_JSON_BYTES) {
            if let Some(obj) = json.as_object() {
                let found = obj.iter().find(|(k, _)| k.eq_ignore_ascii_case(msg_key));
                if let Some((_, val)) = found {
                    if let Some(message) = val.get("message").and_then(Value::as_str) {
                        let trimmed = message.trim();
                        if !trimmed.is_empty() {
                            return (trimmed.to_string(), None);
                        }
                    }
                }
            }
        }
    }

    let fallback = if msg_key.trim().is_empty() {
        ext_id.to_string()
    } else {
        msg_key.to_string()
    };
    (
        fallback,
        Some(format!(
            "unresolved localized extension name placeholder '{raw_name}'"
        )),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn inspects_valid_localized_and_missing_manifest_extensions() {
        let dir = tempfile::tempdir().unwrap();
        let profile = dir.path();

        // Extension 1: valid plain manifest, enabled.
        let ext1_dir = profile.join("Extensions").join("extalpha").join("1.2.3");
        fs::create_dir_all(&ext1_dir).unwrap();
        fs::write(
            ext1_dir.join("manifest.json"),
            r#"{"name": "Alpha Helper", "version": "1.2.3"}"#,
        )
        .unwrap();

        // Extension 2: localized __MSG_appName__ with messages.json, disabled in Secure Preferences.
        let ext2_dir = profile.join("Extensions").join("extbeta").join("2.0.0");
        let ext2_loc = ext2_dir.join("_locales").join("en");
        fs::create_dir_all(&ext2_loc).unwrap();
        fs::write(
            ext2_dir.join("manifest.json"),
            r#"{"name": "__MSG_appName__", "version": "2.0.0", "default_locale": "en"}"#,
        )
        .unwrap();
        fs::write(
            ext2_loc.join("messages.json"),
            r#"{"appName": {"message": "Beta Guard"}}"#,
        )
        .unwrap();

        // Extension 3: __MSG_missingKey__ without _locales -> fallback with warning.
        let ext3_dir = profile.join("Extensions").join("extgamma").join("0.9.1");
        fs::create_dir_all(&ext3_dir).unwrap();
        fs::write(
            ext3_dir.join("manifest.json"),
            r#"{"name": "__MSG_missingKey__", "version": "0.9.1"}"#,
        )
        .unwrap();

        // Extension 4: referenced in Preferences but missing manifest.json.
        fs::write(
            profile.join("Preferences"),
            r#"{
                "extensions": {
                    "settings": {
                        "extalpha": {"state": 1, "disable_reasons": 0},
                        "extbeta": {"state": 1, "disable_reasons": 0},
                        "extdelta": {"state": 0, "disable_reasons": 1}
                    }
                }
            }"#,
        )
        .unwrap();

        fs::write(
            profile.join("Secure Preferences"),
            r#"{
                "extensions": {
                    "settings": {
                        "extbeta": {"state": 0, "disable_reasons": 2}
                    }
                }
            }"#,
        )
        .unwrap();

        let exts = inspect_chromium_profile(BrowserKind::Chrome, profile).unwrap();
        assert_eq!(exts.len(), 4);

        let alpha = exts.iter().find(|e| e.id == "extalpha").unwrap();
        assert_eq!(alpha.name, "Alpha Helper");
        assert_eq!(alpha.version, "1.2.3");
        assert!(alpha.enabled);
        assert!(!alpha.manifest_missing);

        let beta = exts.iter().find(|e| e.id == "extbeta").unwrap();
        assert_eq!(beta.name, "Beta Guard");
        assert!(!beta.enabled);
        assert_eq!(beta.disable_reasons, 2);

        let gamma = exts.iter().find(|e| e.id == "extgamma").unwrap();
        assert_eq!(gamma.name, "missingKey");
        assert!(gamma.warning.is_some());

        let delta = exts.iter().find(|e| e.id == "extdelta").unwrap();
        assert!(delta.manifest_missing);
        assert!(!delta.enabled);
        assert_eq!(delta.name, "extdelta");
    }

    #[test]
    fn detects_running_browsers_with_mock() {
        let mock = MockBrowserProcessInspector {
            process_names: vec!["explorer.exe".to_string(), "msedge.exe".to_string()],
        };
        let status =
            detect_browser_running_status(&[BrowserKind::Chrome, BrowserKind::Edge], &mock).unwrap();
        assert!(!status[0].is_running);
        assert!(status[1].is_running);
        assert_eq!(status[1].matched_process_names, vec!["msedge.exe"]);
    }

    #[test]
    fn supports_array_disable_reasons_and_guards_manifest_traversal_and_size() {
        let dir = tempfile::tempdir().unwrap();
        let profile = dir.path();
        let ext_ok = profile.join("Extensions").join("arr_disabled").join("1.0.0");
        fs::create_dir_all(&ext_ok).unwrap();
        fs::write(
            ext_ok.join("manifest.json"),
            r#"{"name": "ArrExt", "version": "1.0.0"}"#,
        )
        .unwrap();
        let ext_big = profile.join("Extensions").join("huge_manifest").join("1.0.0");
        fs::create_dir_all(&ext_big).unwrap();
        let oversized = format!(
            "{{\"name\":\"Big\",\"pad\":\"{}\"}}",
            "x".repeat((MAX_MANIFEST_JSON_BYTES as usize) + 64)
        );
        fs::write(ext_big.join("manifest.json"), oversized).unwrap();

        fs::write(
            profile.join("Preferences"),
            r#"{
                "extensions": {
                    "settings": {
                        "arr_disabled": {"state": 1, "disable_reasons": [1, 4]},
                        "arr_empty": {"state": 1, "disable_reasons": []},
                        "traversal_ext": {"state": 1, "path": "..\\outside"}
                    }
                }
            }"#,
        )
        .unwrap();

        let exts = inspect_chromium_profile(BrowserKind::Chrome, profile).unwrap();
        let arr_dis = exts.iter().find(|e| e.id == "arr_disabled").unwrap();
        assert!(!arr_dis.enabled);
        assert_ne!(arr_dis.disable_reasons, 0);

        let arr_empty = exts.iter().find(|e| e.id == "arr_empty").unwrap();
        assert!(arr_empty.enabled);
        assert_eq!(arr_empty.disable_reasons, 0);

        let trav = exts.iter().find(|e| e.id == "traversal_ext").unwrap();
        assert!(trav.manifest_missing);

        let huge = exts.iter().find(|e| e.id == "huge_manifest").unwrap();
        assert!(huge.manifest_missing);
        assert!(huge
            .warning
            .as_deref()
            .is_some_and(|w| w.contains("safety limit")));
    }

    #[test]
    fn merges_secure_preferences_field_level_caps_reads_and_detects_extra_browsers() {
        let dir = tempfile::tempdir().unwrap();
        let profile = dir.path();
        let ext_dir = profile.join("Extensions").join("keepext").join("3.2.1");
        fs::create_dir_all(&ext_dir).unwrap();
        fs::write(
            ext_dir.join("manifest.json"),
            r#"{"name": "KeepExt", "version": "3.2.1"}"#,
        )
        .unwrap();
        fs::write(
            profile.join("Preferences"),
            r#"{
                "extensions": {
                    "settings": {
                        "keepext": {
                            "state": 0,
                            "disable_reasons": 4,
                            "path": "keepext\\3.2.1"
                        }
                    }
                }
            }"#,
        )
        .unwrap();
        fs::write(
            profile.join("Secure Preferences"),
            r#"{
                "extensions": {
                    "settings": {
                        "keepext": {
                            "state": 1
                        }
                    }
                }
            }"#,
        )
        .unwrap();

        let exts = inspect_chromium_profile(BrowserKind::Chrome, profile).unwrap();
        let keep = exts.iter().find(|e| e.id == "keepext").unwrap();
        assert_eq!(keep.disable_reasons, 4);
        assert!(!keep.enabled);
        assert_eq!(keep.path, ext_dir);

        let oversized_pref = dir.path().join("big_pref.json");
        fs::write(&oversized_pref, b"1234567890").unwrap();
        assert!(read_json_lenient_capped(&oversized_pref, 4)
            .unwrap_err()
            .to_string()
            .contains("safety limit"));

        let mock = MockBrowserProcessInspector {
            process_names: vec![
                "firefox.exe".to_string(),
                "opera.exe".to_string(),
                "vivaldi.exe".to_string(),
                "qqbrowser.exe".to_string(),
                "360se.exe".to_string(),
                "360chromex.exe".to_string(),
                "sogouexplorer.exe".to_string(),
            ],
        };
        let all_kinds = BrowserKind::all_running_check_kinds();
        let statuses = detect_browser_running_status(&all_kinds, &mock).unwrap();
        for name in [
            "Mozilla Firefox",
            "Opera",
            "Vivaldi",
            "QQBrowser",
            "360安全浏览器",
            "360极速浏览器",
            "搜狗浏览器",
        ] {
            let st = statuses
                .iter()
                .find(|s| s.browser.display_name() == name)
                .unwrap();
            assert!(st.is_running, "expected {name} to be detected as running");
        }
    }
}
