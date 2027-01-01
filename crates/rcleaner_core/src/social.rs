//! Specialized cleanup scanner for domestic & mainstream IM/social desktop clients.
//!
//! Resolves default and migrated (non-C:) data roots, classifies temp caches/logs vs
//! received media files with `RiskTier` guards, and permanently locks all chat history
//! and core account databases as `LockedProtected` (read-only size accounting only).

use std::collections::{BTreeSet, HashSet};
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use walkdir::WalkDir;

use crate::error::{CoreError, CoreResult};
use crate::models::{serialize_path_lossy, serialize_vec_path_lossy, RiskTier};
use crate::progress::{CancelToken, ProgressEvent, ProgressReporter, ProgressStage};
use crate::safety::{
    has_disallowed_reparse_in_ancestor_chain, is_cloud_or_disallowed_reparse_file,
    is_disallowed_reparse_point, is_protected_chat_database, normalize_windows_like_path,
    EnvProvider, SafetyContext,
};

/// Supported desktop IM/social applications.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SocialAppKind {
    WeChat,
    Qq,
    NtQq,
    Telegram,
    DingTalk,
    Feishu,
    WeCom,
}

impl SocialAppKind {
    pub fn display_name(self) -> &'static str {
        match self {
            SocialAppKind::WeChat => "微信 (WeChat)",
            SocialAppKind::Qq => "QQ",
            SocialAppKind::NtQq => "NTQQ",
            SocialAppKind::Telegram => "Telegram",
            SocialAppKind::DingTalk => "钉钉 (DingTalk)",
            SocialAppKind::Feishu => "飞书 (Feishu)",
            SocialAppKind::WeCom => "企业微信 (WeCom)",
        }
    }
}

/// Functional category of a scanned social app directory or file.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SocialItemCategory {
    TempCache,
    Logs,
    Thumbnails,
    ReceivedImages,
    ReceivedVideos,
    ReceivedFiles,
    ChatDatabase,
}

/// Safety disposition enforcing permanent read-only lock on chat databases.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", content = "risk_tier", rename_all = "snake_case")]
pub enum SocialItemDisposition {
    Cleanable(RiskTier),
    LockedProtected,
}

/// A single classified file entry produced by `scan_social_data`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SocialScanEntry {
    pub app: SocialAppKind,
    pub category: SocialItemCategory,
    pub disposition: SocialItemDisposition,
    #[serde(serialize_with = "serialize_path_lossy")]
    pub path: PathBuf,
    pub size_bytes: u64,
    pub default_selected: bool,
    pub allow_select_all: bool,
    pub risk_note: String,
}

/// Per-application rollup returned inside `SocialScanReport`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SocialAppSummary {
    pub app: SocialAppKind,
    #[serde(serialize_with = "serialize_vec_path_lossy")]
    pub discovered_roots: Vec<PathBuf>,
    pub cleanable_bytes: u64,
    pub caution_bytes: u64,
    pub locked_protected_bytes: u64,
    pub cleanable_file_count: usize,
    pub locked_file_count: usize,
}

/// Aggregated report returned by `scan_social_data`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SocialScanReport {
    pub apps: Vec<SocialAppSummary>,
    pub cleanable_files: Vec<SocialScanEntry>,
    pub locked_entries: Vec<SocialScanEntry>,
    pub total_cleanable_bytes: u64,
    pub total_safe_bytes: u64,
    #[serde(default)]
    pub total_moderate_bytes: u64,
    pub total_caution_bytes: u64,
    pub total_locked_bytes: u64,
    pub skipped_unsafe_count: usize,
}

/// Discovered data roots for a single social app.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SocialAppRoots {
    pub app: SocialAppKind,
    pub roots: Vec<PathBuf>,
}

/// Abstraction resolving default and migrated data roots without hardcoding user paths.
pub trait SocialDataLocator: Send + Sync {
    fn locate_roots(&self, env: &dyn EnvProvider) -> Vec<SocialAppRoots>;
}

/// In-memory mock locator for deterministic unit and integration tests.
#[derive(Debug, Default, Clone)]
pub struct MockSocialDataLocator {
    pub entries: Vec<SocialAppRoots>,
}

impl SocialDataLocator for MockSocialDataLocator {
    fn locate_roots(&self, _env: &dyn EnvProvider) -> Vec<SocialAppRoots> {
        self.entries.clone()
    }
}

/// Resolves WeChat's `FileSavePath` string, explicitly expanding literal `MyDocument:`
/// (case-insensitive) via `env.documents_folder()` / `known_user_folders()` or `%USERPROFILE%\Documents`.
pub fn resolve_wechat_save_path(raw: &str, env: &dyn EnvProvider) -> CoreResult<PathBuf> {
    let trimmed = raw.trim().trim_matches('"');
    if trimmed.is_empty() {
        return Err(CoreError::NotFound("未检测到微信文件保存目录。".to_string()));
    }
    let resolve_docs = || -> CoreResult<PathBuf> {
        if let Some(docs) = env.documents_folder() {
            return Ok(docs);
        }
        let up = env.get_var("USERPROFILE").ok_or_else(|| CoreError::UnsafePath {
            path: "%USERPROFILE%".to_string(),
            reason: "USERPROFILE is undefined for WeChat MyDocument: mapping".to_string(),
        })?;
        Ok(PathBuf::from(up).join("Documents"))
    };

    let lower = trimmed.to_ascii_lowercase();
    let resolved = if lower == "mydocument:" || lower == "mydocument" {
        resolve_docs()?
    } else if lower.starts_with("mydocument:") {
        let rest = &trimmed["mydocument:".len()..];
        let docs = resolve_docs()?;
        let suffix = rest.trim_start_matches(['\\', '/']);
        if suffix.is_empty() {
            docs
        } else {
            docs.join(suffix)
        }
    } else {
        PathBuf::from(normalize_windows_like_path(trimmed))
    };

    Ok(resolved)
}

/// Parses QQ's `UserDataInfo.ini` bytes (supporting UTF-16LE/BE with or without BOM, UTF-8, and ANSI/OEM).
///
/// Honors `UserDataSavePathType=1` (Documents\Tencent Files) and `UserDataSavePathType=2`
/// (custom `UserDataSavePath`).
pub fn parse_qq_user_data_info_ini(bytes: &[u8], env: &dyn EnvProvider) -> Option<PathBuf> {
    let text = decode_ini_text(bytes);
    let mut path_type: Option<String> = None;
    let mut custom_path: Option<String> = None;

    for line in text.lines() {
        let trimmed = line.trim().trim_start_matches('\u{feff}');
        if trimmed.is_empty() || trimmed.starts_with('[') || trimmed.starts_with(';') {
            continue;
        }
        let Some((k, v)) = trimmed.split_once('=') else {
            continue;
        };
        let key = k.trim();
        let val = v.trim().trim_matches('"');
        if key.eq_ignore_ascii_case("UserDataSavePathType") {
            path_type = Some(val.to_string());
        } else if key.eq_ignore_ascii_case("UserDataSavePath") && !val.is_empty() {
            custom_path = Some(val.to_string());
        }
    }

    match path_type.as_deref() {
        Some("2") => custom_path.map(|p| PathBuf::from(normalize_windows_like_path(&p))),
        Some("1") => env
            .documents_folder()
            .or_else(|| env.get_var("USERPROFILE").map(|up| PathBuf::from(up).join("Documents")))
            .map(|docs| docs.join("Tencent Files")),
        _ => custom_path
            .map(|p| PathBuf::from(normalize_windows_like_path(&p)))
            .or_else(|| {
                env.documents_folder()
                    .or_else(|| {
                        env.get_var("USERPROFILE")
                            .map(|up| PathBuf::from(up).join("Documents"))
                    })
                    .map(|docs| docs.join("Tencent Files"))
            }),
    }
}

fn decode_ini_text(bytes: &[u8]) -> String {
    if bytes.starts_with(&[0xFF, 0xFE]) {
        let units: Vec<u16> = bytes[2..]
            .as_chunks::<2>()
            .0
            .iter()
            .map(|c| u16::from_le_bytes(*c))
            .collect();
        return String::from_utf16_lossy(&units);
    }
    if bytes.starts_with(&[0xFE, 0xFF]) {
        let units: Vec<u16> = bytes[2..]
            .as_chunks::<2>()
            .0
            .iter()
            .map(|c| u16::from_be_bytes(*c))
            .collect();
        return String::from_utf16_lossy(&units);
    }
    // Heuristic for BOM-less UTF-16LE INI files (alternating NUL bytes on ASCII keys).
    if bytes.len() >= 4 && bytes.len().is_multiple_of(2) {
        let odd_zeros = bytes.iter().skip(1).step_by(2).filter(|&&b| b == 0).count();
        if odd_zeros * 4 >= bytes.len() {
            let units: Vec<u16> = bytes
                .as_chunks::<2>()
                .0
                .iter()
                .map(|c| u16::from_le_bytes(*c))
                .collect();
            return String::from_utf16_lossy(&units);
        }
    }
    if let Ok(s) = std::str::from_utf8(bytes) {
        return s.to_string();
    }
    crate::system_tools::decode_windows_console_output(bytes)
}

/// Real read-only Windows locator probing WeChat/QQ/NTQQ/Telegram/DingTalk/Feishu/WeCom paths.
#[cfg(windows)]
#[derive(Debug, Default, Clone, Copy)]
pub struct WindowsSocialDataLocator;

#[cfg(windows)]
impl SocialDataLocator for WindowsSocialDataLocator {
    fn locate_roots(&self, env: &dyn EnvProvider) -> Vec<SocialAppRoots> {
        let mut results = Vec::new();

        // 1. WeChat (HKCU registry + config ini + default Documents).
        let mut wechat_roots = BTreeSet::new();
        for subkey in [r"Software\Tencent\WeChat", r"Software\Tencent\Weixin"] {
            if let Some(raw) = read_hkcu_string_value(subkey, Some("FileSavePath")) {
                if let Ok(base) = resolve_wechat_save_path(&raw, env) {
                    push_wechat_candidates(&base, &mut wechat_roots);
                }
            }
        }
        if let Some(appdata) = env.get_var("APPDATA") {
            let ini_path = Path::new(&appdata)
                .join("Tencent")
                .join("WeChat")
                .join("All Users")
                .join("config")
                .join("3ebffe94.ini");
            if let Ok(bytes) = read_config_file_bounded(&ini_path, 64 * 1024) {
                let text = decode_ini_text(&bytes);
                if let Ok(base) = resolve_wechat_save_path(text.trim(), env) {
                    push_wechat_candidates(&base, &mut wechat_roots);
                }
            }
            // Probe WeChat 4.0 `xwechat\config\` directory.
            let xwechat_cfg = Path::new(&appdata)
                .join("Tencent")
                .join("xwechat")
                .join("config");
            if xwechat_cfg.is_dir() && !is_disallowed_reparse_point(&xwechat_cfg).unwrap_or(true) {
                if let Ok(rd) = std::fs::read_dir(&xwechat_cfg) {
                    for entry in rd.flatten().take(32) {
                        let p = entry.path();
                        if !p.is_file() || is_disallowed_reparse_point(&p).unwrap_or(true) {
                            continue;
                        }
                        let Ok(bytes) = read_config_file_bounded(&p, 64 * 1024) else {
                            continue;
                        };
                        let text = decode_ini_text(&bytes);
                        if let Some(raw_val) = extract_xwechat_save_path(&text) {
                            if let Ok(base) = resolve_wechat_save_path(&raw_val, env) {
                                push_wechat_candidates(&base, &mut wechat_roots);
                            }
                        }
                    }
                }
            }
        }
        if let Some(docs) = env
            .documents_folder()
            .or_else(|| env.get_var("USERPROFILE").map(|up| PathBuf::from(up).join("Documents")))
        {
            push_wechat_candidates(&docs, &mut wechat_roots);
        }

        // 2. QQ / NTQQ (`%PUBLIC%\Documents\Tencent\QQ\UserDataInfo.ini`, HKCU, LocalAppData, Documents).
        let mut qq_roots = BTreeSet::new();
        if let Some(public_dir) = env.get_var("PUBLIC") {
            let ini_path = Path::new(&public_dir)
                .join("Documents")
                .join("Tencent")
                .join("QQ")
                .join("UserDataInfo.ini");
            if let Ok(bytes) = read_config_file_bounded(&ini_path, 64 * 1024) {
                if let Some(p) = parse_qq_user_data_info_ini(&bytes, env) {
                    if p.exists() {
                        qq_roots.insert(p);
                    }
                }
            }
        }
        for (subkey, val_names) in [
            (r"Software\Tencent\QQ", &["UserDataSavePath", "FileSavePath"][..]),
            (
                r"Software\Tencent\QQNT",
                &["UserDataSavePath", "FileSavePath", "DataDir"][..],
            ),
        ] {
            for val_name in val_names {
                if let Some(raw) = read_hkcu_string_value(subkey, Some(val_name)) {
                    let base = PathBuf::from(normalize_windows_like_path(raw.trim_matches('"')));
                    let nested = base.join("Tencent Files");
                    if nested.is_dir() {
                        qq_roots.insert(nested);
                    } else if base.is_dir() {
                        qq_roots.insert(base);
                    }
                }
            }
        }
        if let Some(local_app_data) = env.get_var("LOCALAPPDATA") {
            let nt_qq_local = PathBuf::from(local_app_data)
                .join("Tencent")
                .join("QQ")
                .join("nt_qq");
            if nt_qq_local.exists() {
                qq_roots.insert(nt_qq_local);
            }
        }
        if let Some(docs) = env
            .documents_folder()
            .or_else(|| env.get_var("USERPROFILE").map(|up| PathBuf::from(up).join("Documents")))
        {
            let default_qq = docs.join("Tencent Files");
            if default_qq.exists() {
                qq_roots.insert(default_qq);
            }
        }

        // Shallow multi-drive fallback probe (max_depth <= 2, hard cap 5,000 dirs) for migrated roots.
        let fixed_drives = list_fixed_drive_roots();
        let (extra_wx, extra_qq) = probe_migrated_social_roots_in_dirs(&fixed_drives, 5_000);
        for p in extra_wx {
            wechat_roots.insert(p);
        }
        for p in extra_qq {
            qq_roots.insert(p);
        }

        results.push(SocialAppRoots {
            app: SocialAppKind::WeChat,
            roots: dedup_roots(wechat_roots.into_iter().collect()),
        });

        let mut seen_qq_keys = HashSet::new();
        let mut classic_qq_roots = Vec::new();
        let mut ntqq_roots = Vec::new();
        for root in qq_roots {
            let key = normalize_windows_like_path(&root.to_string_lossy()).to_ascii_lowercase();
            if !seen_qq_keys.insert(key) {
                continue;
            }
            if looks_like_ntqq_root(&root) {
                ntqq_roots.push(root);
            } else {
                classic_qq_roots.push(root);
            }
        }
        results.push(SocialAppRoots {
            app: SocialAppKind::Qq,
            roots: dedup_roots(classic_qq_roots),
        });
        results.push(SocialAppRoots {
            app: SocialAppKind::NtQq,
            roots: dedup_roots(ntqq_roots),
        });

        // 3. Telegram Desktop (AppData + HKCU `tg://` protocol handler portable `tdata`).
        let mut tg_roots = Vec::new();
        if let Some(appdata) = env.get_var("APPDATA") {
            let p = PathBuf::from(appdata).join("Telegram Desktop").join("tdata");
            if p.exists() {
                tg_roots.push(p);
            }
        }
        if let Some(cmd) = read_hkcu_string_value(r"Software\Classes\tg\shell\open\command", None) {
            if let Some((exe, _)) = crate::uninstaller::split_windows_command_line(&cmd) {
                let exe_path = PathBuf::from(normalize_windows_like_path(&exe));
                if let Some(dir) = exe_path.parent() {
                    let portable_tdata = dir.join("tdata");
                    if portable_tdata.is_dir() {
                        tg_roots.push(portable_tdata);
                    }
                }
            }
        }
        results.push(SocialAppRoots {
            app: SocialAppKind::Telegram,
            roots: dedup_roots(tg_roots),
        });

        // 4. DingTalk.
        let mut ding_roots = Vec::new();
        if let Some(appdata) = env.get_var("APPDATA") {
            let p = PathBuf::from(appdata).join("DingTalk");
            if p.exists() {
                ding_roots.push(p);
            }
        }
        if let Some(local_app_data) = env.get_var("LOCALAPPDATA") {
            let p = PathBuf::from(local_app_data).join("DingTalk");
            if p.exists() {
                ding_roots.push(p);
            }
        }
        results.push(SocialAppRoots {
            app: SocialAppKind::DingTalk,
            roots: dedup_roots(ding_roots),
        });

        // 5. Feishu / Lark.
        let mut feishu_roots = Vec::new();
        if let Some(appdata) = env.get_var("APPDATA") {
            for name in ["LarkShell", "feishu", "Lark"] {
                let p = Path::new(&appdata).join(name);
                if p.exists() {
                    feishu_roots.push(p);
                }
            }
        }
        results.push(SocialAppRoots {
            app: SocialAppKind::Feishu,
            roots: dedup_roots(feishu_roots),
        });

        // 6. WeCom (WXWork).
        let mut wecom_roots = Vec::new();
        if let Some(docs) = env
            .documents_folder()
            .or_else(|| env.get_var("USERPROFILE").map(|up| PathBuf::from(up).join("Documents")))
        {
            let p = docs.join("WXWork");
            if p.exists() {
                wecom_roots.push(p);
            }
        }
        if let Some(local_app_data) = env.get_var("LOCALAPPDATA") {
            let p = PathBuf::from(local_app_data).join("WXWork");
            if p.exists() {
                wecom_roots.push(p);
            }
        }
        results.push(SocialAppRoots {
            app: SocialAppKind::WeCom,
            roots: dedup_roots(wecom_roots),
        });

        results
    }
}

fn is_same_or_descendant_key(candidate: &str, ancestor: &str) -> bool {
    candidate == ancestor
        || candidate
            .strip_prefix(ancestor)
            .is_some_and(|rest| rest.starts_with('\\'))
}

#[cfg(windows)]
fn dedup_roots(roots: Vec<PathBuf>) -> Vec<PathBuf> {
    let mut keyed: Vec<(String, PathBuf)> = roots
        .into_iter()
        .map(|r| {
            let key = normalize_windows_like_path(&r.to_string_lossy()).to_ascii_lowercase();
            (key, r)
        })
        .collect();
    keyed.sort_by(|(ka, _), (kb, _)| ka.len().cmp(&kb.len()).then_with(|| ka.cmp(kb)));

    let mut kept_keys: Vec<String> = Vec::with_capacity(keyed.len());
    let mut out = Vec::with_capacity(keyed.len());
    for (key, root) in keyed {
        if kept_keys
            .iter()
            .any(|anc| is_same_or_descendant_key(&key, anc))
        {
            continue;
        }
        kept_keys.push(key);
        out.push(root);
    }
    out
}

#[cfg(windows)]
fn list_fixed_drive_roots() -> Vec<PathBuf> {
    use windows::core::PCWSTR;
    use windows::Win32::Storage::FileSystem::{GetDriveTypeW, GetLogicalDrives};
    const DRIVE_FIXED: u32 = 3;

    let mask = unsafe { GetLogicalDrives() };
    let mut out = Vec::new();
    for i in 0..26u8 {
        if (mask & (1u32 << i)) == 0 {
            continue;
        }
        let letter = (b'A' + i) as char;
        let root_str = format!("{letter}:\\");
        let root_w: Vec<u16> = root_str.encode_utf16().chain(std::iter::once(0)).collect();
        if unsafe { GetDriveTypeW(PCWSTR(root_w.as_ptr())) } == DRIVE_FIXED {
            out.push(PathBuf::from(root_str));
        }
    }
    out
}

#[cfg(any(windows, test))]
fn read_config_file_bounded(path: &Path, max_bytes: u64) -> std::io::Result<Vec<u8>> {
    use std::io::Read;
    if has_disallowed_reparse_in_ancestor_chain(path).unwrap_or(true) {
        return Err(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            "config path or ancestor is a reparse point",
        ));
    }
    let meta = std::fs::symlink_metadata(path)?;
    if meta.file_type().is_symlink() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            "config path is a symlink",
        ));
    }
    if meta.len() > max_bytes {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            format!("config file exceeds {max_bytes} byte limit"),
        ));
    }
    let file = std::fs::File::open(path)?;
    let mut buf = Vec::new();
    file.take(max_bytes.saturating_add(1)).read_to_end(&mut buf)?;
    if buf.len() as u64 > max_bytes {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            format!("config file exceeds {max_bytes} byte limit"),
        ));
    }
    Ok(buf)
}

#[cfg(windows)]
fn extract_xwechat_save_path(text: &str) -> Option<String> {
    let trimmed = text.trim().trim_start_matches('\u{feff}');
    if trimmed.is_empty() {
        return None;
    }
    for line in trimmed.lines() {
        let l = line.trim();
        if let Some((k, v)) = l.split_once('=') {
            if k.trim().eq_ignore_ascii_case("FileSavePath") {
                let cleaned = v.trim().trim_matches('"');
                if !cleaned.is_empty() {
                    return Some(cleaned.to_string());
                }
            }
        }
    }
    let single = trimmed.lines().next()?.trim().trim_matches('"');
    let low = single.to_ascii_lowercase();
    if low == "mydocument:"
        || low.starts_with("mydocument:")
        || (single.len() >= 3
            && single.as_bytes()[0].is_ascii_alphabetic()
            && single.as_bytes()[1] == b':'
            && matches!(single.as_bytes()[2], b'\\' | b'/'))
    {
        return Some(single.to_string());
    }
    None
}

#[cfg(any(windows, test))]
fn probe_migrated_social_roots_in_dirs(
    roots: &[PathBuf],
    max_visited_dirs: usize,
) -> (Vec<PathBuf>, Vec<PathBuf>) {
    use std::collections::VecDeque;

    const SKIP_TOP_LEVEL: &[&str] = &[
        "windows",
        "program files",
        "program files (x86)",
        "programdata",
        "$recycle.bin",
        "system volume information",
        "recovery",
        "boot",
        "efi",
        "perflogs",
        "msocache",
        "config.msi",
        "users",
    ];

    if roots.is_empty() || max_visited_dirs == 0 {
        return (Vec::new(), Vec::new());
    }

    let per_drive_budget = (max_visited_dirs / roots.len()).max(1);
    let mut wechat_found = Vec::new();
    let mut qq_found = Vec::new();

    for root in roots {
        let mut visited = 0usize;
        let mut queue: VecDeque<(PathBuf, usize)> = VecDeque::new();
        queue.push_back((root.clone(), 0usize));

        while let Some((dir, depth)) = queue.pop_front() {
            if visited >= per_drive_budget || depth >= 2 {
                continue;
            }
            visited += 1;
            if !dir.is_dir() || is_disallowed_reparse_point(&dir).unwrap_or(true) {
                continue;
            }
            let Ok(rd) = std::fs::read_dir(&dir) else {
                continue;
            };
            for entry in rd.flatten() {
                if visited >= per_drive_budget {
                    break;
                }
                let Ok(ft) = entry.file_type() else {
                    continue;
                };
                if ft.is_symlink() || !ft.is_dir() {
                    continue;
                }
                let child = entry.path();
                if is_disallowed_reparse_point(&child).unwrap_or(true) {
                    continue;
                }
                let name_low = entry.file_name().to_string_lossy().to_ascii_lowercase();
                if depth == 0 && SKIP_TOP_LEVEL.contains(&name_low.as_str()) {
                    continue;
                }
                if name_low == "wechat files" || name_low == "xwechat_files" {
                    wechat_found.push(child);
                    continue;
                }
                if name_low == "tencent files" {
                    qq_found.push(child);
                    continue;
                }
                if depth + 1 < 2 && visited + queue.len() < per_drive_budget {
                    queue.push_back((child, depth + 1));
                }
            }
        }
    }

    (wechat_found, qq_found)
}

#[cfg(windows)]
fn looks_like_ntqq_root(root: &Path) -> bool {
    if root
        .file_name()
        .and_then(|n| n.to_str())
        .is_some_and(|n| n.eq_ignore_ascii_case("nt_qq"))
    {
        return true;
    }
    let Ok(rd) = std::fs::read_dir(root) else {
        return false;
    };
    for entry in rd.flatten().take(64) {
        let name = entry.file_name().to_string_lossy().to_ascii_lowercase();
        if matches!(name.as_str(), "nt_qq" | "nt_data" | "nt_db") {
            return true;
        }
        if entry.path().is_dir()
            && (entry.path().join("nt_qq").is_dir()
                || entry.path().join("nt_data").is_dir()
                || entry.path().join("nt_db").is_dir())
        {
            return true;
        }
    }
    false
}

#[cfg(windows)]
fn push_wechat_candidates(base: &Path, out: &mut BTreeSet<PathBuf>) {
    for sub in ["WeChat Files", "xwechat_files"] {
        let candidate = base.join(sub);
        if candidate.exists() {
            out.insert(candidate);
        }
    }
    if base
        .file_name()
        .and_then(|n| n.to_str())
        .map(|n| n.eq_ignore_ascii_case("WeChat Files") || n.eq_ignore_ascii_case("xwechat_files"))
        .unwrap_or(false)
        && base.exists()
    {
        out.insert(base.to_path_buf());
    }
}

#[cfg(windows)]
fn read_hkcu_string_value(subkey: &str, value_name: Option<&str>) -> Option<String> {
    use windows::core::PCWSTR;
    use windows::Win32::Foundation::ERROR_SUCCESS;
    use windows::Win32::System::Registry::{
        RegCloseKey, RegOpenKeyExW, RegQueryValueExW, HKEY, HKEY_CURRENT_USER, KEY_READ,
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

    let subkey_w: Vec<u16> = subkey.encode_utf16().chain(std::iter::once(0)).collect();
    let mut hkey = HKEY::default();
    if unsafe {
        RegOpenKeyExW(
            HKEY_CURRENT_USER,
            PCWSTR(subkey_w.as_ptr()),
            Some(0),
            KEY_READ,
            &mut hkey,
        )
    } != ERROR_SUCCESS
    {
        return None;
    }
    let guard = KeyGuard(hkey);

    let name_w = value_name.map(|n| n.encode_utf16().chain(std::iter::once(0)).collect::<Vec<u16>>());
    let name_ptr = name_w
        .as_ref()
        .map(|v| PCWSTR(v.as_ptr()))
        .unwrap_or(PCWSTR::null());
    let mut buf = vec![0u8; 2048];
    let mut len = buf.len() as u32;
    let mut vtype = REG_VALUE_TYPE::default();
    let rc = unsafe {
        RegQueryValueExW(
            guard.0,
            name_ptr,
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
    let s = String::from_utf16_lossy(&units).trim().to_string();
    if s.is_empty() { None } else { Some(s) }
}

/// Scans desktop social/IM app roots with strict chat-database protection and `RiskTier` classification.
pub fn scan_social_data(
    locator: &dyn SocialDataLocator,
    env: &dyn EnvProvider,
    cancel: &CancelToken,
    reporter: &dyn ProgressReporter,
) -> CoreResult<SocialScanReport> {
    cancel.check()?;
    let safety = SafetyContext::from_env(env);
    let app_roots = locator.locate_roots(env);
    let mut apps = Vec::with_capacity(app_roots.len());
    let mut cleanable_files = Vec::new();
    let mut locked_entries = Vec::new();
    let mut total_cleanable_bytes = 0u64;
    let mut total_safe_bytes = 0u64;
    let mut total_moderate_bytes = 0u64;
    let mut total_caution_bytes = 0u64;
    let mut total_locked_bytes = 0u64;
    let mut skipped_unsafe_count = 0usize;
    let mut processed = 0u64;
    let mut seen_qq_roots: Vec<String> = Vec::new();
    let mut seen_scanned_files: HashSet<String> = HashSet::new();

    for target in app_roots {
        cancel.check()?;
        let mut summary = SocialAppSummary {
            app: target.app,
            discovered_roots: Vec::new(),
            cleanable_bytes: 0,
            caution_bytes: 0,
            locked_protected_bytes: 0,
            cleanable_file_count: 0,
            locked_file_count: 0,
        };

        let mut sorted_roots: Vec<(String, PathBuf)> = target
            .roots
            .into_iter()
            .map(|r| {
                let key = normalize_windows_like_path(&r.to_string_lossy()).to_ascii_lowercase();
                (key, r)
            })
            .collect();
        sorted_roots.sort_by(|(ka, _), (kb, _)| ka.len().cmp(&kb.len()).then_with(|| ka.cmp(kb)));

        let mut seen_app_roots: Vec<String> = Vec::new();
        for (root_norm_key, root) in sorted_roots {
            cancel.check()?;
            let root_phys_key = std::fs::canonicalize(&root)
                .map(|p| normalize_windows_like_path(&p.to_string_lossy()).to_ascii_lowercase())
                .ok();
            let is_app_dup = seen_app_roots.iter().any(|seen| {
                is_same_or_descendant_key(&root_norm_key, seen)
                    || root_phys_key
                        .as_ref()
                        .is_some_and(|pk| is_same_or_descendant_key(pk, seen))
            });
            if is_app_dup {
                continue;
            }
            seen_app_roots.push(root_norm_key.clone());
            if let Some(ref pk) = root_phys_key {
                if !seen_app_roots.iter().any(|seen| seen == pk) {
                    seen_app_roots.push(pk.clone());
                }
            }
            if matches!(target.app, SocialAppKind::Qq | SocialAppKind::NtQq) {
                let is_dup = seen_qq_roots.iter().any(|seen| {
                    is_same_or_descendant_key(&root_norm_key, seen)
                        || root_phys_key
                            .as_ref()
                            .is_some_and(|pk| is_same_or_descendant_key(pk, seen))
                });
                if is_dup {
                    continue;
                }
                seen_qq_roots.push(root_norm_key);
                if let Some(pk) = root_phys_key {
                    if !seen_qq_roots.iter().any(|seen| seen == &pk) {
                        seen_qq_roots.push(pk);
                    }
                }
            }
            summary.discovered_roots.push(root.clone());
            if !root.exists() {
                continue;
            }
            if has_disallowed_reparse_in_ancestor_chain(&root).unwrap_or(true) {
                skipped_unsafe_count += 1;
                continue;
            }
            let walker = WalkDir::new(&root)
                .follow_links(false)
                .into_iter()
                .filter_entry(|e| {
                    if e.depth() == 0 {
                        true
                    } else if e.file_type().is_dir() || e.file_type().is_symlink() {
                        !is_disallowed_reparse_point(e.path()).unwrap_or(true)
                    } else {
                        true
                    }
                });
            for entry_res in walker {
                cancel.check()?;
                let Ok(entry) = entry_res else {
                    continue;
                };
                if entry.file_type().is_symlink() {
                    skipped_unsafe_count += 1;
                    continue;
                }
                if !entry.file_type().is_file() {
                    continue;
                }
                let path = entry.path().to_path_buf();
                let Ok(meta) = entry.metadata() else {
                    continue;
                };
                #[cfg(windows)]
                {
                    use std::os::windows::fs::MetadataExt;
                    if is_cloud_or_disallowed_reparse_file(&path, meta.file_attributes()) {
                        skipped_unsafe_count += 1;
                        continue;
                    }
                }
                let file_key =
                    normalize_windows_like_path(&path.to_string_lossy()).to_ascii_lowercase();
                if !seen_scanned_files.insert(file_key) {
                    continue;
                }
                let size_bytes = meta.len();
                processed += 1;

                // Hard lock: chat databases & core session keys never enter `cleanable_files`.
                if is_protected_chat_database(&path) {
                    summary.locked_protected_bytes += size_bytes;
                    summary.locked_file_count += 1;
                    total_locked_bytes += size_bytes;
                    locked_entries.push(SocialScanEntry {
                        app: target.app,
                        category: SocialItemCategory::ChatDatabase,
                        disposition: SocialItemDisposition::LockedProtected,
                        path,
                        size_bytes,
                        default_selected: false,
                        allow_select_all: false,
                        risk_note: "聊天记录与账号数据库受保护，不可清理。".to_string(),
                    });
                    continue;
                }

                let Some((category, tier, note)) = classify_social_file(target.app, &root, &path)
                else {
                    continue;
                };

                // Enforce safety target validation (blocks Documents roots, allows cache subdirs).
                if safety.validate_deletable_target(&path).is_err() {
                    skipped_unsafe_count += 1;
                    continue;
                }

                let default_selected = tier.default_selected();
                let allow_select_all = tier.allow_select_all();
                summary.cleanable_bytes += size_bytes;
                summary.cleanable_file_count += 1;
                total_cleanable_bytes += size_bytes;
                match tier {
                    RiskTier::Safe => total_safe_bytes += size_bytes,
                    RiskTier::Moderate => total_moderate_bytes += size_bytes,
                    RiskTier::Caution => {
                        summary.caution_bytes += size_bytes;
                        total_caution_bytes += size_bytes;
                    }
                }

                cleanable_files.push(SocialScanEntry {
                    app: target.app,
                    category,
                    disposition: SocialItemDisposition::Cleanable(tier),
                    path: path.clone(),
                    size_bytes,
                    default_selected,
                    allow_select_all,
                    risk_note: note.to_string(),
                });

                if processed.is_multiple_of(64) {
                    reporter.report(ProgressEvent {
                        stage: ProgressStage::SocialScan,
                        processed_items: processed,
                        estimated_total_items: None,
                        scanned_bytes: total_cleanable_bytes + total_locked_bytes,
                        current_path_summary: path
                            .file_name()
                            .map(|n| n.to_string_lossy().into_owned()),
                    });
                }
            }
        }

        apps.push(summary);
    }

    reporter.report(ProgressEvent {
        stage: ProgressStage::SocialScan,
        processed_items: processed,
        estimated_total_items: Some(processed),
        scanned_bytes: total_cleanable_bytes + total_locked_bytes,
        current_path_summary: None,
    });

    Ok(SocialScanReport {
        apps,
        cleanable_files,
        locked_entries,
        total_cleanable_bytes,
        total_safe_bytes,
        total_moderate_bytes,
        total_caution_bytes,
        total_locked_bytes,
        skipped_unsafe_count,
    })
}

fn is_user_document_or_archive(path: &Path) -> bool {
    let Some(ext) = path.extension().and_then(|e| e.to_str()) else {
        return false;
    };
    matches!(
        ext.to_ascii_lowercase().as_str(),
        "doc"
            | "docx"
            | "xls"
            | "xlsx"
            | "ppt"
            | "pptx"
            | "pdf"
            | "wps"
            | "et"
            | "dps"
            | "csv"
            | "txt"
            | "md"
            | "psd"
            | "zip"
            | "rar"
            | "7z"
            | "tar"
            | "gz"
    )
}

fn classify_social_file(
    app: SocialAppKind,
    root: &Path,
    path: &Path,
) -> Option<(SocialItemCategory, RiskTier, &'static str)> {
    let rel_path = path.strip_prefix(root).unwrap_or(path);
    let lower = format!(
        "\\{}",
        normalize_windows_like_path(&rel_path.to_string_lossy()).to_ascii_lowercase()
    );
    let full_lower = normalize_windows_like_path(&path.to_string_lossy()).to_ascii_lowercase();

    // Priority 1: WeCom (`WXWork`) received files/images/videos under `Cache\*` MUST be Caution.
    if app == SocialAppKind::WeCom || full_lower.contains("\\wxwork\\") {
        let wx_tail = full_lower
            .rsplit_once("\\wxwork\\")
            .map(|(_, tail)| format!("\\{tail}"));
        let has_wx_sub = |sub: &str| {
            lower.contains(sub) || wx_tail.as_deref().is_some_and(|t| t.contains(sub))
        };
        if has_wx_sub("\\cache\\file\\") {
            return Some((
                SocialItemCategory::ReceivedFiles,
                RiskTier::Caution,
                "企业微信接收的文档与附件，删除后可能无法找回，清理前请确认是否仍需保留。",
            ));
        }
        if has_wx_sub("\\cache\\image\\") {
            return Some((
                SocialItemCategory::ReceivedImages,
                RiskTier::Caution,
                "企业微信接收的图片文件，删除后可能无法找回，清理前请确认是否仍需保留。",
            ));
        }
        if has_wx_sub("\\cache\\video\\") {
            return Some((
                SocialItemCategory::ReceivedVideos,
                RiskTier::Caution,
                "企业微信接收的视频文件，删除后可能无法找回，清理前请确认是否仍需保留。",
            ));
        }
    }

    // Priority 2: Feishu (`LarkShell\sdk_storage\`) only allows explicit cache/temp/tmp/logs subdirs.
    if app == SocialAppKind::Feishu
        && (lower.contains("\\sdk_storage\\") || full_lower.contains("\\sdk_storage\\"))
    {
        let sdk_tail = lower
            .rsplit_once("\\sdk_storage\\")
            .or_else(|| full_lower.rsplit_once("\\sdk_storage\\"))
            .map(|(_, tail)| format!("\\{tail}"))
            .unwrap_or_default();
        if sdk_tail.contains("\\logs\\")
            && !sdk_tail.contains("\\leveldb\\")
            && !sdk_tail.contains("\\indexeddb\\")
            && !sdk_tail.contains("\\local storage\\")
            && !sdk_tail.contains("\\db_storage\\")
        {
            return Some((
                SocialItemCategory::Logs,
                RiskTier::Moderate,
                "客户端运行日志，排查问题时可能用到。",
            ));
        }
        if sdk_tail.contains("\\temp\\") || sdk_tail.contains("\\tmp\\") {
            if is_user_document_or_archive(path) {
                return Some((
                    SocialItemCategory::ReceivedFiles,
                    RiskTier::Caution,
                    "临时目录中的文档或压缩包可能是未另存的重要文件，清理前请确认。",
                ));
            }
            return Some((
                SocialItemCategory::TempCache,
                RiskTier::Safe,
                "临时缓存文件，清理后按需重新生成。",
            ));
        }
        if sdk_tail.contains("\\cache\\") {
            return Some((
                SocialItemCategory::TempCache,
                RiskTier::Safe,
                "临时缓存文件，清理后按需重新生成。",
            ));
        }
        return None;
    }

    // Classify received user media/files first so parent folder names can never downgrade them to Safe.
    if lower.contains("\\filestorage\\video\\")
        || lower.contains("\\nt_data\\video\\")
        || lower.contains("\\msg\\video\\")
        || (app == SocialAppKind::Qq && lower.contains("\\video\\"))
    {
        return Some((
            SocialItemCategory::ReceivedVideos,
            RiskTier::Caution,
            "接收的视频文件，删除后可能无法找回，清理前请确认是否仍需保留。",
        ));
    }
    if lower.contains("\\filestorage\\image\\")
        || lower.contains("\\nt_data\\pic\\")
        || (app == SocialAppKind::Qq && lower.contains("\\image\\"))
    {
        return Some((
            SocialItemCategory::ReceivedImages,
            RiskTier::Caution,
            "接收的图片文件，删除后可能无法找回，清理前请确认是否仍需保留。",
        ));
    }
    if lower.contains("\\filestorage\\file\\")
        || lower.contains("\\nt_data\\file\\")
        || lower.contains("\\msg\\file\\")
        || lower.contains("\\msg\\attach\\")
        || (matches!(app, SocialAppKind::Qq | SocialAppKind::NtQq) && lower.contains("\\filerecv\\"))
        || (app == SocialAppKind::Feishu && lower.contains("\\file_storage\\"))
    {
        return Some((
            SocialItemCategory::ReceivedFiles,
            RiskTier::Caution,
            "接收的文档与附件，删除后可能无法找回，清理前请确认是否仍需保留。",
        ));
    }
    // Mixed temp directories (`Temp\RWTemp`, `RWTemp`): documents/archives MUST escalate to Caution.
    if lower.contains("\\temp\\rwtemp\\") || lower.contains("\\rwtemp\\") {
        if is_user_document_or_archive(path) {
            return Some((
                SocialItemCategory::ReceivedFiles,
                RiskTier::Caution,
                "临时目录中的文档或压缩包可能是未另存的重要文件，清理前请确认。",
            ));
        }
        return Some((
            SocialItemCategory::TempCache,
            RiskTier::Moderate,
            "微信混合临时目录缓存文件，可按需清理。",
        ));
    }
    if lower.contains("\\temp\\") {
        if is_user_document_or_archive(path) {
            return Some((
                SocialItemCategory::ReceivedFiles,
                RiskTier::Caution,
                "临时目录中的文档或压缩包可能是未另存的重要文件，清理前请确认。",
            ));
        }
        return Some((
            SocialItemCategory::TempCache,
            RiskTier::Safe,
            "临时缓存文件，清理后按需重新生成。",
        ));
    }
    if lower.contains("\\user_data\\media_cache\\")
        || (app == SocialAppKind::Telegram && lower.contains("\\media_cache\\"))
    {
        return Some((
            SocialItemCategory::TempCache,
            RiskTier::Safe,
            "Telegram 媒体缓存文件，清理后按需重新加载。",
        ));
    }
    if lower.contains("\\cache\\")
        || lower.contains("\\user_data\\cache\\")
        || lower.contains("\\filestorage\\sns\\")
        || lower.contains("\\filestorage\\videocache\\")
        || lower.contains("\\filestorage\\web\\")
        || lower.contains("\\filestorage\\cache\\")
        || lower.contains("\\wmpf\\")
        || lower.contains("\\applet\\")
        || lower.contains("\\wechatappex\\")
        || lower.contains("\\business\\sns\\")
        || lower.contains("\\business\\xweb\\")
        || lower.contains("\\business\\xeditor\\")
    {
        return Some((
            SocialItemCategory::TempCache,
            RiskTier::Safe,
            "临时缓存文件，清理后按需重新生成。",
        ));
    }
    if (lower.contains("\\log\\") || lower.contains("\\logs\\"))
        && !lower.contains("\\leveldb\\")
        && !lower.contains("\\indexeddb\\")
        && !lower.contains("\\local storage\\")
        && !lower.contains("\\db_storage\\")
        && !lower.contains("\\msg\\multi\\")
    {
        return Some((
            SocialItemCategory::Logs,
            RiskTier::Moderate,
            "客户端运行日志，排查问题时可能用到。",
        ));
    }
    if lower.contains("\\thumb\\") {
        return Some((
            SocialItemCategory::Thumbnails,
            RiskTier::Safe,
            "缩略图缓存，清理不影响原图与聊天记录。",
        ));
    }
    if lower.contains("\\emoji\\") {
        return Some((
            SocialItemCategory::Thumbnails,
            RiskTier::Moderate,
            "表情包缓存，清理后部分自定义表情可能需重新下载。",
        ));
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::progress::NoopProgressReporter;
    use crate::safety::MapEnvProvider;
    use std::fs;

    #[test]
    fn wechat_mydocument_and_migrated_root_enforce_chat_lock_and_caution_tier() {
        let dir = tempfile::tempdir().unwrap();
        let profile = dir.path().join("Profile");
        let docs = profile.join("Documents");
        let migrated = dir.path().join("DataDrive").join("WeChat Files").join("acct1");
        let msg_dir = migrated.join("Msg");
        let cache_dir = migrated.join("FileStorage").join("Cache");
        let video_dir = migrated.join("FileStorage").join("Video");
        for d in [&docs, &msg_dir, &cache_dir, &video_dir] {
            fs::create_dir_all(d).unwrap();
        }
        fs::write(msg_dir.join("MicroMsg.db"), vec![1u8; 400]).unwrap();
        fs::write(cache_dir.join("c.tmp"), vec![2u8; 150]).unwrap();
        fs::write(video_dir.join("clip.mp4"), vec![3u8; 900]).unwrap();

        let mut env = MapEnvProvider::new();
        env.insert("USERPROFILE", profile.to_string_lossy().into_owned());

        let mapped = resolve_wechat_save_path("MyDocument:", &env).unwrap();
        assert_eq!(mapped, docs);

        let locator = MockSocialDataLocator {
            entries: vec![SocialAppRoots {
                app: SocialAppKind::WeChat,
                roots: vec![migrated.parent().unwrap().to_path_buf()],
            }],
        };

        let report = scan_social_data(&locator, &env, &CancelToken::new(), &NoopProgressReporter)
            .unwrap();

        assert_eq!(report.total_locked_bytes, 400);
        assert_eq!(report.locked_entries.len(), 1);
        assert_eq!(
            report.locked_entries[0].disposition,
            SocialItemDisposition::LockedProtected
        );
        // Chat DB must NEVER appear in `cleanable_files`.
        assert!(report
            .cleanable_files
            .iter()
            .all(|e| !e.path.to_string_lossy().contains("MicroMsg.db")));

        let cache = report
            .cleanable_files
            .iter()
            .find(|e| e.path.ends_with("c.tmp"))
            .unwrap();
        assert_eq!(cache.disposition, SocialItemDisposition::Cleanable(RiskTier::Safe));
        assert!(cache.default_selected);

        let video = report
            .cleanable_files
            .iter()
            .find(|e| e.path.ends_with("clip.mp4"))
            .unwrap();
        assert_eq!(video.disposition, SocialItemDisposition::Cleanable(RiskTier::Caution));
        assert!(!video.default_selected);
        assert!(!video.allow_select_all);
    }

    #[test]
    fn parses_qq_user_data_info_ini_in_utf16le_and_custom_mode() {
        let mut env = MapEnvProvider::new();
        env.insert("USERPROFILE", r"C:\TestProfile");

        let ini_utf16 = "[UserDataSet]\r\nUserDataSavePathType=2\r\nUserDataSavePath=D:\\MyQQData\r\n";
        let mut bytes = vec![0xFF, 0xFE];
        for unit in ini_utf16.encode_utf16() {
            bytes.extend_from_slice(&unit.to_le_bytes());
        }
        assert_eq!(
            parse_qq_user_data_info_ini(&bytes, &env),
            Some(PathBuf::from(r"D:\MyQQData"))
        );

        let default_ini = b"[UserDataSet]\r\nUserDataSavePathType=1\r\n";
        assert_eq!(
            parse_qq_user_data_info_ini(default_ini, &env),
            Some(PathBuf::from(r"C:\TestProfile\Documents\Tencent Files"))
        );
    }

    #[test]
    fn precancelled_social_scan_returns_cancelled() {
        let cancel = CancelToken::new();
        cancel.cancel();
        let locator = MockSocialDataLocator::default();
        let env = MapEnvProvider::new();
        assert!(matches!(
            scan_social_data(&locator, &env, &cancel, &NoopProgressReporter),
            Err(CoreError::Cancelled)
        ));
    }

    #[test]
    fn dedups_qq_ntqq_tightens_thumb_boundary_and_maps_wechat4_media() {
        let dir = tempfile::tempdir().unwrap();
        let qq_root = dir.path().join("Tencent Files").join("12345");
        let file_dir = qq_root.join("nt_data").join("Pic");
        let wx_video = dir.path().join("xwechat_files").join("acct").join("msg").join("video");
        let wx_attach = dir.path().join("xwechat_files").join("acct").join("msg").join("attach");
        let custom_dir = dir.path().join("DingTalk").join("userdata");
        for d in [&file_dir, &wx_video, &wx_attach, &custom_dir] {
            fs::create_dir_all(d).unwrap();
        }
        fs::write(file_dir.join("img.jpg"), vec![1u8; 200]).unwrap();
        fs::write(wx_video.join("v.mp4"), vec![2u8; 300]).unwrap();
        fs::write(wx_attach.join("doc.pdf"), vec![3u8; 400]).unwrap();
        fs::write(custom_dir.join("thumbnail_design.psd"), vec![4u8; 500]).unwrap();

        let mut env = MapEnvProvider::new();
        env.set_documents_folder(dir.path().join("CustomDocs"));
        assert_eq!(
            resolve_wechat_save_path("mYdOcUmEnT:\\sub", &env).unwrap(),
            dir.path().join("CustomDocs").join("sub")
        );

        let locator = MockSocialDataLocator {
            entries: vec![
                SocialAppRoots {
                    app: SocialAppKind::Qq,
                    roots: vec![qq_root.clone()],
                },
                SocialAppRoots {
                    app: SocialAppKind::NtQq,
                    roots: vec![qq_root],
                },
                SocialAppRoots {
                    app: SocialAppKind::WeChat,
                    roots: vec![dir.path().join("xwechat_files")],
                },
                SocialAppRoots {
                    app: SocialAppKind::DingTalk,
                    roots: vec![dir.path().join("DingTalk")],
                },
            ],
        };
        let report =
            scan_social_data(&locator, &env, &CancelToken::new(), &NoopProgressReporter).unwrap();
        // QQ & NTQQ pointing to same root must count `img.jpg` only once.
        let img_hits = report
            .cleanable_files
            .iter()
            .filter(|e| e.path.ends_with("img.jpg"))
            .count();
        assert_eq!(img_hits, 1);
        assert!(report
            .cleanable_files
            .iter()
            .all(|e| !e.path.ends_with("thumbnail_design.psd")));
        let v = report
            .cleanable_files
            .iter()
            .find(|e| e.path.ends_with("v.mp4"))
            .unwrap();
        assert_eq!(v.disposition, SocialItemDisposition::Cleanable(RiskTier::Caution));
        let a = report
            .cleanable_files
            .iter()
            .find(|e| e.path.ends_with("doc.pdf"))
            .unwrap();
        assert_eq!(a.disposition, SocialItemDisposition::Cleanable(RiskTier::Caution));
    }

    #[test]
    fn never_classifies_arbitrary_or_wal_logs_and_locks_migrated_db_storage() {
        let dir = tempfile::tempdir().unwrap();
        let feishu_root = dir.path().join("LarkShell");
        let leveldb_log = feishu_root.join("Local Storage").join("leveldb").join("000003.log");
        let loose_log = feishu_root.join("profile").join("state.log");
        let app_log = feishu_root.join("logs").join("app.log");
        let wx_root = dir.path().join("MyWeChat").join("wx1");
        let wx_db_log = wx_root.join("db_storage").join("message").join("0001.log");
        for f in [&leveldb_log, &loose_log, &app_log, &wx_db_log] {
            fs::create_dir_all(f.parent().unwrap()).unwrap();
            fs::write(f, vec![1u8; 128]).unwrap();
        }

        let locator = MockSocialDataLocator {
            entries: vec![
                SocialAppRoots {
                    app: SocialAppKind::Feishu,
                    roots: vec![feishu_root],
                },
                SocialAppRoots {
                    app: SocialAppKind::WeChat,
                    roots: vec![wx_root],
                },
            ],
        };
        let report = scan_social_data(
            &locator,
            &MapEnvProvider::new(),
            &CancelToken::new(),
            &NoopProgressReporter,
        )
        .unwrap();

        assert!(report
            .cleanable_files
            .iter()
            .all(|e| !e.path.ends_with("000003.log")
                && !e.path.ends_with("state.log")
                && !e.path.ends_with("0001.log")));
        assert!(report
            .locked_entries
            .iter()
            .any(|e| e.path.ends_with("000003.log")));
        assert!(report
            .locked_entries
            .iter()
            .any(|e| e.path.ends_with("0001.log")));
        assert!(report
            .cleanable_files
            .iter()
            .any(|e| e.path.ends_with("app.log") && e.category == SocialItemCategory::Logs));
    }

    #[test]
    fn handles_ntqq_locks_rwtemp_escalation_wechat_caches_and_qq_feishu_telegram() {
        let dir = tempfile::tempdir().unwrap();
        let wx = dir.path().join("WeChat Files").join("acct1");
        let ntqq = dir.path().join("Tencent Files").join("12345").join("nt_qq");
        let classic_qq = dir.path().join("Tencent Files").join("67890");
        let feishu = dir.path().join("feishu");
        let tg = dir.path().join("Telegram").join("tdata");

        let files = [
            ntqq.join("nt_data").join("Login").join("token.dat"),
            ntqq.join("nt_data").join("mmkv").join("store.bin"),
            wx.join("Temp").join("RWTemp").join("report.docx"),
            wx.join("Temp").join("RWTemp").join("archive.7z"),
            wx.join("Temp").join("RWTemp").join("scratch.tmp"),
            wx.join("FileStorage").join("Sns").join("feed.jpg"),
            wx.join("FileStorage").join("VideoCache").join("v.bin"),
            wx.join("WMPF").join("cache.dat"),
            wx.join("Business").join("XWeb").join("x.bin"),
            classic_qq.join("FileRecv").join("doc.pdf"),
            classic_qq.join("Image").join("a.jpg"),
            classic_qq.join("Video").join("b.mp4"),
            feishu.join("sdk_storage").join("a.dat"),
            feishu.join("sdk_storage").join("cache").join("c.bin"),
            feishu.join("sdk_storage").join("logs").join("l.log"),
            feishu.join("file_storage").join("b.pdf"),
            tg.join("user_data").join("media_cache").join("m.bin"),
        ];
        for f in &files {
            fs::create_dir_all(f.parent().unwrap()).unwrap();
            fs::write(f, b"1234").unwrap();
        }

        let locator = MockSocialDataLocator {
            entries: vec![
                SocialAppRoots {
                    app: SocialAppKind::WeChat,
                    roots: vec![wx],
                },
                SocialAppRoots {
                    app: SocialAppKind::NtQq,
                    roots: vec![ntqq],
                },
                SocialAppRoots {
                    app: SocialAppKind::Qq,
                    roots: vec![classic_qq],
                },
                SocialAppRoots {
                    app: SocialAppKind::Feishu,
                    roots: vec![feishu],
                },
                SocialAppRoots {
                    app: SocialAppKind::Telegram,
                    roots: vec![tg],
                },
            ],
        };
        let rep = scan_social_data(
            &locator,
            &MapEnvProvider::new(),
            &CancelToken::new(),
            &NoopProgressReporter,
        )
        .unwrap();

        // NTQQ login & mmkv MUST be LockedProtected.
        assert!(rep.locked_entries.iter().any(|e| e.path.ends_with("token.dat")));
        assert!(rep.locked_entries.iter().any(|e| e.path.ends_with("store.bin")));
        assert!(rep
            .cleanable_files
            .iter()
            .all(|e| !e.path.ends_with("token.dat") && !e.path.ends_with("store.bin")));

        // RWTemp documents/archives MUST escalate to Caution.
        for doc in ["report.docx", "archive.7z"] {
            let entry = rep
                .cleanable_files
                .iter()
                .find(|e| e.path.ends_with(doc))
                .unwrap();
            assert_eq!(entry.disposition, SocialItemDisposition::Cleanable(RiskTier::Caution));
            assert!(!entry.default_selected);
            assert!(!entry.allow_select_all);
        }
        let scratch = rep
            .cleanable_files
            .iter()
            .find(|e| e.path.ends_with("scratch.tmp"))
            .unwrap();
        assert_eq!(
            scratch.disposition,
            SocialItemDisposition::Cleanable(RiskTier::Moderate)
        );

        // WeChat pure caches & Telegram media_cache -> Safe.
        for safe_name in ["feed.jpg", "v.bin", "cache.dat", "x.bin", "m.bin"] {
            let entry = rep
                .cleanable_files
                .iter()
                .find(|e| e.path.ends_with(safe_name))
                .unwrap();
            assert_eq!(
                entry.disposition,
                SocialItemDisposition::Cleanable(RiskTier::Safe),
                "expected Safe for {safe_name}"
            );
        }

        // Classic QQ & Feishu file_storage -> Caution; sdk_storage root rejected, cache/logs allowed.
        for caution_name in ["doc.pdf", "a.jpg", "b.mp4", "b.pdf"] {
            let entry = rep
                .cleanable_files
                .iter()
                .find(|e| e.path.ends_with(caution_name))
                .unwrap();
            assert_eq!(
                entry.disposition,
                SocialItemDisposition::Cleanable(RiskTier::Caution),
                "expected Caution for {caution_name}"
            );
        }
        assert!(rep.cleanable_files.iter().all(|e| !e.path.ends_with("a.dat")));
        let sdk_cache = rep
            .cleanable_files
            .iter()
            .find(|e| e.path.ends_with("c.bin"))
            .unwrap();
        assert_eq!(
            sdk_cache.disposition,
            SocialItemDisposition::Cleanable(RiskTier::Safe)
        );
        let sdk_log = rep
            .cleanable_files
            .iter()
            .find(|e| e.path.ends_with("l.log"))
            .unwrap();
        assert_eq!(
            sdk_log.disposition,
            SocialItemDisposition::Cleanable(RiskTier::Moderate)
        );
    }

    #[test]
    fn shallow_multi_drive_probe_respects_depth_skip_list_and_cap() {
        let dir = tempfile::tempdir().unwrap();
        let depth1 = dir.path().join("WeChat Files");
        let depth2 = dir.path().join("Data").join("xwechat_files");
        let qq_d2 = dir.path().join("Apps").join("Tencent Files");
        let depth3 = dir.path().join("A").join("B").join("WeChat Files");
        let sys_skip = dir.path().join("Windows").join("Tencent Files");
        for d in [&depth1, &depth2, &qq_d2, &depth3, &sys_skip] {
            fs::create_dir_all(d).unwrap();
        }
        let (wx, qq) =
            probe_migrated_social_roots_in_dirs(&[dir.path().to_path_buf()], 5_000);
        assert!(wx.contains(&depth1));
        assert!(wx.contains(&depth2));
        assert!(!wx.contains(&depth3));
        assert!(qq.contains(&qq_d2));
        assert!(!qq.contains(&sys_skip));

        let (wx_cap, qq_cap) =
            probe_migrated_social_roots_in_dirs(&[dir.path().to_path_buf()], 1);
        assert!(wx_cap.len() + qq_cap.len() <= 3);
    }

    #[test]
    fn wxwork_cache_media_feishu_sdk_storage_emoji_dedup_and_bounded_config() {
        let dir = tempfile::tempdir().unwrap();
        let wxwork = dir.path().join("WXWork").join("acct1");
        let lark = dir.path().join("LarkShell").join("sdk_storage");
        let qq_parent = dir.path().join("Tencent Files");
        let qq_child = qq_parent.join("12345");
        let emoji_dir = dir.path().join("WeChat Files").join("acct").join("emoji");

        let wx_file = wxwork.join("Cache").join("File").join("contract.pdf");
        let wx_img = wxwork.join("Cache").join("Image").join("photo.jpg");
        let wx_vid = wxwork.join("Cache").join("Video").join("meeting.mp4");
        let wx_web = wxwork.join("Cache").join("WebCache").join("page.tmp");
        let lark_root = lark.join("session.dat");
        let lark_unknown = lark.join("unknown_cfg").join("state.bin");
        let lark_cache = lark.join("cache").join("thumb.bin");
        let lark_temp_doc = lark.join("temp").join("report.wps");
        let lark_tmp_csv = lark.join("tmp").join("data.csv");
        let lark_tmp_tar = lark.join("tmp").join("bak.tar");
        let lark_tmp_ok = lark.join("tmp").join("scratch.bin");
        let lark_log = lark.join("logs").join("sdk.log");
        let qq_pic = qq_child.join("nt_data").join("Pic").join("only_once.jpg");
        let emoji_file = emoji_dir.join("sticker.dat");
        for f in [
            &wx_file,
            &wx_img,
            &wx_vid,
            &wx_web,
            &lark_root,
            &lark_unknown,
            &lark_cache,
            &lark_temp_doc,
            &lark_tmp_csv,
            &lark_tmp_tar,
            &lark_tmp_ok,
            &lark_log,
            &qq_pic,
            &emoji_file,
        ] {
            fs::create_dir_all(f.parent().unwrap()).unwrap();
            fs::write(f, b"12345").unwrap();
        }

        let locator = MockSocialDataLocator {
            entries: vec![
                SocialAppRoots {
                    app: SocialAppKind::WeCom,
                    roots: vec![wxwork],
                },
                SocialAppRoots {
                    app: SocialAppKind::Feishu,
                    roots: vec![dir.path().join("LarkShell")],
                },
                SocialAppRoots {
                    app: SocialAppKind::Qq,
                    roots: vec![qq_child, qq_parent],
                },
                SocialAppRoots {
                    app: SocialAppKind::WeChat,
                    roots: vec![dir.path().join("WeChat Files")],
                },
            ],
        };

        let rep = scan_social_data(
            &locator,
            &MapEnvProvider::new(),
            &CancelToken::new(),
            &NoopProgressReporter,
        )
        .unwrap();

        let find_entry = |name: &str| {
            rep.cleanable_files
                .iter()
                .find(|e| e.path.ends_with(name))
                .unwrap()
        };

        let wf = find_entry("contract.pdf");
        assert_eq!(wf.category, SocialItemCategory::ReceivedFiles);
        assert_eq!(wf.disposition, SocialItemDisposition::Cleanable(RiskTier::Caution));
        assert!(!wf.default_selected);
        assert!(!wf.allow_select_all);

        let wi = find_entry("photo.jpg");
        assert_eq!(wi.category, SocialItemCategory::ReceivedImages);
        assert_eq!(wi.disposition, SocialItemDisposition::Cleanable(RiskTier::Caution));

        let wv = find_entry("meeting.mp4");
        assert_eq!(wv.category, SocialItemCategory::ReceivedVideos);
        assert_eq!(wv.disposition, SocialItemDisposition::Cleanable(RiskTier::Caution));

        let ww = find_entry("page.tmp");
        assert_eq!(ww.category, SocialItemCategory::TempCache);
        assert_eq!(ww.disposition, SocialItemDisposition::Cleanable(RiskTier::Safe));

        assert!(rep.cleanable_files.iter().all(|e| !e.path.ends_with("session.dat")));
        assert!(rep.cleanable_files.iter().all(|e| !e.path.ends_with("state.bin")));
        assert_eq!(
            find_entry("thumb.bin").disposition,
            SocialItemDisposition::Cleanable(RiskTier::Safe)
        );
        assert_eq!(
            find_entry("scratch.bin").disposition,
            SocialItemDisposition::Cleanable(RiskTier::Safe)
        );
        assert_eq!(
            find_entry("sdk.log").disposition,
            SocialItemDisposition::Cleanable(RiskTier::Moderate)
        );
        for doc in ["report.wps", "data.csv", "bak.tar"] {
            assert_eq!(
                find_entry(doc).disposition,
                SocialItemDisposition::Cleanable(RiskTier::Caution)
            );
        }

        let em = find_entry("sticker.dat");
        assert_eq!(em.category, SocialItemCategory::Thumbnails);
        assert_eq!(em.disposition, SocialItemDisposition::Cleanable(RiskTier::Moderate));
        assert!(!em.default_selected);

        assert_eq!(
            rep.cleanable_files
                .iter()
                .filter(|e| e.path.ends_with("only_once.jpg"))
                .count(),
            1
        );

        let big_ini = dir.path().join("UserDataInfo.ini");
        fs::write(&big_ini, vec![b'a'; 64 * 1024 + 1]).unwrap();
        assert!(read_config_file_bounded(&big_ini, 64 * 1024).is_err());

        // Multi-drive BFS probe: Drive 1 noise must NOT starve Drive 2.
        let drive1 = dir.path().join("Drive1");
        let drive2 = dir.path().join("Drive2");
        fs::create_dir_all(&drive1).unwrap();
        for i in 0..20 {
            fs::create_dir_all(drive1.join(format!("noise_{i:02}"))).unwrap();
        }
        let d2_wx = drive2.join("WeChat Files");
        fs::create_dir_all(&d2_wx).unwrap();
        let (wx_found, _) = probe_migrated_social_roots_in_dirs(&[drive1, drive2], 10);
        assert!(wx_found.contains(&d2_wx));
    }
}
