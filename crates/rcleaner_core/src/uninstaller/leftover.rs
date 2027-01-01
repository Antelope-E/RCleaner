//! Post-uninstall leftover preview, four-tier confidence deep scanning (with
//! deterministic name normalization, expanded filesystem/registry coverage, MSI advertised
//! shortcut resolution, document/recency/active-process guards, and structured evidence),
//! safe Phase-1/Phase-2 directory removal, and transactional `.reg` backup cleanup.

use std::cell::RefCell;
use std::collections::HashSet;
use std::fs::{self, File};
use std::io::Read;
use std::path::{Path, PathBuf};
use std::time::UNIX_EPOCH;

use walkdir::WalkDir;

use crate::cleaner::{
    encode_reg_backup_utf16le_bom, format_reg_backup_value_line, format_reg_export_key_path,
    strip_muicache_suffix_ci, FileDeleter, RegistryBackupValue,
};
use crate::context_menu::metadata::expand_env_vars_with;
use crate::error::{CoreError, CoreResult};
use crate::models::{unix_timestamp_secs, RegistryHive, RegistryView};
use crate::progress::{CancelToken, ProgressEvent, ProgressReporter, ProgressStage};
use crate::safety::{
    has_disallowed_reparse_in_ancestor_chain, is_af_unix_socket_file, is_disallowed_reparse_point,
    is_protected_ai_model_weight, is_protected_chat_database, is_protected_path_with,
    normalize_windows_like_path, EnvProvider, SafetyContext, SystemEnvProvider,
};
use crate::storage::atomic_write_bytes;

use super::installer_detect::{
    is_uninstall_executable_missing, split_windows_command_line, uninstall_exe_parent_dir,
};
use super::{
    DeepFileLeftover, DeepFileLeftoverKind, DeepLeftoverCleanReport, DeepLeftoverScanReport,
    DeepRegistryLeftover, DeepRegistryLeftoverKind, InstalledApp, LeftoverCandidate,
    LeftoverConfidence, LeftoverEvidenceKind, LeftoverKind, PostUninstallRegistryScanner,
};

const ONE_DAY_SECS: u64 = 86_400;
const SEVEN_DAYS_SECS: u64 = 7 * 86_400;

/// Semantic grouping of user-created or irreplaceable local data file extensions.
/// Any leftover directory containing at least one classified file is vetoed from auto-selection.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub(crate) enum UserDataCategory {
    OfficeDocument,
    PlainNotes,
    DesignAndEngineering,
    LocalDatabase,
    MediaAndArchive,
    PersonalVaultAndMail,
}

/// Classifies a file extension (case-insensitive, with or without leading dot) into a
/// user-data protection category. Extensions within each category are listed alphabetically.
pub(crate) fn classify_user_data_extension(ext: &str) -> Option<UserDataCategory> {
    let trimmed = ext.trim().trim_start_matches('.').to_ascii_lowercase();
    match trimmed.as_str() {
        "doc" | "docx" | "odp" | "ods" | "odt" | "pdf" | "ppt" | "pptx" | "xls" | "xlsx" => {
            Some(UserDataCategory::OfficeDocument)
        }
        "md" | "rtf" | "txt" => Some(UserDataCategory::PlainNotes),
        "ai" | "blend" | "dwg" | "psd" | "sketch" => Some(UserDataCategory::DesignAndEngineering),
        "db" | "mdb" | "sqlite" | "sqlite3" => Some(UserDataCategory::LocalDatabase),
        "7z" | "flac" | "mp3" | "mp4" | "ncm" | "rar" | "wav" | "zip" => {
            Some(UserDataCategory::MediaAndArchive)
        }
        "kdbx" | "ost" | "pst" => Some(UserDataCategory::PersonalVaultAndMail),
        _ => None,
    }
}

const PUBLISHER_SUFFIXES: &[&str] = &[
    "technologies",
    "technology",
    "corporation",
    "software",
    "limited",
    "gmbh",
    "corp",
    "inc",
    "llc",
    "ltd",
    "co",
    "有限公司",
    "科技",
    "软件",
    "网络",
];

const CHINESE_PUBLISHER_SUFFIXES: &[&str] = &[
    "有限责任公司",
    "股份有限公司",
    "有限公司",
    "科技",
    "软件",
    "网络",
];

const ARCH_AND_BITNESS_TOKENS: &[&str] = &[
    "x64", "x86", "amd64", "arm64", "x86_64", "64-bit", "32-bit", "64bit", "32bit", "win64",
    "win32",
];

const SHARED_PUBLISHERS: &[&str] = &[
    "microsoft",
    "microsoft corporation",
    "google",
    "google llc",
    "tencent",
    "tencent technology",
    "alibaba",
    "bytedance",
    "adobe",
    "adobe inc",
    "jetbrains",
    "mozilla",
    "valve",
    "nvidia",
    "nvidia corporation",
    "amd",
    "intel",
    "intel corporation",
    "apple",
    "oracle",
    "python",
    "nodejs",
    "meta",
    "baidu",
    "netease",
    "kingsoft",
    "网易",
    "腾讯",
    "百度",
    "阿里",
    "阿里巴巴",
    "字节跳动",
    "华为",
    "小米",
    "金山",
];

const GENERIC_INSTALL_ROOT_NAMES: &[&str] = &[
    "program files",
    "program files (x86)",
    "common files",
    "programs",
    "apps",
    "applications",
    "tools",
    "software",
    "portable",
    "desktop",
    "downloads",
    "windows",
    "users",
    "软件",
    "常用软件",
    "工具",
    "桌面",
    "下载",
];

const CACHE_SUBDIR_NAMES: &[&str] = &[
    "cache",
    "caches",
    "code cache",
    "gpucache",
    "logs",
    "log",
    "temp",
    "tmp",
    "crashdumps",
    "shadercache",
    "dawncache",
];

const GENERIC_APP_NAMES: &[&str] = &[
    "tool",
    "tools",
    "client",
    "core",
    "data",
    "common",
    "bin",
    "app",
    "apps",
    "shared",
    "system",
    "windows",
    "components",
    "runtime",
];

const GENERIC_CJK_APP_NAMES: &[&str] = &[
    "工具",
    "软件",
    "应用",
    "助手",
    "客户端",
    "系统",
    "管理",
    "组件",
    "框架",
    "平台",
    "程序",
    "数据",
    "服务",
    "中心",
    "安装",
    "卸载",
];

fn strip_version_and_arch_brackets(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let chars: Vec<char> = input.chars().collect();
    let mut i = 0usize;
    while i < chars.len() {
        let open = chars[i];
        if open == '(' || open == '[' {
            let close = if open == '(' { ')' } else { ']' };
            if let Some(rel_end) = chars[i + 1..].iter().position(|&c| c == close) {
                let inner: String = chars[i + 1..i + 1 + rel_end].iter().collect();
                let inner_low = inner.trim().to_ascii_lowercase();
                let is_meta = inner_low.split_whitespace().all(|tok| {
                    let t = tok.trim_matches(|c: char| matches!(c, ',' | ';' | '-' | '_'));
                    ARCH_AND_BITNESS_TOKENS.contains(&t)
                        || is_version_token(t)
                        || matches!(t, "en-us" | "zh-cn" | "zh-tw" | "mui" | "esr" | "lts")
                });
                if is_meta {
                    out.push(' ');
                    i = i + 1 + rel_end + 1;
                    continue;
                }
            }
        }
        out.push(open);
        i += 1;
    }
    out
}

fn is_version_token(tok: &str) -> bool {
    let t = tok.trim_matches(|c: char| matches!(c, ',' | ';' | '(' | ')' | '[' | ']'));
    if t.is_empty() {
        return false;
    }
    let body = t
        .strip_prefix(['v', 'V'])
        .filter(|rest| rest.as_bytes().first().is_some_and(u8::is_ascii_digit))
        .unwrap_or(t);
    if !body.as_bytes().first().is_some_and(u8::is_ascii_digit) {
        return false;
    }
    let has_dot = body.contains('.');
    let valid_chars = body
        .bytes()
        .all(|b| b.is_ascii_digit() || matches!(b, b'.' | b'-' | b'_' | b'a'..=b'z' | b'A'..=b'Z'));
    if !valid_chars {
        return false;
    }
    if has_dot {
        // Must look like dotted version (e.g. `2.1.0`, `9.4.1`, `1.0-beta`).
        body.split('.').all(|seg| {
            let digits = seg.split(['-', '_']).next().unwrap_or("");
            !digits.is_empty() && digits.bytes().all(|b| b.is_ascii_digit())
        })
    } else {
        // Leading `v` + digits (e.g. `v3`, `v12`).
        t.starts_with(['v', 'V']) && body.bytes().all(|b| b.is_ascii_digit())
    }
}

/// Deterministic app name normalizer stripping version tags (`v2.1.0`, `9.4.1`),
/// architecture/bitness brackets (`(x64)`, `(64-bit)`, `x86`, `amd64`, `arm64`),
/// and trailing pure-numeric suffixes while preserving product prefixes like `7-` or `AcmeArchiver`.
pub fn normalize_app_name_tokens(raw: &str) -> String {
    let stripped = strip_version_and_arch_brackets(raw);
    let mut kept: Vec<String> = Vec::new();
    for tok in stripped.split_whitespace() {
        let clean = tok.trim_matches(|c: char| matches!(c, ',' | ';' | '-' | '_'));
        if clean.is_empty() {
            continue;
        }
        let low = clean.to_ascii_lowercase();
        if ARCH_AND_BITNESS_TOKENS.contains(&low.as_str()) || is_version_token(clean) {
            continue;
        }
        kept.push(clean.to_string());
    }
    // Strip trailing pure-numeric tokens ONLY when at least one non-numeric token remains.
    while kept.len() > 1
        && kept
            .last()
            .is_some_and(|t| t.bytes().all(|b| b.is_ascii_digit()))
    {
        kept.pop();
    }
    let joined = kept.join(" ");
    sanitize_fs_name(&joined)
}

/// Deterministic publisher normalizer stripping trailing corporate suffixes
/// (`Inc.`, `LLC`, `Corp.`, `Corporation`, `Ltd.`, `Limited`, `Co.`, `GmbH`,
/// `Software`, `Technology`, `Technologies`, and Chinese suffixes like `有限公司`/`科技`/`软件`/`网络`)
/// without ever collapsing to empty.
pub fn normalize_publisher_name(raw: &str) -> String {
    let mut tokens: Vec<&str> = raw.split_whitespace().collect();
    while tokens.len() > 1 {
        let last_clean = tokens[tokens.len() - 1]
            .trim_matches(|c: char| matches!(c, '.' | ',' | ';' | '-'))
            .to_ascii_lowercase();
        if PUBLISHER_SUFFIXES.contains(&last_clean.as_str()) {
            tokens.pop();
        } else {
            break;
        }
    }
    let mut joined = tokens.join(" ");
    loop {
        let trimmed = joined.trim();
        let mut stripped = false;
        for suffix in CHINESE_PUBLISHER_SUFFIXES {
            if let Some(prefix) = trimmed.strip_suffix(suffix) {
                let prefix_trimmed = prefix.trim();
                if prefix_trimmed.chars().count() >= 2 {
                    joined = prefix_trimmed.to_string();
                    stripped = true;
                    break;
                }
            }
        }
        if !stripped {
            break;
        }
    }
    sanitize_fs_name(&joined)
}

pub(crate) fn sanitize_fs_name(raw: &str) -> String {
    raw.trim()
        .chars()
        .filter(|c| !matches!(c, '\\' | '/' | ':' | '*' | '?' | '"' | '<' | '>' | '|'))
        .collect::<String>()
        .trim_end_matches([' ', '.'])
        .to_string()
}

pub(crate) fn is_shared_publisher_name(name: &str) -> bool {
    let low = name.trim().to_ascii_lowercase();
    let norm_low = normalize_publisher_name(name).to_ascii_lowercase();
    (!contains_cjk(&low) && low.chars().count() <= 3)
        || SHARED_PUBLISHERS.contains(&low.as_str())
        || SHARED_PUBLISHERS.contains(&norm_low.as_str())
}

fn is_cjk_ideograph(c: char) -> bool {
    matches!(c, '\u{3400}'..='\u{4DBF}' | '\u{4E00}'..='\u{9FFF}' | '\u{F900}'..='\u{FAFF}')
}

/// Evaluates whether a candidate application or directory token carries enough semantic
/// specificity to match leftover artifacts without excessive false-positive risk.
///
/// - Rejects empty strings, generic English/CJK terms, and shared publisher names.
/// - For tokens containing CJK ideographs, requires at least 2 ideographs (e.g. `火绒`, `星云`).
/// - For pure ASCII/non-CJK tokens, requires either a single token with >= 4 alphanumeric chars
///   or a multi-token phrase containing >= 2 non-generic tokens totaling >= 4 alphanumeric chars.
pub(crate) fn is_sufficiently_distinctive_token(token: &str) -> bool {
    let trimmed = token.trim();
    if trimmed.is_empty() {
        return false;
    }
    let low = trimmed.to_ascii_lowercase();
    if GENERIC_APP_NAMES.contains(&low.as_str())
        || GENERIC_CJK_APP_NAMES.contains(&trimmed)
        || is_shared_publisher_name(&low)
    {
        return false;
    }
    if contains_cjk(trimmed) {
        let cjk_count = trimmed.chars().filter(|&c| is_cjk_ideograph(c)).count();
        return cjk_count >= 2;
    }
    let words: Vec<String> = low
        .split(|c: char| !c.is_ascii_alphanumeric())
        .filter(|w| !w.is_empty())
        .map(str::to_string)
        .collect();
    if words.is_empty() {
        return false;
    }
    let total_alnum: usize = words.iter().map(|w| w.len()).sum();
    if words.len() >= 2 {
        let non_generic = words
            .iter()
            .filter(|w| !GENERIC_APP_NAMES.contains(&w.as_str()))
            .count();
        return non_generic >= 1 && total_alnum >= 4;
    }
    total_alnum >= 4
}

pub(crate) fn is_short_or_generic_app_name(name: &str) -> bool {
    !is_sufficiently_distinctive_token(name)
}

fn contains_cjk(s: &str) -> bool {
    s.chars().any(is_cjk_ideograph)
}

fn name_collides_with_other_apps(
    candidate_name: &str,
    publisher_opt: Option<&str>,
    other_installed_apps: &[InstalledApp],
) -> bool {
    let cand_low = candidate_name.trim().to_ascii_lowercase();
    if cand_low.is_empty() {
        return false;
    }
    let cand_norm_low = normalize_app_name_tokens(candidate_name).to_ascii_lowercase();
    let cand_cjk_prefix = contains_cjk(&cand_low) && cand_low.chars().count() >= 2;
    let cand_norm_cjk_prefix = !cand_norm_low.is_empty()
        && contains_cjk(&cand_norm_low)
        && cand_norm_low.chars().count() >= 2;
    let pub_low = publisher_opt
        .map(|p| normalize_publisher_name(p).to_ascii_lowercase())
        .filter(|p| !p.is_empty());

    other_installed_apps.iter().any(|other| {
        let other_name_low = other.display_name.trim().to_ascii_lowercase();
        let other_safe_low = sanitize_fs_name(&other.display_name).to_ascii_lowercase();
        let other_norm_low = normalize_app_name_tokens(&other.display_name).to_ascii_lowercase();
        let name_match = other_name_low == cand_low
            || other_safe_low == cand_low
            || (!cand_norm_low.is_empty() && other_norm_low == cand_norm_low)
            || (!other_name_low.is_empty()
                && cand_low.len() >= 2
                && (other_name_low.starts_with(&format!("{cand_low} "))
                    || other_name_low.starts_with(&format!("{cand_low}-"))))
            || (cand_cjk_prefix
                && (other_name_low.starts_with(&cand_low)
                    || other_safe_low.starts_with(&cand_low)
                    || other_norm_low.starts_with(&cand_low)))
            || (cand_norm_cjk_prefix
                && (other_name_low.starts_with(&cand_norm_low)
                    || other_safe_low.starts_with(&cand_norm_low)
                    || other_norm_low.starts_with(&cand_norm_low)));
        if !name_match {
            return false;
        }
        match pub_low {
            Some(ref pl) => other
                .publisher
                .as_deref()
                .map(|op| normalize_publisher_name(op).to_ascii_lowercase() == *pl)
                .unwrap_or(false),
            None => true,
        }
    })
}

fn build_exact_app_name_variants(display_name: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut push_unique = |val: String| {
        let s = sanitize_fs_name(&val);
        if !s.is_empty() && !out.iter().any(|x: &String| x.eq_ignore_ascii_case(&s)) {
            out.push(s);
        }
    };
    push_unique(display_name.to_string());
    push_unique(normalize_app_name_tokens(display_name));
    out
}

fn build_exact_publisher_variants(publisher: Option<&str>) -> Vec<String> {
    let Some(pub_raw) = publisher else {
        return Vec::new();
    };
    let mut out = Vec::new();
    let mut push_unique = |val: String| {
        let s = sanitize_fs_name(&val);
        if !s.is_empty() && !out.iter().any(|x: &String| x.eq_ignore_ascii_case(&s)) {
            out.push(s);
        }
    };
    push_unique(pub_raw.to_string());
    push_unique(normalize_publisher_name(pub_raw));
    out
}

fn strip_publisher_prefix_from_app(app_variant: &str, pub_variant: &str) -> Option<String> {
    let app_low = app_variant.to_ascii_lowercase();
    let pub_low = pub_variant.to_ascii_lowercase();
    if pub_low.is_empty() || !app_low.starts_with(&pub_low) {
        return None;
    }
    let tail = app_variant.get(pub_variant.len()..)?;
    if !tail.starts_with([' ', '-', '_']) {
        return None;
    }
    let trimmed = sanitize_fs_name(tail.trim_start_matches([' ', '-', '_']));
    (!trimmed.is_empty()).then_some(trimmed)
}

#[cfg(any(windows, test))]
pub(crate) const MAX_BACKUP_DEPTH: usize = 32;
#[cfg(any(windows, test))]
pub(crate) const MAX_BACKUP_SUBKEYS: usize = 4096;

#[cfg(any(windows, test))]
pub(crate) fn validate_backup_tree_bounds(
    depth: usize,
    has_more_subkeys: bool,
    subkey_count: usize,
) -> CoreResult<()> {
    if depth >= MAX_BACKUP_DEPTH && has_more_subkeys {
        return Err(CoreError::Other(format!(
            "注册表备份嵌套深度超过安全上限（{MAX_BACKUP_DEPTH}），已中止清理以防数据丢失"
        )));
    }
    if subkey_count >= MAX_BACKUP_SUBKEYS && has_more_subkeys {
        return Err(CoreError::Other(format!(
            "注册表备份子键数量超过安全上限（{MAX_BACKUP_SUBKEYS}），已中止清理以防数据丢失"
        )));
    }
    Ok(())
}

pub(crate) fn is_generic_install_dir(path: &Path) -> bool {
    let norm = normalize_windows_like_path(&path.to_string_lossy()).to_ascii_lowercase();
    if norm.len() <= 3 {
        return true;
    }
    let leaf = norm.rsplit('\\').next().unwrap_or(&norm);
    GENERIC_INSTALL_ROOT_NAMES.contains(&leaf)
}

pub(crate) fn paths_overlap_case_insensitive(a: &str, b: &str) -> bool {
    if a == b {
        return true;
    }
    a.strip_prefix(b)
        .map(|r| r.starts_with('\\'))
        .unwrap_or(false)
        || b.strip_prefix(a)
            .map(|r| r.starts_with('\\'))
            .unwrap_or(false)
}

fn normalize_candidate_dir_keys(raw: &str, safety: &SafetyContext) -> Vec<String> {
    let trimmed = raw.trim().trim_matches('"');
    if trimmed.is_empty() {
        return Vec::new();
    }
    let expanded = if trimmed.contains('%') {
        safety
            .expand_env_path(trimmed)
            .map(|p| p.to_string_lossy().into_owned())
            .unwrap_or_else(|_| trimmed.to_string())
    } else {
        trimmed.to_string()
    };
    let norm = normalize_windows_like_path(&expanded);
    let mut keys = Vec::with_capacity(2);
    if norm.len() > 3 {
        keys.push(norm.to_ascii_lowercase());
    }
    if let Ok(canon) = fs::canonicalize(&norm) {
        let cnorm = normalize_windows_like_path(&canon.to_string_lossy());
        let ckey = cnorm.to_ascii_lowercase();
        if cnorm.len() > 3 && !keys.contains(&ckey) {
            keys.push(ckey);
        }
    }
    keys
}

pub(crate) fn is_exclusive_install_location(
    loc: &Path,
    other_apps: &[InstalledApp],
    safety: &SafetyContext,
) -> bool {
    let raw = loc.to_string_lossy();
    let cleaned = raw.trim().trim_matches('"');
    if cleaned.is_empty() {
        return false;
    }
    let expanded_loc = if cleaned.contains('%') {
        match safety.expand_env_path(cleaned) {
            Ok(p) => p,
            Err(_) => return false,
        }
    } else {
        PathBuf::from(normalize_windows_like_path(cleaned))
    };
    if is_generic_install_dir(&expanded_loc)
        || safety.validate_deletable_target(&expanded_loc).is_err()
    {
        return false;
    }
    if has_disallowed_reparse_in_ancestor_chain(&expanded_loc).unwrap_or(true) {
        return false;
    }

    let target_keys = normalize_candidate_dir_keys(cleaned, safety);
    if target_keys.is_empty() {
        return false;
    }

    for other in other_apps {
        if let Some(ref other_loc) = other.install_location {
            for ok in normalize_candidate_dir_keys(&other_loc.to_string_lossy(), safety) {
                if target_keys
                    .iter()
                    .any(|tk| paths_overlap_case_insensitive(tk, &ok))
                {
                    return false;
                }
            }
        }
        for cmd in [
            other.uninstall_string.as_deref(),
            other.quiet_uninstall_string.as_deref(),
        ]
        .into_iter()
        .flatten()
        {
            if let Some(parent) = uninstall_exe_parent_dir(cmd, safety) {
                for ok in normalize_candidate_dir_keys(&parent.to_string_lossy(), safety) {
                    if target_keys
                        .iter()
                        .any(|tk| paths_overlap_case_insensitive(tk, &ok))
                    {
                        return false;
                    }
                }
            }
        }
    }
    true
}

fn decode_c_ansi_bytes(bytes: &[u8]) -> String {
    if bytes.is_empty() {
        return String::new();
    }
    #[cfg(windows)]
    {
        use windows::Win32::Globalization::{
            MultiByteToWideChar, CP_ACP, MULTI_BYTE_TO_WIDE_CHAR_FLAGS,
        };
        let needed = unsafe {
            MultiByteToWideChar(CP_ACP, MULTI_BYTE_TO_WIDE_CHAR_FLAGS(0), bytes, None)
        };
        if needed > 0 {
            let mut wide = vec![0u16; needed as usize];
            let written = unsafe {
                MultiByteToWideChar(
                    CP_ACP,
                    MULTI_BYTE_TO_WIDE_CHAR_FLAGS(0),
                    bytes,
                    Some(&mut wide),
                )
            };
            if written > 0 {
                return String::from_utf16_lossy(&wide[..written as usize]);
            }
        }
    }
    String::from_utf8_lossy(bytes).into_owned()
}

fn read_utf16_z_at(bytes: &[u8], start: usize, end: usize) -> Option<String> {
    if start >= end || end > bytes.len() {
        return None;
    }
    let slice = &bytes[start..end];
    let units: Vec<u16> = slice
        .as_chunks::<2>()
        .0
        .iter()
        .map(|c| u16::from_le_bytes(*c))
        .take_while(|&u| u != 0)
        .collect();
    Some(String::from_utf16_lossy(&units))
}

fn read_ansi_z_at(bytes: &[u8], start: usize, end: usize) -> Option<String> {
    if start >= end || end > bytes.len() {
        return None;
    }
    let slice = &bytes[start..end];
    let nul_pos = slice.iter().position(|&b| b == 0).unwrap_or(slice.len());
    Some(decode_c_ansi_bytes(&slice[..nul_pos]))
}

/// Scans MS-SHLLINK ExtraData blocks after `LinkInfo` / `StringData` for
/// `EnvironmentVariableDataBlock` (`0xA0000001`).
fn scan_env_data_block(bytes: &[u8]) -> Option<String> {
    const ENV_VAR_BLOCK_SIG: u32 = 0xA000_0001;
    const ENV_VAR_BLOCK_SIZE: usize = 788;
    let sig_bytes = ENV_VAR_BLOCK_SIG.to_le_bytes();
    let mut i = 76usize;
    while i + 8 <= bytes.len() {
        if let Some(rel) = bytes[i..].windows(4).position(|w| w == sig_bytes) {
            let sig_pos = i + rel;
            if sig_pos >= 4 {
                let block_start = sig_pos - 4;
                let block_size = u32::from_le_bytes([
                    bytes[block_start],
                    bytes[block_start + 1],
                    bytes[block_start + 2],
                    bytes[block_start + 3],
                ]) as usize;
                if block_size == ENV_VAR_BLOCK_SIZE
                    && block_start + ENV_VAR_BLOCK_SIZE <= bytes.len()
                {
                    let uni =
                        read_utf16_z_at(bytes, block_start + 268, block_start + ENV_VAR_BLOCK_SIZE);
                    if let Some(s) = uni.filter(|v| !v.trim().is_empty()) {
                        return Some(s.trim().to_string());
                    }
                    let ansi = read_ansi_z_at(bytes, block_start + 8, block_start + 268);
                    if let Some(s) = ansi.filter(|v| !v.trim().is_empty()) {
                        return Some(s.trim().to_string());
                    }
                }
            }
            i = sig_pos + 4;
        } else {
            break;
        }
    }
    None
}

/// Pure-Rust MS-SHLLINK `.lnk` target path parser reading `LinkInfo.LocalBasePath`
/// joined with `CommonPathSuffix` (bounded <=2 MiB, checked arithmetic, ANSI CP_ACP & Unicode),
/// with fallback to `EnvironmentVariableDataBlock` (`0xA0000001`).
pub fn extract_lnk_target_path(path: &Path) -> Option<PathBuf> {
    const MAX_LNK_BYTES: u64 = 2 * 1024 * 1024;
    let file = File::open(path).ok()?;
    let meta = file.metadata().ok()?;
    if !meta.is_file() || meta.len() > MAX_LNK_BYTES {
        return None;
    }
    let mut bytes = Vec::with_capacity((meta.len() as usize).min(MAX_LNK_BYTES as usize));
    file.take(MAX_LNK_BYTES + 1).read_to_end(&mut bytes).ok()?;
    if (bytes.len() as u64) > MAX_LNK_BYTES || bytes.len() < 76 {
        return None;
    }

    let header_size = u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]);
    if header_size != 0x4C {
        return None;
    }
    // Verify ShellLink CLSID `{00021401-0000-0000-C000-000000000046}`.
    const SHELL_LINK_CLSID: [u8; 16] = [
        0x01, 0x14, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x46,
    ];
    if bytes[4..20] != SHELL_LINK_CLSID {
        return None;
    }
    let link_flags = u32::from_le_bytes([bytes[20], bytes[21], bytes[22], bytes[23]]);
    const HAS_LINK_TARGET_ID_LIST: u32 = 0x01;
    const HAS_LINK_INFO: u32 = 0x02;
    const HAS_EXP_STRING: u32 = 0x0000_0200;

    let try_parse_link_info = || -> Option<PathBuf> {
        if (link_flags & HAS_LINK_INFO) == 0 {
            return None;
        }
        let mut pos = 76usize;
        if (link_flags & HAS_LINK_TARGET_ID_LIST) != 0 {
            let id_hdr_end = pos.checked_add(2)?;
            if id_hdr_end > bytes.len() {
                return None;
            }
            let id_list_size = u16::from_le_bytes([bytes[pos], bytes[pos + 1]]) as usize;
            pos = id_hdr_end.checked_add(id_list_size)?;
        }

        let min_li_end = pos.checked_add(28)?;
        if min_li_end > bytes.len() {
            return None;
        }
        let li_start = pos;
        let li_size = u32::from_le_bytes([
            bytes[li_start],
            bytes[li_start + 1],
            bytes[li_start + 2],
            bytes[li_start + 3],
        ]) as usize;
        let li_hdr_size = u32::from_le_bytes([
            bytes[li_start + 4],
            bytes[li_start + 5],
            bytes[li_start + 6],
            bytes[li_start + 7],
        ]) as usize;
        let li_flags = u32::from_le_bytes([
            bytes[li_start + 8],
            bytes[li_start + 9],
            bytes[li_start + 10],
            bytes[li_start + 11],
        ]);
        const VOLUME_ID_AND_LOCAL_BASE_PATH: u32 = 0x01;
        if (li_flags & VOLUME_ID_AND_LOCAL_BASE_PATH) == 0
            || li_size < 28
            || li_hdr_size < 28
            || li_hdr_size > li_size
        {
            return None;
        }
        let li_end = li_start.checked_add(li_size)?;
        if li_end > bytes.len() || li_start.checked_add(li_hdr_size)? > li_end {
            return None;
        }

        let read_suffix = |use_unicode: bool| -> String {
            if use_unicode && li_hdr_size >= 0x24 {
                if let Some(off_pos) = li_start.checked_add(36) {
                    if off_pos <= li_end {
                        let suoff = u32::from_le_bytes([
                            bytes[li_start + 32],
                            bytes[li_start + 33],
                            bytes[li_start + 34],
                            bytes[li_start + 35],
                        ]) as usize;
                        if suoff >= li_hdr_size {
                            if let Some(abs) = li_start.checked_add(suoff) {
                                if let Some(s) = read_utf16_z_at(&bytes, abs, li_end) {
                                    return s;
                                }
                            }
                        }
                    }
                }
            }
            let saoff = u32::from_le_bytes([
                bytes[li_start + 24],
                bytes[li_start + 25],
                bytes[li_start + 26],
                bytes[li_start + 27],
            ]) as usize;
            if saoff >= li_hdr_size {
                if let Some(abs) = li_start.checked_add(saoff) {
                    if let Some(s) = read_ansi_z_at(&bytes, abs, li_end) {
                        return s;
                    }
                }
            }
            String::new()
        };

        let join_base_and_suffix = |base: String, suffix: String| -> Option<PathBuf> {
            let b = base.trim();
            if b.is_empty() {
                return None;
            }
            let s = suffix.trim();
            if s.is_empty() {
                return Some(PathBuf::from(b));
            }
            let joined = if b.ends_with(['\\', '/']) || s.starts_with(['\\', '/']) {
                format!("{b}{s}")
            } else {
                format!("{b}\\{s}")
            };
            Some(PathBuf::from(joined))
        };

        if li_hdr_size >= 0x24 {
            let uoff_end = li_start.checked_add(32)?;
            if uoff_end <= li_end {
                let uoff = u32::from_le_bytes([
                    bytes[li_start + 28],
                    bytes[li_start + 29],
                    bytes[li_start + 30],
                    bytes[li_start + 31],
                ]) as usize;
                if uoff >= li_hdr_size {
                    if let Some(abs) = li_start.checked_add(uoff) {
                        if let Some(s) = read_utf16_z_at(&bytes, abs, li_end) {
                            if !s.trim().is_empty() {
                                return join_base_and_suffix(s, read_suffix(true));
                            }
                        }
                    }
                }
            }
        }

        let aoff = u32::from_le_bytes([
            bytes[li_start + 16],
            bytes[li_start + 17],
            bytes[li_start + 18],
            bytes[li_start + 19],
        ]) as usize;
        if aoff < li_hdr_size {
            return None;
        }
        let abs = li_start.checked_add(aoff)?;
        let base = read_ansi_z_at(&bytes, abs, li_end)?;
        join_base_and_suffix(base, read_suffix(false))
    };

    if let Some(p) = try_parse_link_info() {
        return Some(p);
    }
    if (link_flags & HAS_EXP_STRING) != 0 {
        return scan_env_data_block(&bytes).map(PathBuf::from);
    }
    None
}

pub(crate) fn extract_lnk_target_path_with_env(
    path: &Path,
    env: &dyn EnvProvider,
) -> Option<PathBuf> {
    let raw = extract_lnk_target_path(path)?;
    let s = raw.to_string_lossy();
    let expanded = if s.contains('%') {
        expand_env_vars_with(&s, env)
    } else {
        s.into_owned()
    };
    let trimmed = expanded.trim();
    (!trimmed.is_empty()).then(|| PathBuf::from(trimmed))
}

#[cfg(windows)]
struct MsiShortcutResolver {
    module: *mut std::ffi::c_void,
    get_target: unsafe extern "system" fn(
        *const u16,
        *mut u16,
        *mut u16,
        *mut u16,
    ) -> u32,
    get_component_path: unsafe extern "system" fn(
        *const u16,
        *const u16,
        *mut u16,
        *mut u32,
    ) -> i32,
}

#[cfg(windows)]
impl Drop for MsiShortcutResolver {
    fn drop(&mut self) {
        if !self.module.is_null() {
            #[link(name = "kernel32")]
            extern "system" {
                fn FreeLibrary(h_lib_module: *mut std::ffi::c_void) -> i32;
            }
            unsafe {
                let _ = FreeLibrary(self.module);
            }
        }
    }
}

#[cfg(windows)]
impl MsiShortcutResolver {
    fn load() -> Option<Self> {
        use std::ffi::c_void;
        #[link(name = "kernel32")]
        extern "system" {
            fn LoadLibraryW(lp_lib_file_name: *const u16) -> *mut c_void;
            fn GetProcAddress(h_module: *mut c_void, lp_proc_name: *const u8) -> *mut c_void;
            fn FreeLibrary(h_lib_module: *mut c_void) -> i32;
        }
        let dll_w: Vec<u16> = "msi.dll".encode_utf16().chain(std::iter::once(0)).collect();
        let module = unsafe { LoadLibraryW(dll_w.as_ptr()) };
        if module.is_null() {
            return None;
        }
        let t_ptr = unsafe {
            GetProcAddress(module, c"MsiGetShortcutTargetW".as_ptr().cast::<u8>())
        };
        let c_ptr = unsafe {
            GetProcAddress(module, c"MsiGetComponentPathW".as_ptr().cast::<u8>())
        };
        if t_ptr.is_null() || c_ptr.is_null() {
            unsafe {
                let _ = FreeLibrary(module);
            }
            return None;
        }
        // SAFETY: symbol names match Win32 MSI DLL exports with `extern "system"` ABI.
        let get_target = unsafe {
            std::mem::transmute::<
                *mut c_void,
                unsafe extern "system" fn(*const u16, *mut u16, *mut u16, *mut u16) -> u32,
            >(t_ptr)
        };
        let get_component_path = unsafe {
            std::mem::transmute::<
                *mut c_void,
                unsafe extern "system" fn(*const u16, *const u16, *mut u16, *mut u32) -> i32,
            >(c_ptr)
        };
        Some(Self {
            module,
            get_target,
            get_component_path,
        })
    }

    fn resolve_target(&self, lnk_path: &Path) -> Option<(String, Option<PathBuf>)> {
        let path_w: Vec<u16> = lnk_path
            .to_string_lossy()
            .encode_utf16()
            .chain(std::iter::once(0))
            .collect();
        let mut product_buf = [0u16; 39];
        let mut feature_buf = [0u16; 39];
        let mut component_buf = [0u16; 39];
        let rc = unsafe {
            (self.get_target)(
                path_w.as_ptr(),
                product_buf.as_mut_ptr(),
                feature_buf.as_mut_ptr(),
                component_buf.as_mut_ptr(),
            )
        };
        if rc != 0 {
            return None;
        }
        let to_str = |buf: &[u16]| {
            let len = buf.iter().position(|&u| u == 0).unwrap_or(buf.len());
            String::from_utf16_lossy(&buf[..len])
        };
        let product_code = to_str(&product_buf);
        let component_code = to_str(&component_buf);
        if product_code.is_empty() {
            return None;
        }
        if component_code.is_empty() {
            return Some((product_code, None));
        }
        let mut path_buf = vec![0u16; 1024];
        let mut cch = path_buf.len() as u32;
        let state = unsafe {
            (self.get_component_path)(
                product_buf.as_ptr(),
                component_buf.as_ptr(),
                path_buf.as_mut_ptr(),
                &mut cch,
            )
        };
        // INSTALLSTATE_LOCAL (3) / INSTALLSTATE_SOURCE (4) yield a resolved path.
        if state >= 3 && cch > 0 {
            let valid = (cch as usize).min(path_buf.len());
            let resolved = String::from_utf16_lossy(&path_buf[..valid]);
            let trimmed = resolved.trim();
            return Some((
                product_code,
                (!trimmed.is_empty()).then(|| PathBuf::from(trimmed)),
            ));
        }
        Some((product_code, None))
    }
}

fn extract_app_msi_product_code(app: &InstalledApp) -> Option<String> {
    if let Some(key_name) = app.id.splitn(3, ':').nth(2) {
        let t = key_name.trim();
        if t.len() == 38 && t.starts_with('{') && t.ends_with('}') {
            return Some(t.to_ascii_uppercase());
        }
    }
    None
}

/// Builds a strictly read-only preview of candidate leftover directories for an application.
///
/// Safety invariant: `UserDocuments` and `UserConfig` entries ALWAYS have `recommended_delete = false`.
pub fn preview_leftovers(app: &InstalledApp) -> Vec<LeftoverCandidate> {
    preview_leftovers_with_env(app, &SystemEnvProvider)
}

/// Environment-injectable variant of `preview_leftovers` for deterministic tests.
pub fn preview_leftovers_with_env(
    app: &InstalledApp,
    env: &dyn EnvProvider,
) -> Vec<LeftoverCandidate> {
    let mut candidates = Vec::new();
    let app_name = app.display_name.trim();
    if app_name.is_empty() {
        return candidates;
    }

    let cancel = CancelToken::new();
    let is_preview_dir_safe = |dir: &Path| -> bool {
        if is_generic_install_dir(dir)
            || is_protected_path_with(dir, env)
            || is_protected_chat_database(dir)
            || is_protected_ai_model_weight(dir)
            || has_disallowed_reparse_in_ancestor_chain(dir).unwrap_or(true)
        {
            return false;
        }
        inspect_dir_contents(dir, &cancel)
            .map(|insp| !insp.has_protected)
            .unwrap_or(false)
    };

    if let Some(ref loc) = app.install_location {
        if loc.is_dir() && is_preview_dir_safe(loc) {
            candidates.push(LeftoverCandidate {
                path: loc.clone(),
                kind: LeftoverKind::InstallDirectory,
                recommended_delete: !app.install_location_inferred,
                reason: if app.install_location_inferred {
                    "inferred application directory; review before removal".to_string()
                } else {
                    "application install directory still exists".to_string()
                },
            });
        }
    }

    let safe_name = sanitize_fs_name(app_name);
    if safe_name.is_empty() {
        return candidates;
    }

    if let Some(local_app_data) = env.get_var("LOCALAPPDATA") {
        let base = Path::new(&local_app_data);
        let cache_dir = base.join(&safe_name).join("Cache");
        if cache_dir.is_dir() && is_preview_dir_safe(&cache_dir) {
            candidates.push(LeftoverCandidate {
                path: cache_dir,
                kind: LeftoverKind::AppCache,
                recommended_delete: true,
                reason: "application cache folder under %LOCALAPPDATA%".to_string(),
            });
        }
        let local_cfg = base.join(&safe_name);
        if local_cfg.is_dir() && is_preview_dir_safe(&local_cfg) {
            candidates.push(LeftoverCandidate {
                path: local_cfg,
                kind: LeftoverKind::UserConfig,
                recommended_delete: false,
                reason: "user configuration directory; review manually before removal".to_string(),
            });
        }
    }

    if let Some(app_data) = env.get_var("APPDATA") {
        let roaming_cfg = Path::new(&app_data).join(&safe_name);
        if roaming_cfg.is_dir() && is_preview_dir_safe(&roaming_cfg) {
            candidates.push(LeftoverCandidate {
                path: roaming_cfg,
                kind: LeftoverKind::UserConfig,
                recommended_delete: false,
                reason: "roaming user configuration directory; review manually before removal"
                    .to_string(),
            });
        }
    }

    if let Some(user_profile) = env.get_var("USERPROFILE") {
        let docs_dir = Path::new(&user_profile).join("Documents").join(&safe_name);
        if docs_dir.exists()
            && !has_disallowed_reparse_in_ancestor_chain(&docs_dir).unwrap_or(true)
        {
            candidates.push(LeftoverCandidate {
                path: docs_dir,
                kind: LeftoverKind::UserDocuments,
                recommended_delete: false,
                reason: "user documents folder; never recommended for automatic deletion"
                    .to_string(),
            });
        }
    }

    candidates
}

#[derive(Debug, Default, Clone, Copy)]
struct DirInspection {
    total_bytes: u64,
    has_files: bool,
    has_protected: bool,
    document_count: usize,
    latest_modified_unix: Option<u64>,
}

fn is_document_file(path: &Path) -> bool {
    path.extension()
        .and_then(|e| e.to_str())
        .is_some_and(|ext| classify_user_data_extension(ext).is_some())
}

/// Computes directory size, document count, latest file mtime, and checks for protected targets.
fn inspect_dir_contents(dir: &Path, cancel: &CancelToken) -> CoreResult<DirInspection> {
    let mut insp = DirInspection::default();
    let mut seen = 0u64;

    let walker = WalkDir::new(dir)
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
        seen += 1;
        if seen.is_multiple_of(256) {
            cancel.check()?;
        }
        let Ok(entry) = entry_res else {
            continue;
        };
        if entry.depth() == 0 {
            continue;
        }
        let path = entry.path();
        if is_disallowed_reparse_point(path).unwrap_or(true)
            || is_protected_chat_database(path)
            || is_protected_ai_model_weight(path)
        {
            insp.has_protected = true;
            break;
        }
        if entry.file_type().is_file() {
            insp.has_files = true;
            if is_document_file(path) {
                insp.document_count = insp.document_count.saturating_add(1);
            }
            if let Ok(meta) = entry.metadata() {
                insp.total_bytes = insp.total_bytes.saturating_add(meta.len());
                if let Ok(modified) = meta.modified() {
                    if let Ok(dur) = modified.duration_since(UNIX_EPOCH) {
                        let secs = dur.as_secs();
                        insp.latest_modified_unix =
                            Some(insp.latest_modified_unix.map_or(secs, |p| p.max(secs)));
                    }
                }
            }
        }
    }
    Ok(insp)
}

#[cfg(windows)]
fn collect_active_process_images() -> Vec<(String, String)> {
    use windows::core::PWSTR;
    use windows::Win32::Foundation::{CloseHandle, ERROR_INSUFFICIENT_BUFFER, HANDLE};
    use windows::Win32::System::Diagnostics::ToolHelp::{
        CreateToolhelp32Snapshot, Process32FirstW, Process32NextW, PROCESSENTRY32W,
        TH32CS_SNAPPROCESS,
    };
    use windows::Win32::System::Threading::{
        OpenProcess, QueryFullProcessImageNameW, PROCESS_NAME_WIN32,
        PROCESS_QUERY_LIMITED_INFORMATION,
    };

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

    let mut out = Vec::new();
    let Ok(snap) = (unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0) }) else {
        return out;
    };
    let snap_guard = HandleGuard(snap);
    let mut entry = PROCESSENTRY32W {
        dwSize: std::mem::size_of::<PROCESSENTRY32W>() as u32,
        ..Default::default()
    };
    if unsafe { Process32FirstW(snap_guard.0, &mut entry) }.is_ok() {
        loop {
            let pid = entry.th32ProcessID;
            if pid != 0 && pid != 4 {
                if let Ok(proc_h) =
                    unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid) }
                {
                    let proc_guard = HandleGuard(proc_h);
                    let mut cap = 512usize;
                    for _ in 0..3 {
                        let mut buf = vec![0u16; cap];
                        let mut sz = buf.len() as u32;
                        match unsafe {
                            QueryFullProcessImageNameW(
                                proc_guard.0,
                                PROCESS_NAME_WIN32,
                                PWSTR(buf.as_mut_ptr()),
                                &mut sz,
                            )
                        } {
                            Ok(()) if sz > 0 => {
                                let img = normalize_windows_like_path(&String::from_utf16_lossy(
                                    &buf[..sz as usize],
                                ));
                                let name = img.rsplit('\\').next().unwrap_or(&img).to_string();
                                if !img.is_empty() && !name.is_empty() {
                                    out.push((name, img.to_ascii_lowercase()));
                                }
                                break;
                            }
                            Err(e)
                                if (e.code().0 as u32) & 0xFFFF == ERROR_INSUFFICIENT_BUFFER.0 =>
                            {
                                cap = cap.saturating_mul(2).min(32_768);
                            }
                            _ => break,
                        }
                    }
                }
            }
            if unsafe { Process32NextW(snap_guard.0, &mut entry) }.is_err() {
                break;
            }
        }
    }
    out
}

#[cfg(not(windows))]
fn collect_active_process_images() -> Vec<(String, String)> {
    Vec::new()
}

fn find_active_processes_in_dir(dir: &Path, active_processes: &[(String, String)]) -> Vec<String> {
    let dir_key = normalize_windows_like_path(&dir.to_string_lossy()).to_ascii_lowercase();
    if dir_key.len() <= 3 {
        return Vec::new();
    }
    let mut names = Vec::new();
    for (proc_name, img_low) in active_processes {
        if paths_overlap_case_insensitive(img_low, &dir_key) && !names.contains(proc_name) {
            names.push(proc_name.clone());
        }
    }
    names.sort_by_key(|a| a.to_ascii_lowercase());
    names
}

fn append_detail(base: &mut String, extra: &str) {
    if extra.is_empty() {
        return;
    }
    if base.is_empty() {
        base.push_str(extra);
    } else if !base.contains(extra) {
        base.push('；');
        base.push_str(extra);
    }
}

/// Primary match anchor explaining how a leftover candidate was linked to the uninstalled app.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum MatchAnchor {
    ExactInstallLocation,
    InferredInstallDir,
    BrokenShortcutTarget,
    PublisherAndAppPath,
    AppNamePath,
}

impl MatchAnchor {
    fn from_evidence_kind(kind: LeftoverEvidenceKind) -> Self {
        match kind {
            LeftoverEvidenceKind::InstallLocation => Self::ExactInstallLocation,
            LeftoverEvidenceKind::InferredInstallDir => Self::InferredInstallDir,
            LeftoverEvidenceKind::BrokenShortcut => Self::BrokenShortcutTarget,
            LeftoverEvidenceKind::PublisherAndApp => Self::PublisherAndAppPath,
            _ => Self::AppNamePath,
        }
    }

    fn to_evidence_kind(self) -> LeftoverEvidenceKind {
        match self {
            Self::ExactInstallLocation => LeftoverEvidenceKind::InstallLocation,
            Self::InferredInstallDir => LeftoverEvidenceKind::InferredInstallDir,
            Self::BrokenShortcutTarget => LeftoverEvidenceKind::BrokenShortcut,
            Self::PublisherAndAppPath => LeftoverEvidenceKind::PublisherAndApp,
            Self::AppNamePath => LeftoverEvidenceKind::AppNameMatch,
        }
    }
}

/// Independent safety vetoes that cap or downgrade a leftover candidate's confidence.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SafetyVetoReason {
    ContainsUserData(usize),
    RecentlyModified(u64),
    ActiveProcessRunning,
    InferredRootOnly,
    SharedVendorDirectory,
    LowSpecificityName,
}

/// Multi-signal aggregation model replacing single-scalar evidence scoring internally.
#[derive(Debug, Clone)]
struct LeftoverSignalSet {
    base_confidence: LeftoverConfidence,
    anchors: Vec<MatchAnchor>,
    vetoes: Vec<SafetyVetoReason>,
}

/// Evaluated grading result mapped back onto the backward-compatible IPC schema.
#[derive(Debug, Clone)]
struct LeftoverDecision {
    confidence: LeftoverConfidence,
    default_selected: bool,
    evidence_kind: Option<LeftoverEvidenceKind>,
    notes: Vec<String>,
}

fn evaluate_leftover_decision(signals: &LeftoverSignalSet) -> LeftoverDecision {
    let mut confidence = signals.base_confidence;
    let mut notes = Vec::new();
    for veto in &signals.vetoes {
        match *veto {
            SafetyVetoReason::ContainsUserData(count) => {
                confidence = confidence.max(LeftoverConfidence::Questionable);
                notes.push(format!("内含 {count} 个文档文件"));
            }
            SafetyVetoReason::ActiveProcessRunning => {
                confidence = confidence.max(LeftoverConfidence::Questionable);
                notes.push("目录内仍有进程正在运行".to_string());
            }
            SafetyVetoReason::RecentlyModified(hours) => {
                confidence = confidence.max(LeftoverConfidence::Questionable);
                if hours <= 24 {
                    notes.push("近 24 小时内有修改记录".to_string());
                } else {
                    notes.push(format!("近 {} 天内有修改记录", hours / 24));
                }
            }
            SafetyVetoReason::InferredRootOnly => {
                confidence = confidence.max(LeftoverConfidence::High);
            }
            SafetyVetoReason::SharedVendorDirectory => {
                confidence = confidence.max(LeftoverConfidence::Low);
            }
            SafetyVetoReason::LowSpecificityName => {
                confidence = confidence.max(LeftoverConfidence::Low);
            }
        }
    }
    let has_auto_select_veto = signals.vetoes.iter().any(|v| {
        matches!(
            v,
            SafetyVetoReason::ContainsUserData(_)
                | SafetyVetoReason::ActiveProcessRunning
                | SafetyVetoReason::RecentlyModified(_)
                | SafetyVetoReason::InferredRootOnly
                | SafetyVetoReason::SharedVendorDirectory
                | SafetyVetoReason::LowSpecificityName
        )
    });
    let default_selected = confidence.default_selected() && !has_auto_select_veto;
    let evidence_kind = signals.anchors.first().map(|a| a.to_evidence_kind());
    LeftoverDecision {
        confidence,
        default_selected,
        evidence_kind,
        notes,
    }
}

fn apply_leftover_safety_downgrades_with_vetoes(
    item: &mut DeepFileLeftover,
    now_unix: u64,
    extra_vetoes: &[SafetyVetoReason],
) {
    let mut anchors = Vec::new();
    if let Some(ev) = item.evidence_kind {
        anchors.push(MatchAnchor::from_evidence_kind(ev));
    }
    let mut vetoes: Vec<SafetyVetoReason> = extra_vetoes.to_vec();
    if item.document_count > 0 {
        vetoes.push(SafetyVetoReason::ContainsUserData(item.document_count));
    }
    if !item.active_process_names.is_empty() {
        vetoes.push(SafetyVetoReason::ActiveProcessRunning);
    }
    if matches!(
        item.evidence_kind,
        Some(LeftoverEvidenceKind::InferredInstallDir)
    ) {
        vetoes.push(SafetyVetoReason::InferredRootOnly);
    }
    if matches!(
        item.evidence_kind,
        Some(LeftoverEvidenceKind::PublisherAndApp | LeftoverEvidenceKind::AppNameMatch)
    ) {
        if let Some(mtime) = item.latest_modified_unix {
            if now_unix >= mtime {
                let age = now_unix.saturating_sub(mtime);
                if item.kind == DeepFileLeftoverKind::AppDataCache && age < ONE_DAY_SECS {
                    vetoes.push(SafetyVetoReason::RecentlyModified(24));
                } else if item.kind != DeepFileLeftoverKind::AppDataCache && age < SEVEN_DAYS_SECS
                {
                    vetoes.push(SafetyVetoReason::RecentlyModified(7 * 24));
                }
            }
        }
    }

    let decision = evaluate_leftover_decision(&LeftoverSignalSet {
        base_confidence: item.confidence,
        anchors,
        vetoes,
    });
    item.confidence = decision.confidence;
    for note in decision.notes {
        append_detail(&mut item.evidence_detail, &note);
        append_detail(&mut item.risk_note_zh, &note);
    }
    if item.evidence_kind.is_none() {
        item.evidence_kind = decision.evidence_kind;
    }
    item.default_visible = item.confidence.default_visible();
    item.default_selected = decision.default_selected;
    item.allow_select_all = item.confidence.allow_select_all();
}

#[allow(clippy::too_many_arguments)]
fn make_file_leftover(
    id: String,
    path: PathBuf,
    is_dir: bool,
    size_bytes: u64,
    kind: DeepFileLeftoverKind,
    confidence: LeftoverConfidence,
    risk_note_zh: String,
    evidence_kind: LeftoverEvidenceKind,
    evidence_detail: String,
    document_count: usize,
    latest_modified_unix: Option<u64>,
    active_process_names: Vec<String>,
    now_unix: u64,
) -> DeepFileLeftover {
    make_file_leftover_with_vetoes(
        id,
        path,
        is_dir,
        size_bytes,
        kind,
        confidence,
        risk_note_zh,
        evidence_kind,
        evidence_detail,
        document_count,
        latest_modified_unix,
        active_process_names,
        now_unix,
        &[],
    )
}

#[allow(clippy::too_many_arguments)]
fn make_file_leftover_with_vetoes(
    id: String,
    path: PathBuf,
    is_dir: bool,
    size_bytes: u64,
    kind: DeepFileLeftoverKind,
    confidence: LeftoverConfidence,
    risk_note_zh: String,
    evidence_kind: LeftoverEvidenceKind,
    evidence_detail: String,
    document_count: usize,
    latest_modified_unix: Option<u64>,
    active_process_names: Vec<String>,
    now_unix: u64,
    extra_vetoes: &[SafetyVetoReason],
) -> DeepFileLeftover {
    let mut item = DeepFileLeftover {
        id,
        path,
        is_dir,
        size_bytes,
        kind,
        confidence,
        risk_note_zh,
        default_visible: confidence.default_visible(),
        default_selected: confidence.default_selected(),
        allow_select_all: confidence.allow_select_all(),
        evidence_kind: Some(evidence_kind),
        evidence_detail,
        document_count,
        latest_modified_unix,
        active_process_names,
    };
    apply_leftover_safety_downgrades_with_vetoes(&mut item, now_unix, extra_vetoes);
    item
}

/// Scans post-uninstall filesystem, broken shortcut, and registry leftovers graded into
/// four deterministic confidence tiers with strict shared-directory, user-data,
/// recency, active-process, and chat-DB guards.
pub fn scan_post_uninstall_leftovers(
    app: &InstalledApp,
    other_installed_apps: &[InstalledApp],
    env: &dyn EnvProvider,
    reg_scanner: &dyn PostUninstallRegistryScanner,
    cancel: &CancelToken,
    reporter: &dyn ProgressReporter,
) -> CoreResult<DeepLeftoverScanReport> {
    let active_processes = collect_active_process_images();
    let now_unix = unix_timestamp_secs();
    scan_post_uninstall_leftovers_with_context(
        app,
        other_installed_apps,
        env,
        reg_scanner,
        cancel,
        reporter,
        &active_processes,
        now_unix,
    )
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn scan_post_uninstall_leftovers_with_context(
    app: &InstalledApp,
    other_installed_apps: &[InstalledApp],
    env: &dyn EnvProvider,
    reg_scanner: &dyn PostUninstallRegistryScanner,
    cancel: &CancelToken,
    reporter: &dyn ProgressReporter,
    active_processes: &[(String, String)],
    now_unix: u64,
) -> CoreResult<DeepLeftoverScanReport> {
    cancel.check()?;
    let safety = SafetyContext::from_env(env);
    let mut file_items: Vec<DeepFileLeftover> = Vec::new();
    let mut seen_paths: HashSet<String> = HashSet::new();
    let mut file_seq = 0usize;
    let mut push_file = |item: DeepFileLeftover| {
        let key = normalize_windows_like_path(&item.path.to_string_lossy()).to_ascii_lowercase();
        if seen_paths.insert(key) {
            file_items.push(item);
        }
    };

    let app_variants = build_exact_app_name_variants(&app.display_name);
    let pub_variants = build_exact_publisher_variants(app.publisher.as_deref());
    let primary_app = sanitize_fs_name(&app.display_name);

    let exclusive_loc = app
        .install_location
        .as_ref()
        .filter(|loc| is_exclusive_install_location(loc, other_installed_apps, &safety))
        .cloned();

    // 1. Exclusive install directory (`VeryHigh` if native, capped at `High` if inferred).
    if let Some(ref loc) = exclusive_loc {
        if loc.is_dir() {
            let insp = inspect_dir_contents(loc, cancel)?;
            if !insp.has_protected {
                let kind = if insp.has_files {
                    DeepFileLeftoverKind::InstallDir
                } else {
                    DeepFileLeftoverKind::EmptyDir
                };
                let (base_conf, ev_kind, ev_detail, note) = if app.install_location_inferred {
                    (
                        LeftoverConfidence::High,
                        LeftoverEvidenceKind::InferredInstallDir,
                        "由卸载程序目录推断".to_string(),
                        "推断所得的安装目录残留，默认不自动勾选，请核对后清理".to_string(),
                    )
                } else if insp.has_files {
                    (
                        LeftoverConfidence::VeryHigh,
                        LeftoverEvidenceKind::InstallLocation,
                        "原安装目录".to_string(),
                        "独占安装目录残留，确认卸载完成后可安全移除".to_string(),
                    )
                } else {
                    (
                        LeftoverConfidence::VeryHigh,
                        LeftoverEvidenceKind::InstallLocation,
                        "原安装目录（空目录）".to_string(),
                        "独占安装目录为空文件夹，可安全移除".to_string(),
                    )
                };
                let active = find_active_processes_in_dir(loc, active_processes);
                push_file(make_file_leftover(
                    "file:install_dir".to_string(),
                    loc.clone(),
                    true,
                    insp.total_bytes,
                    kind,
                    base_conf,
                    note,
                    ev_kind,
                    ev_detail,
                    insp.document_count,
                    insp.latest_modified_unix,
                    active,
                    now_unix,
                ));
            }
        }
    }

    // 2. Broken `.lnk` shortcuts (including `%VAR%` expansion, `%PUBLIC%\Desktop`,
    //    MSI Advertised Shortcuts, and all-broken Start Menu subdirectories).
    let app_msi_code = extract_app_msi_product_code(app);
    if exclusive_loc.is_some() || app_msi_code.is_some() {
        let loc_key_opt = exclusive_loc
            .as_ref()
            .map(|l| normalize_windows_like_path(&l.to_string_lossy()).to_ascii_lowercase());
        #[cfg(windows)]
        let msi_resolver = MsiShortcutResolver::load();

        let mut shortcut_roots: Vec<(PathBuf, bool)> = Vec::new();
        if let Some(up) = safety.get_var("USERPROFILE") {
            shortcut_roots.push((PathBuf::from(up).join("Desktop"), false));
        }
        if let Some(pub_dir) = safety.get_var("PUBLIC") {
            shortcut_roots.push((PathBuf::from(pub_dir).join("Desktop"), false));
        }
        if let Some(ap) = safety.get_var("APPDATA") {
            shortcut_roots.push((
                PathBuf::from(ap)
                    .join("Microsoft")
                    .join("Windows")
                    .join("Start Menu")
                    .join("Programs"),
                true,
            ));
        }
        if let Some(pd) = safety.get_var("PROGRAMDATA") {
            shortcut_roots.push((
                PathBuf::from(pd)
                    .join("Microsoft")
                    .join("Windows")
                    .join("Start Menu")
                    .join("Programs"),
                true,
            ));
        }

        let mut matched_shortcut_keys: HashSet<String> = HashSet::new();
        let mut candidate_start_dirs: HashSet<PathBuf> = HashSet::new();

        for (sroot, is_start_menu) in &shortcut_roots {
            cancel.check()?;
            if !sroot.is_dir() {
                continue;
            }
            for entry in WalkDir::new(sroot)
                .follow_links(false)
                .max_depth(4)
                .into_iter()
                .flatten()
            {
                if !entry.file_type().is_file() {
                    continue;
                }
                let p = entry.path();
                if p.extension()
                    .and_then(|s| s.to_str())
                    .map(|e| !e.eq_ignore_ascii_case("lnk"))
                    .unwrap_or(true)
                {
                    continue;
                }

                let mut matched_broken = false;
                if let Some(target) = extract_lnk_target_path_with_env(p, env) {
                    if let Some(ref loc_key) = loc_key_opt {
                        let target_key = normalize_windows_like_path(&target.to_string_lossy())
                            .to_ascii_lowercase();
                        if paths_overlap_case_insensitive(&target_key, loc_key) && !target.exists()
                        {
                            matched_broken = true;
                        }
                    }
                }

                #[cfg(windows)]
                if !matched_broken {
                    if let Some(ref resolver) = msi_resolver {
                        if let Some((prod_code, resolved_opt)) = resolver.resolve_target(p) {
                            let same_product = app_msi_code
                                .as_deref()
                                .is_some_and(|c| c.eq_ignore_ascii_case(&prod_code));
                            let target_missing_in_loc = resolved_opt.as_ref().is_some_and(|t| {
                                !t.exists()
                                    && loc_key_opt.as_ref().is_some_and(|lk| {
                                        let tk = normalize_windows_like_path(&t.to_string_lossy())
                                            .to_ascii_lowercase();
                                        paths_overlap_case_insensitive(&tk, lk)
                                    })
                            });
                            let advertised_dead = same_product
                                && resolved_opt.as_ref().map(|t| !t.exists()).unwrap_or(true);
                            if target_missing_in_loc || advertised_dead {
                                matched_broken = true;
                            }
                        }
                    }
                }

                if !matched_broken {
                    continue;
                }
                if safety.validate_deletable_target(p).is_err()
                    || is_disallowed_reparse_point(p).unwrap_or(true)
                {
                    continue;
                }
                let size_bytes = entry.metadata().map(|m| m.len()).unwrap_or(0);
                let seq = file_seq;
                file_seq += 1;
                let pk = normalize_windows_like_path(&p.to_string_lossy()).to_ascii_lowercase();
                matched_shortcut_keys.insert(pk);
                if *is_start_menu {
                    if let Some(parent) = p.parent() {
                        if parent != sroot.as_path() {
                            candidate_start_dirs.insert(parent.to_path_buf());
                        }
                    }
                }
                push_file(make_file_leftover(
                    format!("file:lnk:{seq}"),
                    p.to_path_buf(),
                    false,
                    size_bytes,
                    DeepFileLeftoverKind::BrokenShortcut,
                    if app.install_location_inferred {
                        LeftoverConfidence::High
                    } else {
                        LeftoverConfidence::VeryHigh
                    },
                    "失效快捷方式，指向已卸载程序的安装目录".to_string(),
                    LeftoverEvidenceKind::BrokenShortcut,
                    "指向已移除程序的快捷方式".to_string(),
                    0,
                    None,
                    Vec::new(),
                    now_unix,
                ));
            }
        }

        // Start Menu folders where every file is a matched broken shortcut for this app.
        let mut sorted_dirs: Vec<PathBuf> = candidate_start_dirs.into_iter().collect();
        sorted_dirs.sort();
        for sdir in sorted_dirs {
            if safety.validate_deletable_target(&sdir).is_err()
                || is_generic_install_dir(&sdir)
                || has_disallowed_reparse_in_ancestor_chain(&sdir).unwrap_or(true)
            {
                continue;
            }
            let mut file_count = 0usize;
            let mut all_matched = true;
            for entry_res in WalkDir::new(&sdir).follow_links(false).into_iter() {
                let Ok(entry) = entry_res else {
                    all_matched = false;
                    break;
                };
                if entry.depth() == 0 {
                    continue;
                }
                if is_disallowed_reparse_point(entry.path()).unwrap_or(true) {
                    all_matched = false;
                    break;
                }
                if entry.file_type().is_file() {
                    file_count += 1;
                    let pk = normalize_windows_like_path(&entry.path().to_string_lossy())
                        .to_ascii_lowercase();
                    if !matched_shortcut_keys.contains(&pk) {
                        all_matched = false;
                        break;
                    }
                }
            }
            if file_count > 0 && all_matched {
                let seq = file_seq;
                file_seq += 1;
                push_file(make_file_leftover(
                    format!("file:startdir:{seq}"),
                    sdir,
                    true,
                    0,
                    DeepFileLeftoverKind::EmptyDir,
                    if app.install_location_inferred {
                        LeftoverConfidence::High
                    } else {
                        LeftoverConfidence::VeryHigh
                    },
                    "开始菜单子目录内全部快捷方式均已失效，可一并清理".to_string(),
                    LeftoverEvidenceKind::BrokenShortcut,
                    "仅含指向已移除程序快捷方式的开始菜单目录".to_string(),
                    0,
                    None,
                    Vec::new(),
                    now_unix,
                ));
            }
        }
    }

    // 3. AppData / LocalLow / Programs / ProgramData exact matches.
    let mut data_roots: Vec<(String, PathBuf, bool)> = Vec::new();
    if let Some(la) = safety.get_var("LOCALAPPDATA") {
        let la_path = PathBuf::from(la);
        data_roots.push(("LOCALAPPDATA".to_string(), la_path.clone(), false));
        data_roots.push(("LOCALAPPDATA_PROGRAMS".to_string(), la_path.join("Programs"), false));
    }
    if let Some(ap) = safety.get_var("APPDATA") {
        data_roots.push(("APPDATA".to_string(), PathBuf::from(ap), false));
    }
    if let Some(up) = safety.get_var("USERPROFILE") {
        data_roots.push((
            "LOCALLOW".to_string(),
            PathBuf::from(up).join("AppData").join("LocalLow"),
            false,
        ));
    }
    if let Some(pd) = safety.get_var("PROGRAMDATA") {
        data_roots.push(("PROGRAMDATA".to_string(), PathBuf::from(pd), true));
    }

    for (root_tag, base, is_program_data) in data_roots {
        cancel.check()?;
        if !base.is_dir() {
            continue;
        }

        let mut candidate_app_dirs: Vec<(PathBuf, bool, LeftoverEvidenceKind, String)> = Vec::new();

        // Publisher + App combinations (including stripped app name like `DemoVendor\SubApp`).
        for pub_var in &pub_variants {
            let mut app_sub_variants = app_variants.clone();
            for av in &app_variants {
                if let Some(stripped) = strip_publisher_prefix_from_app(av, pub_var) {
                    if !app_sub_variants
                        .iter()
                        .any(|x| x.eq_ignore_ascii_case(&stripped))
                    {
                        app_sub_variants.push(stripped);
                    }
                }
            }
            for av in app_sub_variants {
                if !name_collides_with_other_apps(&av, Some(pub_var), other_installed_apps) {
                    candidate_app_dirs.push((
                        base.join(pub_var).join(&av),
                        is_short_or_generic_app_name(&av),
                        LeftoverEvidenceKind::PublisherAndApp,
                        "与发布者及软件名称完全匹配".to_string(),
                    ));
                }
            }

            // Shared/generic publisher parent directories are strictly `Low` confidence.
            let pub_dir = base.join(pub_var);
            if pub_dir.is_dir()
                && is_shared_publisher_name(pub_var)
                && !is_generic_install_dir(&pub_dir)
                && safety.validate_deletable_target(&pub_dir).is_ok()
                && !has_disallowed_reparse_in_ancestor_chain(&pub_dir).unwrap_or(true)
            {
                let insp = inspect_dir_contents(&pub_dir, cancel)?;
                if !insp.has_protected {
                    let active = find_active_processes_in_dir(&pub_dir, active_processes);
                    push_file(make_file_leftover_with_vetoes(
                        format!("file:pub:{root_tag}:{pub_var}"),
                        pub_dir,
                        true,
                        insp.total_bytes,
                        if is_program_data {
                            DeepFileLeftoverKind::ProgramData
                        } else {
                            DeepFileLeftoverKind::AppDataConfig
                        },
                        LeftoverConfidence::Low,
                        "多款软件可能共用的发布者父目录，已默认隐藏且禁止全选".to_string(),
                        LeftoverEvidenceKind::PublisherAndApp,
                        "共享发布者父目录".to_string(),
                        insp.document_count,
                        insp.latest_modified_unix,
                        active,
                        now_unix,
                        &[SafetyVetoReason::SharedVendorDirectory],
                    ));
                }
            }
        }

        // Direct `<root>\<AppName>` exact matches (raw + version-stripped).
        for av in &app_variants {
            if !name_collides_with_other_apps(av, None, other_installed_apps) {
                candidate_app_dirs.push((
                    base.join(av),
                    is_short_or_generic_app_name(av),
                    LeftoverEvidenceKind::AppNameMatch,
                    "与软件名称完全匹配".to_string(),
                ));
            }
        }

        let mut seen_local = HashSet::new();
        for (dir, too_short, ev_kind, ev_detail) in candidate_app_dirs {
            let dk = normalize_windows_like_path(&dir.to_string_lossy()).to_ascii_lowercase();
            if !seen_local.insert(dk) {
                continue;
            }
            if !dir.is_dir()
                || is_generic_install_dir(&dir)
                || safety.validate_deletable_target(&dir).is_err()
                || has_disallowed_reparse_in_ancestor_chain(&dir).unwrap_or(true)
            {
                continue;
            }
            let dir_insp = inspect_dir_contents(&dir, cancel)?;
            if dir_insp.has_protected {
                continue;
            }

            // Detect pure cache/log subdirectories (`High` unless downgraded by guards).
            let mut cache_bytes_sum = 0u64;
            if let Ok(rd) = fs::read_dir(&dir) {
                for child in rd.flatten() {
                    let cp = child.path();
                    if !cp.is_dir() || is_disallowed_reparse_point(&cp).unwrap_or(true) {
                        continue;
                    }
                    let cname = child.file_name().to_string_lossy().to_ascii_lowercase();
                    if CACHE_SUBDIR_NAMES.contains(&cname.as_str())
                        && safety.validate_deletable_target(&cp).is_ok()
                    {
                        let c_insp = inspect_dir_contents(&cp, cancel)?;
                        if !c_insp.has_protected && c_insp.total_bytes > 0 {
                            cache_bytes_sum = cache_bytes_sum.saturating_add(c_insp.total_bytes);
                            let seq = file_seq;
                            file_seq += 1;
                            let active = find_active_processes_in_dir(&cp, active_processes);
                            let cache_vetoes: &[SafetyVetoReason] = if too_short {
                                &[SafetyVetoReason::LowSpecificityName]
                            } else {
                                &[]
                            };
                            push_file(make_file_leftover_with_vetoes(
                                format!("file:cache:{root_tag}:{cname}:{seq}"),
                                cp,
                                true,
                                c_insp.total_bytes,
                                DeepFileLeftoverKind::AppDataCache,
                                LeftoverConfidence::High,
                                if too_short {
                                    "目录名过短，可能与其他软件重名，已默认隐藏".to_string()
                                } else {
                                    "应用临时缓存或日志子目录，置信度较高".to_string()
                                },
                                ev_kind,
                                format!("{ev_detail}（缓存子目录）"),
                                c_insp.document_count,
                                c_insp.latest_modified_unix,
                                active,
                                now_unix,
                                cache_vetoes,
                            ));
                        }
                    }
                }
            }

            // Record parent config/data directory with remaining bytes (avoid double counting).
            let remaining = dir_insp.total_bytes.saturating_sub(cache_bytes_sum);
            let mut data_vetoes = Vec::new();
            if too_short {
                data_vetoes.push(SafetyVetoReason::LowSpecificityName);
            }
            if is_shared_publisher_name(&primary_app) {
                data_vetoes.push(SafetyVetoReason::SharedVendorDirectory);
            }
            let is_low = !data_vetoes.is_empty();
            let seq = file_seq;
            file_seq += 1;
            let active = find_active_processes_in_dir(&dir, active_processes);
            push_file(make_file_leftover_with_vetoes(
                format!("file:data:{root_tag}:{seq}"),
                dir,
                true,
                remaining,
                if is_program_data {
                    DeepFileLeftoverKind::ProgramData
                } else {
                    DeepFileLeftoverKind::AppDataConfig
                },
                LeftoverConfidence::Questionable,
                if is_low {
                    "目录名较短或可能为共享目录，默认隐藏且禁止全选".to_string()
                } else {
                    "可能包含软件配置或个人存档，清理前请确认".to_string()
                },
                ev_kind,
                ev_detail,
                dir_insp.document_count,
                dir_insp.latest_modified_unix,
                active,
                now_unix,
                &data_vetoes,
            ));
        }
    }

    // 4. Registry leftovers via injectable backend.
    cancel.check()?;
    let mut registry_items = reg_scanner.scan_leftover_registry(app, other_installed_apps)?;
    for item in &mut registry_items {
        if item.evidence_kind.is_none() {
            item.evidence_kind = Some(default_registry_evidence_kind(item.kind));
        }
        if item.evidence_detail.is_empty() {
            item.evidence_detail = default_registry_evidence_detail(item.kind).to_string();
        }
        item.default_visible = item.confidence.default_visible();
        item.default_selected = item.confidence.default_selected();
        item.allow_select_all = item.confidence.allow_select_all();
    }

    file_items.sort_by(|a, b| {
        a.confidence
            .cmp(&b.confidence)
            .then_with(|| b.size_bytes.cmp(&a.size_bytes))
            .then_with(|| a.path.cmp(&b.path))
    });
    registry_items.sort_by(|a, b| a.confidence.cmp(&b.confidence).then_with(|| a.subkey.cmp(&b.subkey)));

    let total_reclaimable_bytes: u64 = file_items.iter().map(|f| f.size_bytes).sum();
    let hidden_low_confidence_count = file_items.iter().filter(|f| !f.default_visible).count()
        + registry_items.iter().filter(|r| !r.default_visible).count();

    reporter.report(ProgressEvent {
        stage: ProgressStage::CleanerScan,
        processed_items: (file_items.len() + registry_items.len()) as u64,
        estimated_total_items: Some((file_items.len() + registry_items.len()) as u64),
        scanned_bytes: total_reclaimable_bytes,
        current_path_summary: Some(app.display_name.clone()),
    });

    Ok(DeepLeftoverScanReport {
        app_name: app.display_name.clone(),
        publisher: app.publisher.clone(),
        file_items,
        registry_items,
        total_reclaimable_bytes,
        hidden_low_confidence_count,
    })
}

fn default_registry_evidence_kind(kind: DeepRegistryLeftoverKind) -> LeftoverEvidenceKind {
    match kind {
        DeepRegistryLeftoverKind::UninstallKey => LeftoverEvidenceKind::UninstallRegistry,
        DeepRegistryLeftoverKind::SoftwareKey => LeftoverEvidenceKind::AppNameMatch,
        DeepRegistryLeftoverKind::RunEntry => LeftoverEvidenceKind::StartupRun,
        DeepRegistryLeftoverKind::AppPath => LeftoverEvidenceKind::AppPaths,
        DeepRegistryLeftoverKind::MuiCache => LeftoverEvidenceKind::MuiCache,
        DeepRegistryLeftoverKind::AppCompat => LeftoverEvidenceKind::AppCompat,
    }
}

fn default_registry_evidence_detail(kind: DeepRegistryLeftoverKind) -> &'static str {
    match kind {
        DeepRegistryLeftoverKind::UninstallKey => "卸载登记项残留",
        DeepRegistryLeftoverKind::SoftwareKey => "与软件名称匹配的注册表键",
        DeepRegistryLeftoverKind::RunEntry => "指向已移除程序的自启动项",
        DeepRegistryLeftoverKind::AppPath => "指向已移除程序的快捷运行路径",
        DeepRegistryLeftoverKind::MuiCache => "指向已移除程序的界面缓存项",
        DeepRegistryLeftoverKind::AppCompat => "指向已移除程序的兼容性配置项",
    }
}

fn remove_dir_safe_with_deleter(
    dir: &Path,
    deleter: &dyn FileDeleter,
    safety: &SafetyContext,
    cancel: &CancelToken,
) -> CoreResult<u64> {
    let clean_dir = safety.validate_deletable_target(dir)?;
    if has_disallowed_reparse_in_ancestor_chain(&clean_dir)? {
        return Err(CoreError::ProtectedTarget {
            target: clean_dir.to_string_lossy().into_owned(),
            reason: "directory or ancestor is a symlink or junction".to_string(),
        });
    }

    // Phase 1: pre-validate every file and subdirectory BEFORE deleting anything.
    let blocked_reparse: RefCell<Option<PathBuf>> = RefCell::new(None);
    let mut files_to_delete: Vec<(PathBuf, u64, bool)> = Vec::new();
    let mut dirs_bottom_up: Vec<PathBuf> = Vec::new();

    let walker = WalkDir::new(&clean_dir)
        .follow_links(false)
        .contents_first(true)
        .into_iter()
        .filter_entry(|e| {
            let p = e.path();
            if e.file_type().is_symlink() {
                if blocked_reparse.borrow().is_none() {
                    *blocked_reparse.borrow_mut() = Some(p.to_path_buf());
                }
                return false;
            }
            if (e.file_type().is_dir() || e.depth() == 0)
                && is_disallowed_reparse_point(p).unwrap_or(true)
            {
                if blocked_reparse.borrow().is_none() {
                    *blocked_reparse.borrow_mut() = Some(p.to_path_buf());
                }
                return false;
            }
            true
        });

    for entry_res in walker {
        cancel.check()?;
        if let Some(bad) = blocked_reparse.borrow().as_ref() {
            return Err(CoreError::ProtectedTarget {
                target: bad.to_string_lossy().into_owned(),
                reason: "disallowed reparse point encountered inside leftover directory"
                    .to_string(),
            });
        }
        let entry = entry_res.map_err(|e| {
            CoreError::Other(format!("failed traversing '{}': {e}", clean_dir.display()))
        })?;
        let p = entry.path();
        if is_disallowed_reparse_point(p).unwrap_or(true) {
            return Err(CoreError::ProtectedTarget {
                target: p.to_string_lossy().into_owned(),
                reason: "disallowed reparse point encountered inside leftover directory"
                    .to_string(),
            });
        }
        if is_protected_chat_database(p) {
            return Err(CoreError::ProtectedTarget {
                target: p.to_string_lossy().into_owned(),
                reason: "chat database encountered inside leftover directory".to_string(),
            });
        }
        if is_protected_ai_model_weight(p) {
            return Err(CoreError::ProtectedTarget {
                target: p.to_string_lossy().into_owned(),
                reason: "AI model weight encountered inside leftover directory".to_string(),
            });
        }
        if entry.file_type().is_file() {
            let sz = entry.metadata().map(|m| m.len()).unwrap_or(0);
            let is_af_unix = is_af_unix_socket_file(p);
            let canonical = safety.validate_existing_file_for_deletion(p)?;
            files_to_delete.push((canonical, sz, is_af_unix));
        } else if entry.file_type().is_dir() {
            safety.validate_deletable_target(p)?;
            dirs_bottom_up.push(p.to_path_buf());
        }
    }

    if let Some(bad) = blocked_reparse.into_inner() {
        return Err(CoreError::ProtectedTarget {
            target: bad.to_string_lossy().into_owned(),
            reason: "disallowed reparse point encountered inside leftover directory".to_string(),
        });
    }

    // Phase 2: remove stale AF_UNIX sockets directly, batch-delete regular files, then rmdir bottom-up.
    let mut freed = 0u64;
    let mut regular_files: Vec<(PathBuf, u64)> = Vec::new();
    for (p, sz, is_af_unix) in files_to_delete {
        cancel.check()?;
        if is_af_unix {
            match fs::remove_file(&p) {
                Ok(()) => freed = freed.saturating_add(sz),
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                Err(e) => {
                    return Err(CoreError::Other(format!(
                        "failed deleting stale AF_UNIX socket '{}': {e}",
                        p.display()
                    )));
                }
            }
        } else {
            regular_files.push((p, sz));
        }
    }

    const BATCH_SIZE: usize = 256;
    let mut session = deleter.open_batch_session();
    for chunk in regular_files.chunks(BATCH_SIZE) {
        cancel.check()?;
        let paths: Vec<PathBuf> = chunk.iter().map(|(p, _)| p.clone()).collect();
        let results = session.delete_prevalidated_batch(&paths);
        for ((p, sz), res) in chunk.iter().zip(results) {
            if let Err(err) = res {
                return Err(CoreError::Other(format!(
                    "failed deleting leftover file '{}': {err}",
                    p.display()
                )));
            }
            freed = freed.saturating_add(*sz);
        }
    }
    drop(session);

    let mut dir_errors = Vec::new();
    for d in dirs_bottom_up {
        match fs::remove_dir(&d) {
            Ok(()) => {}
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => dir_errors.push(format!("{}: {e}", d.display())),
        }
    }
    if !dir_errors.is_empty() {
        return Err(CoreError::Other(format!(
            "failed removing {} leftover director(y/ies): {}",
            dir_errors.len(),
            dir_errors.join("; ")
        )));
    }
    Ok(freed)
}

pub(crate) fn export_deep_leftover_reg_backup(items: &[&DeepRegistryLeftover]) -> String {
    let mut out = String::from("Windows Registry Editor Version 5.00\r\n");
    let mut emitted_keys = HashSet::new();

    for r in items {
        let base_key = format_reg_export_key_path(r.hive, r.view, &r.subkey);
        let _ = emitted_keys.insert(base_key.to_ascii_lowercase());
        out.push_str("\r\n[");
        out.push_str(&base_key);
        out.push_str("]\r\n");
        for (vname, val) in &r.backup_values {
            out.push_str(&format_reg_backup_value_line(vname.as_deref(), val));
        }

        for sub in &r.backup_subkeys {
            let rel = sub.relative_subkey.trim_matches('\\');
            if rel.is_empty() {
                continue;
            }
            let full_sub = format!("{}\\{rel}", r.subkey.trim_matches('\\'));
            let full_header = format_reg_export_key_path(r.hive, r.view, &full_sub);
            out.push_str("\r\n[");
            out.push_str(&full_header);
            out.push_str("]\r\n");
            for (vname, val) in &sub.values {
                out.push_str(&format_reg_backup_value_line(vname.as_deref(), val));
            }
        }
    }

    out
}

fn is_protected_or_shared_leftover_dir(path: &Path, safety: &SafetyContext) -> Option<&'static str> {
    if safety.validate_deletable_target(path).is_err() {
        return Some("目标路径受系统保护或存在安全风险，已拒绝清理");
    }
    if is_generic_install_dir(path) {
        return Some("通用安装根目录禁止清理");
    }
    if let Some(leaf) = path.file_name().and_then(|n| n.to_str()) {
        if is_shared_publisher_name(leaf) {
            return Some("多软件共享的发布者根目录，后端已强制降级为低置信度");
        }
    }
    None
}

pub(crate) fn is_safe_leftover_registry_subkey(kind: DeepRegistryLeftoverKind, subkey: &str) -> bool {
    if subkey.chars().any(|c| c == '\0' || c.is_control()) || subkey.contains('/') {
        return false;
    }
    let trimmed = subkey.trim_matches('\\');
    let low = trimmed.to_ascii_lowercase();
    if low.is_empty()
        || trimmed
            .split('\\')
            .any(|seg| seg.is_empty() || seg == "." || seg == "..")
        || low == "software"
        || low == r"software\classes"
        || (low.starts_with(r"software\classes\") && kind != DeepRegistryLeftoverKind::MuiCache)
        || low == r"software\policies"
        || low.starts_with(r"software\policies\")
        || low == r"software\wow6432node"
        || low == r"software\microsoft"
        || low == r"software\microsoft\windows"
        || (low.starts_with(r"software\microsoft\windows\")
            && !matches!(
                kind,
                DeepRegistryLeftoverKind::UninstallKey
                    | DeepRegistryLeftoverKind::RunEntry
                    | DeepRegistryLeftoverKind::AppPath
            ))
        || low == r"software\microsoft\windows nt"
        || (low.starts_with(r"software\microsoft\windows nt\")
            && kind != DeepRegistryLeftoverKind::AppCompat)
        || low == r"software\microsoft\.netframework"
        || low.starts_with(r"software\microsoft\.netframework\")
        || low == r"software\microsoft\windows\currentversion"
    {
        return false;
    }
    match kind {
        DeepRegistryLeftoverKind::UninstallKey => {
            let child = low
                .strip_prefix(r"software\microsoft\windows\currentversion\uninstall\")
                .or_else(|| {
                    low.strip_prefix(
                        r"software\wow6432node\microsoft\windows\currentversion\uninstall\",
                    )
                });
            let Some(child) = child else {
                return false;
            };
            !child.is_empty() && !child.contains('\\') && child != "." && child != ".."
        }
        DeepRegistryLeftoverKind::SoftwareKey => {
            let Some(tail) = low.strip_prefix(r"software\") else {
                return false;
            };
            let parts: Vec<&str> = tail.split('\\').collect();
            if parts.is_empty() || parts.iter().any(|p| p.is_empty() || *p == ".." || *p == ".") {
                return false;
            }
            if parts[0] == "wow6432node"
                || matches!(
                    parts[0],
                    "windows defender" | "windows defender advanced threat protection"
                )
            {
                return false;
            }
            if parts.len() == 1 && is_shared_publisher_name(parts[0]) {
                return false;
            }
            if parts.len() >= 2
                && parts[0] == "microsoft"
                && matches!(
                    parts[1],
                    "windows"
                        | "windows nt"
                        | "windows defender"
                        | "windows defender advanced threat protection"
                        | ".netframework"
                        | "policies"
                        | "cryptography"
                )
            {
                return false;
            }
            true
        }
        DeepRegistryLeftoverKind::RunEntry => {
            matches!(
                low.as_str(),
                r"software\microsoft\windows\currentversion\run"
                    | r"software\microsoft\windows\currentversion\runonce"
                    | r"software\wow6432node\microsoft\windows\currentversion\run"
                    | r"software\wow6432node\microsoft\windows\currentversion\runonce"
            )
        }
        DeepRegistryLeftoverKind::AppPath => {
            let Some(child) =
                low.strip_prefix(r"software\microsoft\windows\currentversion\app paths\")
            else {
                return false;
            };
            !child.is_empty() && !child.contains('\\') && !child.contains('/') && child != ".."
        }
        DeepRegistryLeftoverKind::MuiCache => {
            low == r"software\classes\local settings\software\microsoft\windows\shell\muicache"
        }
        DeepRegistryLeftoverKind::AppCompat => {
            low == r"software\microsoft\windows nt\currentversion\appcompatflags\layers"
        }
    }
}

fn validate_registry_leftover_for_delete(
    kind: DeepRegistryLeftoverKind,
    subkey: &str,
    value_name: Option<&str>,
) -> CoreResult<()> {
    if !is_safe_leftover_registry_subkey(kind, subkey) {
        return Err(CoreError::ProtectedTarget {
            target: subkey.to_string(),
            reason: "注册表键处于保护黑名单或超出卸载残留安全范围".to_string(),
        });
    }
    if matches!(
        kind,
        DeepRegistryLeftoverKind::RunEntry
            | DeepRegistryLeftoverKind::MuiCache
            | DeepRegistryLeftoverKind::AppCompat
    ) {
        let valid_val = value_name
            .is_some_and(|v| !v.trim().is_empty() && !v.chars().any(|c| c == '\0' || c.is_control()));
        if !valid_val {
            return Err(CoreError::ProtectedTarget {
                target: subkey.to_string(),
                reason: "启动项、界面缓存与兼容性标记必须指定具体值名，禁止整键删除".to_string(),
            });
        }
    }
    Ok(())
}

#[cfg(any(windows, test))]
fn classify_software_publisher_app_reg_confidence(
    pub_name: &str,
    app_name: &str,
) -> LeftoverConfidence {
    if is_short_or_generic_app_name(app_name) {
        LeftoverConfidence::Low
    } else if is_shared_publisher_name(pub_name) {
        LeftoverConfidence::Questionable
    } else {
        LeftoverConfidence::High
    }
}

fn recheck_registry_leftover_confidence(
    item: &DeepRegistryLeftover,
) -> Result<LeftoverConfidence, &'static str> {
    if validate_registry_leftover_for_delete(item.kind, &item.subkey, item.value_name.as_deref())
        .is_err()
    {
        return Err("注册表键处于保护黑名单、缺少值名或超出卸载残留安全范围");
    }
    let trimmed = item.subkey.trim_matches('\\');
    let low = trimmed.to_ascii_lowercase();
    if item.kind == DeepRegistryLeftoverKind::SoftwareKey {
        if let Some(tail) = low.strip_prefix("software\\") {
            let parts: Vec<&str> = tail.split('\\').collect();
            if parts.len() == 1 {
                if is_short_or_generic_app_name(parts[0]) {
                    return Ok(LeftoverConfidence::Low);
                }
                return Ok(LeftoverConfidence::Questionable);
            }
            if parts.len() >= 2 {
                let child = parts[1];
                if is_short_or_generic_app_name(child) {
                    return Ok(LeftoverConfidence::Low);
                }
                if is_shared_publisher_name(parts[0]) {
                    return Ok(item.confidence.max(LeftoverConfidence::Questionable));
                }
            }
        }
    }
    Ok(item.confidence)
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

/// Transactionally cleans selected post-uninstall leftovers after independent re-validation
/// and mandatory atomic UTF-16LE BOM `.reg` backup.
#[allow(clippy::too_many_arguments)]
pub fn clean_post_uninstall_leftovers_with_backup(
    file_items: &[DeepFileLeftover],
    reg_items: &[DeepRegistryLeftover],
    allow_low_confidence: bool,
    reg_backup_path: Option<&Path>,
    deleter: &dyn FileDeleter,
    reg_scanner: &dyn PostUninstallRegistryScanner,
    env: &dyn EnvProvider,
    cancel: &CancelToken,
) -> CoreResult<DeepLeftoverCleanReport> {
    cancel.check()?;
    let safety = SafetyContext::from_env(env);
    let mut deleted_files = 0usize;
    let mut failed_files = Vec::new();
    let mut reclaimed_bytes = 0u64;
    let mut deleted_registry_keys = 0usize;
    let mut failed_registry_keys = Vec::new();
    let mut permission_denied_failures = 0usize;
    let mut written_backup: Option<PathBuf> = None;

    let eligible_regs: Vec<&DeepRegistryLeftover> = reg_items
        .iter()
        .filter(|r| match recheck_registry_leftover_confidence(r) {
            Err(reason) => {
                failed_registry_keys.push((r.subkey.clone(), reason.to_string()));
                false
            }
            Ok(eff_conf) => {
                if !allow_low_confidence && !eff_conf.allow_select_all() {
                    failed_registry_keys.push((
                        r.subkey.clone(),
                        "低置信度或存疑残留需显式确认后方可清理".to_string(),
                    ));
                    false
                } else {
                    true
                }
            }
        })
        .collect();

    if !eligible_regs.is_empty() {
        let backup_path = reg_backup_path.ok_or_else(|| CoreError::Snapshot {
            path: PathBuf::from("<missing_reg_backup_path>"),
            reason: "registry leftover cleanup requires a .reg backup path".to_string(),
        })?;
        let reg_text = export_deep_leftover_reg_backup(&eligible_regs);
        if !reg_text.starts_with("Windows Registry Editor Version 5.00\r\n")
            || !reg_text.contains("[HKEY_")
        {
            return Err(CoreError::Snapshot {
                path: backup_path.to_path_buf(),
                reason: "generated leftover .reg backup content failed validation".to_string(),
            });
        }
        let payload = encode_reg_backup_utf16le_bom(&reg_text);
        if payload.len() <= 2 {
            return Err(CoreError::Snapshot {
                path: backup_path.to_path_buf(),
                reason: "generated leftover .reg backup is empty".to_string(),
            });
        }
        atomic_write_bytes(backup_path, &payload)?;
        let meta = fs::metadata(backup_path).map_err(|e| CoreError::Snapshot {
            path: backup_path.to_path_buf(),
            reason: format!("failed verifying .reg backup: {e}"),
        })?;
        if meta.len() <= 2 {
            return Err(CoreError::Snapshot {
                path: backup_path.to_path_buf(),
                reason: "verified .reg backup is empty".to_string(),
            });
        }
        written_backup = Some(backup_path.to_path_buf());

        for r in eligible_regs {
            cancel.check()?;
            match reg_scanner.delete_registry_leftover(r) {
                Ok(()) => deleted_registry_keys += 1,
                Err(err) => {
                    if error_indicates_permission_denied(&err) {
                        permission_denied_failures += 1;
                    }
                    failed_registry_keys.push((r.subkey.clone(), err.to_string()));
                }
            }
        }
    }

    for f in file_items {
        cancel.check()?;
        if let Some(reason) = is_protected_or_shared_leftover_dir(&f.path, &safety) {
            if !allow_low_confidence
                || safety.validate_deletable_target(&f.path).is_err()
                || is_generic_install_dir(&f.path)
            {
                failed_files.push((f.path.to_string_lossy().into_owned(), reason.to_string()));
                continue;
            }
        }
        if !allow_low_confidence && !f.confidence.allow_select_all() {
            failed_files.push((
                f.path.to_string_lossy().into_owned(),
                "低置信度或存疑残留需显式确认后方可清理".to_string(),
            ));
            continue;
        }
        if !f.path.exists() {
            continue;
        }
        let res = if f.is_dir {
            remove_dir_safe_with_deleter(&f.path, deleter, &safety, cancel)
        } else {
            match safety.validate_existing_file_for_deletion(&f.path) {
                Ok(canonical) => deleter.delete_file(&canonical).map(|()| f.size_bytes),
                Err(e) => Err(e),
            }
        };
        match res {
            Ok(bytes) => {
                deleted_files += 1;
                reclaimed_bytes = reclaimed_bytes.saturating_add(bytes);
            }
            Err(err) => {
                if error_indicates_permission_denied(&err) {
                    permission_denied_failures += 1;
                }
                failed_files.push((f.path.to_string_lossy().into_owned(), err.to_string()));
            }
        }
    }

    let total_deleted = deleted_files + deleted_registry_keys;
    let total_failed = failed_files.len() + failed_registry_keys.len();
    if total_deleted == 0 && total_failed > 0 && permission_denied_failures > 0 {
        return Err(CoreError::Win32 {
            api: "clean_post_uninstall_leftovers_with_backup",
            code: 5,
            message: format!("需要管理员权限才能清理选中的 {total_failed} 项卸载残留"),
        });
    }

    Ok(DeepLeftoverCleanReport {
        deleted_files,
        failed_files,
        deleted_registry_keys,
        failed_registry_keys,
        reg_backup_path: written_backup,
        reclaimed_bytes,
    })
}

/// Real Windows backend scanning and safely deleting post-uninstall registry leftovers.
#[cfg(windows)]
#[derive(Debug, Default, Clone, Copy)]
pub struct WindowsPostUninstallRegistryScanner;

#[cfg(windows)]
pub(crate) mod win32_reg_helpers {
    use super::*;
    use crate::uninstaller::DeepRegistrySubkeyBackup;
    use windows::core::{PCWSTR, PWSTR};
    use windows::Win32::Foundation::{ERROR_MORE_DATA, ERROR_NO_MORE_ITEMS, ERROR_SUCCESS};
    use windows::Win32::System::Registry::{
        RegCloseKey, RegEnumKeyExW, RegEnumValueW, RegOpenKeyExW, HKEY, KEY_READ, REG_DWORD,
        REG_EXPAND_SZ, REG_MULTI_SZ, REG_QWORD, REG_SAM_FLAGS, REG_SZ, REG_VALUE_TYPE,
    };

    const MAX_REG_VALUE_BYTES: usize = 4 * 1024 * 1024;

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

    fn utf16_bytes_to_string(data: &[u8]) -> String {
        let units: Vec<u16> = data
            .as_chunks::<2>()
            .0
            .iter()
            .map(|c| u16::from_le_bytes(*c))
            .take_while(|&u| u != 0)
            .collect();
        String::from_utf16_lossy(&units)
    }

    fn utf16_bytes_to_multi_string(data: &[u8]) -> Vec<String> {
        let units: Vec<u16> = data
            .as_chunks::<2>()
            .0
            .iter()
            .map(|c| u16::from_le_bytes(*c))
            .collect();
        let mut items = Vec::new();
        let mut cur = Vec::new();
        for u in units {
            if u == 0 {
                if cur.is_empty() {
                    break;
                }
                items.push(String::from_utf16_lossy(&cur));
                cur.clear();
            } else {
                cur.push(u);
            }
        }
        if !cur.is_empty() {
            items.push(String::from_utf16_lossy(&cur));
        }
        items
    }

    pub(crate) fn read_all_reg_values(
        hkey: HKEY,
    ) -> CoreResult<Vec<(Option<String>, RegistryBackupValue)>> {
        let mut vals = Vec::new();
        let mut idx = 0u32;
        loop {
            let mut nbuf = vec![0u16; 512];
            let mut dbuf = vec![0u8; 2048];
            let mut fetched = None;
            for _ in 0..8 {
                let mut nlen = nbuf.len() as u32;
                let mut dlen = dbuf.len() as u32;
                let mut vt = 0u32;
                let rc = unsafe {
                    RegEnumValueW(
                        hkey,
                        idx,
                        Some(PWSTR(nbuf.as_mut_ptr())),
                        &mut nlen,
                        None,
                        Some(&mut vt),
                        Some(dbuf.as_mut_ptr()),
                        Some(&mut dlen),
                    )
                };
                if rc == ERROR_NO_MORE_ITEMS {
                    return Ok(vals);
                }
                if rc == ERROR_SUCCESS {
                    let name = String::from_utf16_lossy(&nbuf[..nlen as usize]);
                    dbuf.truncate(dlen as usize);
                    fetched = Some((name, vt, dbuf));
                    break;
                }
                if rc == ERROR_MORE_DATA {
                    let nd = (dlen as usize).max(dbuf.len().saturating_mul(2));
                    let nn = (nlen as usize + 1).max(nbuf.len());
                    if nd > MAX_REG_VALUE_BYTES || nn > 32_768 {
                        return Err(CoreError::Other(
                            "注册表值超过备份缓冲上限，已中止备份以防数据截断".to_string(),
                        ));
                    }
                    dbuf.resize(nd, 0);
                    if nn > nbuf.len() {
                        nbuf.resize(nn, 0);
                    }
                    continue;
                }
                return Err(CoreError::Win32 {
                    api: "RegEnumValueW",
                    code: rc.0,
                    message: "枚举注册表值失败，已中止备份以防数据截断".to_string(),
                });
            }
            let Some((name, vt, data)) = fetched else {
                return Err(CoreError::Other(
                    "读取注册表值超出重试次数，已中止备份以防数据截断".to_string(),
                ));
            };
            idx += 1;
            let vname = (!name.is_empty()).then_some(name);
            let bv = match REG_VALUE_TYPE(vt) {
                REG_SZ => RegistryBackupValue::String(utf16_bytes_to_string(&data)),
                REG_EXPAND_SZ => RegistryBackupValue::ExpandString(utf16_bytes_to_string(&data)),
                REG_MULTI_SZ => {
                    RegistryBackupValue::MultiString(utf16_bytes_to_multi_string(&data))
                }
                REG_DWORD if data.len() >= 4 => RegistryBackupValue::Dword(u32::from_le_bytes([
                    data[0], data[1], data[2], data[3],
                ])),
                REG_QWORD if data.len() >= 8 => RegistryBackupValue::Qword(u64::from_le_bytes([
                    data[0], data[1], data[2], data[3], data[4], data[5], data[6], data[7],
                ])),
                _ => RegistryBackupValue::Binary(data),
            };
            vals.push((vname, bv));
        }
    }

    pub(crate) fn read_recursive_reg_subkeys(
        hkey: HKEY,
        prefix: &str,
        depth: usize,
        wow: u32,
        out: &mut Vec<DeepRegistrySubkeyBackup>,
    ) -> CoreResult<()> {
        let mut idx = 0u32;
        loop {
            let mut cbuf = vec![0u16; 256];
            let mut clen = cbuf.len() as u32;
            let rc = unsafe {
                RegEnumKeyExW(
                    hkey,
                    idx,
                    Some(PWSTR(cbuf.as_mut_ptr())),
                    &mut clen,
                    None,
                    None,
                    None,
                    None,
                )
            };
            if rc == ERROR_NO_MORE_ITEMS {
                break;
            }
            if rc != ERROR_SUCCESS {
                return Err(CoreError::Win32 {
                    api: "RegEnumKeyExW",
                    code: rc.0,
                    message: "枚举子键失败，已中止备份以防数据截断".to_string(),
                });
            }
            validate_backup_tree_bounds(depth, true, out.len())?;
            idx += 1;
            let cname = String::from_utf16_lossy(&cbuf[..clen as usize]);
            if cname.is_empty() {
                continue;
            }
            let rel = if prefix.is_empty() {
                cname.clone()
            } else {
                format!("{prefix}\\{cname}")
            };
            let cw = to_wide(&cname);
            let mut ch = HKEY::default();
            let orc = unsafe {
                RegOpenKeyExW(
                    hkey,
                    PCWSTR(cw.as_ptr()),
                    Some(0),
                    KEY_READ | REG_SAM_FLAGS(wow),
                    &mut ch,
                )
            };
            if orc != ERROR_SUCCESS {
                return Err(CoreError::Win32 {
                    api: "RegOpenKeyExW",
                    code: orc.0,
                    message: format!("无法完整读取子键「{rel}」用于备份，已中止操作"),
                });
            }
            let cguard = KeyGuard(ch);
            let values = read_all_reg_values(cguard.0)?;
            out.push(DeepRegistrySubkeyBackup {
                relative_subkey: rel.clone(),
                values,
            });
            read_recursive_reg_subkeys(cguard.0, &rel, depth + 1, wow, out)?;
        }
        Ok(())
    }
}

#[cfg(windows)]
impl PostUninstallRegistryScanner for WindowsPostUninstallRegistryScanner {
    fn scan_leftover_registry(
        &self,
        app: &InstalledApp,
        other_installed_apps: &[InstalledApp],
    ) -> CoreResult<Vec<DeepRegistryLeftover>> {
        use self::win32_reg_helpers::{read_all_reg_values, read_recursive_reg_subkeys};
        use windows::core::{PCWSTR, PWSTR};
        use windows::Win32::Foundation::ERROR_SUCCESS;
        use windows::Win32::System::Registry::{
            RegCloseKey, RegEnumKeyExW, RegOpenKeyExW, HKEY, HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE,
            KEY_READ, KEY_WOW64_32KEY, KEY_WOW64_64KEY, REG_SAM_FLAGS,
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
        let to_wide = |s: &str| s.encode_utf16().chain(std::iter::once(0)).collect::<Vec<u16>>();

        let mut out = Vec::new();
        let mut seen_ids: HashSet<String> = HashSet::new();
        let mut push_reg = |item: DeepRegistryLeftover| {
            let key = format!(
                "{:?}:{:?}:{}:{}",
                item.hive,
                item.view,
                item.subkey.to_ascii_lowercase(),
                item.value_name
                    .as_deref()
                    .unwrap_or("")
                    .to_ascii_lowercase()
            );
            if seen_ids.insert(key) {
                out.push(item);
            }
        };

        let safety = SafetyContext::from_system();
        let exclusive_loc = app
            .install_location
            .as_ref()
            .filter(|loc| is_exclusive_install_location(loc, other_installed_apps, &safety))
            .map(|p| normalize_windows_like_path(&p.to_string_lossy()).to_ascii_lowercase());

        // 1. Stale original Uninstall key across all 4 physical views.
        if let Some(key_name) = app.id.splitn(3, ':').nth(2) {
            let (root, wow, uninst_subkey) = match (app.hive, app.view) {
                (RegistryHive::Hkcu, RegistryView::Wow64_32) => (
                    HKEY_CURRENT_USER,
                    KEY_WOW64_64KEY.0,
                    format!(
                        r"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\{key_name}"
                    ),
                ),
                (RegistryHive::Hkcu, RegistryView::Wow64_64) => (
                    HKEY_CURRENT_USER,
                    KEY_WOW64_64KEY.0,
                    format!(r"Software\Microsoft\Windows\CurrentVersion\Uninstall\{key_name}"),
                ),
                (RegistryHive::Hklm, RegistryView::Wow64_32) => (
                    HKEY_LOCAL_MACHINE,
                    KEY_WOW64_32KEY.0,
                    format!(r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\{key_name}"),
                ),
                _ => (
                    HKEY_LOCAL_MACHINE,
                    KEY_WOW64_64KEY.0,
                    format!(r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\{key_name}"),
                ),
            };
            let subkey_w = to_wide(&uninst_subkey);
            let mut hkey = HKEY::default();
            if unsafe {
                RegOpenKeyExW(
                    root,
                    PCWSTR(subkey_w.as_ptr()),
                    Some(0),
                    KEY_READ | REG_SAM_FLAGS(wow),
                    &mut hkey,
                )
            } == ERROR_SUCCESS
            {
                let guard = KeyGuard(hkey);
                let loc_missing = exclusive_loc
                    .as_ref()
                    .map(|l| !Path::new(l).exists())
                    .unwrap_or(false);
                let uninst_missing = app
                    .uninstall_string
                    .as_deref()
                    .map(|s| is_uninstall_executable_missing(s, &SystemEnvProvider))
                    .unwrap_or(false);
                if loc_missing || uninst_missing {
                    let conf = if app.install_location_inferred && !uninst_missing {
                        LeftoverConfidence::High
                    } else {
                        LeftoverConfidence::VeryHigh
                    };
                    let mut backup_subkeys = Vec::new();
                    if read_recursive_reg_subkeys(guard.0, "", 0, wow, &mut backup_subkeys).is_ok()
                    {
                        if let Ok(backup_values) = read_all_reg_values(guard.0) {
                            push_reg(DeepRegistryLeftover {
                                id: format!("reg:uninst:{key_name}"),
                                hive: app.hive,
                                view: app.view,
                                subkey: uninst_subkey,
                                value_name: None,
                                kind: DeepRegistryLeftoverKind::UninstallKey,
                                confidence: conf,
                                risk_note_zh: "程序卸载后仍残留的卸载登记项".to_string(),
                                default_visible: conf.default_visible(),
                                default_selected: conf.default_selected(),
                                allow_select_all: conf.allow_select_all(),
                                backup_values,
                                backup_subkeys,
                                evidence_kind: Some(LeftoverEvidenceKind::UninstallRegistry),
                                evidence_detail: "原卸载登记项残留".to_string(),
                            });
                        }
                    }
                }
            }
        }

        // 2. `Software\<Publisher>\<AppName>` & `Software\<AppName>` (exact raw & normalized).
        let app_variants = build_exact_app_name_variants(&app.display_name);
        let pub_variants = build_exact_publisher_variants(app.publisher.as_deref());
        let hives = [
            (
                RegistryHive::Hkcu,
                HKEY_CURRENT_USER,
                RegistryView::Wow64_64,
                KEY_WOW64_64KEY.0,
            ),
            (
                RegistryHive::Hklm,
                HKEY_LOCAL_MACHINE,
                RegistryView::Wow64_64,
                KEY_WOW64_64KEY.0,
            ),
            (
                RegistryHive::Hklm,
                HKEY_LOCAL_MACHINE,
                RegistryView::Wow64_32,
                KEY_WOW64_32KEY.0,
            ),
        ];

        for (hive, root, view, wow) in hives {
            for pub_var in &pub_variants {
                let mut av_list = app_variants.clone();
                for av in &app_variants {
                    if let Some(stripped) = strip_publisher_prefix_from_app(av, pub_var) {
                        if !av_list.iter().any(|x| x.eq_ignore_ascii_case(&stripped)) {
                            av_list.push(stripped);
                        }
                    }
                }
                for av in av_list {
                    if av.contains('\\')
                        || pub_var.contains('\\')
                        || name_collides_with_other_apps(&av, Some(pub_var), other_installed_apps)
                    {
                        continue;
                    }
                    let sub = format!(r"Software\{pub_var}\{av}");
                    let sw = to_wide(&sub);
                    let mut h = HKEY::default();
                    if unsafe {
                        RegOpenKeyExW(
                            root,
                            PCWSTR(sw.as_ptr()),
                            Some(0),
                            KEY_READ | REG_SAM_FLAGS(wow),
                            &mut h,
                        )
                    } == ERROR_SUCCESS
                    {
                        let guard = KeyGuard(h);
                        let conf = classify_software_publisher_app_reg_confidence(pub_var, &av);
                        let mut backup_subkeys = Vec::new();
                        if read_recursive_reg_subkeys(guard.0, "", 0, wow, &mut backup_subkeys)
                            .is_ok()
                        {
                            if let Ok(backup_values) = read_all_reg_values(guard.0) {
                                push_reg(DeepRegistryLeftover {
                                    id: format!("reg:sw:{hive:?}:{view:?}:{sub}"),
                                    hive,
                                    view,
                                    subkey: sub,
                                    value_name: None,
                                    kind: DeepRegistryLeftoverKind::SoftwareKey,
                                    confidence: conf,
                                    risk_note_zh: if conf == LeftoverConfidence::Questionable {
                                        "共享发布者下的注册表配置项，清理前请确认是否仍被同厂商其他软件使用"
                                            .to_string()
                                    } else if conf == LeftoverConfidence::Low {
                                        "名称较短或为通用名，可能与其他软件重名，已默认隐藏且禁止全选"
                                            .to_string()
                                    } else {
                                        "精确匹配发布者与软件名的注册表配置项"
                                            .to_string()
                                    },
                                    default_visible: conf.default_visible(),
                                    default_selected: conf.default_selected(),
                                    allow_select_all: conf.allow_select_all(),
                                    backup_values,
                                    backup_subkeys,
                                    evidence_kind: Some(LeftoverEvidenceKind::PublisherAndApp),
                                    evidence_detail: "与发布者及软件名称完全匹配".to_string(),
                                });
                            }
                        }
                    }
                }
            }

            for av in &app_variants {
                if av.contains('\\') || name_collides_with_other_apps(av, None, other_installed_apps)
                {
                    continue;
                }
                let sub_single = format!(r"Software\{av}");
                let sw_s = to_wide(&sub_single);
                let mut h_s = HKEY::default();
                if unsafe {
                    RegOpenKeyExW(
                        root,
                        PCWSTR(sw_s.as_ptr()),
                        Some(0),
                        KEY_READ | REG_SAM_FLAGS(wow),
                        &mut h_s,
                    )
                } == ERROR_SUCCESS
                {
                    let guard = KeyGuard(h_s);
                    let conf = if is_short_or_generic_app_name(av) {
                        LeftoverConfidence::Low
                    } else {
                        LeftoverConfidence::Questionable
                    };
                    let mut backup_subkeys = Vec::new();
                    if read_recursive_reg_subkeys(guard.0, "", 0, wow, &mut backup_subkeys).is_ok()
                    {
                        if let Ok(backup_values) = read_all_reg_values(guard.0) {
                            push_reg(DeepRegistryLeftover {
                                id: format!("reg:sw1:{hive:?}:{view:?}:{sub_single}"),
                                hive,
                                view,
                                subkey: sub_single,
                                value_name: None,
                                kind: DeepRegistryLeftoverKind::SoftwareKey,
                                confidence: conf,
                                risk_note_zh:
                                    "单级软件名注册表键，可能包含配置或与其他组件重名，默认隐藏"
                                        .to_string(),
                                default_visible: conf.default_visible(),
                                default_selected: conf.default_selected(),
                                allow_select_all: conf.allow_select_all(),
                                backup_values,
                                backup_subkeys,
                                evidence_kind: Some(LeftoverEvidenceKind::AppNameMatch),
                                evidence_detail: "与软件名称完全匹配（单级键）".to_string(),
                            });
                        }
                    }
                }
            }
        }

        // 3. Broken `Run`/`RunOnce`, `App Paths` (HKLM+HKCU), `MuiCache`, and `AppCompatFlags\Layers`.
        if let Some(ref loc_key) = exclusive_loc {
            let base_conf = if app.install_location_inferred {
                LeftoverConfidence::High
            } else {
                LeftoverConfidence::VeryHigh
            };

            let run_roots = [
                (
                    RegistryHive::Hkcu,
                    HKEY_CURRENT_USER,
                    RegistryView::Wow64_64,
                    KEY_WOW64_64KEY.0,
                    r"Software\Microsoft\Windows\CurrentVersion\Run",
                    "失效自启动项",
                ),
                (
                    RegistryHive::Hkcu,
                    HKEY_CURRENT_USER,
                    RegistryView::Wow64_64,
                    KEY_WOW64_64KEY.0,
                    r"Software\Microsoft\Windows\CurrentVersion\RunOnce",
                    "失效一次性启动项",
                ),
                (
                    RegistryHive::Hkcu,
                    HKEY_CURRENT_USER,
                    RegistryView::Wow64_32,
                    KEY_WOW64_64KEY.0,
                    r"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Run",
                    "失效 32 位自启动项",
                ),
                (
                    RegistryHive::Hkcu,
                    HKEY_CURRENT_USER,
                    RegistryView::Wow64_32,
                    KEY_WOW64_64KEY.0,
                    r"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\RunOnce",
                    "失效 32 位一次性启动项",
                ),
                (
                    RegistryHive::Hklm,
                    HKEY_LOCAL_MACHINE,
                    RegistryView::Wow64_64,
                    KEY_WOW64_64KEY.0,
                    r"SOFTWARE\Microsoft\Windows\CurrentVersion\Run",
                    "失效自启动项",
                ),
                (
                    RegistryHive::Hklm,
                    HKEY_LOCAL_MACHINE,
                    RegistryView::Wow64_64,
                    KEY_WOW64_64KEY.0,
                    r"SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce",
                    "失效一次性启动项",
                ),
                (
                    RegistryHive::Hklm,
                    HKEY_LOCAL_MACHINE,
                    RegistryView::Wow64_32,
                    KEY_WOW64_32KEY.0,
                    r"SOFTWARE\Microsoft\Windows\CurrentVersion\Run",
                    "失效 32 位自启动项",
                ),
                (
                    RegistryHive::Hklm,
                    HKEY_LOCAL_MACHINE,
                    RegistryView::Wow64_32,
                    KEY_WOW64_32KEY.0,
                    r"SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce",
                    "失效 32 位一次性启动项",
                ),
            ];
            for (hive, root, view, wow, sub, detail) in run_roots {
                let sw = to_wide(sub);
                let mut h = HKEY::default();
                if unsafe {
                    RegOpenKeyExW(
                        root,
                        PCWSTR(sw.as_ptr()),
                        Some(0),
                        KEY_READ | REG_SAM_FLAGS(wow),
                        &mut h,
                    )
                } == ERROR_SUCCESS
                {
                    let guard = KeyGuard(h);
                    if let Ok(values) = read_all_reg_values(guard.0) {
                        for (vname, val) in values {
                            let Some(name) = vname else { continue };
                            let (RegistryBackupValue::String(cmd)
                            | RegistryBackupValue::ExpandString(cmd)) = &val
                            else {
                                continue;
                            };
                            if let Some((exe, _)) = split_windows_command_line(cmd) {
                                let ek = normalize_windows_like_path(&exe).to_ascii_lowercase();
                                if paths_overlap_case_insensitive(&ek, loc_key)
                                    && !Path::new(&exe).exists()
                                {
                                    push_reg(DeepRegistryLeftover {
                                        id: format!("reg:run:{hive:?}:{view:?}:{sub}:{name}"),
                                        hive,
                                        view,
                                        subkey: sub.to_string(),
                                        value_name: Some(name.clone()),
                                        kind: DeepRegistryLeftoverKind::RunEntry,
                                        confidence: base_conf,
                                        risk_note_zh: format!("指向已卸载安装目录的{detail}"),
                                        default_visible: base_conf.default_visible(),
                                        default_selected: base_conf.default_selected(),
                                        allow_select_all: base_conf.allow_select_all(),
                                        backup_values: vec![(Some(name), val)],
                                        backup_subkeys: Vec::new(),
                                        evidence_kind: Some(LeftoverEvidenceKind::StartupRun),
                                        evidence_detail: detail.to_string(),
                                    });
                                }
                            }
                        }
                    }
                }
            }

            // App Paths across HKLM and HKCU.
            let app_path_roots = [
                (
                    RegistryHive::Hklm,
                    HKEY_LOCAL_MACHINE,
                    RegistryView::Wow64_64,
                    KEY_WOW64_64KEY.0,
                    r"SOFTWARE\Microsoft\Windows\CurrentVersion\App Paths",
                ),
                (
                    RegistryHive::Hkcu,
                    HKEY_CURRENT_USER,
                    RegistryView::Wow64_64,
                    KEY_WOW64_64KEY.0,
                    r"Software\Microsoft\Windows\CurrentVersion\App Paths",
                ),
            ];
            for (hive, root, view, wow, ap_root) in app_path_roots {
                let ap_w = to_wide(ap_root);
                let mut h = HKEY::default();
                if unsafe {
                    RegOpenKeyExW(
                        root,
                        PCWSTR(ap_w.as_ptr()),
                        Some(0),
                        KEY_READ | REG_SAM_FLAGS(wow),
                        &mut h,
                    )
                } == ERROR_SUCCESS
                {
                    let guard = KeyGuard(h);
                    let mut idx = 0u32;
                    loop {
                        let mut cbuf = vec![0u16; 256];
                        let mut clen = cbuf.len() as u32;
                        if unsafe {
                            RegEnumKeyExW(
                                guard.0,
                                idx,
                                Some(PWSTR(cbuf.as_mut_ptr())),
                                &mut clen,
                                None,
                                None,
                                None,
                                None,
                            )
                        } != ERROR_SUCCESS
                        {
                            break;
                        }
                        idx += 1;
                        let cname = String::from_utf16_lossy(&cbuf[..clen as usize]);
                        let csub = format!(r"{ap_root}\{cname}");
                        let cw = to_wide(&csub);
                        let mut ch = HKEY::default();
                        if unsafe {
                            RegOpenKeyExW(
                                root,
                                PCWSTR(cw.as_ptr()),
                                Some(0),
                                KEY_READ | REG_SAM_FLAGS(wow),
                                &mut ch,
                            )
                        } != ERROR_SUCCESS
                        {
                            continue;
                        }
                        let cguard = KeyGuard(ch);
                        let Ok(vals) = read_all_reg_values(cguard.0) else {
                            continue;
                        };
                        let target_opt = vals
                            .iter()
                            .find(|(n, _)| n.is_none())
                            .and_then(|(_, v)| match v {
                                RegistryBackupValue::String(s)
                                | RegistryBackupValue::ExpandString(s) => {
                                    Some(s.trim().trim_matches('"').to_string())
                                }
                                _ => None,
                            });
                        if let Some(target) = target_opt {
                            let tk = normalize_windows_like_path(&target).to_ascii_lowercase();
                            if paths_overlap_case_insensitive(&tk, loc_key)
                                && !Path::new(&target).exists()
                            {
                                let mut backup_subkeys = Vec::new();
                                if read_recursive_reg_subkeys(
                                    cguard.0,
                                    "",
                                    0,
                                    wow,
                                    &mut backup_subkeys,
                                )
                                .is_ok()
                                {
                                    push_reg(DeepRegistryLeftover {
                                        id: format!("reg:apppath:{hive:?}:{view:?}:{cname}"),
                                        hive,
                                        view,
                                        subkey: csub,
                                        value_name: None,
                                        kind: DeepRegistryLeftoverKind::AppPath,
                                        confidence: base_conf,
                                        risk_note_zh: "指向已卸载安装目录的失效快捷运行路径"
                                            .to_string(),
                                        default_visible: base_conf.default_visible(),
                                        default_selected: base_conf.default_selected(),
                                        allow_select_all: base_conf.allow_select_all(),
                                        backup_values: vals,
                                        backup_subkeys,
                                        evidence_kind: Some(LeftoverEvidenceKind::AppPaths),
                                        evidence_detail: "指向已移除程序的快捷运行路径".to_string(),
                                    });
                                }
                            }
                        }
                    }
                }
            }

            // MuiCache.
            let mui_sub = r"Software\Classes\Local Settings\Software\Microsoft\Windows\Shell\MuiCache";
            let mui_w = to_wide(mui_sub);
            let mut mh = HKEY::default();
            if unsafe {
                RegOpenKeyExW(
                    HKEY_CURRENT_USER,
                    PCWSTR(mui_w.as_ptr()),
                    Some(0),
                    KEY_READ | KEY_WOW64_64KEY,
                    &mut mh,
                )
            } == ERROR_SUCCESS
            {
                let guard = KeyGuard(mh);
                if let Ok(values) = read_all_reg_values(guard.0) {
                    for (vname, val) in values {
                        let Some(name) = vname else { continue };
                        let exe = strip_muicache_suffix_ci(&name);
                        let ek = normalize_windows_like_path(exe).to_ascii_lowercase();
                        if paths_overlap_case_insensitive(&ek, loc_key) && !Path::new(exe).exists()
                        {
                            push_reg(DeepRegistryLeftover {
                                id: format!("reg:mui:{name}"),
                                hive: RegistryHive::Hkcu,
                                view: RegistryView::Wow64_64,
                                subkey: mui_sub.to_string(),
                                value_name: Some(name.clone()),
                                kind: DeepRegistryLeftoverKind::MuiCache,
                                confidence: base_conf,
                                risk_note_zh: "指向已卸载安装目录的失效界面缓存项".to_string(),
                                default_visible: base_conf.default_visible(),
                                default_selected: base_conf.default_selected(),
                                allow_select_all: base_conf.allow_select_all(),
                                backup_values: vec![(Some(name), val)],
                                backup_subkeys: Vec::new(),
                                evidence_kind: Some(LeftoverEvidenceKind::MuiCache),
                                evidence_detail: "指向已移除程序的界面缓存项".to_string(),
                            });
                        }
                    }
                }
            }

            // AppCompatFlags\Layers (HKCU & HKLM).
            for (hive, root, sub) in [
                (
                    RegistryHive::Hkcu,
                    HKEY_CURRENT_USER,
                    r"Software\Microsoft\Windows NT\CurrentVersion\AppCompatFlags\Layers",
                ),
                (
                    RegistryHive::Hklm,
                    HKEY_LOCAL_MACHINE,
                    r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\AppCompatFlags\Layers",
                ),
            ] {
                let sw = to_wide(sub);
                let mut ah = HKEY::default();
                if unsafe {
                    RegOpenKeyExW(
                        root,
                        PCWSTR(sw.as_ptr()),
                        Some(0),
                        KEY_READ | KEY_WOW64_64KEY,
                        &mut ah,
                    )
                } == ERROR_SUCCESS
                {
                    let guard = KeyGuard(ah);
                    if let Ok(values) = read_all_reg_values(guard.0) {
                        for (vname, val) in values {
                            let Some(name) = vname else { continue };
                            let ek = normalize_windows_like_path(&name).to_ascii_lowercase();
                            if paths_overlap_case_insensitive(&ek, loc_key)
                                && !Path::new(&name).exists()
                            {
                                push_reg(DeepRegistryLeftover {
                                    id: format!("reg:appcompat:{hive:?}:{name}"),
                                    hive,
                                    view: RegistryView::Wow64_64,
                                    subkey: sub.to_string(),
                                    value_name: Some(name.clone()),
                                    kind: DeepRegistryLeftoverKind::AppCompat,
                                    confidence: base_conf,
                                    risk_note_zh: "指向已卸载安装目录的失效兼容性配置项"
                                        .to_string(),
                                    default_visible: base_conf.default_visible(),
                                    default_selected: base_conf.default_selected(),
                                    allow_select_all: base_conf.allow_select_all(),
                                    backup_values: vec![(Some(name), val)],
                                    backup_subkeys: Vec::new(),
                                    evidence_kind: Some(LeftoverEvidenceKind::AppCompat),
                                    evidence_detail: "指向已移除程序的兼容性标记".to_string(),
                                });
                            }
                        }
                    }
                }
            }
        }

        Ok(out)
    }

    fn delete_registry_leftover(&self, item: &DeepRegistryLeftover) -> CoreResult<()> {
        use windows::core::{PCWSTR, PWSTR};
        use windows::Win32::Foundation::{ERROR_NO_MORE_ITEMS, ERROR_SUCCESS};
        use windows::Win32::System::Registry::{
            RegCloseKey, RegDeleteTreeW, RegDeleteValueW, RegEnumKeyExW, RegOpenKeyExW, HKEY,
            HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE, KEY_READ, KEY_SET_VALUE, KEY_WOW64_32KEY,
            KEY_WOW64_64KEY, KEY_WRITE, REG_SAM_FLAGS,
        };

        validate_registry_leftover_for_delete(
            item.kind,
            &item.subkey,
            item.value_name.as_deref(),
        )?;
        let root = match item.hive {
            RegistryHive::Hkcu => HKEY_CURRENT_USER,
            RegistryHive::Hklm => HKEY_LOCAL_MACHINE,
            RegistryHive::Hkcr => {
                return Err(CoreError::ProtectedTarget {
                    target: item.subkey.clone(),
                    reason: "禁止删除该根键下的注册表项".to_string(),
                });
            }
        };
        let wow = match (item.hive, item.view) {
            (RegistryHive::Hklm, RegistryView::Wow64_32) => KEY_WOW64_32KEY.0,
            _ => KEY_WOW64_64KEY.0,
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
        fn verify_subtree_within_backup_bounds(
            hkey: HKEY,
            depth: usize,
            wow: u32,
            seen: &mut usize,
        ) -> CoreResult<()> {
            let mut idx = 0u32;
            loop {
                let mut cbuf = vec![0u16; 256];
                let mut clen = cbuf.len() as u32;
                let rc = unsafe {
                    RegEnumKeyExW(
                        hkey,
                        idx,
                        Some(PWSTR(cbuf.as_mut_ptr())),
                        &mut clen,
                        None,
                        None,
                        None,
                        None,
                    )
                };
                if rc == ERROR_NO_MORE_ITEMS {
                    break;
                }
                if rc != ERROR_SUCCESS {
                    return Err(CoreError::Win32 {
                        api: "RegEnumKeyExW",
                        code: rc.0,
                        message: "校验待删子树失败，已中止删除".to_string(),
                    });
                }
                validate_backup_tree_bounds(depth, true, *seen)?;
                idx += 1;
                *seen += 1;
                let cname = String::from_utf16_lossy(&cbuf[..clen as usize]);
                let cw: Vec<u16> = cname.encode_utf16().chain(std::iter::once(0)).collect();
                let mut ch = HKEY::default();
                let orc = unsafe {
                    RegOpenKeyExW(
                        hkey,
                        PCWSTR(cw.as_ptr()),
                        Some(0),
                        KEY_READ | REG_SAM_FLAGS(wow),
                        &mut ch,
                    )
                };
                if orc != ERROR_SUCCESS {
                    return Err(CoreError::Win32 {
                        api: "RegOpenKeyExW",
                        code: orc.0,
                        message: "存在无权读取的子键，已中止删除以防备份不全".to_string(),
                    });
                }
                let cg = KeyGuard(ch);
                verify_subtree_within_backup_bounds(cg.0, depth + 1, wow, seen)?;
            }
            Ok(())
        }
        let to_wide = |s: &str| s.encode_utf16().chain(std::iter::once(0)).collect::<Vec<u16>>();

        if let Some(ref val_name) = item.value_name {
            if val_name.trim().is_empty() {
                return Err(CoreError::ProtectedTarget {
                    target: item.subkey.clone(),
                    reason: "值名为空，拒绝删除".to_string(),
                });
            }
            let sw = to_wide(&item.subkey);
            let mut h = HKEY::default();
            let rc = unsafe {
                RegOpenKeyExW(
                    root,
                    PCWSTR(sw.as_ptr()),
                    Some(0),
                    KEY_SET_VALUE | REG_SAM_FLAGS(wow),
                    &mut h,
                )
            };
            if rc != ERROR_SUCCESS {
                return Err(CoreError::Win32 {
                    api: "RegOpenKeyExW",
                    code: rc.0,
                    message: format!("打开键「{}」失败，无法删除值", item.subkey),
                });
            }
            let guard = KeyGuard(h);
            let vw = to_wide(val_name);
            let drc = unsafe { RegDeleteValueW(guard.0, PCWSTR(vw.as_ptr())) };
            if drc != ERROR_SUCCESS {
                return Err(CoreError::Win32 {
                    api: "RegDeleteValueW",
                    code: drc.0,
                    message: format!("删除值「{val_name}」失败"),
                });
            }
            return Ok(());
        }

        // Hard guard: never invoke RegDeleteTreeW on Run/RunOnce, MuiCache, or AppCompat.
        if matches!(
            item.kind,
            DeepRegistryLeftoverKind::RunEntry
                | DeepRegistryLeftoverKind::MuiCache
                | DeepRegistryLeftoverKind::AppCompat
        ) {
            return Err(CoreError::ProtectedTarget {
                target: item.subkey.clone(),
                reason: "严禁整键删除启动项、界面缓存或兼容性配置键".to_string(),
            });
        }

        let trimmed = item.subkey.trim_matches('\\');
        let sw_check = to_wide(trimmed);
        let mut hcheck = HKEY::default();
        let crc = unsafe {
            RegOpenKeyExW(
                root,
                PCWSTR(sw_check.as_ptr()),
                Some(0),
                KEY_READ | REG_SAM_FLAGS(wow),
                &mut hcheck,
            )
        };
        if crc != ERROR_SUCCESS {
            return Err(CoreError::Win32 {
                api: "RegOpenKeyExW",
                code: crc.0,
                message: format!("无法复核待删键「{trimmed}」，已中止删除"),
            });
        }
        {
            let check_guard = KeyGuard(hcheck);
            let mut seen = 0usize;
            verify_subtree_within_backup_bounds(check_guard.0, 0, wow, &mut seen)?;
        }

        let (parent, child) = trimmed
            .rsplit_once('\\')
            .ok_or_else(|| CoreError::ProtectedTarget {
                target: item.subkey.clone(),
                reason: "拒绝删除顶层注册表键".to_string(),
            })?;
        let pw = to_wide(parent);
        let mut hp = HKEY::default();
        let rc = unsafe {
            RegOpenKeyExW(
                root,
                PCWSTR(pw.as_ptr()),
                Some(0),
                KEY_WRITE | REG_SAM_FLAGS(wow),
                &mut hp,
            )
        };
        if rc != ERROR_SUCCESS {
            return Err(CoreError::Win32 {
                api: "RegOpenKeyExW",
                code: rc.0,
                message: format!("打开父键「{parent}」失败"),
            });
        }
        let guard = KeyGuard(hp);
        let cw = to_wide(child);
        let drc = unsafe { RegDeleteTreeW(guard.0, PCWSTR(cw.as_ptr())) };
        if drc != ERROR_SUCCESS {
            return Err(CoreError::Win32 {
                api: "RegDeleteTreeW",
                code: drc.0,
                message: format!("删除残留子键「{child}」失败"),
            });
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::progress::NoopProgressReporter;
    use crate::safety::MapEnvProvider;
    use crate::uninstaller::{
        DeepRegistrySubkeyBackup, InstallerType, MockPostUninstallRegistryScanner,
    };

    fn make_app(id: &str, name: &str, publisher: Option<&str>, loc: Option<PathBuf>) -> InstalledApp {
        InstalledApp {
            id: id.to_string(),
            display_name: name.to_string(),
            display_version: Some("1.0".to_string()),
            publisher: publisher.map(str::to_string),
            install_location: loc,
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
        }
    }

    fn write_test_lnk_with_ansi_target(path: &Path, base: &str, suffix: &str) {
        let clsid: [u8; 16] = [
            0x01, 0x14, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x46,
        ];
        let mut base_b = base.as_bytes().to_vec();
        base_b.push(0);
        let mut suf_b = suffix.as_bytes().to_vec();
        suf_b.push(0);
        let li_hdr_size = 28u32;
        let base_off = li_hdr_size;
        let suffix_off = base_off + base_b.len() as u32;
        let li_size = suffix_off + suf_b.len() as u32;
        let mut ok = vec![0u8; 76 + li_size as usize];
        ok[0..4].copy_from_slice(&0x4Cu32.to_le_bytes());
        ok[4..20].copy_from_slice(&clsid);
        ok[20..24].copy_from_slice(&0x02u32.to_le_bytes());
        ok[76..80].copy_from_slice(&li_size.to_le_bytes());
        ok[80..84].copy_from_slice(&li_hdr_size.to_le_bytes());
        ok[84..88].copy_from_slice(&1u32.to_le_bytes());
        ok[76 + 16..76 + 20].copy_from_slice(&base_off.to_le_bytes());
        ok[76 + 24..76 + 28].copy_from_slice(&suffix_off.to_le_bytes());
        ok[76 + base_off as usize..76 + base_off as usize + base_b.len()].copy_from_slice(&base_b);
        ok[76 + suffix_off as usize..76 + suffix_off as usize + suf_b.len()]
            .copy_from_slice(&suf_b);
        fs::write(path, &ok).unwrap();
    }

    #[test]
    fn normalizes_app_and_publisher_names_for_exact_matching() {
        assert_eq!(
            normalize_app_name_tokens("DemoBrowser 128.0.1 (x64 en-US)"),
            "DemoBrowser"
        );
        assert_eq!(normalize_app_name_tokens("SampleTool v2.1.0 arm64"), "SampleTool");
        assert_eq!(
            normalize_app_name_tokens("AcmeArchiver 9.4.1 (x64)"),
            "AcmeArchiver"
        );
        assert_eq!(
            normalize_app_name_tokens("Northwind Studio v3.2.0 (zh-CN)"),
            "Northwind Studio"
        );
        assert_eq!(normalize_publisher_name("DemoCorp Technologies Inc."), "DemoCorp");
        assert_eq!(normalize_publisher_name("Sample Software LLC"), "Sample");
        assert_eq!(normalize_publisher_name("Acme Corp."), "Acme");
        assert_eq!(normalize_publisher_name("Software"), "Software");

        let dir = tempfile::tempdir().unwrap();
        let profile = dir.path().join("Profile");
        let local = profile.join("AppData").join("Local");
        let exact_pub_app = local.join("DemoVendor").join("Reader");
        let partial_noise = local.join("DemoVendor").join("ReaderPro");
        fs::create_dir_all(exact_pub_app.join("Cache")).unwrap();
        fs::create_dir_all(partial_noise.join("Cache")).unwrap();
        fs::write(exact_pub_app.join("Cache").join("c.bin"), vec![1u8; 32]).unwrap();
        fs::write(partial_noise.join("Cache").join("n.bin"), vec![1u8; 32]).unwrap();

        let mut env = MapEnvProvider::new();
        env.insert("USERPROFILE", profile.to_string_lossy().into_owned())
            .insert("LOCALAPPDATA", local.to_string_lossy().into_owned());
        let app = make_app(
            "hklm:64:Reader",
            "DemoVendor Reader 2.3.1 (64-bit)",
            Some("DemoVendor Corporation"),
            None,
        );
        let far_future = unix_timestamp_secs() + 30 * 86_400;
        let rep = scan_post_uninstall_leftovers_with_context(
            &app,
            &[],
            &env,
            &MockPostUninstallRegistryScanner::default(),
            &CancelToken::new(),
            &NoopProgressReporter,
            &[],
            far_future,
        )
        .unwrap();
        assert!(rep
            .file_items
            .iter()
            .any(|f| f.path == exact_pub_app.join("Cache")
                && f.evidence_kind == Some(LeftoverEvidenceKind::PublisherAndApp)));
        // Substring noise (`ReaderPro`) must NEVER match `Reader`.
        assert!(!rep.file_items.iter().any(|f| f.path.starts_with(&partial_noise)));
    }

    #[test]
    fn scans_locallow_programs_public_desktop_and_all_broken_start_menu_dir() {
        let dir = tempfile::tempdir().unwrap();
        let profile = dir.path().join("Profile");
        let local = profile.join("AppData").join("Local");
        let roaming = profile.join("AppData").join("Roaming");
        let locallow = profile.join("AppData").join("LocalLow");
        let programs = local.join("Programs");
        let pub_dir = dir.path().join("Public");
        let install_dir = dir.path().join("Removed").join("WidgetApp");
        let sm_dir = roaming
            .join("Microsoft")
            .join("Windows")
            .join("Start Menu")
            .join("Programs")
            .join("WidgetApp");

        for p in [
            &locallow.join("WidgetApp").join("Cache"),
            &programs.join("WidgetApp").join("Cache"),
            &pub_dir.join("Desktop"),
            &sm_dir,
        ] {
            fs::create_dir_all(p).unwrap();
        }
        fs::write(locallow.join("WidgetApp").join("Cache").join("a.tmp"), vec![1u8; 16]).unwrap();
        fs::write(programs.join("WidgetApp").join("Cache").join("b.tmp"), vec![1u8; 16]).unwrap();
        write_test_lnk_with_ansi_target(
            &pub_dir.join("Desktop").join("Widget.lnk"),
            &install_dir.to_string_lossy(),
            "widget.exe",
        );
        write_test_lnk_with_ansi_target(
            &sm_dir.join("Widget.lnk"),
            &install_dir.to_string_lossy(),
            "widget.exe",
        );

        let mut env = MapEnvProvider::new();
        env.insert("USERPROFILE", profile.to_string_lossy().into_owned())
            .insert("LOCALAPPDATA", local.to_string_lossy().into_owned())
            .insert("APPDATA", roaming.to_string_lossy().into_owned())
            .insert("PUBLIC", pub_dir.to_string_lossy().into_owned());

        let app = make_app("hklm:64:WidgetApp", "WidgetApp", None, Some(install_dir));
        let rep = scan_post_uninstall_leftovers_with_context(
            &app,
            &[],
            &env,
            &MockPostUninstallRegistryScanner::default(),
            &CancelToken::new(),
            &NoopProgressReporter,
            &[],
            unix_timestamp_secs() + 30 * 86_400,
        )
        .unwrap();

        assert!(rep
            .file_items
            .iter()
            .any(|f| f.path == locallow.join("WidgetApp").join("Cache")));
        assert!(rep
            .file_items
            .iter()
            .any(|f| f.path == programs.join("WidgetApp").join("Cache")));
        assert!(rep
            .file_items
            .iter()
            .any(|f| f.path == pub_dir.join("Desktop").join("Widget.lnk")
                && f.evidence_kind == Some(LeftoverEvidenceKind::BrokenShortcut)));
        assert!(rep
            .file_items
            .iter()
            .any(|f| f.path == sm_dir
                && f.kind == DeepFileLeftoverKind::EmptyDir
                && f.evidence_kind == Some(LeftoverEvidenceKind::BrokenShortcut)));
    }

    #[test]
    fn triple_guards_downgrade_documents_recent_edits_active_procs_and_inferred_dirs() {
        let dir = tempfile::tempdir().unwrap();
        let profile = dir.path().join("Profile");
        let local = profile.join("AppData").join("Local");
        let inst_with_docs = dir.path().join("Apps").join("DocSuite");
        let inst_with_proc = dir.path().join("Apps").join("LiveSuite");
        let inst_inferred = dir.path().join("Apps").join("InferredSuite");
        let recent_data = local.join("DocSuite");

        for p in [&inst_with_docs, &inst_with_proc, &inst_inferred, &recent_data] {
            fs::create_dir_all(p).unwrap();
        }
        fs::write(inst_with_docs.join("notes.xlsx"), b"xlsx").unwrap();
        fs::write(inst_with_docs.join("archive.sqlite"), b"sqlite").unwrap();
        fs::write(inst_with_docs.join("song.flac"), b"flac").unwrap();
        fs::write(inst_with_proc.join("worker.exe"), b"exe").unwrap();
        fs::write(inst_inferred.join("old.dll"), b"dll").unwrap();
        fs::write(recent_data.join("state.ini"), b"ini").unwrap();

        let mut env = MapEnvProvider::new();
        env.insert("USERPROFILE", profile.to_string_lossy().into_owned())
            .insert("LOCALAPPDATA", local.to_string_lossy().into_owned());
        let now = unix_timestamp_secs();

        // 1. User-data files force Questionable even on native InstallLocation.
        let doc_app = make_app("hklm:64:DocSuite", "DocSuite", None, Some(inst_with_docs.clone()));
        let rep_doc = scan_post_uninstall_leftovers_with_context(
            &doc_app,
            &[],
            &env,
            &MockPostUninstallRegistryScanner::default(),
            &CancelToken::new(),
            &NoopProgressReporter,
            &[],
            now,
        )
        .unwrap();
        let doc_item = rep_doc
            .file_items
            .iter()
            .find(|f| f.path == inst_with_docs)
            .unwrap();
        assert_eq!(doc_item.document_count, 3);
        assert_eq!(doc_item.confidence, LeftoverConfidence::Questionable);
        assert!(doc_item.evidence_detail.contains("内含 3 个文档文件"));
        assert!(!doc_item.default_selected);

        // Name-matched non-cache directory modified < 7 days ago notes recency.
        let recent_item = rep_doc
            .file_items
            .iter()
            .find(|f| f.path == recent_data)
            .unwrap();
        assert_eq!(recent_item.confidence, LeftoverConfidence::Questionable);
        assert!(recent_item.evidence_detail.contains("近 7 天内有修改记录"));

        // 2. Active process running inside directory forces Questionable.
        let proc_app = make_app("hklm:64:LiveSuite", "LiveSuite", None, Some(inst_with_proc.clone()));
        let active_img = normalize_windows_like_path(&inst_with_proc.join("worker.exe").to_string_lossy())
            .to_ascii_lowercase();
        let rep_proc = scan_post_uninstall_leftovers_with_context(
            &proc_app,
            &[],
            &env,
            &MockPostUninstallRegistryScanner::default(),
            &CancelToken::new(),
            &NoopProgressReporter,
            &[("worker.exe".to_string(), active_img)],
            now,
        )
        .unwrap();
        let proc_item = rep_proc
            .file_items
            .iter()
            .find(|f| f.path == inst_with_proc)
            .unwrap();
        assert_eq!(proc_item.confidence, LeftoverConfidence::Questionable);
        assert_eq!(proc_item.active_process_names, vec!["worker.exe"]);
        assert!(proc_item.evidence_detail.contains("目录内仍有进程正在运行"));

        // 3. Inferred install dir caps at High (not auto-selected) with `InferredInstallDir`.
        let mut inf_app = make_app(
            "hklm:64:InferredSuite",
            "InferredSuite",
            None,
            Some(inst_inferred.clone()),
        );
        inf_app.install_location_inferred = true;
        let rep_inf = scan_post_uninstall_leftovers_with_context(
            &inf_app,
            &[],
            &env,
            &MockPostUninstallRegistryScanner::default(),
            &CancelToken::new(),
            &NoopProgressReporter,
            &[],
            now,
        )
        .unwrap();
        let inf_item = rep_inf
            .file_items
            .iter()
            .find(|f| f.path == inst_inferred)
            .unwrap();
        assert_eq!(inf_item.confidence, LeftoverConfidence::High);
        assert!(!inf_item.default_selected);
        assert_eq!(inf_item.evidence_kind, Some(LeftoverEvidenceKind::InferredInstallDir));
    }

    #[test]
    fn leftover_preview_never_auto_checks_user_config_or_documents() {
        let dir = tempfile::tempdir().unwrap();
        let profile = dir.path().join("Profile");
        let local = profile.join("AppData").join("Local");
        let roaming = profile.join("AppData").join("Roaming");
        let docs = profile.join("Documents").join("SampleApp");
        let install = dir.path().join("Apps").join("SampleApp");
        let cache = local.join("SampleApp").join("Cache");
        let roaming_cfg = roaming.join("SampleApp");

        for p in [&install, &cache, &roaming_cfg, &docs] {
            fs::create_dir_all(p).unwrap();
        }

        let mut env = MapEnvProvider::new();
        env.insert("USERPROFILE", profile.to_string_lossy().into_owned())
            .insert("LOCALAPPDATA", local.to_string_lossy().into_owned())
            .insert("APPDATA", roaming.to_string_lossy().into_owned());

        let app = make_app("hkcu:64:SampleApp", "SampleApp", Some("Sample"), Some(install));
        let leftovers = preview_leftovers_with_env(&app, &env);
        assert!(!leftovers.is_empty());
        for entry in &leftovers {
            if matches!(
                entry.kind,
                LeftoverKind::UserConfig | LeftoverKind::UserDocuments
            ) {
                assert!(!entry.recommended_delete);
            }
        }
        assert!(leftovers
            .iter()
            .any(|e| e.kind == LeftoverKind::UserDocuments && !e.recommended_delete));
        assert!(leftovers
            .iter()
            .any(|e| e.kind == LeftoverKind::InstallDirectory && e.recommended_delete));
    }

    #[test]
    fn post_uninstall_leftover_tiers_shared_guard_and_backup_tx() {
        let dir = tempfile::tempdir().unwrap();
        let profile = dir.path().join("Profile");
        let local = profile.join("AppData").join("Local");
        let install_dir = dir.path().join("Apps").join("SampleSuite");
        let cache_dir = local.join("SampleSuite").join("Cache");
        let shared_pub_dir = local.join("Tencent");
        fs::create_dir_all(&install_dir).unwrap();
        fs::create_dir_all(&cache_dir).unwrap();
        fs::create_dir_all(&shared_pub_dir).unwrap();
        fs::write(install_dir.join("left.dll"), vec![1u8; 100]).unwrap();
        fs::write(cache_dir.join("c.tmp"), vec![2u8; 50]).unwrap();
        fs::write(local.join("SampleSuite").join("cfg.ini"), vec![3u8; 25]).unwrap();
        fs::write(shared_pub_dir.join("shared.dat"), vec![4u8; 10]).unwrap();

        let mut env = MapEnvProvider::new();
        env.insert("USERPROFILE", profile.to_string_lossy().into_owned())
            .insert("LOCALAPPDATA", local.to_string_lossy().into_owned())
            .insert(
                "APPDATA",
                profile
                    .join("AppData")
                    .join("Roaming")
                    .to_string_lossy()
                    .into_owned(),
            )
            .insert(
                "PROGRAMDATA",
                dir.path().join("ProgramData").to_string_lossy().into_owned(),
            );

        let mut app = make_app(
            "hklm:64:SampleSuite",
            "SampleSuite",
            Some("Tencent"),
            Some(install_dir.clone()),
        );
        app.uninstall_string = Some(install_dir.join("uninst.exe").to_string_lossy().into_owned());

        let stale_reg = DeepRegistryLeftover {
            id: "reg:uninst:SampleSuite".to_string(),
            hive: RegistryHive::Hklm,
            view: RegistryView::Wow64_64,
            subkey: r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\SampleSuite".to_string(),
            value_name: None,
            kind: DeepRegistryLeftoverKind::UninstallKey,
            confidence: LeftoverConfidence::VeryHigh,
            risk_note_zh: "残留卸载键".to_string(),
            default_visible: true,
            default_selected: true,
            allow_select_all: true,
            backup_values: vec![(
                Some("DisplayName".to_string()),
                RegistryBackupValue::String("SampleSuite".to_string()),
            )],
            backup_subkeys: Vec::new(),
            evidence_kind: None,
            evidence_detail: String::new(),
        };
        let reg_mock = MockPostUninstallRegistryScanner {
            items: vec![stale_reg.clone()],
            ..Default::default()
        };

        let rep = scan_post_uninstall_leftovers_with_context(
            &app,
            &[],
            &env,
            &reg_mock,
            &CancelToken::new(),
            &NoopProgressReporter,
            &[],
            unix_timestamp_secs() + 30 * 86_400,
        )
        .unwrap();
        let inst = rep
            .file_items
            .iter()
            .find(|f| f.kind == DeepFileLeftoverKind::InstallDir)
            .unwrap();
        assert_eq!(inst.confidence, LeftoverConfidence::VeryHigh);
        assert_eq!(inst.evidence_kind, Some(LeftoverEvidenceKind::InstallLocation));
        assert!(inst.default_selected);

        let cache = rep
            .file_items
            .iter()
            .find(|f| f.kind == DeepFileLeftoverKind::AppDataCache)
            .unwrap();
        assert_eq!(cache.confidence, LeftoverConfidence::High);

        let cfg = rep
            .file_items
            .iter()
            .find(|f| f.path == local.join("SampleSuite"))
            .unwrap();
        assert_eq!(cfg.confidence, LeftoverConfidence::Questionable);
        assert!(!cfg.default_visible);
        assert!(!cfg.allow_select_all);

        let pub_dir = rep
            .file_items
            .iter()
            .find(|f| f.path == shared_pub_dir)
            .unwrap();
        assert_eq!(pub_dir.confidence, LeftoverConfidence::Low);
        assert!(!pub_dir.default_visible);
        assert!(!pub_dir.allow_select_all);

        // Shared InstallLocation must never be flagged.
        let sibling = make_app(
            "hklm:64:Sibling",
            "Sibling",
            Some("Tencent"),
            Some(install_dir.clone()),
        );
        let shared_rep = scan_post_uninstall_leftovers_with_context(
            &app,
            &[sibling],
            &env,
            &reg_mock,
            &CancelToken::new(),
            &NoopProgressReporter,
            &[],
            unix_timestamp_secs() + 30 * 86_400,
        )
        .unwrap();
        assert!(!shared_rep
            .file_items
            .iter()
            .any(|f| f.kind == DeepFileLeftoverKind::InstallDir));

        // Backup failure aborts deletion.
        let bad_backup = dir.path().join("dir_blocks_reg.reg");
        fs::create_dir_all(&bad_backup).unwrap();
        let deleter = crate::cleaner::ScopedPermanentDeleter::new(dir.path().to_path_buf()).unwrap();
        assert!(clean_post_uninstall_leftovers_with_backup(
            &[],
            std::slice::from_ref(&stale_reg),
            false,
            Some(&bad_backup),
            &deleter,
            &reg_mock,
            &env,
            &CancelToken::new(),
        )
        .is_err());
        assert_eq!(reg_mock.deleted_count(), 0);

        // Low-confidence item rejected unless allow_low_confidence == true.
        let low_res = clean_post_uninstall_leftovers_with_backup(
            std::slice::from_ref(pub_dir),
            &[],
            false,
            None,
            &deleter,
            &reg_mock,
            &env,
            &CancelToken::new(),
        )
        .unwrap();
        assert_eq!(low_res.deleted_files, 0);
        assert_eq!(low_res.failed_files.len(), 1);
        assert!(shared_pub_dir.is_dir());

        // Valid backup succeeds.
        let good_backup = dir.path().join("leftover.reg");
        let ok_res = clean_post_uninstall_leftovers_with_backup(
            std::slice::from_ref(inst),
            &[stale_reg],
            false,
            Some(&good_backup),
            &deleter,
            &reg_mock,
            &env,
            &CancelToken::new(),
        )
        .unwrap();
        assert_eq!(ok_res.deleted_registry_keys, 1);
        assert_eq!(reg_mock.deleted_count(), 1);
        assert!(good_backup.is_file());
        assert_eq!(ok_res.deleted_files, 1);
        assert!(!install_dir.exists());
    }

    #[test]
    fn lnk_parser_rejects_overflow_and_joins_common_path_suffix() {
        let dir = tempfile::tempdir().unwrap();
        let clsid: [u8; 16] = [
            0x01, 0x14, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x46,
        ];
        let mut bad = vec![0u8; 76 + 32];
        bad[0..4].copy_from_slice(&0x4Cu32.to_le_bytes());
        bad[4..20].copy_from_slice(&clsid);
        bad[20..24].copy_from_slice(&0x02u32.to_le_bytes());
        bad[76..80].copy_from_slice(&32u32.to_le_bytes());
        bad[80..84].copy_from_slice(&28u32.to_le_bytes());
        bad[84..88].copy_from_slice(&1u32.to_le_bytes());
        bad[92..96].copy_from_slice(&0xFFFF_FFF0u32.to_le_bytes());
        let bad_path = dir.path().join("bad.lnk");
        fs::write(&bad_path, &bad).unwrap();
        assert!(extract_lnk_target_path(&bad_path).is_none());

        let ok_path = dir.path().join("ok.lnk");
        write_test_lnk_with_ansi_target(&ok_path, r"C:\Apps\Demo", r"bin\app.exe");
        assert_eq!(
            extract_lnk_target_path(&ok_path),
            Some(PathBuf::from(r"C:\Apps\Demo\bin\app.exe"))
        );

        let env_lnk = dir.path().join("env.lnk");
        write_test_lnk_with_ansi_target(&env_lnk, r"%CUSTOMROOT%\Demo", r"app.exe");
        let mut env = MapEnvProvider::new();
        env.insert("CUSTOMROOT", r"D:\Programs");
        assert_eq!(
            extract_lnk_target_path_with_env(&env_lnk, &env),
            Some(PathBuf::from(r"D:\Programs\Demo\app.exe"))
        );
    }

    #[test]
    fn shared_location_blocks_quoted_and_uninstall_string_siblings() {
        let dir = tempfile::tempdir().unwrap();
        let suite_dir = dir.path().join("Apps").join("Suite");
        fs::create_dir_all(&suite_dir).unwrap();
        let safety = SafetyContext::from_env(&MapEnvProvider::new());
        let quoted_loc = PathBuf::from(format!("\"{}\"", suite_dir.display()));

        let mut sibling_via_uninst =
            make_app("hklm:64:Sib", "SiblingApp", None, None);
        sibling_via_uninst.uninstall_string = Some(format!(
            "\"{}\" /S",
            suite_dir.join("sib_uninst.exe").display()
        ));
        assert!(!is_exclusive_install_location(
            &quoted_loc,
            &[sibling_via_uninst],
            &safety
        ));
    }

    #[test]
    fn registry_whitelist_enforces_runonce_appcompat_value_names_and_recursive_backup() {
        assert!(validate_registry_leftover_for_delete(
            DeepRegistryLeftoverKind::RunEntry,
            r"Software\Microsoft\Windows\CurrentVersion\RunOnce",
            None
        )
        .is_err());
        assert!(validate_registry_leftover_for_delete(
            DeepRegistryLeftoverKind::AppCompat,
            r"Software\Microsoft\Windows NT\CurrentVersion\AppCompatFlags\Layers",
            Some("  ")
        )
        .is_err());
        assert!(validate_registry_leftover_for_delete(
            DeepRegistryLeftoverKind::AppCompat,
            r"Software\Microsoft\Windows NT\CurrentVersion\AppCompatFlags\Layers",
            Some(r"C:\Apps\Demo\app.exe")
        )
        .is_ok());
        assert!(validate_registry_leftover_for_delete(
            DeepRegistryLeftoverKind::UninstallKey,
            r"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\DemoApp",
            None
        )
        .is_ok());
        for blocked in [
            r"SOFTWARE\Classes",
            r"SOFTWARE\Classes\txtfile",
            r"SOFTWARE\Policies\Demo",
            r"SOFTWARE\WOW6432Node",
            r"SOFTWARE\Microsoft\Windows NT\CurrentVersion",
            r"SOFTWARE\Microsoft\Windows Defender",
            r"SOFTWARE\Microsoft\.NETFramework",
            r"SOFTWARE\Microsoft",
            r"SOFTWARE\Google",
        ] {
            assert!(
                !is_safe_leftover_registry_subkey(DeepRegistryLeftoverKind::SoftwareKey, blocked),
                "expected blacklist block for {blocked}"
            );
        }

        let dir = tempfile::tempdir().unwrap();
        let reg_item = DeepRegistryLeftover {
            id: "reg:nested".to_string(),
            hive: RegistryHive::Hklm,
            view: RegistryView::Wow64_32,
            subkey: r"SOFTWARE\DemoVendor\OldApp".to_string(),
            value_name: None,
            kind: DeepRegistryLeftoverKind::SoftwareKey,
            confidence: LeftoverConfidence::High,
            risk_note_zh: "nested".to_string(),
            default_visible: true,
            default_selected: true,
            allow_select_all: true,
            backup_values: Vec::new(),
            backup_subkeys: vec![DeepRegistrySubkeyBackup {
                relative_subkey: "Child".to_string(),
                values: vec![(Some("Count".to_string()), RegistryBackupValue::Qword(42))],
            }],
            evidence_kind: None,
            evidence_detail: String::new(),
        };
        let reg_mock = MockPostUninstallRegistryScanner::default();
        let deleter = crate::cleaner::ScopedPermanentDeleter::new(dir.path().to_path_buf()).unwrap();
        let backup_path = dir.path().join("nested.reg");
        let rep = clean_post_uninstall_leftovers_with_backup(
            &[],
            &[reg_item],
            false,
            Some(&backup_path),
            &deleter,
            &reg_mock,
            &MapEnvProvider::new(),
            &CancelToken::new(),
        )
        .unwrap();
        assert_eq!(rep.deleted_registry_keys, 1);
        let raw = fs::read(&backup_path).unwrap();
        assert!(raw.starts_with(&[0xFF, 0xFE]));
        let decoded = String::from_utf16_lossy(
            &raw[2..]
                .as_chunks::<2>()
                .0
                .iter()
                .map(|c| u16::from_le_bytes(*c))
                .collect::<Vec<_>>(),
        );
        assert!(decoded.contains(r"[HKEY_LOCAL_MACHINE\SOFTWARE\WOW6432Node\DemoVendor\OldApp]"));
        assert!(
            decoded.contains(r"[HKEY_LOCAL_MACHINE\SOFTWARE\WOW6432Node\DemoVendor\OldApp\Child]")
        );
        assert!(decoded.contains(r#""Count"=hex(b):2a,00,00,00,00,00,00,00"#));
        assert!(!decoded.contains("@=\"\""));
    }

    #[test]
    fn remove_dir_safe_aborts_phase1_before_deleting_sibling_when_chat_db_exists() {
        let dir = tempfile::tempdir().unwrap();
        let target = dir.path().join("mixed_leftover");
        fs::create_dir_all(&target).unwrap();
        let sibling = target.join("temp.bin");
        let chat_db = target.join("MicroMsg.db");
        fs::write(&sibling, b"keep-me").unwrap();
        fs::write(&chat_db, b"chat").unwrap();

        let safety = SafetyContext::from_env(&MapEnvProvider::new());
        let deleter = crate::cleaner::ScopedPermanentDeleter::new(dir.path().to_path_buf()).unwrap();
        let res = remove_dir_safe_with_deleter(&target, &deleter, &safety, &CancelToken::new());
        assert!(matches!(res, Err(CoreError::ProtectedTarget { .. })));
        assert!(sibling.is_file());
        assert!(chat_db.is_file());
    }

    #[test]
    fn post_uninstall_cleanup_surfaces_permission_denied_when_all_fail() {
        struct DeniedRegScanner;
        impl PostUninstallRegistryScanner for DeniedRegScanner {
            fn scan_leftover_registry(
                &self,
                _app: &InstalledApp,
                _other_installed_apps: &[InstalledApp],
            ) -> CoreResult<Vec<DeepRegistryLeftover>> {
                Ok(Vec::new())
            }
            fn delete_registry_leftover(&self, _item: &DeepRegistryLeftover) -> CoreResult<()> {
                Err(CoreError::Win32 {
                    api: "RegDeleteTreeW",
                    code: 5,
                    message: "Access is denied".to_string(),
                })
            }
        }

        let dir = tempfile::tempdir().unwrap();
        let reg_item = DeepRegistryLeftover {
            id: "reg:denied".to_string(),
            hive: RegistryHive::Hklm,
            view: RegistryView::Wow64_64,
            subkey: r"SOFTWARE\DemoVendor\DeniedApp".to_string(),
            value_name: None,
            kind: DeepRegistryLeftoverKind::SoftwareKey,
            confidence: LeftoverConfidence::High,
            risk_note_zh: "denied".to_string(),
            default_visible: true,
            default_selected: true,
            allow_select_all: true,
            backup_values: Vec::new(),
            backup_subkeys: Vec::new(),
            evidence_kind: None,
            evidence_detail: String::new(),
        };
        let deleter = crate::cleaner::ScopedPermanentDeleter::new(dir.path().to_path_buf()).unwrap();
        let err = clean_post_uninstall_leftovers_with_backup(
            &[],
            &[reg_item],
            false,
            Some(&dir.path().join("denied.reg")),
            &deleter,
            &DeniedRegScanner,
            &MapEnvProvider::new(),
            &CancelToken::new(),
        )
        .unwrap_err();
        assert_eq!(err.code(), "PERMISSION_DENIED");
    }

    #[test]
    fn short_or_generic_names_downgraded_and_colliding_apps_skipped_and_backup_bounds_fail_closed() {
        let dir = tempfile::tempdir().unwrap();
        let profile = dir.path().join("Profile");
        let local = profile.join("AppData").join("Local");
        for short_name in ["Vox", "Core", "Kit"] {
            fs::create_dir_all(local.join(short_name).join("Cache")).unwrap();
            fs::write(
                local.join(short_name).join("Cache").join("tmp.bin"),
                vec![1u8; 64],
            )
            .unwrap();
        }
        let mut env = MapEnvProvider::new();
        env.insert("USERPROFILE", profile.to_string_lossy().into_owned())
            .insert("LOCALAPPDATA", local.to_string_lossy().into_owned());
        let reg_mock = MockPostUninstallRegistryScanner::default();

        for short_name in ["Vox", "Core", "Kit"] {
            let app = make_app(&format!("hklm:64:{short_name}"), short_name, None, None);
            let rep = scan_post_uninstall_leftovers_with_context(
                &app,
                &[],
                &env,
                &reg_mock,
                &CancelToken::new(),
                &NoopProgressReporter,
                &[],
                unix_timestamp_secs() + 30 * 86_400,
            )
            .unwrap();
            assert!(
                rep.file_items
                    .iter()
                    .all(|f| f.confidence == LeftoverConfidence::Low),
                "{short_name} must never receive High confidence"
            );

            let sibling = make_app(
                &format!("hkcu:64:{short_name}_other"),
                &format!("{short_name} Desktop"),
                None,
                None,
            );
            let rep_col = scan_post_uninstall_leftovers_with_context(
                &app,
                &[sibling],
                &env,
                &reg_mock,
                &CancelToken::new(),
                &NoopProgressReporter,
                &[],
                unix_timestamp_secs() + 30 * 86_400,
            )
            .unwrap();
            assert!(rep_col.file_items.is_empty());
        }

        assert!(validate_backup_tree_bounds(MAX_BACKUP_DEPTH, true, 0).is_err());
        assert!(validate_backup_tree_bounds(0, true, MAX_BACKUP_SUBKEYS).is_err());
        assert!(validate_backup_tree_bounds(MAX_BACKUP_DEPTH, false, MAX_BACKUP_SUBKEYS).is_ok());
    }

    #[test]
    fn chinese_publishers_spaceless_prefix_collision_doc_exts_and_cache_24h_guard() {
        assert_eq!(normalize_publisher_name("腾讯科技有限公司"), "腾讯");
        assert_eq!(normalize_publisher_name("字节跳动网络有限公司"), "字节跳动");
        assert_eq!(normalize_publisher_name("金山软件有限公司"), "金山");
        for pub_name in ["网易", "腾讯", "百度", "阿里", "字节跳动", "华为", "小米", "金山"] {
            assert!(is_shared_publisher_name(pub_name), "expected shared publisher: {pub_name}");
        }

        // Scan & clean confidence contract aligned for `Software\<SharedPublisher>\<App>`.
        let conf = classify_software_publisher_app_reg_confidence("腾讯科技有限公司", "DemoApp");
        assert_eq!(conf, LeftoverConfidence::Questionable);
        let reg_item = DeepRegistryLeftover {
            id: "reg:test:shared".to_string(),
            hive: RegistryHive::Hkcu,
            view: RegistryView::Wow64_64,
            subkey: r"Software\腾讯\DemoApp".to_string(),
            value_name: None,
            kind: DeepRegistryLeftoverKind::SoftwareKey,
            confidence: conf,
            risk_note_zh: String::new(),
            default_visible: conf.default_visible(),
            default_selected: conf.default_selected(),
            allow_select_all: conf.allow_select_all(),
            backup_values: Vec::new(),
            backup_subkeys: Vec::new(),
            evidence_kind: None,
            evidence_detail: String::new(),
        };
        assert_eq!(
            recheck_registry_leftover_confidence(&reg_item),
            Ok(LeftoverConfidence::Questionable)
        );

        // Spaceless Chinese prefix collision.
        let others = vec![
            make_app("id:music", "网易云音乐", None, None),
            make_app("id:ime", "微信输入法", None, None),
        ];
        assert!(name_collides_with_other_apps("网易云", None, &others));
        assert!(name_collides_with_other_apps("微信", None, &others));
        assert!(!name_collides_with_other_apps("火绒安全", None, &others));

        // Extended document extensions.
        for ext in ["ncm", "mp3", "flac", "zip", "sqlite", "db", "md", "txt"] {
            assert!(
                is_document_file(Path::new(&format!("sample.{ext}"))),
                "expected document extension: {ext}"
            );
        }

        // 24h recency guard for AppDataCache.
        let now = 2_000_000u64;
        let fresh_cache = make_file_leftover(
            "cache:fresh".to_string(),
            PathBuf::from(r"C:\Temp\App\Cache"),
            true,
            100,
            DeepFileLeftoverKind::AppDataCache,
            LeftoverConfidence::High,
            "cache".to_string(),
            LeftoverEvidenceKind::AppNameMatch,
            "match".to_string(),
            0,
            Some(now - 3600),
            Vec::new(),
            now,
        );
        assert_eq!(fresh_cache.confidence, LeftoverConfidence::Questionable);
        assert!(fresh_cache.evidence_detail.contains("24 小时"));

        let stale_cache = make_file_leftover(
            "cache:stale".to_string(),
            PathBuf::from(r"C:\Temp\App\Cache"),
            true,
            100,
            DeepFileLeftoverKind::AppDataCache,
            LeftoverConfidence::High,
            "cache".to_string(),
            LeftoverEvidenceKind::AppNameMatch,
            "match".to_string(),
            0,
            Some(now - 2 * ONE_DAY_SECS),
            Vec::new(),
            now,
        );
        assert_eq!(stale_cache.confidence, LeftoverConfidence::High);
    }

    #[test]
    fn classifies_all_six_user_data_categories_and_mixed_case_extensions() {
        let cases: &[(&str, UserDataCategory)] = &[
            ("doc", UserDataCategory::OfficeDocument),
            ("DOCX", UserDataCategory::OfficeDocument),
            (".OdP", UserDataCategory::OfficeDocument),
            ("ods", UserDataCategory::OfficeDocument),
            ("odt", UserDataCategory::OfficeDocument),
            ("PDF", UserDataCategory::OfficeDocument),
            ("ppt", UserDataCategory::OfficeDocument),
            ("PpTx", UserDataCategory::OfficeDocument),
            ("xls", UserDataCategory::OfficeDocument),
            ("xlsx", UserDataCategory::OfficeDocument),
            ("md", UserDataCategory::PlainNotes),
            ("RTF", UserDataCategory::PlainNotes),
            ("Txt", UserDataCategory::PlainNotes),
            ("ai", UserDataCategory::DesignAndEngineering),
            ("Blend", UserDataCategory::DesignAndEngineering),
            ("DWG", UserDataCategory::DesignAndEngineering),
            ("psd", UserDataCategory::DesignAndEngineering),
            ("Sketch", UserDataCategory::DesignAndEngineering),
            ("db", UserDataCategory::LocalDatabase),
            ("MDB", UserDataCategory::LocalDatabase),
            ("sqlite", UserDataCategory::LocalDatabase),
            ("SQLITE3", UserDataCategory::LocalDatabase),
            ("7z", UserDataCategory::MediaAndArchive),
            ("FLAC", UserDataCategory::MediaAndArchive),
            ("mp3", UserDataCategory::MediaAndArchive),
            ("MP4", UserDataCategory::MediaAndArchive),
            ("ncm", UserDataCategory::MediaAndArchive),
            ("Rar", UserDataCategory::MediaAndArchive),
            ("wav", UserDataCategory::MediaAndArchive),
            ("ZIP", UserDataCategory::MediaAndArchive),
            ("kdbx", UserDataCategory::PersonalVaultAndMail),
            ("OST", UserDataCategory::PersonalVaultAndMail),
            ("Pst", UserDataCategory::PersonalVaultAndMail),
        ];
        for &(ext, expected) in cases {
            assert_eq!(
                classify_user_data_extension(ext),
                Some(expected),
                "unexpected category for extension '{ext}'"
            );
        }
        assert_eq!(classify_user_data_extension("dll"), None);
        assert_eq!(classify_user_data_extension("tmp"), None);
        assert_eq!(classify_user_data_extension(""), None);
    }

    #[test]
    fn evaluates_multi_signal_leftover_decisions_and_cjk_token_distinctiveness() {
        // Pure install location without vetoes -> VeryHigh and auto-selected.
        let clean = evaluate_leftover_decision(&LeftoverSignalSet {
            base_confidence: LeftoverConfidence::VeryHigh,
            anchors: vec![MatchAnchor::ExactInstallLocation],
            vetoes: vec![],
        });
        assert_eq!(clean.confidence, LeftoverConfidence::VeryHigh);
        assert!(clean.default_selected);
        assert_eq!(clean.evidence_kind, Some(LeftoverEvidenceKind::InstallLocation));

        // User data veto always blocks auto-select and raises to at least Questionable.
        let with_data = evaluate_leftover_decision(&LeftoverSignalSet {
            base_confidence: LeftoverConfidence::VeryHigh,
            anchors: vec![MatchAnchor::ExactInstallLocation],
            vetoes: vec![SafetyVetoReason::ContainsUserData(3)],
        });
        assert_eq!(with_data.confidence, LeftoverConfidence::Questionable);
        assert!(!with_data.default_selected);
        assert!(with_data.notes.iter().any(|n| n.contains("3 个文档文件")));

        // Shared vendor or low specificity forces Low and disables auto-select.
        let shared = evaluate_leftover_decision(&LeftoverSignalSet {
            base_confidence: LeftoverConfidence::High,
            anchors: vec![MatchAnchor::PublisherAndAppPath],
            vetoes: vec![SafetyVetoReason::SharedVendorDirectory],
        });
        assert_eq!(shared.confidence, LeftoverConfidence::Low);
        assert!(!shared.default_selected);

        let inferred = evaluate_leftover_decision(&LeftoverSignalSet {
            base_confidence: LeftoverConfidence::VeryHigh,
            anchors: vec![MatchAnchor::InferredInstallDir],
            vetoes: vec![SafetyVetoReason::InferredRootOnly],
        });
        assert_eq!(inferred.confidence, LeftoverConfidence::High);
        assert!(!inferred.default_selected);

        // Character-class token distinctiveness rules.
        assert!(!is_sufficiently_distinctive_token("Vox"));
        assert!(!is_sufficiently_distinctive_token("Core"));
        assert!(!is_sufficiently_distinctive_token("Kit"));
        assert!(!is_sufficiently_distinctive_token("工具"));
        assert!(!is_sufficiently_distinctive_token("云"));
        assert!(is_sufficiently_distinctive_token("AcmeArchiver"));
        assert!(is_sufficiently_distinctive_token("Northwind Studio"));
        assert!(is_sufficiently_distinctive_token("火绒"));
        assert!(is_sufficiently_distinctive_token("星云笔记"));

        // Spaceless Chinese vendor normalization.
        assert_eq!(normalize_publisher_name("星云信息科技有限责任公司"), "星云信息");
        assert_eq!(normalize_publisher_name("北风软件股份有限公司"), "北风");
        assert_eq!(normalize_app_name_tokens("星云笔记 2.4.0 (zh-CN)"), "星云笔记");
    }
}
