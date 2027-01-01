//! Dynamic registry readers, indirect string localization (`SHLoadIndirectString`),
//! PE version metadata extraction (`version.dll`), icon location parsing, and
//! system-binary / display-name candidate scoring helpers with zero external crate dependencies.

use std::collections::HashMap;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::safety::{normalize_windows_like_path, EnvProvider, SystemEnvProvider};

/// Snapshot of a registry key's values and child subkeys for in-memory rollback or migration.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct RegKeySnapshot {
    pub values: Vec<(Option<String>, u32, Vec<u8>)>,
    pub subkeys: Vec<(String, RegKeySnapshot)>,
}

/// Fail-closed recursive registry snapshot helper (used by Win32 impl and unit tests).
#[cfg(any(windows, test))]
pub(crate) fn snapshot_tree_with<K, FVals, FSubkeys, FOpen>(
    key: &K,
    max_depth: usize,
    read_values: &FVals,
    enum_subkeys: &FSubkeys,
    open_child: &FOpen,
) -> Result<RegKeySnapshot, u32>
where
    FVals: Fn(&K) -> Result<Vec<(Option<String>, u32, Vec<u8>)>, u32>,
    FSubkeys: Fn(&K) -> Vec<String>,
    FOpen: Fn(&K, &str) -> Result<K, u32>,
{
    let values = read_values(key)?;
    let children = enum_subkeys(key);
    let mut subkeys = Vec::with_capacity(children.len());
    if !children.is_empty() {
        if max_depth == 0 {
            // Refuse silent truncation when nested child subkeys exist beyond max_depth.
            return Err(234); // ERROR_MORE_DATA
        }
        for child in children {
            let child_key = open_child(key, &child)?;
            let child_snap =
                snapshot_tree_with(&child_key, max_depth - 1, read_values, enum_subkeys, open_child)?;
            subkeys.push((child, child_snap));
        }
    }
    Ok(RegKeySnapshot { values, subkeys })
}

/// Error returned when recreating a registry key snapshot tree.
#[cfg(any(windows, test))]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct RegTreeWriteError {
    pub code: u32,
    pub created_new: bool,
}

/// Writes a `RegKeySnapshot` beneath `parent\\child_name` using `create_child`/`set_value`/`delete_child`.
/// Drops the newly opened child handle before deleting a half-written key on error.
/// When `overwrite_existing` is `false` and the child already exists, returns `Ok(false)` without mutating it.
#[cfg(any(windows, test))]
pub(crate) fn write_tree_with<P, K, FCreate, FSetVal, FDelete>(
    parent: &P,
    child_name: &str,
    snapshot: &RegKeySnapshot,
    overwrite_existing: bool,
    create_child: &FCreate,
    set_value: &FSetVal,
    delete_child: &FDelete,
) -> Result<bool, RegTreeWriteError>
where
    FCreate: Fn(&P, &str) -> Result<(K, bool), u32>,
    FSetVal: Fn(&K, Option<&str>, u32, &[u8]) -> Result<(), u32>,
    FDelete: Fn(&P, &str),
    K: std::ops::Deref<Target = P>,
{
    let (child_key, created_new) = create_child(parent, child_name).map_err(|code| RegTreeWriteError {
        code,
        created_new: false,
    })?;
    if !created_new && !overwrite_existing {
        drop(child_key);
        return Ok(false);
    }

    let write_res: Result<(), u32> = (|| {
        for (name_opt, vtype_raw, bytes) in &snapshot.values {
            set_value(&child_key, name_opt.as_deref(), *vtype_raw, bytes)?;
        }
        for (sub_name, sub_snap) in &snapshot.subkeys {
            let _ = write_tree_with(
                &*child_key,
                sub_name,
                sub_snap,
                true,
                create_child,
                set_value,
                delete_child,
            )
            .map_err(|e| e.code)?;
        }
        Ok(())
    })();

    if let Err(code) = write_res {
        drop(child_key);
        if created_new {
            delete_child(parent, child_name);
        }
        return Err(RegTreeWriteError { code, created_new });
    }
    Ok(created_new)
}

/// Maximum byte size allocated when dynamically growing string registry reads.
pub(crate) const MAX_REG_STRING_BYTES: usize = 64 * 1024;

/// Maximum byte size allocated when snapshotting arbitrary registry values for rollback/migration.
pub(crate) const MAX_REG_VALUE_BYTES: usize = 2 * 1024 * 1024;

/// Returns `true` for empty, UNC, device, or NT object paths that must never be probed synchronously.
pub(crate) fn is_unc_or_device_path(path: &Path) -> bool {
    if path.as_os_str().is_empty() {
        return true;
    }
    let raw = path.to_string_lossy().replace('/', "\\");
    if raw.starts_with(r"\\?\UNC\") || raw.starts_with(r"\\.\") || raw.starts_with(r"\??\") {
        return true;
    }
    if raw.starts_with(r"\\") {
        let Some(rest) = raw.strip_prefix(r"\\?\") else {
            return true;
        };
        let bytes = rest.as_bytes();
        let is_drive_long =
            bytes.len() >= 3 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' && bytes[2] == b'\\';
        if !is_drive_long {
            return true;
        }
    }
    false
}

/// Rejects UNC/device paths, symlinks, non-files, and disallowed reparse points in the target
/// or any ancestor before reading PE version info or probing icons / companion executables.
pub(crate) fn is_safe_local_pe_or_icon_path(path: &Path) -> bool {
    if is_unc_or_device_path(path) {
        return false;
    }
    let Ok(meta) = std::fs::symlink_metadata(path) else {
        return false;
    };
    if meta.file_type().is_symlink() || !meta.file_type().is_file() {
        return false;
    }
    if crate::safety::is_disallowed_reparse_point(path).unwrap_or(true)
        || crate::safety::has_disallowed_reparse_in_ancestor_chain(path).unwrap_or(true)
    {
        return false;
    }
    true
}

/// Subset of PE StringFileInfo version metadata used for display names and system classification.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct PeVersionMeta {
    pub product_name: Option<String>,
    pub file_description: Option<String>,
    pub company_name: Option<String>,
}

/// Expands `%VAR%` environment placeholders up to 4 passes via `env`, leaving unknown vars intact.
pub fn expand_env_vars_with(input: &str, env: &dyn EnvProvider) -> String {
    let mut current = input.to_string();
    for _ in 0..4 {
        let chars: Vec<char> = current.chars().collect();
        let mut out = String::with_capacity(current.len());
        let mut i = 0usize;
        let mut changed = false;
        while i < chars.len() {
            if chars[i] == '%' {
                if let Some(rel_end) = chars[i + 1..].iter().position(|&c| c == '%') {
                    let end = i + 1 + rel_end;
                    if end > i + 1 {
                        let var: String = chars[i + 1..end].iter().collect();
                        if let Some(val) = env.get_var(&var) {
                            let trimmed = val.trim();
                            if !trimmed.is_empty() {
                                out.push_str(trimmed);
                                i = end + 1;
                                changed = true;
                                continue;
                            }
                        }
                    }
                }
            }
            out.push(chars[i]);
            i += 1;
        }
        current = out;
        if !changed {
            break;
        }
    }
    current
}

/// Removes Windows accelerator / hotkey markers: strips `(&X)` / `（&X）`, unescapes `&&` to `&`,
/// drops isolated `&`, and collapses extraneous whitespace around removed parenthesized markers.
pub fn strip_mnemonic_markers(raw: &str) -> String {
    let chars: Vec<char> = raw.trim().chars().collect();
    let mut out = String::with_capacity(raw.len());
    let mut i = 0usize;
    while i < chars.len() {
        let c = chars[i];
        // Match `(&X)` or `（&X）` (with optional whitespace inside parentheses).
        if c == '(' || c == '（' {
            let close = if c == '(' { ')' } else { '）' };
            let mut j = i + 1;
            while j < chars.len() && chars[j].is_whitespace() {
                j += 1;
            }
            if j + 1 < chars.len() && chars[j] == '&' && chars[j + 1].is_ascii_alphanumeric() {
                let mut k = j + 2;
                while k < chars.len() && chars[k].is_whitespace() {
                    k += 1;
                }
                if k < chars.len() && chars[k] == close {
                    // Trim a single trailing space before `(&X)` if present.
                    if out.ends_with(' ') {
                        out.pop();
                    }
                    i = k + 1;
                    continue;
                }
            }
        }
        if c == '&' {
            if i + 1 < chars.len() && chars[i + 1] == '&' {
                out.push('&');
                i += 2;
                continue;
            }
            i += 1;
            continue;
        }
        out.push(c);
        i += 1;
    }
    out.trim().to_string()
}

/// Resolves `@module.dll,-id` indirect strings via `shlwapi!SHLoadIndirectString` and strips
/// accelerator markers. Never leaks raw `@...` resource references on failure.
pub fn resolve_indirect_string(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    if trimmed.starts_with('@') {
        let resolved = resolve_indirect_string_platform(trimmed)?;
        let cleaned = strip_mnemonic_markers(&resolved);
        return (!cleaned.is_empty() && !cleaned.starts_with('@')).then_some(cleaned);
    }
    let cleaned = strip_mnemonic_markers(trimmed);
    (!cleaned.is_empty()).then_some(cleaned)
}

#[cfg(windows)]
fn resolve_indirect_string_platform(raw: &str) -> Option<String> {
    let body = raw.trim().strip_prefix('@').unwrap_or(raw.trim()).trim().trim_matches('"');
    let body_norm = body.replace('/', "\\");
    if body_norm.starts_with(r"\\") {
        // Refuse UNC resource references to avoid synchronous network blocking.
        return None;
    }

    #[link(name = "shlwapi")]
    extern "system" {
        fn SHLoadIndirectString(
            psz_source: *const u16,
            psz_out_buf: *mut u16,
            cch_out_buf: u32,
            ppv_reserved: *mut core::ffi::c_void,
        ) -> i32;
    }

    let wide = to_wide_nul(raw);
    let mut out_buf = [0u16; 512];
    // SAFETY: `wide` is NUL-terminated; `out_buf` holds `512` UTF-16 code units; reserved is NULL.
    let hr = unsafe {
        SHLoadIndirectString(
            wide.as_ptr(),
            out_buf.as_mut_ptr(),
            out_buf.len() as u32,
            core::ptr::null_mut(),
        )
    };
    if hr != 0 {
        return None;
    }
    let len = out_buf
        .iter()
        .position(|&u| u == 0)
        .unwrap_or(out_buf.len());
    let s = String::from_utf16_lossy(&out_buf[..len]).trim().to_string();
    (!s.is_empty()).then_some(s)
}

#[cfg(not(windows))]
fn resolve_indirect_string_platform(_raw: &str) -> Option<String> {
    None
}

/// Extracts `ProductName`, `FileDescription`, and `CompanyName` from a PE file's version resource
/// using an 8-byte aligned `Vec<u64>` buffer and strict pointer bounds validation.
pub fn read_pe_version_metadata(path: &Path) -> Option<PeVersionMeta> {
    if !is_safe_local_pe_or_icon_path(path) {
        return None;
    }
    read_pe_version_metadata_platform(path)
}

#[cfg(windows)]
fn read_pe_version_metadata_platform(path: &Path) -> Option<PeVersionMeta> {
    use core::ffi::c_void;
    use core::ptr::null_mut;

    const MAX_VER_INFO_BYTES: usize = 4 * 1024 * 1024;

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

    if !is_safe_local_pe_or_icon_path(path) {
        return None;
    }
    let path_str = path.to_string_lossy();
    let wide = to_wide_nul(&path_str);
    let mut dummy_handle = 0u32;
    // SAFETY: NUL-terminated UTF-16 path and valid writable `u32`.
    let size = unsafe { GetFileVersionInfoSizeW(wide.as_ptr(), &mut dummy_handle) };
    if size == 0 || (size as usize) > MAX_VER_INFO_BYTES {
        return None;
    }

    let size_usize = size as usize;
    let mut aligned_buf: Vec<u64> = vec![0u64; size_usize.div_ceil(core::mem::size_of::<u64>())];
    let buf_bytes_len = aligned_buf.len() * core::mem::size_of::<u64>();
    // SAFETY: `aligned_buf` is writable, 8-byte aligned, and at least `size` bytes long.
    let ok = unsafe {
        GetFileVersionInfoW(
            wide.as_ptr(),
            0,
            size,
            aligned_buf.as_mut_ptr().cast(),
        )
    };
    if ok == 0 {
        return None;
    }

    let base_addr = aligned_buf.as_ptr() as usize;
    let end_addr = base_addr.checked_add(buf_bytes_len)?;

    let mut translations: Vec<(u16, u16)> = Vec::new();
    let trans_block = to_wide_nul(r"\VarFileInfo\Translation");
    let mut ptr: *mut c_void = null_mut();
    let mut byte_len = 0u32;
    // SAFETY: querying immutable read-only version block with NUL-terminated sub-block path.
    if unsafe {
        VerQueryValueW(
            aligned_buf.as_ptr().cast(),
            trans_block.as_ptr(),
            &mut ptr,
            &mut byte_len,
        )
    } != 0
        && !ptr.is_null()
        && byte_len >= 4
    {
        let p_addr = ptr as usize;
        let len_usize = byte_len as usize;
        if p_addr >= base_addr
            && p_addr
                .checked_add(len_usize)
                .is_some_and(|e| e <= end_addr)
            && p_addr.is_multiple_of(2)
        {
            let pair_count = len_usize / 4;
            // SAFETY: pointer lies within `aligned_buf`, is 2-byte aligned, and covers `pair_count * 2` u16s.
            let words = unsafe { core::slice::from_raw_parts(ptr.cast::<u16>(), pair_count * 2) };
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

    let query_field = |field: &str| -> Option<String> {
        for &(lang, cp) in &translations {
            let sub_block = to_wide_nul(&format!(r"\StringFileInfo\{lang:04x}{cp:04x}\{field}"));
            let mut val_ptr: *mut c_void = null_mut();
            let mut char_len = 0u32;
            // SAFETY: immutable version resource buffer with NUL-terminated query path.
            let found = unsafe {
                VerQueryValueW(
                    aligned_buf.as_ptr().cast(),
                    sub_block.as_ptr(),
                    &mut val_ptr,
                    &mut char_len,
                )
            };
            if found == 0 || val_ptr.is_null() || char_len == 0 {
                continue;
            }
            let p_addr = val_ptr as usize;
            let bytes_needed = (char_len as usize).checked_mul(2)?;
            if p_addr < base_addr
                || !p_addr.is_multiple_of(2)
                || p_addr
                    .checked_add(bytes_needed)
                    .is_none_or(|e| e > end_addr)
            {
                continue;
            }
            // SAFETY: bounds and UTF-16 alignment verified strictly inside `aligned_buf`.
            let units =
                unsafe { core::slice::from_raw_parts(val_ptr.cast::<u16>(), char_len as usize) };
            let trimmed_len = units.iter().position(|&u| u == 0).unwrap_or(units.len());
            let s = String::from_utf16_lossy(&units[..trimmed_len])
                .trim()
                .to_string();
            if !s.is_empty() {
                return Some(s);
            }
        }
        None
    };

    let meta = PeVersionMeta {
        product_name: query_field("ProductName"),
        file_description: query_field("FileDescription"),
        company_name: query_field("CompanyName"),
    };
    if meta.product_name.is_none()
        && meta.file_description.is_none()
        && meta.company_name.is_none()
    {
        None
    } else {
        Some(meta)
    }
}

#[cfg(not(windows))]
fn read_pe_version_metadata_platform(_path: &Path) -> Option<PeVersionMeta> {
    None
}

/// Cached wrapper around `read_pe_version_metadata` to avoid repeated disk I/O for shared DLLs.
pub(crate) fn read_pe_meta_cached(
    path: &Path,
    cache: &mut HashMap<PathBuf, Option<PeVersionMeta>>,
) -> Option<PeVersionMeta> {
    if let Some(cached) = cache.get(path) {
        return cached.clone();
    }
    let loaded = read_pe_version_metadata(path);
    cache.insert(path.to_path_buf(), loaded.clone());
    loaded
}

/// Parses an Explorer icon location string (including quoted paths and negative resource IDs
/// such as `,-101` or `,-1`), expands environment variables, and resolves bare system filenames
/// (e.g. `imageres.dll`) to `<SystemRoot>\System32\<filename>`.
pub fn parse_icon_location(raw: &str) -> Option<(PathBuf, Option<i32>)> {
    parse_icon_location_with(raw, &SystemEnvProvider)
}

/// Environment-injectable variant of `parse_icon_location`.
pub fn parse_icon_location_with(raw: &str, env: &dyn EnvProvider) -> Option<(PathBuf, Option<i32>)> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    let without_at = trimmed.strip_prefix('@').unwrap_or(trimmed).trim();
    if without_at.is_empty() {
        return None;
    }

    let (raw_path, idx) = if let Some(after_quote) = without_at.strip_prefix('"') {
        let end_q = after_quote.find('"')?;
        let p = after_quote[..end_q].trim();
        let rest = after_quote[end_q + 1..].trim();
        let index = rest
            .strip_prefix(',')
            .and_then(|s| s.trim().parse::<i32>().ok());
        (p, index)
    } else if let Some(comma) = without_at.rfind(',') {
        let candidate_idx = without_at[comma + 1..].trim();
        if let Ok(parsed) = candidate_idx.parse::<i32>() {
            (without_at[..comma].trim(), Some(parsed))
        } else {
            (without_at, None)
        }
    } else {
        (without_at, None)
    };

    let cleaned_path = raw_path.trim().trim_matches('"').trim();
    if cleaned_path.is_empty() {
        return None;
    }
    let expanded = expand_env_vars_with(cleaned_path, env);
    let norm = normalize_windows_like_path(&expanded);
    if norm.trim().is_empty() {
        return None;
    }
    let resolved = complete_bare_system_filename(&norm, env);
    Some((resolved, idx))
}

/// Resolves a bare module filename (e.g. `shell32.dll` or `imageres.dll`) into `%SystemRoot%\System32\`.
pub(crate) fn complete_bare_system_filename(path_str: &str, env: &dyn EnvProvider) -> PathBuf {
    let trimmed = path_str.trim().trim_matches('"').trim();
    if !trimmed.contains('\\') && !trimmed.contains('/') && !trimmed.contains(':') {
        let sys_root = env
            .get_var("SystemRoot")
            .or_else(|| env.get_var("WINDIR"))
            .unwrap_or_else(|| r"C:\Windows".to_string());
        let root_norm = normalize_windows_like_path(&sys_root);
        return PathBuf::from(format!(r"{root_norm}\System32\{trimmed}"));
    }
    PathBuf::from(normalize_windows_like_path(trimmed))
}

/// Extracts the DLL/EXE module path referenced by an indirect string like `@shell32.dll,-30312`.
pub(crate) fn extract_indirect_module_path_with(raw: &str, env: &dyn EnvProvider) -> Option<PathBuf> {
    let trimmed = raw.trim();
    let after_at = trimmed.strip_prefix('@')?.trim();
    if after_at.is_empty() {
        return None;
    }
    let (module, _) = parse_icon_location_with(after_at, env)?;
    Some(module)
}

/// Provenance of a candidate display name evaluated for a shell menu or COM extension.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DisplayNameSource {
    BlockedLabel,
    MuiVerb,
    ClsidLocalizedString,
    ClsidInfoTip,
    HandlerDefault,
    ClsidDefault,
    PeProductName,
    PeFileDescription,
    CompanionPeProductName,
    CompanionPeFileDescription,
    KeyNameFallback,
}

impl DisplayNameSource {
    fn base_trust_score(self) -> i32 {
        match self {
            Self::MuiVerb => 100,
            Self::BlockedLabel => 95,
            Self::ClsidLocalizedString => 92,
            Self::ClsidInfoTip => 88,
            Self::PeProductName => 75,
            Self::PeFileDescription => 70,
            Self::CompanionPeProductName => 68,
            Self::CompanionPeFileDescription => 63,
            Self::HandlerDefault => 60,
            Self::ClsidDefault => 55,
            Self::KeyNameFallback => 10,
        }
    }
}

/// Minimum candidate score considered reliable enough to prefer over lower-trust fallbacks.
pub const MIN_TRUSTED_DISPLAY_NAME_SCORE: i32 = 40;

/// Scored display-name candidate produced by `score_display_name_candidate`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DisplayNameCandidate {
    pub text: String,
    pub source: DisplayNameSource,
    pub quality_score: i32,
}

/// Evaluates a raw display-name string according to its provenance, indirect localization
/// resolution, GUID/key-name duplication, placeholder COM suffixes, and readability.
///
/// Returns `None` when the text is empty or is an unresolvable `@module,-id` resource string.
pub fn score_display_name_candidate(
    raw_text: &str,
    source: DisplayNameSource,
    key_name: &str,
) -> Option<DisplayNameCandidate> {
    let trimmed = raw_text.trim();
    if trimmed.is_empty() {
        return None;
    }

    let was_indirect = trimmed.starts_with('@');
    let resolved = resolve_indirect_string(trimmed)?;
    let text = resolved.trim().to_string();
    if text.is_empty() {
        return None;
    }

    let mut score = source.base_trust_score();

    // Localized indirect strings resolved from system/app resources carry higher user-facing quality.
    if was_indirect {
        score += 12;
    }

    let stripped_name = text.strip_prefix('-').unwrap_or(&text);
    if crate::system_tools::is_valid_braced_guid(stripped_name) {
        score -= 120;
    }

    let stripped_key = key_name.trim().strip_prefix('-').unwrap_or(key_name.trim());
    if source != DisplayNameSource::KeyNameFallback
        && !stripped_key.is_empty()
        && stripped_name.eq_ignore_ascii_case(stripped_key)
    {
        score -= 45;
    }

    let lower = text.to_ascii_lowercase();
    const PLACEHOLDER_SUFFIXES: &[&str] = &[
        " class",
        " shellextension",
        " shell extension",
        "shellextension",
        "shellext",
        " contextmenu",
        " context menu",
        "contextmenu",
        " handler",
        "handler",
        " menuext",
        " shellex",
        "shell",
    ];
    let has_placeholder_suffix = PLACEHOLDER_SUFFIXES
        .iter()
        .any(|suffix| lower.ends_with(suffix));
    if has_placeholder_suffix && source != DisplayNameSource::KeyNameFallback {
        score -= 48;
    }

    const GENERIC_NOISE: &[&str] = &["application", "setup", "microsoft windows operating system"];
    if GENERIC_NOISE.contains(&lower.as_str()) || lower.contains("todo:") {
        score -= 55;
    }

    if text.chars().count() < 2 {
        score -= 30;
    } else if !has_placeholder_suffix
        && !crate::system_tools::is_valid_braced_guid(stripped_name)
        && (text.contains(' ') || !text.is_ascii())
    {
        score += 6;
    }

    Some(DisplayNameCandidate {
        text,
        source,
        quality_score: score,
    })
}

/// Picks the highest-scoring `DisplayNameCandidate`, preferring higher base trust on ties.
pub fn select_best_display_name(
    candidates: impl IntoIterator<Item = DisplayNameCandidate>,
    min_score: Option<i32>,
) -> Option<DisplayNameCandidate> {
    candidates
        .into_iter()
        .filter(|c| min_score.is_none_or(|min| c.quality_score >= min))
        .max_by(|a, b| {
            a.quality_score
                .cmp(&b.quality_score)
                .then_with(|| a.source.base_trust_score().cmp(&b.source.base_trust_score()))
        })
}

/// Returns `true` if `path` resides under a protected Windows system binary directory.
/// Intentionally applies NO exemptions for `shell32.dll`, `windows.storage.dll`, `shdocvw.dll`,
/// or `explorerframe.dll`.
pub(crate) fn is_system_binary_path_with(path: &Path, env: &dyn EnvProvider) -> bool {
    let raw = path.to_string_lossy();
    let expanded = expand_env_vars_with(&raw, env);
    let norm = normalize_windows_like_path(&expanded).to_ascii_lowercase();
    if norm.is_empty() {
        return false;
    }
    if norm.starts_with("%systemroot%\\system32\\")
        || norm.starts_with("%systemroot%\\syswow64\\")
        || norm.starts_with("%systemroot%\\winsxs\\")
        || norm.starts_with("%systemroot%\\systemapps\\")
        || norm.starts_with("%windir%\\system32\\")
        || norm.starts_with("%windir%\\syswow64\\")
        || norm.starts_with("%windir%\\winsxs\\")
        || norm.starts_with("%windir%\\systemapps\\")
        || norm.contains("\\windows\\system32\\")
        || norm.contains("\\windows\\syswow64\\")
        || norm.contains("\\windows\\winsxs\\")
        || norm.contains("\\windows\\systemapps\\")
        || norm.contains("\\program files\\windows defender\\")
        || norm.contains("\\windows defender\\")
        || norm.contains("\\program files\\windowsapps\\microsoft.windows")
        || norm.contains("\\windowsapps\\microsoft.windows")
    {
        return true;
    }
    for var in ["SystemRoot", "WINDIR"] {
        if let Some(root) = env.get_var(var) {
            let wr = normalize_windows_like_path(&root).to_ascii_lowercase();
            if norm.starts_with(&format!("{wr}\\system32\\"))
                || norm.starts_with(&format!("{wr}\\syswow64\\"))
                || norm.starts_with(&format!("{wr}\\winsxs\\"))
                || norm.starts_with(&format!("{wr}\\systemapps\\"))
                || norm == format!("{wr}\\explorer.exe")
                || norm == format!("{wr}\\regedit.exe")
            {
                return true;
            }
        }
    }
    false
}

/// Returns `true` when PE `CompanyName` mentions `Microsoft Corporation` AND the binary resides
/// under the OS Windows / SystemApps / Defender directories (does not lock user-installed tools).
pub(crate) fn is_microsoft_system_pe_with(
    path: &Path,
    pe: Option<&PeVersionMeta>,
    env: &dyn EnvProvider,
) -> bool {
    let Some(company) = pe.and_then(|m| m.company_name.as_deref()) else {
        return false;
    };
    if !company.to_ascii_lowercase().contains("microsoft corporation") {
        return false;
    }
    let raw = path.to_string_lossy();
    let expanded = expand_env_vars_with(&raw, env);
    let norm = normalize_windows_like_path(&expanded).to_ascii_lowercase();
    if norm.contains("\\windows\\")
        || norm.contains("\\program files\\windows defender\\")
        || norm.contains("\\windows defender\\")
        || norm.contains("\\program files\\windowsapps\\microsoft.windows")
        || norm.contains("\\windowsapps\\microsoft.windows")
    {
        return true;
    }
    for var in ["SystemRoot", "WINDIR"] {
        if let Some(root) = env.get_var(var) {
            let wr = normalize_windows_like_path(&root).to_ascii_lowercase();
            if norm.starts_with(&format!("{wr}\\")) {
                return true;
            }
        }
    }
    false
}

/// Notifies Windows Explorer that file/context-menu associations have changed (`SHCNE_ASSOCCHANGED`).
pub fn notify_shell_assoc_changed() {
    #[cfg(windows)]
    {
        use core::ffi::c_void;
        use core::ptr::null;

        const SHCNE_ASSOCCHANGED: i32 = 0x0800_0000;
        const SHCNF_IDLIST: u32 = 0x0000;

        #[link(name = "shell32")]
        extern "system" {
            fn SHChangeNotify(
                w_event_id: i32,
                u_flags: u32,
                dw_item1: *const c_void,
                dw_item2: *const c_void,
            );
        }

        // SAFETY: `SHCNE_ASSOCCHANGED` with `SHCNF_IDLIST` explicitly accepts NULL item pointers.
        unsafe {
            SHChangeNotify(SHCNE_ASSOCCHANGED, SHCNF_IDLIST, null(), null());
        }
    }
}

// ---------------------------------------------------------------------------
// Windows dynamic registry primitives (physical HKLM/HKCU only)
// ---------------------------------------------------------------------------

#[cfg(windows)]
pub(crate) mod win_reg {
    use std::collections::HashMap;

    use windows::core::{PCWSTR, PWSTR};
    use windows::Win32::Foundation::{
        ERROR_FILE_NOT_FOUND, ERROR_MORE_DATA, ERROR_NO_MORE_ITEMS, ERROR_SUCCESS,
    };
    use windows::Win32::System::Registry::{
        RegCloseKey, RegCreateKeyExW, RegDeleteTreeW, RegDeleteValueW, RegEnumKeyExW,
        RegEnumValueW, RegOpenKeyExW, RegQueryValueExW, RegSetValueExW, HKEY, HKEY_CURRENT_USER,
        HKEY_LOCAL_MACHINE, KEY_READ, KEY_WOW64_32KEY, KEY_WOW64_64KEY, REG_CREATED_NEW_KEY,
        REG_CREATE_KEY_DISPOSITION, REG_DWORD, REG_EXPAND_SZ, REG_OPTION_NON_VOLATILE,
        REG_SAM_FLAGS, REG_SZ, REG_VALUE_TYPE,
    };

    use super::{
        expand_env_vars_with, snapshot_tree_with, write_tree_with, RegKeySnapshot,
        RegTreeWriteError, MAX_REG_STRING_BYTES, MAX_REG_VALUE_BYTES,
    };
    use crate::models::RegistryHive;
    use crate::safety::SystemEnvProvider;

    pub(crate) struct RegKeyGuard(pub HKEY);

    impl std::ops::Deref for RegKeyGuard {
        type Target = HKEY;
        fn deref(&self) -> &Self::Target {
            &self.0
        }
    }

    impl Drop for RegKeyGuard {
        fn drop(&mut self) {
            if !self.0.is_invalid() {
                // SAFETY: exclusive owner of an open `HKEY`.
                unsafe {
                    let _ = RegCloseKey(self.0);
                }
            }
        }
    }

    /// Resolved COM CLSID metadata from `HKCU`/`HKLM` `Classes\CLSID\{GUID}` across 64/32 views.
    #[derive(Debug, Clone, Default)]
    pub(crate) struct ClsidMeta {
        pub inproc_server: Option<String>,
        pub local_server: Option<String>,
        pub default_icon: Option<String>,
        pub localized_string: Option<String>,
        pub info_tip: Option<String>,
        pub default_name: Option<String>,
    }

    pub(crate) fn to_wide_nul(s: &str) -> Vec<u16> {
        s.encode_utf16().chain(std::iter::once(0)).collect()
    }

    pub(crate) fn hkey_for_hive(hive: RegistryHive) -> Option<HKEY> {
        match hive {
            RegistryHive::Hkcu => Some(HKEY_CURRENT_USER),
            RegistryHive::Hklm => Some(HKEY_LOCAL_MACHINE),
            RegistryHive::Hkcr => None,
        }
    }

    pub(crate) fn open_reg_key(
        root: HKEY,
        subkey: &str,
        access: REG_SAM_FLAGS,
    ) -> Result<RegKeyGuard, u32> {
        let subkey_w = to_wide_nul(subkey);
        let mut hkey = HKEY::default();
        // SAFETY: NUL-terminated UTF-16 subkey path and valid output pointer.
        let rc = unsafe {
            RegOpenKeyExW(root, PCWSTR(subkey_w.as_ptr()), Some(0), access, &mut hkey)
        };
        if rc == ERROR_SUCCESS {
            Ok(RegKeyGuard(hkey))
        } else {
            Err(rc.0)
        }
    }

    pub(crate) fn create_reg_key(
        root: HKEY,
        subkey: &str,
        access: REG_SAM_FLAGS,
    ) -> Result<RegKeyGuard, u32> {
        create_reg_key_with_disposition(root, subkey, access).map(|(g, _)| g)
    }

    pub(crate) fn create_reg_key_with_disposition(
        root: HKEY,
        subkey: &str,
        access: REG_SAM_FLAGS,
    ) -> Result<(RegKeyGuard, bool), u32> {
        let subkey_w = to_wide_nul(subkey);
        let mut hkey = HKEY::default();
        let mut disp = REG_CREATE_KEY_DISPOSITION::default();
        // SAFETY: NUL-terminated UTF-16 subkey path and valid output pointers.
        let rc = unsafe {
            RegCreateKeyExW(
                root,
                PCWSTR(subkey_w.as_ptr()),
                Some(0),
                PCWSTR::null(),
                REG_OPTION_NON_VOLATILE,
                access,
                None,
                &mut hkey,
                Some(&mut disp),
            )
        };
        if rc == ERROR_SUCCESS {
            Ok((RegKeyGuard(hkey), disp == REG_CREATED_NEW_KEY))
        } else {
            Err(rc.0)
        }
    }

    pub(crate) fn delete_reg_tree(root: HKEY, subkey: Option<&str>) -> Result<(), u32> {
        let sub_w = subkey.map(to_wide_nul);
        let sub_ptr = sub_w
            .as_ref()
            .map(|v| PCWSTR(v.as_ptr()))
            .unwrap_or(PCWSTR::null());
        // SAFETY: `root` is a valid open `HKEY` and `sub_ptr` is either NULL or NUL-terminated.
        let rc = unsafe { RegDeleteTreeW(root, sub_ptr) };
        if rc == ERROR_SUCCESS || rc == ERROR_FILE_NOT_FOUND {
            Ok(())
        } else {
            Err(rc.0)
        }
    }

    /// Reads a `REG_SZ` or `REG_EXPAND_SZ` string dynamically growing up to 64 KiB on `ERROR_MORE_DATA`.
    pub(crate) fn query_reg_string(hkey: HKEY, value_name: Option<&str>) -> Option<String> {
        let name_w = value_name.map(to_wide_nul);
        let name_ptr = name_w
            .as_ref()
            .map(|v| PCWSTR(v.as_ptr()))
            .unwrap_or(PCWSTR::null());
        let mut buf = vec![0u8; 512];
        loop {
            let mut len = buf.len() as u32;
            let mut vtype = REG_VALUE_TYPE::default();
            // SAFETY: valid `HKEY`, optional NUL-terminated name, and sized output buffer.
            let rc = unsafe {
                RegQueryValueExW(
                    hkey,
                    name_ptr,
                    None,
                    Some(&mut vtype),
                    Some(buf.as_mut_ptr()),
                    Some(&mut len),
                )
            };
            if rc == ERROR_MORE_DATA {
                let target = (len as usize).max(buf.len().saturating_mul(2));
                if target > MAX_REG_STRING_BYTES || target <= buf.len() {
                    return None;
                }
                buf.resize(target, 0);
                continue;
            }
            if rc != ERROR_SUCCESS {
                return None;
            }
            if vtype != REG_SZ && vtype != REG_EXPAND_SZ {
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
            if vtype == REG_EXPAND_SZ {
                return Some(expand_env_vars_with(&raw, &SystemEnvProvider));
            }
            return Some(raw);
        }
    }

    /// Reads a `REG_DWORD` value verifying exact type and minimum 4-byte length.
    pub(crate) fn query_reg_dword(hkey: HKEY, value_name: Option<&str>) -> Option<u32> {
        let name_w = value_name.map(to_wide_nul);
        let name_ptr = name_w
            .as_ref()
            .map(|v| PCWSTR(v.as_ptr()))
            .unwrap_or(PCWSTR::null());
        let mut buf = [0u8; 4];
        let mut len = buf.len() as u32;
        let mut vtype = REG_VALUE_TYPE::default();
        // SAFETY: valid `HKEY`, optional NUL-terminated name, and 4-byte writable buffer.
        let rc = unsafe {
            RegQueryValueExW(
                hkey,
                name_ptr,
                None,
                Some(&mut vtype),
                Some(buf.as_mut_ptr()),
                Some(&mut len),
            )
        };
        if rc == ERROR_SUCCESS && vtype == REG_DWORD && len >= 4 {
            Some(u32::from_le_bytes(buf))
        } else {
            None
        }
    }

    /// Probes whether a registry value exists regardless of type (`REG_NONE`, empty `REG_SZ`, etc.).
    pub(crate) fn reg_value_exists(hkey: HKEY, value_name: Option<&str>) -> bool {
        let name_w = value_name.map(to_wide_nul);
        let name_ptr = name_w
            .as_ref()
            .map(|v| PCWSTR(v.as_ptr()))
            .unwrap_or(PCWSTR::null());
        // SAFETY: `lpData = None` only checks existence without writing data.
        let rc = unsafe { RegQueryValueExW(hkey, name_ptr, None, None, None, None) };
        rc == ERROR_SUCCESS || rc == ERROR_MORE_DATA
    }

    /// Reads raw `(type, bytes)` for lossless rollback snapshots and key cloning.
    pub(crate) fn query_reg_raw_value(
        hkey: HKEY,
        value_name: Option<&str>,
    ) -> Result<Option<(REG_VALUE_TYPE, Vec<u8>)>, u32> {
        let name_w = value_name.map(to_wide_nul);
        let name_ptr = name_w
            .as_ref()
            .map(|v| PCWSTR(v.as_ptr()))
            .unwrap_or(PCWSTR::null());
        let mut buf = vec![0u8; 512];
        loop {
            let mut len = buf.len() as u32;
            let mut vtype = REG_VALUE_TYPE::default();
            // SAFETY: valid `HKEY`, optional NUL-terminated name, and sized writable buffer.
            let rc = unsafe {
                RegQueryValueExW(
                    hkey,
                    name_ptr,
                    None,
                    Some(&mut vtype),
                    Some(buf.as_mut_ptr()),
                    Some(&mut len),
                )
            };
            if rc == ERROR_FILE_NOT_FOUND {
                return Ok(None);
            }
            if rc == ERROR_MORE_DATA {
                let target = (len as usize).max(buf.len().saturating_mul(2));
                if target > MAX_REG_VALUE_BYTES || target <= buf.len() {
                    return Err(ERROR_MORE_DATA.0);
                }
                buf.resize(target, 0);
                continue;
            }
            if rc != ERROR_SUCCESS {
                return Err(rc.0);
            }
            buf.truncate((len as usize).min(buf.len()));
            return Ok(Some((vtype, buf)));
        }
    }

    pub(crate) fn set_reg_sz(hkey: HKEY, value_name: Option<&str>, val: &str) -> Result<(), u32> {
        let bytes: Vec<u8> = val
            .encode_utf16()
            .chain(std::iter::once(0))
            .flat_map(u16::to_le_bytes)
            .collect();
        set_reg_raw_value(hkey, value_name, REG_SZ, &bytes)
    }

    pub(crate) fn set_reg_raw_value(
        hkey: HKEY,
        value_name: Option<&str>,
        vtype: REG_VALUE_TYPE,
        bytes: &[u8],
    ) -> Result<(), u32> {
        let name_w = value_name.map(to_wide_nul);
        let name_ptr = name_w
            .as_ref()
            .map(|v| PCWSTR(v.as_ptr()))
            .unwrap_or(PCWSTR::null());
        // SAFETY: valid `HKEY`, optional NUL-terminated name, and immutable byte slice.
        let rc = unsafe { RegSetValueExW(hkey, name_ptr, Some(0), vtype, Some(bytes)) };
        if rc == ERROR_SUCCESS {
            Ok(())
        } else {
            Err(rc.0)
        }
    }

    pub(crate) fn delete_reg_value(hkey: HKEY, value_name: Option<&str>) -> Result<(), u32> {
        let name_w = value_name.map(to_wide_nul);
        let name_ptr = name_w
            .as_ref()
            .map(|v| PCWSTR(v.as_ptr()))
            .unwrap_or(PCWSTR::null());
        // SAFETY: valid `HKEY` and optional NUL-terminated value name.
        let rc = unsafe { RegDeleteValueW(hkey, name_ptr) };
        if rc == ERROR_SUCCESS || rc == ERROR_FILE_NOT_FOUND {
            Ok(())
        } else {
            Err(rc.0)
        }
    }

    pub(crate) fn enum_reg_subkeys(hkey: HKEY) -> Vec<String> {
        let mut out = Vec::new();
        let mut index = 0u32;
        let mut name_buf = vec![0u16; 256];
        let mut consecutive_errs = 0u32;
        loop {
            let mut name_len = name_buf.len() as u32;
            // SAFETY: `name_buf` is writable for `name_len` UTF-16 code units.
            let rc = unsafe {
                RegEnumKeyExW(
                    hkey,
                    index,
                    Some(PWSTR(name_buf.as_mut_ptr())),
                    &mut name_len,
                    None,
                    None,
                    None,
                    None,
                )
            };
            if rc == ERROR_MORE_DATA {
                if name_buf.len() >= 1024 {
                    index += 1;
                    consecutive_errs = 0;
                    continue;
                }
                name_buf.resize(name_buf.len() * 2, 0);
                continue;
            }
            if rc == ERROR_NO_MORE_ITEMS {
                break;
            }
            if rc != ERROR_SUCCESS {
                consecutive_errs += 1;
                if consecutive_errs >= 64 {
                    break;
                }
                index += 1;
                continue;
            }
            consecutive_errs = 0;
            out.push(String::from_utf16_lossy(&name_buf[..name_len as usize]));
            index += 1;
        }
        out
    }

    /// Enumerates value names under `hkey`; the unnamed `(Default)` value is represented as `""`.
    pub(crate) fn enum_reg_value_names(hkey: HKEY) -> Vec<String> {
        let mut out = Vec::new();
        let mut index = 0u32;
        let mut name_buf = vec![0u16; 256];
        let mut consecutive_errs = 0u32;
        loop {
            let mut name_len = name_buf.len() as u32;
            // SAFETY: `name_buf` is writable for `name_len` UTF-16 code units.
            let rc = unsafe {
                RegEnumValueW(
                    hkey,
                    index,
                    Some(PWSTR(name_buf.as_mut_ptr())),
                    &mut name_len,
                    None,
                    None,
                    None,
                    None,
                )
            };
            if rc == ERROR_MORE_DATA {
                if name_buf.len() >= 16_384 {
                    index += 1;
                    consecutive_errs = 0;
                    continue;
                }
                name_buf.resize(name_buf.len() * 2, 0);
                continue;
            }
            if rc == ERROR_NO_MORE_ITEMS {
                break;
            }
            if rc != ERROR_SUCCESS {
                consecutive_errs += 1;
                if consecutive_errs >= 64 {
                    break;
                }
                index += 1;
                continue;
            }
            consecutive_errs = 0;
            out.push(String::from_utf16_lossy(&name_buf[..name_len as usize]));
            index += 1;
        }
        out
    }

    /// Recursively snapshots values and child subkeys strictly (fail-closed on open failure or depth overflow).
    pub(crate) fn snapshot_reg_key_tree(hkey: HKEY, max_depth: usize) -> Result<RegKeySnapshot, u32> {
        // Borrowed root handle wrapper: only child guards drop & close their HKEY.
        enum BorrowedOrOwned {
            Borrowed(HKEY),
            Owned(RegKeyGuard),
        }
        impl BorrowedOrOwned {
            fn raw(&self) -> HKEY {
                match self {
                    Self::Borrowed(h) => *h,
                    Self::Owned(g) => g.0,
                }
            }
        }
        snapshot_tree_with(
            &BorrowedOrOwned::Borrowed(hkey),
            max_depth,
            &|hk| {
                let mut values = Vec::new();
                for name in enum_reg_value_names(hk.raw()) {
                    let opt_name = (!name.is_empty()).then_some(name.as_str());
                    if let Some((vtype, bytes)) = query_reg_raw_value(hk.raw(), opt_name)? {
                        values.push((opt_name.map(str::to_string), vtype.0, bytes));
                    }
                }
                Ok(values)
            },
            &|hk| enum_reg_subkeys(hk.raw()),
            &|hk, child| open_reg_key(hk.raw(), child, KEY_READ).map(BorrowedOrOwned::Owned),
        )
    }

    /// Recreates a `RegKeySnapshot` beneath `parent_hkey\\child_name` using `access`, returning
    /// `true` if `child_name` was newly created (`REG_CREATED_NEW_KEY`).
    /// If writing fails after creating `child_name`, automatically deletes the half-written key.
    pub(crate) fn write_reg_key_tree_with_disposition(
        parent_hkey: HKEY,
        child_name: &str,
        snapshot: &RegKeySnapshot,
        access: REG_SAM_FLAGS,
    ) -> Result<bool, RegTreeWriteError> {
        write_tree_with(
            &parent_hkey,
            child_name,
            snapshot,
            false,
            &|parent, name| create_reg_key_with_disposition(*parent, name, access),
            &|guard, name_opt, vtype_raw, bytes| {
                set_reg_raw_value(guard.0, name_opt, REG_VALUE_TYPE(vtype_raw), bytes)
            },
            &|parent, name| {
                let _ = delete_reg_tree(*parent, Some(name));
            },
        )
    }

    /// Recreates a `RegKeySnapshot` beneath `parent_hkey\\child_name` using `access` (allowing overwrite for rollback).
    pub(crate) fn write_reg_key_tree(
        parent_hkey: HKEY,
        child_name: &str,
        snapshot: &RegKeySnapshot,
        access: REG_SAM_FLAGS,
    ) -> Result<(), u32> {
        write_tree_with(
            &parent_hkey,
            child_name,
            snapshot,
            true,
            &|parent, name| create_reg_key_with_disposition(*parent, name, access),
            &|guard, name_opt, vtype_raw, bytes| {
                set_reg_raw_value(guard.0, name_opt, REG_VALUE_TYPE(vtype_raw), bytes)
            },
            &|parent, name| {
                let _ = delete_reg_tree(*parent, Some(name));
            },
        )
        .map(|_| ())
        .map_err(|e| e.code)
    }

    /// Looks up COM CLSID metadata in physical `HKCU` then `HKLM` across both 64-bit and 32-bit views.
    pub(crate) fn lookup_clsid_meta_cached(
        clsid: &str,
        cache: &mut HashMap<String, ClsidMeta>,
    ) -> ClsidMeta {
        let norm = clsid.trim().trim_start_matches('-').to_ascii_lowercase();
        if let Some(cached) = cache.get(&norm) {
            return cached.clone();
        }
        let mut meta = ClsidMeta::default();
        if !crate::system_tools::is_valid_braced_guid(&norm) {
            cache.insert(norm, meta.clone());
            return meta;
        }
        let bases: [(HKEY, String); 2] = [
            (HKEY_CURRENT_USER, format!(r"Software\Classes\CLSID\{norm}")),
            (HKEY_LOCAL_MACHINE, format!(r"SOFTWARE\Classes\CLSID\{norm}")),
        ];
        for (root, base_subkey) in &bases {
            for wow in [KEY_WOW64_64KEY, KEY_WOW64_32KEY] {
                let flags = KEY_READ | wow;
                if let Ok(guard) = open_reg_key(*root, base_subkey, flags) {
                    if meta.default_name.is_none() {
                        meta.default_name =
                            query_reg_string(guard.0, None).filter(|s| !s.trim().is_empty());
                    }
                    if meta.localized_string.is_none() {
                        meta.localized_string = query_reg_string(guard.0, Some("LocalizedString"))
                            .filter(|s| !s.trim().is_empty());
                    }
                    if meta.info_tip.is_none() {
                        meta.info_tip = query_reg_string(guard.0, Some("InfoTip"))
                            .filter(|s| !s.trim().is_empty());
                    }
                }
                if meta.inproc_server.is_none() {
                    if let Ok(guard) =
                        open_reg_key(*root, &format!(r"{base_subkey}\InProcServer32"), flags)
                    {
                        meta.inproc_server =
                            query_reg_string(guard.0, None).filter(|s| !s.trim().is_empty());
                    }
                }
                if meta.local_server.is_none() {
                    if let Ok(guard) =
                        open_reg_key(*root, &format!(r"{base_subkey}\LocalServer32"), flags)
                    {
                        meta.local_server =
                            query_reg_string(guard.0, None).filter(|s| !s.trim().is_empty());
                    }
                }
                if meta.default_icon.is_none() {
                    if let Ok(guard) =
                        open_reg_key(*root, &format!(r"{base_subkey}\DefaultIcon"), flags)
                    {
                        meta.default_icon =
                            query_reg_string(guard.0, None).filter(|s| !s.trim().is_empty());
                    }
                }
            }
        }
        cache.insert(norm, meta.clone());
        meta
    }
}

#[cfg(windows)]
pub(crate) use win_reg::to_wide_nul;

#[cfg(test)]
mod tests {
    use super::*;
    use crate::safety::MapEnvProvider;

    #[test]
    fn strips_mnemonic_markers_cleanly() {
        assert_eq!(strip_mnemonic_markers("Open with &Demo"), "Open with Demo");
        assert_eq!(strip_mnemonic_markers("编辑 (&E)"), "编辑");
        assert_eq!(strip_mnemonic_markers("扫描（&S）"), "扫描");
        assert_eq!(strip_mnemonic_markers("Copy && Paste"), "Copy & Paste");
        assert_eq!(
            resolve_indirect_string("@nonexistent_rcleaner_mod.dll,-12345"),
            None
        );
        assert_eq!(
            resolve_indirect_string("Save && Close (&S)"),
            Some("Save & Close".to_string())
        );
    }

    #[test]
    fn parses_icon_locations_with_quotes_negative_ids_and_bare_names() {
        let mut env = MapEnvProvider::new();
        env.insert("SystemRoot", r"C:\Windows");

        assert_eq!(
            parse_icon_location_with(r#""%SystemRoot%\System32\imageres.dll",-101"#, &env),
            Some((PathBuf::from(r"C:\Windows\System32\imageres.dll"), Some(-101)))
        );
        assert_eq!(
            parse_icon_location_with("imageres.dll,-5302", &env),
            Some((PathBuf::from(r"C:\Windows\System32\imageres.dll"), Some(-5302)))
        );
        assert_eq!(
            parse_icon_location_with(r"C:\Apps\DemoSuite\demo.exe,0", &env),
            Some((PathBuf::from(r"C:\Apps\DemoSuite\demo.exe"), Some(0)))
        );
        assert_eq!(
            parse_icon_location_with(r"@%SystemRoot%\System32\shell32.dll,-1", &env),
            Some((PathBuf::from(r"C:\Windows\System32\shell32.dll"), Some(-1)))
        );
        assert_eq!(parse_icon_location_with("   ", &env), None);
    }

    #[test]
    fn scores_display_name_candidates_and_protects_all_system_dlls() {
        let placeholder = score_display_name_candidate(
            "Sample Class",
            DisplayNameSource::ClsidDefault,
            "Sample",
        )
        .unwrap();
        let pe_product = score_display_name_candidate(
            "Sample Archiver",
            DisplayNameSource::PeProductName,
            "SampleExt",
        )
        .unwrap();
        let localized = score_display_name_candidate(
            "云盘压缩工具",
            DisplayNameSource::ClsidLocalizedString,
            "CloudZip",
        )
        .unwrap();
        let guid_cand = score_display_name_candidate(
            "{AAAAAAAA-BBBB-CCCC-DDDD-EEEEEEEEEEEE}",
            DisplayNameSource::ClsidDefault,
            "Friendly",
        )
        .unwrap();
        let key_dup = score_display_name_candidate(
            "BdzShell",
            DisplayNameSource::ClsidDefault,
            "BdzShell",
        )
        .unwrap();

        assert!(placeholder.quality_score < MIN_TRUSTED_DISPLAY_NAME_SCORE);
        assert!(pe_product.quality_score >= MIN_TRUSTED_DISPLAY_NAME_SCORE);
        assert!(localized.quality_score > pe_product.quality_score);
        assert!(guid_cand.quality_score < 0);
        assert!(key_dup.quality_score < 0);
        assert!(score_display_name_candidate(
            "@nonexistent_rcleaner_mod.dll,-123",
            DisplayNameSource::ClsidLocalizedString,
            "Any",
        )
        .is_none());

        let best = select_best_display_name([placeholder, pe_product.clone(), guid_cand], None)
            .unwrap();
        assert_eq!(best.text, pe_product.text);
        assert_eq!(
            select_best_display_name([key_dup], Some(MIN_TRUSTED_DISPLAY_NAME_SCORE)),
            None
        );

        let mut env = MapEnvProvider::new();
        env.insert("SystemRoot", r"C:\Windows");
        for sys_dll in [
            r"%SystemRoot%\System32\shell32.dll",
            r"C:\Windows\System32\windows.storage.dll",
            r"C:\Windows\SysWOW64\shdocvw.dll",
            r"C:\Windows\System32\explorerframe.dll",
        ] {
            assert!(
                is_system_binary_path_with(Path::new(sys_dll), &env),
                "system DLL must NOT be exempted: {sys_dll}"
            );
        }
        assert!(!is_system_binary_path_with(
            Path::new(r"C:\Apps\SampleSuite\ext.dll"),
            &env
        ));

        let ms_pe = PeVersionMeta {
            product_name: Some("Windows".to_string()),
            file_description: None,
            company_name: Some("Microsoft Corporation".to_string()),
        };
        assert!(is_microsoft_system_pe_with(
            Path::new(r"C:\Windows\System32\custom.dll"),
            Some(&ms_pe),
            &env
        ));
        assert!(!is_microsoft_system_pe_with(
            Path::new(r"C:\Program Files\SampleEditor\shell.dll"),
            Some(&ms_pe),
            &env
        ));
    }

    #[test]
    fn snapshot_tree_fails_closed_on_depth_overflow_and_open_error() {
        let err_depth = snapshot_tree_with(
            &"root",
            0,
            &|_| Ok(Vec::new()),
            &|_| vec!["child".to_string()],
            &|_, _| Ok("child"),
        );
        assert_eq!(err_depth, Err(234));

        let err_denied = snapshot_tree_with(
            &"root",
            4,
            &|_| Ok(Vec::new()),
            &|k| {
                if *k == "root" {
                    vec!["locked".to_string()]
                } else {
                    Vec::new()
                }
            },
            &|_, _| Err(5),
        );
        assert_eq!(err_denied, Err(5));

        let ok = snapshot_tree_with(
            &"root",
            4,
            &|k| Ok(vec![(None, 1, k.as_bytes().to_vec())]),
            &|k| {
                if *k == "root" {
                    vec!["leaf".to_string()]
                } else {
                    Vec::new()
                }
            },
            &|_, c| Ok(if c == "leaf" { "leaf" } else { "other" }),
        )
        .unwrap();
        assert_eq!(ok.subkeys.len(), 1);
    }

    #[test]
    fn max_reg_value_bytes_is_2mib_and_pe_guard_rejects_unc_paths() {
        assert_eq!(MAX_REG_VALUE_BYTES, 2 * 1024 * 1024);
        for unc in [
            r"\\server\share\ext.dll",
            r"\\?\UNC\server\share\ext.dll",
            r"\\.\PhysicalDrive0",
            r"\??\C:\Windows\System32\shell32.dll",
        ] {
            assert!(!is_safe_local_pe_or_icon_path(Path::new(unc)), "must reject {unc}");
            assert!(read_pe_version_metadata(Path::new(unc)).is_none());
        }
    }

    #[test]
    fn write_tree_cleans_up_newly_created_key_on_mid_write_failure_and_keeps_existing() {
        use std::cell::RefCell;

        #[derive(Clone)]
        struct FakeKey(String);
        impl std::ops::Deref for FakeKey {
            type Target = String;
            fn deref(&self) -> &Self::Target {
                &self.0
            }
        }

        let snap = RegKeySnapshot {
            values: vec![
                (Some("ok".to_string()), 1, vec![1]),
                (Some("fail".to_string()), 1, vec![2]),
            ],
            subkeys: Vec::new(),
        };

        // Case 1: newly created key fails halfway -> deleted!
        let deleted = RefCell::new(Vec::<String>::new());
        let res_new = write_tree_with(
            &"root".to_string(),
            "dst",
            &snap,
            false,
            &|parent, name| Ok((FakeKey(format!("{parent}\\{name}")), true)),
            &|_, name_opt, _, _| {
                if name_opt == Some("fail") {
                    Err(5)
                } else {
                    Ok(())
                }
            },
            &|parent, name| {
                deleted.borrow_mut().push(format!("{parent}\\{name}"));
            },
        );
        assert_eq!(
            res_new,
            Err(RegTreeWriteError {
                code: 5,
                created_new: true,
            })
        );
        assert_eq!(*deleted.borrow(), vec!["root\\dst".to_string()]);

        // Case 2: pre-existing key with overwrite_existing=false -> returns Ok(false), zero writes/deletes!
        let writes = RefCell::new(0usize);
        let deleted_existing = RefCell::new(Vec::<String>::new());
        let res_existing = write_tree_with(
            &"root".to_string(),
            "dst",
            &snap,
            false,
            &|parent, name| Ok((FakeKey(format!("{parent}\\{name}")), false)),
            &|_, _, _, _| {
                *writes.borrow_mut() += 1;
                Ok(())
            },
            &|parent, name| {
                deleted_existing.borrow_mut().push(format!("{parent}\\{name}"));
            },
        );
        assert_eq!(res_existing, Ok(false));
        assert_eq!(*writes.borrow(), 0);
        assert!(deleted_existing.borrow().is_empty());
    }
}
