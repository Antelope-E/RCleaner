//! Safe Win32 uninstall command parsing, path validation, PE-magic installer detection,
//! and quiet/interactive invocation construction.

use std::fs::{self, File};
use std::io::{Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};

use crate::error::{CoreError, CoreResult};
use crate::safety::{
    is_disallowed_reparse_point, normalize_windows_like_path, EnvProvider, SafetyContext,
    SystemEnvProvider,
};

use super::leftover::is_generic_install_dir;
use super::{InstalledApp, InstallerType, UninstallInvocation};

const PE_RSRC_SCAN_MAX_BYTES: u64 = 4 * 1024 * 1024;
const PE_OVERLAY_HEAD_BYTES: u64 = 64 * 1024;
const PE_FALLBACK_CHUNK_BYTES: usize = 128 * 1024;
const PE_FALLBACK_MAX_BYTES: u64 = 1536 * 1024;
const PE_HEADER_MAX_SECTIONS: usize = 96;
const PE_SECTION_OVERLAP_BYTES: usize = 64;

#[derive(Debug, Clone, PartialEq, Eq)]
struct PeSectionInfo {
    name: String,
    raw_offset: u64,
    raw_size: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct PeLayout {
    sections: Vec<PeSectionInfo>,
    overlay_offset: u64,
}

/// Parses DOS Header (`e_lfanew`), COFF Header (`NumberOfSections`, `SizeOfOptionalHeader`),
/// and Section Table in pure Rust to derive `.rsrc` bounds and the physical `overlay_offset`.
fn parse_pe_layout_from_reader(file: &mut File, file_len: u64) -> Option<PeLayout> {
    if file_len < 0x40 {
        return None;
    }
    file.seek(SeekFrom::Start(0)).ok()?;
    let mut dos = [0u8; 0x40];
    file.read_exact(&mut dos).ok()?;
    if dos[0] != b'M' || dos[1] != b'Z' {
        return None;
    }
    let e_lfanew = u32::from_le_bytes([dos[0x3C], dos[0x3D], dos[0x3E], dos[0x3F]]) as u64;
    if e_lfanew < 0x40 || e_lfanew.saturating_add(24) > file_len {
        return None;
    }

    file.seek(SeekFrom::Start(e_lfanew)).ok()?;
    let mut pe_coff = [0u8; 24];
    file.read_exact(&mut pe_coff).ok()?;
    if &pe_coff[0..4] != b"PE\0\0" {
        return None;
    }
    let num_sections = u16::from_le_bytes([pe_coff[6], pe_coff[7]]) as usize;
    let opt_hdr_size = u16::from_le_bytes([pe_coff[20], pe_coff[21]]) as u64;
    if num_sections == 0 || num_sections > PE_HEADER_MAX_SECTIONS {
        return None;
    }

    let sec_table_off = e_lfanew.saturating_add(24).saturating_add(opt_hdr_size);
    let sec_table_len = (num_sections as u64).saturating_mul(40);
    if sec_table_off.saturating_add(sec_table_len) > file_len {
        return None;
    }

    file.seek(SeekFrom::Start(sec_table_off)).ok()?;
    let mut table = vec![0u8; sec_table_len as usize];
    file.read_exact(&mut table).ok()?;

    let mut sections = Vec::with_capacity(num_sections);
    let mut overlay_offset = 0u64;
    for chunk in table.as_chunks::<40>().0 {
        let name_end = chunk[0..8].iter().position(|&b| b == 0).unwrap_or(8);
        let name = String::from_utf8_lossy(&chunk[0..name_end])
            .trim()
            .to_ascii_lowercase();
        let raw_size = u32::from_le_bytes([chunk[16], chunk[17], chunk[18], chunk[19]]) as u64;
        let raw_offset = u32::from_le_bytes([chunk[20], chunk[21], chunk[22], chunk[23]]) as u64;
        if raw_size > 0 && raw_offset > 0 {
            let end = raw_offset.saturating_add(raw_size);
            if end <= file_len {
                overlay_offset = overlay_offset.max(end);
            }
        }
        sections.push(PeSectionInfo {
            name,
            raw_offset,
            raw_size,
        });
    }
    if overlay_offset == 0 || overlay_offset > file_len {
        return None;
    }
    Some(PeLayout {
        sections,
        overlay_offset,
    })
}

/// Streams a bounded byte range in overlapping chunks to detect ASCII and UTF-16LE signatures
/// without loading full binaries into memory.
fn scan_stream_range_for_installer(
    file: &mut File,
    start: u64,
    max_len: u64,
    exe_name_lower: &str,
    cmd_lower: &str,
) -> InstallerType {
    if max_len == 0 || file.seek(SeekFrom::Start(start)).is_err() {
        return InstallerType::Unknown;
    }
    let mut remaining = max_len;
    let mut carry: Vec<u8> = Vec::new();
    let mut buf = vec![0u8; PE_FALLBACK_CHUNK_BYTES];

    while remaining > 0 {
        let want = remaining.min(PE_FALLBACK_CHUNK_BYTES as u64) as usize;
        let read = match file.read(&mut buf[..want]) {
            Ok(0) => break,
            Ok(n) => n,
            Err(_) => break,
        };
        remaining = remaining.saturating_sub(read as u64);

        let mut window = Vec::with_capacity(carry.len().saturating_add(read));
        window.extend_from_slice(&carry);
        window.extend_from_slice(&buf[..read]);
        let hit = detect_installer_type_from_bytes(&window, exe_name_lower, cmd_lower);
        if hit != InstallerType::Unknown {
            return hit;
        }
        let keep = window.len().min(PE_SECTION_OVERLAP_BYTES);
        carry.clear();
        carry.extend_from_slice(&window[window.len() - keep..]);
    }
    InstallerType::Unknown
}

struct QuietFlagRule {
    flag: &'static str,
    satisfied_by: &'static [&'static str],
    prefix_match: bool,
    case_sensitive: bool,
}

struct QuietProtocolSpec {
    installer_type: InstallerType,
    supports_deterministic_quiet: bool,
    rules: &'static [QuietFlagRule],
}

const MSI_QUIET_RULES: &[QuietFlagRule] = &[
    QuietFlagRule {
        flag: "/qn",
        satisfied_by: &["/q", "-q"],
        prefix_match: true,
        case_sensitive: false,
    },
    QuietFlagRule {
        flag: "/norestart",
        satisfied_by: &["/norestart", "-norestart"],
        prefix_match: false,
        case_sensitive: false,
    },
];

const INNO_QUIET_RULES: &[QuietFlagRule] = &[
    QuietFlagRule {
        flag: "/VERYSILENT",
        satisfied_by: &["/VERYSILENT"],
        prefix_match: false,
        case_sensitive: false,
    },
    QuietFlagRule {
        flag: "/SUPPRESSMSGBOXES",
        satisfied_by: &["/SUPPRESSMSGBOXES"],
        prefix_match: false,
        case_sensitive: false,
    },
    QuietFlagRule {
        flag: "/NORESTART",
        satisfied_by: &["/NORESTART"],
        prefix_match: false,
        case_sensitive: false,
    },
];

const NSIS_QUIET_RULES: &[QuietFlagRule] = &[QuietFlagRule {
    flag: "/S",
    satisfied_by: &["/S"],
    prefix_match: false,
    case_sensitive: true,
}];

const BURN_QUIET_RULES: &[QuietFlagRule] = &[
    QuietFlagRule {
        flag: "/quiet",
        satisfied_by: &["/quiet", "-quiet", "/q", "-q"],
        prefix_match: false,
        case_sensitive: false,
    },
    QuietFlagRule {
        flag: "/norestart",
        satisfied_by: &["/norestart", "-norestart"],
        prefix_match: false,
        case_sensitive: false,
    },
];

const SQUIRREL_QUIET_RULES: &[QuietFlagRule] = &[
    QuietFlagRule {
        flag: "--uninstall",
        satisfied_by: &["--uninstall"],
        prefix_match: false,
        case_sensitive: false,
    },
    QuietFlagRule {
        flag: "-s",
        satisfied_by: &["-s", "--silent"],
        prefix_match: false,
        case_sensitive: false,
    },
];

const QUIET_PROTOCOL_SPECS: &[QuietProtocolSpec] = &[
    QuietProtocolSpec {
        installer_type: InstallerType::Msi,
        supports_deterministic_quiet: true,
        rules: MSI_QUIET_RULES,
    },
    QuietProtocolSpec {
        installer_type: InstallerType::InnoSetup,
        supports_deterministic_quiet: true,
        rules: INNO_QUIET_RULES,
    },
    QuietProtocolSpec {
        installer_type: InstallerType::Nsis,
        supports_deterministic_quiet: true,
        rules: NSIS_QUIET_RULES,
    },
    QuietProtocolSpec {
        installer_type: InstallerType::Burn,
        supports_deterministic_quiet: true,
        rules: BURN_QUIET_RULES,
    },
    QuietProtocolSpec {
        installer_type: InstallerType::Squirrel,
        supports_deterministic_quiet: true,
        rules: SQUIRREL_QUIET_RULES,
    },
    QuietProtocolSpec {
        installer_type: InstallerType::InstallShield,
        supports_deterministic_quiet: false,
        rules: &[],
    },
    QuietProtocolSpec {
        installer_type: InstallerType::SevenZipSfx,
        supports_deterministic_quiet: false,
        rules: &[],
    },
    QuietProtocolSpec {
        installer_type: InstallerType::Unknown,
        supports_deterministic_quiet: false,
        rules: &[],
    },
];

fn quiet_protocol_spec(installer_type: InstallerType) -> Option<&'static QuietProtocolSpec> {
    QUIET_PROTOCOL_SPECS
        .iter()
        .find(|spec| spec.installer_type == installer_type)
}

fn flag_rule_satisfied(args: &[String], rule: &QuietFlagRule) -> bool {
    args.iter().any(|arg| {
        rule.satisfied_by.iter().any(|pat| match (rule.prefix_match, rule.case_sensitive) {
            (true, true) => arg.starts_with(pat),
            (true, false) => arg.to_ascii_lowercase().starts_with(&pat.to_ascii_lowercase()),
            (false, true) => arg == pat,
            (false, false) => arg.eq_ignore_ascii_case(pat),
        })
    })
}

const SCRIPT_HOST_EXES: &[&str] = &[
    "cmd",
    "cmd.exe",
    "powershell",
    "powershell.exe",
    "pwsh",
    "pwsh.exe",
    "mshta",
    "mshta.exe",
    "wscript",
    "wscript.exe",
    "cscript",
    "cscript.exe",
];

const SYSTEM_UNINSTALL_HOSTS: &[&str] = &[
    "msiexec",
    "msiexec.exe",
    "rundll32",
    "rundll32.exe",
    "control",
    "control.exe",
];

/// Splits a raw Windows uninstall command line into `(program, args)`.
///
/// Uses `%VAR%` expansion via `SystemEnvProvider`, prioritizes `.exe`/`.msi`/`.bat`/`.cmd`
/// over `.com` (preventing truncation on folders like `example.com Suite`), rejects unclosed
/// leading quotes, and follows Windows `CommandLineToArgvW` backslash+quote escaping rules.
pub fn split_windows_command_line(raw: &str) -> Option<(String, Vec<String>)> {
    split_windows_command_line_with_env(raw, &SystemEnvProvider)
}

/// Environment-injectable variant of `split_windows_command_line`.
pub fn split_windows_command_line_with_env(
    raw: &str,
    env: &dyn EnvProvider,
) -> Option<(String, Vec<String>)> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }

    let expanded = expand_leading_env_vars(trimmed, env);
    let source = expanded.trim();

    let (program, rest) = if let Some(after_open) = source.strip_prefix('"') {
        let close_idx = after_open.find('"')?;
        let exe = after_open[..close_idx].trim();
        if exe.is_empty() {
            return None;
        }
        (exe.to_string(), &after_open[close_idx + 1..])
    } else if let Some(end_idx) = find_unquoted_executable_end(source) {
        let exe = source[..end_idx].trim();
        if exe.is_empty() {
            return None;
        }
        (exe.to_string(), &source[end_idx..])
    } else {
        match source.split_once(char::is_whitespace) {
            Some((head, tail)) => (head.to_string(), tail),
            None => (source.to_string(), ""),
        }
    };

    let args = split_windows_args(rest);
    Some((program, args))
}

fn expand_leading_env_vars(input: &str, env: &dyn EnvProvider) -> String {
    let mut out = String::with_capacity(input.len());
    let chars: Vec<char> = input.chars().collect();
    let mut i = 0;
    while i < chars.len() {
        if chars[i] == '%' {
            if let Some(rel_end) = chars[i + 1..].iter().position(|&c| c == '%') {
                let end = i + 1 + rel_end;
                let var: String = chars[i + 1..end].iter().collect();
                if let Some(val) = env.get_var(&var) {
                    out.push_str(val.trim());
                    i = end + 1;
                    continue;
                }
            }
        }
        out.push(chars[i]);
        i += 1;
    }
    out
}

fn find_unquoted_executable_end(input: &str) -> Option<usize> {
    let lower = input.to_ascii_lowercase();
    // Prefer primary executable extensions before `.com` so paths like `example.com Suite\uninst.exe`
    // do not truncate inside the folder name.
    for ext_group in [
        [".exe", ".msi", ".bat", ".cmd"].as_slice(),
        [".com"].as_slice(),
    ] {
        let mut best: Option<usize> = None;
        for ext in ext_group {
            let mut search_from = 0usize;
            while let Some(rel_pos) = lower[search_from..].find(ext) {
                let end = search_from + rel_pos + ext.len();
                let boundary_ok = input[end..]
                    .chars()
                    .next()
                    .map(|c| c.is_whitespace())
                    .unwrap_or(true);
                if boundary_ok {
                    best = Some(match best {
                        Some(prev) => prev.min(end),
                        None => end,
                    });
                    break;
                }
                search_from = end;
            }
        }
        if best.is_some() {
            return best;
        }
    }
    None
}

/// Parses argument tail following Windows `CommandLineToArgvW` backslash+quote escaping rules.
fn split_windows_args(rest: &str) -> Vec<String> {
    let mut args = Vec::new();
    let chars: Vec<char> = rest.chars().collect();
    let mut i = 0usize;

    while i < chars.len() {
        while i < chars.len() && chars[i].is_whitespace() {
            i += 1;
        }
        if i >= chars.len() {
            break;
        }
        let mut current = String::new();
        let mut in_quotes = false;
        while i < chars.len() {
            let mut backslashes = 0usize;
            while i < chars.len() && chars[i] == '\\' {
                backslashes += 1;
                i += 1;
            }
            if i < chars.len() && chars[i] == '"' {
                // `2n` backslashes -> `n` literal backslashes + toggle quote.
                // `2n + 1` backslashes -> `n` literal backslashes + literal `"`.
                for _ in 0..(backslashes / 2) {
                    current.push('\\');
                }
                if backslashes.is_multiple_of(2) {
                    in_quotes = !in_quotes;
                } else {
                    current.push('"');
                }
                i += 1;
            } else {
                for _ in 0..backslashes {
                    current.push('\\');
                }
                if i >= chars.len() || (!in_quotes && chars[i].is_whitespace()) {
                    break;
                }
                current.push(chars[i]);
                i += 1;
            }
        }
        args.push(current);
    }
    args
}

pub(crate) fn resolve_system32_exe(name: &str, env: &dyn EnvProvider) -> String {
    let sys_root = env
        .get_var("SystemRoot")
        .or_else(|| env.get_var("WINDIR"))
        .unwrap_or_else(|| r"C:\Windows".to_string());
    let root_norm = normalize_windows_like_path(&sys_root);
    let clean = name.trim().trim_matches('"');
    let exe_name = if clean.to_ascii_lowercase().ends_with(".exe") {
        clean.to_string()
    } else {
        format!("{clean}.exe")
    };
    format!(r"{root_norm}\System32\{exe_name}")
}

pub(crate) fn is_unc_or_device_path_str(raw: &str) -> bool {
    let norm = raw.trim().replace('/', "\\");
    norm.starts_with(r"\\") || norm.starts_with(r"\??\")
}

pub(crate) fn is_absolute_local_drive_path(raw: &str) -> bool {
    let bytes = raw.as_bytes();
    bytes.len() >= 4 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' && bytes[2] == b'\\'
}

pub(crate) fn is_msiexec_program(program: &str) -> bool {
    let norm = normalize_windows_like_path(program).to_ascii_lowercase();
    let leaf = norm.rsplit('\\').next().unwrap_or(&norm);
    if !matches!(leaf, "msiexec" | "msiexec.exe") {
        return false;
    }
    !norm.contains('\\')
        || norm.contains("\\windows\\system32\\msiexec.exe")
        || norm.contains("\\windows\\syswow64\\msiexec.exe")
}

pub(crate) fn validate_and_normalize_uninstall_program_with_env(
    raw_program: &str,
    env: &dyn EnvProvider,
) -> CoreResult<String> {
    let trimmed = raw_program.trim().trim_matches('"');
    if trimmed.is_empty() {
        return Err(CoreError::UnsafePath {
            path: raw_program.to_string(),
            reason: "卸载程序路径为空".to_string(),
        });
    }
    if trimmed.chars().any(|c| c == '\0' || c.is_control()) {
        return Err(CoreError::UnsafePath {
            path: raw_program.to_string(),
            reason: "卸载程序路径包含控制字符".to_string(),
        });
    }
    let expanded = crate::context_menu::metadata::expand_env_vars_with(trimmed, env);
    if expanded.contains('%') {
        return Err(CoreError::UnsafePath {
            path: raw_program.to_string(),
            reason: "卸载程序路径包含未展开的环境变量".to_string(),
        });
    }
    if is_unc_or_device_path_str(&expanded) {
        return Err(CoreError::UnsafePath {
            path: expanded,
            reason: "拒绝从网络共享或设备路径执行卸载程序".to_string(),
        });
    }
    if expanded
        .split(['\\', '/'])
        .any(|seg| seg.trim_end_matches(' ') == "..")
    {
        return Err(CoreError::UnsafePath {
            path: expanded,
            reason: "卸载程序路径包含上级目录跳转".to_string(),
        });
    }

    let is_bare = !expanded.contains('\\') && !expanded.contains('/') && !expanded.contains(':');
    let leaf = expanded
        .replace('/', "\\")
        .rsplit('\\')
        .next()
        .unwrap_or(&expanded)
        .to_ascii_lowercase();

    if SCRIPT_HOST_EXES.contains(&leaf.as_str()) {
        return Err(CoreError::ProtectedTarget {
            target: expanded,
            reason: "禁止直接拉起脚本宿主执行未知卸载命令".to_string(),
        });
    }

    if is_bare {
        if SYSTEM_UNINSTALL_HOSTS.contains(&leaf.as_str()) {
            return Ok(resolve_system32_exe(&leaf, env));
        }
        return Err(CoreError::UnsafePath {
            path: expanded,
            reason: "拒绝执行非系统相对路径卸载程序".to_string(),
        });
    }

    let normalized = normalize_windows_like_path(&expanded);
    if !is_absolute_local_drive_path(&normalized) {
        return Err(CoreError::UnsafePath {
            path: normalized,
            reason: "卸载程序路径必须是本地绝对路径".to_string(),
        });
    }
    Ok(normalized)
}

fn extract_rundll32_target_dll(raw_cmd: &str, env: &dyn EnvProvider) -> Option<String> {
    let expanded = expand_leading_env_vars(raw_cmd.trim(), env);
    let source = expanded.trim();
    let rest = if let Some(after_open) = source.strip_prefix('"') {
        let close_idx = after_open.find('"')?;
        after_open[close_idx + 1..].trim()
    } else if let Some(end_idx) = find_unquoted_executable_end(source) {
        source[end_idx..].trim()
    } else {
        source.split_once(char::is_whitespace)?.1.trim()
    };
    if rest.is_empty() {
        return None;
    }
    let raw_target = if let Some(after_q) = rest.strip_prefix('"') {
        let end_q = after_q.find('"')?;
        after_q[..end_q].trim()
    } else if let Some((before_comma, _)) = rest.split_once(',') {
        before_comma.trim()
    } else {
        rest.split_whitespace().next()?.trim()
    };
    let cleaned = raw_target.trim_matches('"').trim();
    if cleaned.is_empty() {
        return None;
    }
    Some(crate::context_menu::metadata::expand_env_vars_with(cleaned, env))
}

/// Checks whether an uninstall command points to a missing executable while avoiding
/// false positives on MSI (`MsiExec.exe /X{GUID}`) and bare system hosts.
/// For `rundll32.exe`, also validates whether the target DLL exists.
pub(crate) fn is_uninstall_executable_missing(raw_cmd: &str, env: &dyn EnvProvider) -> bool {
    let Some((exe_raw, _)) = split_windows_command_line_with_env(raw_cmd, env) else {
        return false;
    };
    let trimmed = exe_raw.trim().trim_matches('"');
    if trimmed.is_empty() {
        return false;
    }
    let expanded = crate::context_menu::metadata::expand_env_vars_with(trimmed, env);
    if expanded.contains('%') || is_unc_or_device_path_str(&expanded) {
        return false;
    }
    let is_bare = !expanded.contains('\\') && !expanded.contains('/') && !expanded.contains(':');
    let leaf = expanded
        .replace('/', "\\")
        .rsplit('\\')
        .next()
        .unwrap_or(&expanded)
        .to_ascii_lowercase();
    let is_rundll32 = matches!(leaf.as_str(), "rundll32" | "rundll32.exe");

    if is_bare {
        if matches!(leaf.as_str(), "msiexec" | "msiexec.exe") {
            return false;
        }
        if SYSTEM_UNINSTALL_HOSTS.contains(&leaf.as_str()) {
            let resolved = resolve_system32_exe(&leaf, env);
            if !Path::new(&resolved).exists() {
                return true;
            }
            if !is_rundll32 {
                return false;
            }
        } else {
            return false;
        }
    } else {
        if is_msiexec_program(&expanded) {
            return false;
        }
        let norm = normalize_windows_like_path(&expanded);
        if !is_absolute_local_drive_path(&norm) {
            return false;
        }
        if !Path::new(&norm).exists() {
            return true;
        }
        if !is_rundll32 {
            return false;
        }
    }

    // Validate `rundll32.exe <dll_path>,<entry>` target DLL.
    let Some(dll_expanded) = extract_rundll32_target_dll(raw_cmd, env) else {
        return false;
    };
    if dll_expanded.is_empty()
        || dll_expanded.contains('%')
        || is_unc_or_device_path_str(&dll_expanded)
    {
        return false;
    }
    let dll_is_bare =
        !dll_expanded.contains('\\') && !dll_expanded.contains('/') && !dll_expanded.contains(':');
    if dll_is_bare {
        let sys_root = env
            .get_var("SystemRoot")
            .or_else(|| env.get_var("WINDIR"))
            .unwrap_or_else(|| r"C:\Windows".to_string());
        let root_norm = normalize_windows_like_path(&sys_root);
        let in_sys32 = Path::new(&format!(r"{root_norm}\System32\{dll_expanded}")).exists();
        let in_wow64 = Path::new(&format!(r"{root_norm}\SysWOW64\{dll_expanded}")).exists();
        return !(in_sys32 || in_wow64);
    }
    let dll_norm = normalize_windows_like_path(&dll_expanded);
    if !is_absolute_local_drive_path(&dll_norm) {
        return false;
    }
    !Path::new(&dll_norm).exists()
}

pub(crate) fn uninstall_exe_parent_dir(raw_cmd: &str, safety: &SafetyContext) -> Option<PathBuf> {
    let (exe_raw, _) = split_windows_command_line(raw_cmd)?;
    let cleaned = exe_raw.trim().trim_matches('"');
    if cleaned.is_empty() {
        return None;
    }
    let expanded = if cleaned.contains('%') {
        safety
            .expand_env_path(cleaned)
            .map(|p| p.to_string_lossy().into_owned())
            .unwrap_or_else(|_| cleaned.to_string())
    } else {
        cleaned.to_string()
    };
    let norm = normalize_windows_like_path(&expanded);
    let lower = norm.to_ascii_lowercase();
    let file_name = lower.rsplit('\\').next().unwrap_or(&lower);
    if matches!(
        file_name,
        "msiexec.exe"
            | "msiexec"
            | "rundll32.exe"
            | "rundll32"
            | "cmd.exe"
            | "cmd"
            | "powershell.exe"
            | "pwsh.exe"
            | "control.exe"
            | "wscript.exe"
            | "cscript.exe"
    ) || lower.contains("\\windows\\system32\\")
        || lower.contains("\\windows\\syswow64\\")
        || lower.contains("\\windows\\installer\\")
    {
        return None;
    }
    let parent = Path::new(&norm).parent()?;
    if is_generic_install_dir(parent) {
        return None;
    }
    Some(parent.to_path_buf())
}

fn contains_ascii_bytes(haystack: &[u8], needle: &[u8]) -> bool {
    if needle.is_empty() || haystack.len() < needle.len() {
        return false;
    }
    haystack.windows(needle.len()).any(|w| w == needle)
}

fn contains_utf16le_bytes(haystack: &[u8], needle: &str) -> bool {
    let pat: Vec<u8> = needle.encode_utf16().flat_map(u16::to_le_bytes).collect();
    if pat.is_empty() || haystack.len() < pat.len() {
        return false;
    }
    haystack.windows(pat.len()).any(|w| w == pat.as_slice())
}

fn contains_ascii_or_utf16le(haystack: &[u8], needle: &str) -> bool {
    contains_ascii_bytes(haystack, needle.as_bytes()) || contains_utf16le_bytes(haystack, needle)
}

fn contains_ascii_word(haystack_lower: &str, word: &str) -> bool {
    haystack_lower
        .split(|c: char| !c.is_ascii_alphanumeric())
        .any(|seg| seg == word)
}

fn contains_msi_token(cmd_lower: &str) -> bool {
    cmd_lower
        .split(|c: char| c.is_whitespace() || matches!(c, '"' | '\'' | ',' | ';'))
        .any(|tok| {
            let clean = tok.trim_end_matches(['"', '\'']);
            clean.ends_with(".msi")
        })
}

/// Identifies the installer family from raw signature bytes, normalized executable
/// filename, and lowercase command line.
///
/// Intentionally does NOT treat generic `uninstall.exe` as NSIS to avoid passing
/// unsafe `/S` silent flags to unknown uninstallers.
pub fn detect_installer_type_from_bytes(
    bytes: &[u8],
    exe_name_lower: &str,
    cmd_lower: &str,
) -> InstallerType {
    if cmd_lower.contains("msiexec")
        || matches!(exe_name_lower, "msiexec" | "msiexec.exe")
        || exe_name_lower.ends_with(".msi")
        || contains_msi_token(cmd_lower)
    {
        return InstallerType::Msi;
    }
    if contains_ascii_or_utf16le(bytes, "Inno Setup")
        || contains_ascii_or_utf16le(bytes, "JR.Inno.Setup")
    {
        return InstallerType::InnoSetup;
    }
    if contains_ascii_or_utf16le(bytes, "NullsoftInst")
        || contains_ascii_or_utf16le(bytes, "Nullsoft.NSIS")
    {
        return InstallerType::Nsis;
    }
    if contains_ascii_or_utf16le(bytes, ".wixburn") || contains_ascii_or_utf16le(bytes, "WixBundle")
    {
        return InstallerType::Burn;
    }
    if (exe_name_lower == "update.exe" && cmd_lower.contains("--uninstall"))
        || contains_ascii_or_utf16le(bytes, "Squirrel")
    {
        return InstallerType::Squirrel;
    }
    if contains_ascii_or_utf16le(bytes, "InstallShield") {
        return InstallerType::InstallShield;
    }
    if contains_ascii_bytes(bytes, b";!@Install@!UTF-8!") {
        return InstallerType::SevenZipSfx;
    }
    InstallerType::Unknown
}

/// Read-only binary inspection using structured PE section-table and overlay parsing
/// (rejecting symlinks/junctions):
/// 1. Section name direct match (e.g. `.wixburn` for WiX Burn).
/// 2. Targeted `.rsrc` section streaming scan (capped at 4 MiB, skipping `.text`).
/// 3. Overlay header probe starting at the exact `max(PointerToRawData + SizeOfRawData)`.
/// 4. Sliding-window fallback (128 KiB chunks, capped at 1.5 MiB) for non-PE or truncated fixtures.
pub fn detect_installer_type_from_binary(exe_path: &Path, cmd: &str) -> InstallerType {
    let cmd_lower = cmd.to_ascii_lowercase();
    let exe_name_lower = exe_path
        .file_name()
        .and_then(|n| n.to_str())
        .map(|s| s.to_ascii_lowercase())
        .unwrap_or_default();

    if cmd_lower.contains("msiexec")
        || matches!(exe_name_lower.as_str(), "msiexec" | "msiexec.exe")
        || exe_name_lower.ends_with(".msi")
        || contains_msi_token(&cmd_lower)
    {
        return InstallerType::Msi;
    }

    let meta = match fs::symlink_metadata(exe_path) {
        Ok(m) => m,
        Err(_) => return InstallerType::Unknown,
    };
    if !meta.file_type().is_file() || is_disallowed_reparse_point(exe_path).unwrap_or(true) {
        return InstallerType::Unknown;
    }

    let file_len = meta.len();
    if let Ok(mut file) = File::open(exe_path) {
        if let Some(layout) = parse_pe_layout_from_reader(&mut file, file_len) {
            // Stage 1: Section name direct identification.
            if layout.sections.iter().any(|s| s.name == ".wixburn") {
                return InstallerType::Burn;
            }
            // Stage 2: Targeted `.rsrc` section streaming scan (ASCII + UTF-16LE).
            for sec in layout.sections.iter().filter(|s| s.name == ".rsrc") {
                if sec.raw_offset == 0 || sec.raw_size == 0 || sec.raw_offset >= file_len {
                    continue;
                }
                let scan_len = sec
                    .raw_size
                    .min(file_len.saturating_sub(sec.raw_offset))
                    .min(PE_RSRC_SCAN_MAX_BYTES);
                let hit = scan_stream_range_for_installer(
                    &mut file,
                    sec.raw_offset,
                    scan_len,
                    &exe_name_lower,
                    &cmd_lower,
                );
                if hit != InstallerType::Unknown {
                    return hit;
                }
            }
            // Stage 3: Overlay header probe starting from exact PE physical end.
            if file_len > layout.overlay_offset {
                let overlay_len = file_len
                    .saturating_sub(layout.overlay_offset)
                    .min(PE_OVERLAY_HEAD_BYTES);
                let hit = scan_stream_range_for_installer(
                    &mut file,
                    layout.overlay_offset,
                    overlay_len,
                    &exe_name_lower,
                    &cmd_lower,
                );
                if hit != InstallerType::Unknown {
                    return hit;
                }
            }
        } else {
            // Fallback: sliding-window scan for non-PE or truncated fixtures.
            let scan_len = file_len.min(PE_FALLBACK_MAX_BYTES);
            let hit = scan_stream_range_for_installer(
                &mut file,
                0,
                scan_len,
                &exe_name_lower,
                &cmd_lower,
            );
            if hit != InstallerType::Unknown {
                return hit;
            }
        }
    }

    if exe_path
        .parent()
        .map(|p| p.join("unins000.dat").is_file())
        .unwrap_or(false)
    {
        return InstallerType::InnoSetup;
    }
    InstallerType::Unknown
}

/// Identifies the installer type from uninstall command strings and key name heuristics.
///
/// Does NOT blindly map generic `uninstall.exe` to `InstallerType::Nsis`.
pub fn detect_installer_type(
    uninstall_string: Option<&str>,
    quiet_uninstall_string: Option<&str>,
    key_name: &str,
) -> InstallerType {
    let combined = format!(
        "{} {} {}",
        uninstall_string.unwrap_or(""),
        quiet_uninstall_string.unwrap_or(""),
        key_name
    )
    .to_ascii_lowercase();

    if combined.contains("msiexec") || contains_msi_token(&combined) {
        return InstallerType::Msi;
    }
    if combined.contains("_is1")
        || combined.contains("unins000")
        || combined.contains("inno setup")
        || combined.contains("jr.inno.setup")
    {
        return InstallerType::InnoSetup;
    }
    if combined.contains("nullsoftinst")
        || combined.contains("nullsoft.nsis")
        || contains_ascii_word(&combined, "nsis")
    {
        return InstallerType::Nsis;
    }
    if combined.contains(".wixburn") || combined.contains("wixbundle") {
        return InstallerType::Burn;
    }
    if (combined.contains("update.exe") && combined.contains("--uninstall"))
        || combined.contains("squirrel")
    {
        return InstallerType::Squirrel;
    }
    if combined.contains("installshield") {
        return InstallerType::InstallShield;
    }
    if combined.contains(";!@install@!utf-8!") {
        return InstallerType::SevenZipSfx;
    }
    InstallerType::Unknown
}

pub(crate) fn detect_installer_type_for_entry(
    is_windows_installer: bool,
    uninstall_string: Option<&str>,
    quiet_uninstall_string: Option<&str>,
    key_name: &str,
    env: &dyn EnvProvider,
) -> InstallerType {
    if is_windows_installer {
        return InstallerType::Msi;
    }
    let combined_cmd = format!(
        "{} {}",
        uninstall_string.unwrap_or(""),
        quiet_uninstall_string.unwrap_or("")
    );
    for raw in [uninstall_string, quiet_uninstall_string]
        .into_iter()
        .flatten()
    {
        if let Some((raw_prog, _)) = split_windows_command_line_with_env(raw, env) {
            if let Ok(norm) = validate_and_normalize_uninstall_program_with_env(&raw_prog, env) {
                let p = Path::new(&norm);
                if p.exists() {
                    let from_bin = detect_installer_type_from_binary(p, &combined_cmd);
                    if from_bin != InstallerType::Unknown {
                        return from_bin;
                    }
                }
            }
        }
    }
    detect_installer_type(uninstall_string, quiet_uninstall_string, key_name)
}

fn rewrite_msi_install_flags(args: &mut [String]) {
    for arg in args {
        if arg.eq_ignore_ascii_case("/I") || arg.eq_ignore_ascii_case("-I") {
            *arg = "/X".to_string();
        } else if arg.starts_with("/I{")
            || arg.starts_with("/i{")
            || arg.starts_with("-I{")
            || arg.starts_with("-i{")
        {
            *arg = format!("/X{}", &arg[2..]);
        }
    }
}

/// Builds a safe `UninstallInvocation` for an installed Win32 application.
///
/// Prefers `quiet_uninstall_string` when `prefer_quiet` is true; otherwise appends
/// installer-appropriate quiet arguments ONLY for verified families (`Msi`, `InnoSetup`,
/// `Nsis`, `Burn`, `Squirrel`). For `InstallShield`, `SevenZipSfx`, and `Unknown`, falls
/// back to the vendor's interactive command without guessing `/S`.
///
/// Always rewrites MSI `/I` / `/I{GUID}` flags to `/X` / `/X{GUID}` in both quiet and
/// interactive modes so users are routed to uninstall rather than modify/repair.
pub fn build_uninstall_invocation(
    app: &InstalledApp,
    prefer_quiet: bool,
) -> CoreResult<UninstallInvocation> {
    build_uninstall_invocation_with_env(app, prefer_quiet, &SystemEnvProvider)
}

pub(crate) fn build_uninstall_invocation_with_env(
    app: &InstalledApp,
    prefer_quiet: bool,
    env: &dyn EnvProvider,
) -> CoreResult<UninstallInvocation> {
    if prefer_quiet {
        if let Some(ref quiet) = app.quiet_uninstall_string {
            if let Some((raw_program, mut args)) = split_windows_command_line_with_env(quiet, env) {
                let program = if raw_program.to_ascii_lowercase().ends_with(".msi") {
                    let msi_path =
                        validate_and_normalize_uninstall_program_with_env(&raw_program, env)?;
                    args.insert(0, msi_path);
                    args.insert(0, "/x".to_string());
                    resolve_system32_exe("msiexec.exe", env)
                } else {
                    validate_and_normalize_uninstall_program_with_env(&raw_program, env)?
                };
                if app.installer_type == InstallerType::Msi || is_msiexec_program(&program) {
                    rewrite_msi_install_flags(&mut args);
                }
                return Ok(UninstallInvocation {
                    program,
                    args,
                    is_quiet: true,
                    installer_type: app.installer_type,
                    used_quiet_string: true,
                });
            }
        }
    }

    let raw_cmd = app.uninstall_string.as_deref().ok_or_else(|| {
        CoreError::NotFound(format!("应用「{}」未提供卸载命令", app.display_name))
    })?;
    let (raw_program, mut args) =
        split_windows_command_line_with_env(raw_cmd, env).ok_or_else(|| {
            CoreError::Other(format!("解析应用「{}」的卸载命令失败", app.display_name))
        })?;

    // Normalize bare `.msi` package paths to absolute `%SystemRoot%\System32\msiexec.exe /x <path>`.
    let program = if raw_program.to_ascii_lowercase().ends_with(".msi") {
        let msi_path = validate_and_normalize_uninstall_program_with_env(&raw_program, env)?;
        args.insert(0, msi_path);
        args.insert(0, "/x".to_string());
        resolve_system32_exe("msiexec.exe", env)
    } else {
        validate_and_normalize_uninstall_program_with_env(&raw_program, env)?
    };

    let is_msi = app.installer_type == InstallerType::Msi || is_msiexec_program(&program);
    if is_msi {
        rewrite_msi_install_flags(&mut args);
    }

    if !prefer_quiet {
        return Ok(UninstallInvocation {
            program,
            args,
            is_quiet: false,
            installer_type: app.installer_type,
            used_quiet_string: false,
        });
    }

    let is_quiet = match quiet_protocol_spec(app.installer_type) {
        Some(spec) if spec.supports_deterministic_quiet => {
            for rule in spec.rules {
                if !flag_rule_satisfied(&args, rule) {
                    args.push(rule.flag.to_string());
                }
            }
            true
        }
        _ => false,
    };

    Ok(UninstallInvocation {
        program,
        args,
        is_quiet,
        installer_type: app.installer_type,
        used_quiet_string: false,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::models::{RegistryHive, RegistryView};
    use crate::safety::MapEnvProvider;

    fn sample_app(installer_type: InstallerType, uninstall_string: &str) -> InstalledApp {
        InstalledApp {
            id: "hklm:64:sample".to_string(),
            display_name: "SampleApp".to_string(),
            display_version: None,
            publisher: None,
            install_location: None,
            uninstall_string: Some(uninstall_string.to_string()),
            quiet_uninstall_string: None,
            installer_type,
            hive: RegistryHive::Hklm,
            view: RegistryView::Wow64_64,
            estimated_size_kb: None,
            display_icon: None,
            install_date: None,
            install_date_unix: None,
            is_broken: false,
            install_location_inferred: false,
            is_windows_installer: installer_type == InstallerType::Msi,
            url_info_about: None,
        }
    }

    #[test]
    fn detects_all_eight_installer_types_from_pe_bytes_and_never_guesses_uninstall_exe() {
        assert_eq!(
            detect_installer_type_from_bytes(b"", "msiexec.exe", "msiexec.exe /x{guid}"),
            InstallerType::Msi
        );
        assert_eq!(
            detect_installer_type_from_bytes(b"MZ...Inno Setup Messages...", "unins000.exe", ""),
            InstallerType::InnoSetup
        );
        assert_eq!(
            detect_installer_type_from_bytes(b"MZ...NullsoftInst...", "uninstall.exe", ""),
            InstallerType::Nsis
        );
        assert_eq!(
            detect_installer_type_from_bytes(b"MZ...Nullsoft.NSIS...", "remove.exe", ""),
            InstallerType::Nsis
        );
        assert_eq!(
            detect_installer_type_from_bytes(b"MZ....wixburn...", "setup.exe", ""),
            InstallerType::Burn
        );
        assert_eq!(
            detect_installer_type_from_bytes(
                b"MZ...plain",
                "update.exe",
                r"c:\apps\demo\update.exe --uninstall"
            ),
            InstallerType::Squirrel
        );
        assert_eq!(
            detect_installer_type_from_bytes(b"MZ...InstallShield...", "setup.exe", ""),
            InstallerType::InstallShield
        );
        assert_eq!(
            detect_installer_type_from_bytes(b"MZ...;!@Install@!UTF-8!...", "sfx.exe", ""),
            InstallerType::SevenZipSfx
        );
        // Generic `uninstall.exe` without NSIS signature MUST be Unknown!
        assert_eq!(
            detect_installer_type_from_bytes(
                b"MZ...plain-unknown-binary",
                "uninstall.exe",
                r"c:\apps\demo\uninstall.exe"
            ),
            InstallerType::Unknown
        );
        assert_eq!(
            detect_installer_type(Some(r"C:\Apps\Demo\Uninstall.exe"), None, "Demo"),
            InstallerType::Unknown
        );

        // UTF-16LE signature matching and sibling `unins000.dat`.
        let utf16_inno: Vec<u8> = "JR.Inno.Setup"
            .encode_utf16()
            .flat_map(u16::to_le_bytes)
            .collect();
        assert_eq!(
            detect_installer_type_from_bytes(&utf16_inno, "un.exe", ""),
            InstallerType::InnoSetup
        );

        let dir = tempfile::tempdir().unwrap();
        let uninst = dir.path().join("Uninstall.exe");
        fs::write(&uninst, b"MZ-no-marker").unwrap();
        assert_eq!(
            detect_installer_type_from_binary(&uninst, ""),
            InstallerType::Unknown
        );
        fs::write(dir.path().join("unins000.dat"), b"inno-dat").unwrap();
        assert_eq!(
            detect_installer_type_from_binary(&uninst, ""),
            InstallerType::InnoSetup
        );
    }

    #[test]
    fn splits_quoted_unquoted_spaced_and_msi_command_lines() {
        let (p1, a1) =
            split_windows_command_line(r"C:\Program Files\Demo App\uninst.exe /S").unwrap();
        assert_eq!(p1, r"C:\Program Files\Demo App\uninst.exe");
        assert_eq!(a1, vec!["/S"]);

        let (p2, a2) = split_windows_command_line(
            r#""C:\Program Files\Demo App\unins000.exe" /LOG="C:\Temp\a b.log" /SILENT"#,
        )
        .unwrap();
        assert_eq!(p2, r"C:\Program Files\Demo App\unins000.exe");
        assert_eq!(a2, vec![r"/LOG=C:\Temp\a b.log", "/SILENT"]);

        let (p3, a3) = split_windows_command_line("msiexec /X{1234-5678}").unwrap();
        assert_eq!(p3, "msiexec");
        assert_eq!(a3, vec!["/X{1234-5678}"]);

        // Domain-like `.com` inside parent folder must NOT truncate before `.exe`.
        let (p4, a4) =
            split_windows_command_line(r"C:\Apps\example.com Suite\uninst.exe /S").unwrap();
        assert_eq!(p4, r"C:\Apps\example.com Suite\uninst.exe");
        assert_eq!(a4, vec!["/S"]);

        // Escaped backslash+quote and trailing quoted backslash.
        let (p5, a5) = split_windows_command_line(
            r#""C:\Program Files\App\uninst.exe" /DIR="C:\Program Files\App\\" /S"#,
        )
        .unwrap();
        assert_eq!(p5, r"C:\Program Files\App\uninst.exe");
        assert_eq!(a5, vec![r"/DIR=C:\Program Files\App\", "/S"]);

        // Unclosed leading quote returns None.
        assert!(split_windows_command_line(r#""C:\Apps\broken.exe /S"#).is_none());
    }

    #[test]
    fn builds_safe_quiet_and_interactive_invocations_and_rewrites_msi_i_to_x() {
        let mut env = MapEnvProvider::new();
        env.insert("SystemRoot", r"C:\Windows");

        // MSI quiet mode.
        let msi_app = sample_app(InstallerType::Msi, "MsiExec.exe /I{ABCD-1234}");
        let inv = build_uninstall_invocation_with_env(&msi_app, true, &env).unwrap();
        assert_eq!(inv.program, r"C:\Windows\System32\msiexec.exe");
        assert!(inv.is_quiet);
        assert_eq!(inv.args, vec!["/X{ABCD-1234}", "/qn", "/norestart"]);

        // MSI interactive mode MUST ALSO rewrite `/I{GUID}` and `/i` -> `/X{GUID}` and `/X` without `/qn`.
        let msi_interactive = build_uninstall_invocation_with_env(&msi_app, false, &env).unwrap();
        assert!(!msi_interactive.is_quiet);
        assert_eq!(msi_interactive.args, vec!["/X{ABCD-1234}"]);

        let msi_flag = sample_app(
            InstallerType::Msi,
            r#"MsiExec.exe /I{ABCD-1234} /installdir="C:\Foo Bar" /i"#,
        );
        let inv_flag = build_uninstall_invocation_with_env(&msi_flag, false, &env).unwrap();
        assert_eq!(
            inv_flag.args,
            vec!["/X{ABCD-1234}", r"/installdir=C:\Foo Bar", "/X"]
        );

        // Inno / NSIS / Burn / Squirrel quiet modes.
        let inv_inno = build_uninstall_invocation_with_env(
            &sample_app(
                InstallerType::InnoSetup,
                r"C:\Program Files\Inno App\unins000.exe",
            ),
            true,
            &env,
        )
        .unwrap();
        assert!(inv_inno.is_quiet);
        assert!(inv_inno.args.contains(&"/VERYSILENT".to_string()));
        assert!(inv_inno.args.contains(&"/SUPPRESSMSGBOXES".to_string()));

        let inv_nsis = build_uninstall_invocation_with_env(
            &sample_app(InstallerType::Nsis, r"C:\Apps\Nsis\uninstall.exe /s"),
            true,
            &env,
        )
        .unwrap();
        assert!(inv_nsis.is_quiet);
        assert!(inv_nsis.args.iter().any(|a| a == "/S"));

        let inv_burn = build_uninstall_invocation_with_env(
            &sample_app(InstallerType::Burn, r"C:\Apps\Burn\setup.exe /uninstall"),
            true,
            &env,
        )
        .unwrap();
        assert!(inv_burn.is_quiet);
        assert_eq!(inv_burn.args, vec!["/uninstall", "/quiet", "/norestart"]);

        let inv_squirrel = build_uninstall_invocation_with_env(
            &sample_app(InstallerType::Squirrel, r"C:\Apps\Sq\Update.exe"),
            true,
            &env,
        )
        .unwrap();
        assert!(inv_squirrel.is_quiet);
        assert_eq!(inv_squirrel.args, vec!["--uninstall", "-s"]);

        // InstallShield / SevenZipSfx / Unknown must NOT append `/S`.
        for family in [
            InstallerType::InstallShield,
            InstallerType::SevenZipSfx,
            InstallerType::Unknown,
        ] {
            let inv_no_quiet = build_uninstall_invocation_with_env(
                &sample_app(family, r"C:\Apps\Custom\Uninstall.exe --gui"),
                true,
                &env,
            )
            .unwrap();
            assert!(!inv_no_quiet.is_quiet);
            assert_eq!(inv_no_quiet.args, vec!["--gui"]);
        }

        // Bare `.msi`.
        let inv_bare = build_uninstall_invocation_with_env(
            &sample_app(InstallerType::Msi, r"C:\Packages\demo.msi"),
            true,
            &env,
        )
        .unwrap();
        assert_eq!(inv_bare.program, r"C:\Windows\System32\msiexec.exe");
        assert_eq!(inv_bare.args[0], "/x");

        // Block script hosts, UNC, device paths, parent traversal, and relative paths.
        assert!(!is_uninstall_executable_missing(
            "MsiExec.exe /X{11111111-2222-3333-4444-555555555555}",
            &env
        ));
        assert!(!is_uninstall_executable_missing(
            r"C:\Windows\System32\msiexec.exe /I{11111111-2222-3333-4444-555555555555}",
            &env
        ));
        for bad_cmd in [
            r"\\server\share\uninstall.exe /S",
            r"\??\C:\Apps\uninstall.exe",
            r"C:\Apps\..\uninstall.exe",
            r"%UNKNOWN_VAR%\uninstall.exe",
            r"relative\uninstall.exe /S",
            r"powershell.exe -Command Remove-Item",
            r"pwsh -c echo",
            r"cmd.exe /c del foo",
            r"mshta.exe http://invalid",
            r"C:\Windows\System32\wscript.exe bad.vbs",
            r"C:\Windows\System32\cscript.exe bad.js",
        ] {
            assert!(
                build_uninstall_invocation_with_env(
                    &sample_app(InstallerType::Unknown, bad_cmd),
                    true,
                    &env
                )
                .is_err(),
                "expected rejection for: {bad_cmd}"
            );
        }
    }

    #[test]
    fn nsis_word_boundary_overlay_tail_msi_dash_flags_and_rundll32_dll_check() {
        // False-positive substrings MUST NOT be classified as NSIS.
        for word in ["consistent", "insist", "transistor"] {
            assert_eq!(
                detect_installer_type(Some(r"C:\Apps\Demo\remove.exe"), None, word),
                InstallerType::Unknown,
                "must not misclassify '{word}' as NSIS"
            );
        }
        assert_eq!(
            detect_installer_type(None, None, "Demo NSIS Installer"),
            InstallerType::Nsis
        );
        assert_eq!(
            detect_installer_type(None, None, "NullsoftInst"),
            InstallerType::Nsis
        );

        // Construct a minimal valid PE with `.rsrc` and appended NSIS overlay past 2 MiB.
        let dir = tempfile::tempdir().unwrap();
        let big_exe = dir.path().join("setup_overlay.exe");
        let pe_bytes = build_minimal_pe(
            &[(".text", &vec![0u8; 2_500_000]), (".rsrc", b"stub")],
            b"NullsoftInst\x00overlay-payload",
        );
        fs::write(&big_exe, &pe_bytes).unwrap();
        assert_eq!(
            detect_installer_type_from_binary(&big_exe, ""),
            InstallerType::Nsis
        );

        // `-I` and `-i{GUID}` rewrite identically to `/I` and `/i{GUID}`.
        let mut args = vec![
            "-I".to_string(),
            "-i{11111111-2222-3333-4444-555555555555}".to_string(),
            "-I{22222222-3333-4444-8555-666666666666}".to_string(),
        ];
        rewrite_msi_install_flags(&mut args);
        assert_eq!(
            args,
            vec![
                "/X".to_string(),
                "/X{11111111-2222-3333-4444-555555555555}".to_string(),
                "/X{22222222-3333-4444-8555-666666666666}".to_string(),
            ]
        );

        // `rundll32.exe` checks whether the referenced target DLL actually exists.
        let sys_dir = dir.path().join("Windows").join("System32");
        fs::create_dir_all(&sys_dir).unwrap();
        fs::write(sys_dir.join("rundll32.exe"), b"stub").unwrap();
        let existing_dll = dir.path().join("existing.dll");
        fs::write(&existing_dll, b"dll").unwrap();
        let missing_dll = dir.path().join("missing.dll");
        let mut env = MapEnvProvider::new();
        env.insert("SystemRoot", dir.path().join("Windows").to_string_lossy().into_owned());
        assert!(is_uninstall_executable_missing(
            &format!(r#"rundll32.exe "{}",UninstallEntry"#, missing_dll.display()),
            &env
        ));
        assert!(!is_uninstall_executable_missing(
            &format!(r#"rundll32.exe "{}",UninstallEntry"#, existing_dll.display()),
            &env
        ));
    }

    fn build_minimal_pe(sections: &[(&str, &[u8])], overlay: &[u8]) -> Vec<u8> {
        let e_lfanew: usize = 0x40;
        let opt_hdr_size: usize = 0;
        let sec_table_off = e_lfanew + 24 + opt_hdr_size;
        let headers_end = sec_table_off + sections.len() * 40;
        let mut buf = vec![0u8; headers_end];
        buf[0..2].copy_from_slice(b"MZ");
        buf[0x3C..0x40].copy_from_slice(&(e_lfanew as u32).to_le_bytes());
        buf[e_lfanew..e_lfanew + 4].copy_from_slice(b"PE\0\0");
        buf[e_lfanew + 6..e_lfanew + 8].copy_from_slice(&(sections.len() as u16).to_le_bytes());
        buf[e_lfanew + 20..e_lfanew + 22].copy_from_slice(&(opt_hdr_size as u16).to_le_bytes());

        let mut cursor = headers_end;
        for (idx, (name, data)) in sections.iter().enumerate() {
            let entry = sec_table_off + idx * 40;
            let name_bytes = name.as_bytes();
            let copy_len = name_bytes.len().min(8);
            buf[entry..entry + copy_len].copy_from_slice(&name_bytes[..copy_len]);
            let raw_size = data.len() as u32;
            let raw_off = if raw_size > 0 { cursor as u32 } else { 0 };
            buf[entry + 16..entry + 20].copy_from_slice(&raw_size.to_le_bytes());
            buf[entry + 20..entry + 24].copy_from_slice(&raw_off.to_le_bytes());
            buf.extend_from_slice(data);
            cursor += data.len();
        }
        buf.extend_from_slice(overlay);
        buf
    }

    #[test]
    fn structured_pe_parser_detects_wixburn_rsrc_and_overlay_and_ignores_text() {
        let dir = tempfile::tempdir().unwrap();

        // 1. `.wixburn` section name direct match.
        let burn_exe = dir.path().join("burn_setup.exe");
        fs::write(&burn_exe, build_minimal_pe(&[(".wixburn", b"")], b"")).unwrap();
        assert_eq!(
            detect_installer_type_from_binary(&burn_exe, ""),
            InstallerType::Burn
        );

        // 2. `.rsrc` targeted streaming scan detects UTF-16LE metadata, while `.text` is skipped.
        let rsrc_utf16: Vec<u8> = "JR.Inno.Setup"
            .encode_utf16()
            .flat_map(u16::to_le_bytes)
            .collect();
        let rsrc_exe = dir.path().join("inno_rsrc.exe");
        fs::write(
            &rsrc_exe,
            build_minimal_pe(&[(".text", b"code"), (".rsrc", &rsrc_utf16)], b""),
        )
        .unwrap();
        assert_eq!(
            detect_installer_type_from_binary(&rsrc_exe, ""),
            InstallerType::InnoSetup
        );

        let text_only_exe = dir.path().join("text_only.exe");
        fs::write(
            &text_only_exe,
            build_minimal_pe(&[(".text", b"NullsoftInst"), (".rsrc", b"clean")], b""),
        )
        .unwrap();
        assert_eq!(
            detect_installer_type_from_binary(&text_only_exe, ""),
            InstallerType::Unknown
        );

        // 3. Overlay starting at exact `max(PointerToRawData + SizeOfRawData)` detects 7-Zip SFX.
        let sfx_exe = dir.path().join("sfx_overlay.exe");
        let sfx_bytes = build_minimal_pe(
            &[(".text", &vec![0u8; 4096]), (".rsrc", b"meta")],
            b";!@Install@!UTF-8!\r\nRunProgram=\"setup.exe\"\r\n",
        );
        fs::write(&sfx_exe, &sfx_bytes).unwrap();
        assert_eq!(
            detect_installer_type_from_binary(&sfx_exe, ""),
            InstallerType::SevenZipSfx
        );

        // 4. Truncated/non-PE fixture falls back to sliding-window scanner.
        let fallback_exe = dir.path().join("non_pe.exe");
        let mut raw = vec![0u8; 160 * 1024];
        let sig = b"InstallShield";
        raw[128 * 1024 - 4..128 * 1024 - 4 + sig.len()].copy_from_slice(sig);
        fs::write(&fallback_exe, &raw).unwrap();
        assert_eq!(
            detect_installer_type_from_binary(&fallback_exe, ""),
            InstallerType::InstallShield
        );

        // 5. Declarative QuietProtocolSpec table agrees with InstallerType quiet capability.
        assert!(quiet_protocol_spec(InstallerType::Msi).is_some_and(|s| s.supports_deterministic_quiet));
        assert!(quiet_protocol_spec(InstallerType::InnoSetup).is_some_and(|s| s.supports_deterministic_quiet));
        assert!(quiet_protocol_spec(InstallerType::Nsis).is_some_and(|s| s.supports_deterministic_quiet));
        assert!(quiet_protocol_spec(InstallerType::Burn).is_some_and(|s| s.supports_deterministic_quiet));
        assert!(quiet_protocol_spec(InstallerType::Squirrel).is_some_and(|s| s.supports_deterministic_quiet));
        assert!(quiet_protocol_spec(InstallerType::InstallShield).is_some_and(|s| !s.supports_deterministic_quiet));
        assert!(quiet_protocol_spec(InstallerType::SevenZipSfx).is_some_and(|s| !s.supports_deterministic_quiet));
        assert!(quiet_protocol_spec(InstallerType::Unknown).is_some_and(|s| !s.supports_deterministic_quiet));
    }
}
