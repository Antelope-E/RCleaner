use std::path::PathBuf;

use crate::error::{CoreError, CoreResult};
use crate::models::{RegistryHive, RegistryView, StartupSourceKind};
use crate::safety::{self, EnvProvider, SystemEnvProvider};
use crate::startup::startup_approved::{decode_startup_approved, encode_startup_approved};
use crate::startup::StartupItem;

/// Descriptor for a Windows Run/RunOnce registry location and its paired StartupApproved key.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RegistryRunLocation {
    pub hive: RegistryHive,
    pub view: RegistryView,
    pub kind: StartupSourceKind,
    pub subkey: &'static str,
    pub approved_subkey: &'static str,
}

/// Run/RunOnce registry matrix: `HKCU` is a shared 64/32-bit key (enumerated once under
/// `Wow64_64`), while `HKLM` maintains distinct 64-bit and `WOW6432Node` views.
/// `RunOnce` entries are decoupled from `StartupApproved\Run`/`Run32` to avoid cross-writing.
pub const STANDARD_RUN_LOCATIONS: &[RegistryRunLocation] = &[
    RegistryRunLocation {
        hive: RegistryHive::Hkcu,
        view: RegistryView::Wow64_64,
        kind: StartupSourceKind::RegistryRun,
        subkey: r"Software\Microsoft\Windows\CurrentVersion\Run",
        approved_subkey: r"Software\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved\Run",
    },
    RegistryRunLocation {
        hive: RegistryHive::Hkcu,
        view: RegistryView::Wow64_64,
        kind: StartupSourceKind::RegistryRunOnce,
        subkey: r"Software\Microsoft\Windows\CurrentVersion\RunOnce",
        approved_subkey: "",
    },
    RegistryRunLocation {
        hive: RegistryHive::Hklm,
        view: RegistryView::Wow64_64,
        kind: StartupSourceKind::RegistryRun,
        subkey: r"SOFTWARE\Microsoft\Windows\CurrentVersion\Run",
        approved_subkey: r"SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved\Run",
    },
    RegistryRunLocation {
        hive: RegistryHive::Hklm,
        view: RegistryView::Wow64_32,
        kind: StartupSourceKind::RegistryRun,
        subkey: r"SOFTWARE\Microsoft\Windows\CurrentVersion\Run",
        approved_subkey: r"SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved\Run32",
    },
    RegistryRunLocation {
        hive: RegistryHive::Hklm,
        view: RegistryView::Wow64_64,
        kind: StartupSourceKind::RegistryRunOnce,
        subkey: r"SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce",
        approved_subkey: "",
    },
    RegistryRunLocation {
        hive: RegistryHive::Hklm,
        view: RegistryView::Wow64_32,
        kind: StartupSourceKind::RegistryRunOnce,
        subkey: r"SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce",
        approved_subkey: "",
    },
];

/// Descriptor for per-user and global Startup Folder paths paired with `StartupApproved\StartupFolder`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StartupFolderSpec {
    pub hive: RegistryHive,
    pub env_var: &'static str,
    pub relative_path: &'static str,
    pub approved_subkey: &'static str,
}

pub const STANDARD_STARTUP_FOLDERS: &[StartupFolderSpec] = &[
    StartupFolderSpec {
        hive: RegistryHive::Hkcu,
        env_var: "APPDATA",
        relative_path: r"Microsoft\Windows\Start Menu\Programs\Startup",
        approved_subkey: r"Software\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved\StartupFolder",
    },
    StartupFolderSpec {
        hive: RegistryHive::Hklm,
        env_var: "PROGRAMDATA",
        relative_path: r"Microsoft\Windows\Start Menu\Programs\Startup",
        approved_subkey: r"SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved\StartupFolder",
    },
];

/// Best-effort extraction of the executable path from a Windows command line string,
/// expanding environment variables and enforcing `.exe` word boundaries.
pub fn extract_executable_from_command(command: &str) -> Option<PathBuf> {
    extract_executable_from_command_with(command, &SystemEnvProvider)
}

/// Environment-injectable variant of `extract_executable_from_command`.
pub fn extract_executable_from_command_with(
    command: &str,
    env: &dyn EnvProvider,
) -> Option<PathBuf> {
    let trimmed = command.trim();
    if trimmed.is_empty() {
        return None;
    }

    let expanded = expand_env_placeholders(trimmed, env);
    let source = expanded.trim();
    if source.is_empty() {
        return None;
    }

    let exe_str = if let Some(rest) = source.strip_prefix('"') {
        rest.split('"').next()?
    } else if let Some(end) = find_boundary_executable_end(source) {
        &source[..end]
    } else {
        source.split_whitespace().next()?
    };

    let cleaned = exe_str.trim();
    if cleaned.is_empty() {
        None
    } else {
        Some(PathBuf::from(cleaned))
    }
}

fn expand_env_placeholders(input: &str, env: &dyn EnvProvider) -> String {
    let mut current = input.to_string();
    for _ in 0..4 {
        let mut out = String::with_capacity(current.len());
        let chars: Vec<char> = current.chars().collect();
        let mut i = 0;
        let mut changed = false;
        while i < chars.len() {
            if chars[i] == '%' {
                if let Some(rel_end) = chars[i + 1..].iter().position(|&c| c == '%') {
                    let end = i + 1 + rel_end;
                    if end > i + 1 {
                        let var: String = chars[i + 1..end].iter().collect();
                        if let Some(val) = env.get_var(&var) {
                            out.push_str(val.trim());
                            i = end + 1;
                            changed = true;
                            continue;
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

fn find_boundary_executable_end(input: &str) -> Option<usize> {
    let lower = input.to_ascii_lowercase();
    for ext_group in [
        [".exe", ".msi", ".bat", ".cmd"].as_slice(),
        [".com"].as_slice(),
    ] {
        let mut best: Option<usize> = None;
        for ext in ext_group {
            let mut from = 0usize;
            while let Some(rel) = lower[from..].find(ext) {
                let end = from + rel + ext.len();
                let boundary_ok = lower[end..]
                    .chars()
                    .next()
                    .map(|c| c.is_whitespace() || matches!(c, '"' | '/' | ','))
                    .unwrap_or(true);
                if boundary_ok {
                    best = Some(match best {
                        Some(prev) => prev.min(end),
                        None => end,
                    });
                    break;
                }
                from = end;
            }
        }
        if best.is_some() {
            return best;
        }
    }
    None
}

/// Builds a deterministic ID for a registry Run/RunOnce startup entry.
pub fn make_registry_startup_id(
    hive: RegistryHive,
    view: RegistryView,
    kind: StartupSourceKind,
    name: &str,
) -> String {
    let h = match hive {
        RegistryHive::Hkcu => "hkcu",
        RegistryHive::Hklm => "hklm",
        RegistryHive::Hkcr => "hkcr",
    };
    let v = match view {
        RegistryView::Wow64_64 => "64",
        RegistryView::Wow64_32 => "32",
    };
    let k = match kind {
        StartupSourceKind::RegistryRun => "run",
        StartupSourceKind::RegistryRunOnce => "runonce",
        _ => "reg",
    };
    format!("reg:{h}:{v}:{k}:{name}")
}

/// Builds a deterministic ID for a startup folder shortcut/executable entry.
pub fn make_folder_startup_id(hive: RegistryHive, file_name: &str) -> String {
    let h = match hive {
        RegistryHive::Hkcu => "hkcu",
        RegistryHive::Hklm => "hklm",
        RegistryHive::Hkcr => "hkcr",
    };
    format!("folder:{h}:{file_name}")
}

#[cfg(any(windows, test))]
fn is_registry_startup_protected(kind: StartupSourceKind, name: &str, command: &str) -> bool {
    kind == StartupSourceKind::RegistryRunOnce || safety::is_protected_startup(name, Some(command))
}

#[cfg(windows)]
pub(crate) fn enumerate_registry_and_folders() -> CoreResult<Vec<StartupItem>> {
    use std::fs;
    use windows::Win32::System::Registry::{HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE};

    let mut items = Vec::new();

    for loc in STANDARD_RUN_LOCATIONS {
        let root = match loc.hive {
            RegistryHive::Hkcu => HKEY_CURRENT_USER,
            RegistryHive::Hklm => HKEY_LOCAL_MACHINE,
            RegistryHive::Hkcr => continue,
        };
        let values = read_string_values(root, loc.subkey, loc.view)?;
        for (name, command) in values {
            // `RunOnce` is decoupled from `StartupApproved\Run`/`Run32`.
            let raw_approved = if loc.kind == StartupSourceKind::RegistryRunOnce
                || loc.approved_subkey.is_empty()
            {
                None
            } else {
                // `Explorer\StartupApproved\Run` and `Run32` live in the 64-bit registry view on Win64.
                read_binary_value(root, loc.approved_subkey, RegistryView::Wow64_64, &name)?
                    .or_else(|| {
                        if loc.view != RegistryView::Wow64_64 {
                            read_binary_value(root, loc.approved_subkey, loc.view, &name)
                                .ok()
                                .flatten()
                        } else {
                            None
                        }
                    })
            };
            let enabled = raw_approved
                .as_deref()
                .and_then(decode_startup_approved)
                .map(|s| s.enabled)
                .unwrap_or(true);
            let executable_path = extract_executable_from_command(&command);
            let protected = is_registry_startup_protected(loc.kind, &name, &command);

            items.push(StartupItem {
                id: make_registry_startup_id(loc.hive, loc.view, loc.kind, &name),
                name,
                source: loc.kind,
                command: Some(command),
                executable_path,
                publisher: None,
                enabled,
                protected,
                hive: Some(loc.hive),
                view: Some(loc.view),
                location: format!("{}\\{}", loc.hive.as_reg_export_prefix(), loc.subkey),
                service_start_type: None,
                raw_approved_bytes: raw_approved,
            });
        }
    }

    for folder in STANDARD_STARTUP_FOLDERS {
        let Some(base) = std::env::var_os(folder.env_var) else {
            continue;
        };
        let full_dir = PathBuf::from(base).join(folder.relative_path);
        if !full_dir.is_dir() {
            continue;
        }
        let root = match folder.hive {
            RegistryHive::Hkcu => HKEY_CURRENT_USER,
            RegistryHive::Hklm => HKEY_LOCAL_MACHINE,
            RegistryHive::Hkcr => continue,
        };
        if let Ok(entries) = fs::read_dir(&full_dir) {
            for entry in entries.flatten() {
                let path = entry.path();
                if !path.is_file() {
                    continue;
                }
                let file_name = entry.file_name().to_string_lossy().into_owned();
                if file_name.eq_ignore_ascii_case("desktop.ini") {
                    continue;
                }
                let raw_approved =
                    read_binary_value(root, folder.approved_subkey, RegistryView::Wow64_64, &file_name)?;
                let enabled = raw_approved
                    .as_deref()
                    .and_then(decode_startup_approved)
                    .map(|s| s.enabled)
                    .unwrap_or(true);
                let cmd = path.to_string_lossy().into_owned();
                let resolved_target = if path
                    .extension()
                    .and_then(|e| e.to_str())
                    .map(|e| e.eq_ignore_ascii_case("lnk"))
                    .unwrap_or(false)
                {
                    crate::uninstaller::extract_lnk_target_path(&path)
                } else {
                    None
                };
                let target_cmd_for_check = resolved_target
                    .as_ref()
                    .map(|p| p.to_string_lossy().into_owned());
                let protected = safety::is_protected_startup(&file_name, Some(&cmd))
                    || target_cmd_for_check
                        .as_deref()
                        .map(|t| safety::is_protected_startup(&file_name, Some(t)))
                        .unwrap_or(false);

                items.push(StartupItem {
                    id: make_folder_startup_id(folder.hive, &file_name),
                    name: file_name,
                    source: StartupSourceKind::StartupFolder,
                    command: Some(cmd),
                    executable_path: resolved_target.or(Some(path)),
                    publisher: None,
                    enabled,
                    protected,
                    hive: Some(folder.hive),
                    view: Some(RegistryView::Wow64_64),
                    location: full_dir.to_string_lossy().into_owned(),
                    service_start_type: None,
                    raw_approved_bytes: raw_approved,
                });
            }
        }
    }

    Ok(crate::startup::deduplicate_startup_items(items))
}

#[cfg(windows)]
pub(crate) fn set_startup_approved_enabled(
    item: &StartupItem,
    enabled: bool,
    override_raw: Option<&[u8]>,
) -> CoreResult<Option<Vec<u8>>> {
    use windows::Win32::System::Registry::{HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE};

    let hive = item.hive.ok_or_else(|| {
        CoreError::Other(format!("startup item '{}' is missing registry hive", item.id))
    })?;
    let view = item.view.unwrap_or(RegistryView::Wow64_64);
    let root = match hive {
        RegistryHive::Hkcu => HKEY_CURRENT_USER,
        RegistryHive::Hklm => HKEY_LOCAL_MACHINE,
        RegistryHive::Hkcr => {
            return Err(CoreError::ProtectedTarget {
                target: item.id.clone(),
                reason: "HKCR is not valid for StartupApproved".to_string(),
            });
        }
    };

    let (approved_subkey, approved_view) = match item.source {
        StartupSourceKind::StartupFolder => (
            if hive == RegistryHive::Hkcu {
                r"Software\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved\StartupFolder"
            } else {
                r"SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved\StartupFolder"
            },
            RegistryView::Wow64_64,
        ),
        StartupSourceKind::RegistryRun => match (hive, view) {
            (RegistryHive::Hkcu, _) => (
                r"Software\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved\Run",
                RegistryView::Wow64_64,
            ),
            (RegistryHive::Hklm, RegistryView::Wow64_64) => (
                r"SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved\Run",
                RegistryView::Wow64_64,
            ),
            (RegistryHive::Hklm, RegistryView::Wow64_32) => (
                r"SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved\Run32",
                RegistryView::Wow64_64,
            ),
            (RegistryHive::Hkcr, _) => {
                return Err(CoreError::ProtectedTarget {
                    target: item.id.clone(),
                    reason: "禁止修改合并视图根键下的启动项".to_string(),
                });
            }
        },
        StartupSourceKind::RegistryRunOnce => {
            return Err(CoreError::Other(
                "RunOnce entries are decoupled from StartupApproved and cannot be toggled via Run flags"
                    .to_string(),
            ));
        }
        _ => {
            return Err(CoreError::Other(format!(
                "source {:?} does not use StartupApproved",
                item.source
            )));
        }
    };

    let encoded = match override_raw {
        Some(raw) => raw.to_vec(),
        None => {
            let existing = read_binary_value(root, approved_subkey, approved_view, &item.name)?;
            let now_ft = (!enabled).then(current_windows_filetime);
            encode_startup_approved(existing.as_deref(), enabled, now_ft)
        }
    };

    write_binary_value(root, approved_subkey, approved_view, &item.name, &encoded)?;
    Ok(Some(encoded))
}

#[cfg(windows)]
fn current_windows_filetime() -> u64 {
    let unix_secs = crate::models::unix_timestamp_secs();
    (unix_secs + 11_644_473_600) * 10_000_000
}

#[cfg(windows)]
struct RegKeyGuard(windows::Win32::System::Registry::HKEY);

#[cfg(windows)]
impl Drop for RegKeyGuard {
    fn drop(&mut self) {
        if !self.0.is_invalid() {
            // SAFETY: sole owner of valid HKEY.
            unsafe {
                let _ = windows::Win32::System::Registry::RegCloseKey(self.0);
            }
        }
    }
}

#[cfg(windows)]
fn to_wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

#[cfg(windows)]
fn wow_flag(view: RegistryView) -> windows::Win32::System::Registry::REG_SAM_FLAGS {
    match view {
        RegistryView::Wow64_64 => windows::Win32::System::Registry::KEY_WOW64_64KEY,
        RegistryView::Wow64_32 => windows::Win32::System::Registry::KEY_WOW64_32KEY,
    }
}

#[cfg(windows)]
fn read_string_values(
    root: windows::Win32::System::Registry::HKEY,
    subkey: &str,
    view: RegistryView,
) -> CoreResult<Vec<(String, String)>> {
    use windows::core::{PCWSTR, PWSTR};
    use windows::Win32::Foundation::{ERROR_MORE_DATA, ERROR_NO_MORE_ITEMS, ERROR_SUCCESS};
    use windows::Win32::System::Registry::{
        RegEnumValueW, RegOpenKeyExW, HKEY, KEY_READ, REG_EXPAND_SZ, REG_SZ, REG_VALUE_TYPE,
    };

    let subkey_w = to_wide(subkey);
    let mut hkey = HKEY::default();
    // SAFETY: read-only open with `KEY_READ`.
    let rc = unsafe {
        RegOpenKeyExW(
            root,
            PCWSTR(subkey_w.as_ptr()),
            Some(0),
            KEY_READ | wow_flag(view),
            &mut hkey,
        )
    };
    if rc != ERROR_SUCCESS {
        return Ok(Vec::new());
    }
    let guard = RegKeyGuard(hkey);

    let mut out = Vec::new();
    let mut index = 0u32;
    let mut name_buf = vec![0u16; 512];
    let mut data_buf = vec![0u8; 2048];
    let mut retries = 0u8;
    loop {
        let mut name_len = name_buf.len() as u32;
        let mut data_len = data_buf.len() as u32;
        let mut val_type = 0u32;
        // SAFETY: buffers match their reported lengths.
        let enum_rc = unsafe {
            RegEnumValueW(
                guard.0,
                index,
                Some(PWSTR(name_buf.as_mut_ptr())),
                &mut name_len,
                None,
                Some(&mut val_type),
                Some(data_buf.as_mut_ptr()),
                Some(&mut data_len),
            )
        };
        if enum_rc == ERROR_NO_MORE_ITEMS {
            break;
        }
        if enum_rc == ERROR_MORE_DATA {
            if retries < 4 {
                retries += 1;
                if name_buf.len() < 32_768 && name_len as usize + 2 >= name_buf.len() {
                    let next = (name_buf.len() * 2).min(32_768);
                    name_buf.resize(next, 0);
                }
                let needed_data = (data_len as usize)
                    .max(data_buf.len().saturating_mul(2))
                    .min(262_144);
                if needed_data > data_buf.len() {
                    data_buf.resize(needed_data, 0);
                }
                continue;
            }
            retries = 0;
            index += 1;
            continue;
        }
        if enum_rc != ERROR_SUCCESS {
            break;
        }
        retries = 0;
        index += 1;

        let vt = REG_VALUE_TYPE(val_type);
        if vt != REG_SZ && vt != REG_EXPAND_SZ {
            continue;
        }

        let name = String::from_utf16_lossy(&name_buf[..name_len as usize]);
        let units: Vec<u16> = data_buf[..data_len as usize]
            .as_chunks::<2>()
            .0
            .iter()
            .map(|c| u16::from_le_bytes(*c))
            .take_while(|&u| u != 0)
            .collect();
        let command = String::from_utf16_lossy(&units);
        if !name.is_empty() && !command.is_empty() {
            out.push((name, command));
        }
    }
    Ok(out)
}

#[cfg(windows)]
fn read_binary_value(
    root: windows::Win32::System::Registry::HKEY,
    subkey: &str,
    view: RegistryView,
    name: &str,
) -> CoreResult<Option<Vec<u8>>> {
    use windows::core::PCWSTR;
    use windows::Win32::Foundation::ERROR_SUCCESS;
    use windows::Win32::System::Registry::{
        RegOpenKeyExW, RegQueryValueExW, HKEY, KEY_READ, REG_VALUE_TYPE,
    };

    let subkey_w = to_wide(subkey);
    let mut hkey = HKEY::default();
    // SAFETY: read-only open with `KEY_READ`.
    let rc = unsafe {
        RegOpenKeyExW(
            root,
            PCWSTR(subkey_w.as_ptr()),
            Some(0),
            KEY_READ | wow_flag(view),
            &mut hkey,
        )
    };
    if rc != ERROR_SUCCESS {
        return Ok(None);
    }
    let guard = RegKeyGuard(hkey);

    let name_w = to_wide(name);
    let mut buf = vec![0u8; 64];
    loop {
        let mut len = buf.len() as u32;
        let mut val_type = REG_VALUE_TYPE::default();
        // SAFETY: `buf` is valid for `len` bytes.
        let qrc = unsafe {
            RegQueryValueExW(
                guard.0,
                PCWSTR(name_w.as_ptr()),
                None,
                Some(&mut val_type),
                Some(buf.as_mut_ptr()),
                Some(&mut len),
            )
        };
        if qrc == windows::Win32::Foundation::ERROR_MORE_DATA {
            let next = (len as usize).max(buf.len().saturating_mul(2));
            if next > 65_536 || next <= buf.len() {
                return Ok(None);
            }
            buf.resize(next, 0);
            continue;
        }
        if qrc != ERROR_SUCCESS {
            return Ok(None);
        }
        buf.truncate((len as usize).min(buf.len()));
        return Ok(Some(buf));
    }
}

#[cfg(windows)]
fn write_binary_value(
    root: windows::Win32::System::Registry::HKEY,
    subkey: &str,
    view: RegistryView,
    name: &str,
    data: &[u8],
) -> CoreResult<()> {
    use windows::core::PCWSTR;
    use windows::Win32::Foundation::ERROR_SUCCESS;
    use windows::Win32::System::Registry::{
        RegCreateKeyExW, RegSetValueExW, HKEY, KEY_SET_VALUE, REG_BINARY, REG_OPTION_NON_VOLATILE,
    };

    let subkey_w = to_wide(subkey);
    let mut hkey = HKEY::default();
    // SAFETY: creating/opening explicitly with `KEY_SET_VALUE` after safety validation.
    let rc = unsafe {
        RegCreateKeyExW(
            root,
            PCWSTR(subkey_w.as_ptr()),
            Some(0),
            PCWSTR::null(),
            REG_OPTION_NON_VOLATILE,
            KEY_SET_VALUE | wow_flag(view),
            None,
            &mut hkey,
            None,
        )
    };
    if rc != ERROR_SUCCESS {
        return Err(CoreError::Win32 {
            api: "RegCreateKeyExW",
            code: rc.0,
            message: format!("failed to create/open '{subkey}' for write"),
        });
    }
    let guard = RegKeyGuard(hkey);
    let name_w = to_wide(name);
    // SAFETY: `data` slice stays live throughout the synchronous call.
    let set_rc = unsafe {
        RegSetValueExW(
            guard.0,
            PCWSTR(name_w.as_ptr()),
            Some(0),
            REG_BINARY,
            Some(data),
        )
    };
    if set_rc != ERROR_SUCCESS {
        return Err(CoreError::Win32 {
            api: "RegSetValueExW",
            code: set_rc.0,
            message: format!("failed to write StartupApproved value '{name}'"),
        });
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn standard_run_locations_avoid_hkcu_wow64_duplicates_and_keep_hklm_dual_views() {
        for kind in [StartupSourceKind::RegistryRun, StartupSourceKind::RegistryRunOnce] {
            let hkcu_views: Vec<RegistryView> = STANDARD_RUN_LOCATIONS
                .iter()
                .filter(|l| l.hive == RegistryHive::Hkcu && l.kind == kind)
                .map(|l| l.view)
                .collect();
            assert_eq!(hkcu_views, vec![RegistryView::Wow64_64]);

            for view in [RegistryView::Wow64_64, RegistryView::Wow64_32] {
                assert!(
                    STANDARD_RUN_LOCATIONS
                        .iter()
                        .any(|l| l.hive == RegistryHive::Hklm && l.view == view && l.kind == kind),
                    "missing HKLM {view:?} {kind:?}"
                );
            }
        }
        assert!(STANDARD_RUN_LOCATIONS
            .iter()
            .filter(|l| l.kind == StartupSourceKind::RegistryRunOnce)
            .all(|l| l.approved_subkey.is_empty()));
    }

    #[test]
    fn extracts_executable_paths_from_commands() {
        let mut env = crate::safety::MapEnvProvider::new();
        env.insert("PROGRAMFILES", r"C:\Program Files");
        assert_eq!(
            extract_executable_from_command(r#""C:\Program Files\Demo\app.exe" --silent"#),
            Some(PathBuf::from(r"C:\Program Files\Demo\app.exe"))
        );
        assert_eq!(
            extract_executable_from_command(r"C:\Apps\helper.exe /minimized"),
            Some(PathBuf::from(r"C:\Apps\helper.exe"))
        );
        assert_eq!(
            extract_executable_from_command_with(r"C:\Dir\my.exe.bak\app.exe /S", &env),
            Some(PathBuf::from(r"C:\Dir\my.exe.bak\app.exe"))
        );
        assert_eq!(
            extract_executable_from_command_with(r"%ProgramFiles%\Demo\app.exe /tray", &env),
            Some(PathBuf::from(r"C:\Program Files\Demo\app.exe"))
        );
        assert_eq!(extract_executable_from_command("   "), None);
    }

    #[test]
    fn run_once_entries_are_marked_protected() {
        assert!(is_registry_startup_protected(
            StartupSourceKind::RegistryRunOnce,
            "MyCustomUpdater",
            r"C:\Apps\Demo\updater.exe"
        ));
        assert!(!is_registry_startup_protected(
            StartupSourceKind::RegistryRun,
            "MyCustomUpdater",
            r"C:\Apps\Demo\updater.exe"
        ));
    }
}
