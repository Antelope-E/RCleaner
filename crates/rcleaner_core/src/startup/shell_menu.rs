use serde::{Deserialize, Serialize};

use crate::models::RegistryHive;
#[cfg(test)]
use crate::safety::{normalize_windows_like_path, EnvProvider, SafetyContext};
#[cfg(test)]
use std::path::PathBuf;

/// Standard Windows Explorer shell verb and ContextMenuHandlers registration locations.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ShellMenuLocation {
    pub hive: RegistryHive,
    pub subkey: &'static str,
    pub is_handler: bool,
}

/// High-level Explorer target scope grouping for shell context menu entries.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ShellMenuScope {
    File,
    Directory,
    DirectoryBackground,
    Drive,
    Folder,
    Other,
}

/// Maps a shell menu registry location string to one of the 5 standard Explorer scopes (or `Other`).
pub fn classify_shell_menu_scope(location: &str) -> ShellMenuScope {
    let norm = location
        .trim()
        .replace('/', "\\")
        .trim_matches('\\')
        .to_ascii_lowercase();
    let tail = norm
        .split_once(r"\classes\")
        .map(|(_, rest)| rest)
        .unwrap_or_else(|| norm.strip_prefix(r"classes\").unwrap_or(&norm));

    if tail == "*" || tail.starts_with(r"*\") {
        ShellMenuScope::File
    } else if tail == r"directory\background" || tail.starts_with(r"directory\background\") {
        ShellMenuScope::DirectoryBackground
    } else if tail == "directory" || tail.starts_with(r"directory\") {
        ShellMenuScope::Directory
    } else if tail == "drive" || tail.starts_with(r"drive\") {
        ShellMenuScope::Drive
    } else if tail == "folder" || tail.starts_with(r"folder\") {
        ShellMenuScope::Folder
    } else {
        ShellMenuScope::Other
    }
}

pub const STANDARD_SHELL_MENU_LOCATIONS: &[ShellMenuLocation] = &[
    // HKLM (10)
    ShellMenuLocation {
        hive: RegistryHive::Hklm,
        subkey: r"SOFTWARE\Classes\*\shell",
        is_handler: false,
    },
    ShellMenuLocation {
        hive: RegistryHive::Hklm,
        subkey: r"SOFTWARE\Classes\*\shellex\ContextMenuHandlers",
        is_handler: true,
    },
    ShellMenuLocation {
        hive: RegistryHive::Hklm,
        subkey: r"SOFTWARE\Classes\Directory\shell",
        is_handler: false,
    },
    ShellMenuLocation {
        hive: RegistryHive::Hklm,
        subkey: r"SOFTWARE\Classes\Directory\shellex\ContextMenuHandlers",
        is_handler: true,
    },
    ShellMenuLocation {
        hive: RegistryHive::Hklm,
        subkey: r"SOFTWARE\Classes\Directory\Background\shell",
        is_handler: false,
    },
    ShellMenuLocation {
        hive: RegistryHive::Hklm,
        subkey: r"SOFTWARE\Classes\Directory\Background\shellex\ContextMenuHandlers",
        is_handler: true,
    },
    ShellMenuLocation {
        hive: RegistryHive::Hklm,
        subkey: r"SOFTWARE\Classes\Drive\shell",
        is_handler: false,
    },
    ShellMenuLocation {
        hive: RegistryHive::Hklm,
        subkey: r"SOFTWARE\Classes\Drive\shellex\ContextMenuHandlers",
        is_handler: true,
    },
    ShellMenuLocation {
        hive: RegistryHive::Hklm,
        subkey: r"SOFTWARE\Classes\Folder\shell",
        is_handler: false,
    },
    ShellMenuLocation {
        hive: RegistryHive::Hklm,
        subkey: r"SOFTWARE\Classes\Folder\shellex\ContextMenuHandlers",
        is_handler: true,
    },
    // HKCU (10)
    ShellMenuLocation {
        hive: RegistryHive::Hkcu,
        subkey: r"Software\Classes\*\shell",
        is_handler: false,
    },
    ShellMenuLocation {
        hive: RegistryHive::Hkcu,
        subkey: r"Software\Classes\*\shellex\ContextMenuHandlers",
        is_handler: true,
    },
    ShellMenuLocation {
        hive: RegistryHive::Hkcu,
        subkey: r"Software\Classes\Directory\shell",
        is_handler: false,
    },
    ShellMenuLocation {
        hive: RegistryHive::Hkcu,
        subkey: r"Software\Classes\Directory\shellex\ContextMenuHandlers",
        is_handler: true,
    },
    ShellMenuLocation {
        hive: RegistryHive::Hkcu,
        subkey: r"Software\Classes\Directory\Background\shell",
        is_handler: false,
    },
    ShellMenuLocation {
        hive: RegistryHive::Hkcu,
        subkey: r"Software\Classes\Directory\Background\shellex\ContextMenuHandlers",
        is_handler: true,
    },
    ShellMenuLocation {
        hive: RegistryHive::Hkcu,
        subkey: r"Software\Classes\Drive\shell",
        is_handler: false,
    },
    ShellMenuLocation {
        hive: RegistryHive::Hkcu,
        subkey: r"Software\Classes\Drive\shellex\ContextMenuHandlers",
        is_handler: true,
    },
    ShellMenuLocation {
        hive: RegistryHive::Hkcu,
        subkey: r"Software\Classes\Folder\shell",
        is_handler: false,
    },
    ShellMenuLocation {
        hive: RegistryHive::Hkcu,
        subkey: r"Software\Classes\Folder\shellex\ContextMenuHandlers",
        is_handler: true,
    },
];

#[cfg(test)]
pub(crate) fn is_allowlisted_shell_menu_subkey(hive: RegistryHive, subkey: &str) -> bool {
    let norm = subkey.trim().trim_matches('\\').replace('/', "\\");
    if norm.split('\\').any(|s| s == "..") {
        return false;
    }
    let norm_low = norm.to_ascii_lowercase();
    STANDARD_SHELL_MENU_LOCATIONS.iter().any(|loc| {
        if loc.hive != hive {
            return false;
        }
        let base_prefix = format!("{}\\", loc.subkey.to_ascii_lowercase());
        if let Some(child) = norm_low.strip_prefix(&base_prefix) {
            !child.is_empty() && !child.contains('\\')
        } else {
            false
        }
    })
}

/// Core shell verbs and built-in Windows Explorer handlers that must remain protected from disabling.
const PROTECTED_SHELL_VERBS: &[&str] = &[
    "open",
    "opennew",
    "opennewprocess",
    "opennewtab",
    "openinnewtab",
    "opennewwindow",
    "explore",
    "find",
    "runas",
    "runasuser",
    "properties",
    "cmd",
    "powershell",
    "windows.powershell",
    "workfolders",
    "sharing",
    "modernsharing",
    "offline files",
    "encryptionmenu",
    "pintostartscreen",
    "pintohome",
    "pintotaskbar",
    "copyaspath",
    "copyaspathmenu",
    "open with",
    "open with encryptionmenu",
    "library location",
    "updateencryptionsettings",
    "format",
    "eject",
    "manage",
    "mount",
    "burn",
    "autoplay",
    "new",
    "sendto",
    "encrypt-bde",
    "encrypt-bde-elev",
    "unlock-bde",
    "manage-bde",
    "resume-bde",
    "resume-bde-elev",
];

/// Built-in Windows Explorer shell context menu handler CLSIDs.
const PROTECTED_SHELL_CLSIDS: &[&str] = &[
    "{90aa3a4e-1cba-4233-b8bb-535773d48449}", // Pin to Taskbar
    "{a2a9545d-a0c2-42b4-9708-a0b2badd77c8}", // Pin to Start Menu
    "{596ab062-b4d2-4215-9f74-e9109b0a8153}", // Previous Versions
    "{09a47860-11b0-4da5-afa5-26d86198a780}", // Open With / Modern shell menu helper
    "{f81e9010-6ea4-11ce-a7ff-00aa003ca9f6}", // Sharing
    "{7e9df00a-478e-4810-965f-755679b47171}", // ModernSharing / Share
    "{474c98ee-cf3d-41f5-80e3-4aab0ab04301}", // Offline Files
    "{d969a300-e7ff-11d0-a93b-00a0c90f2719}", // New
    "{7ba4c740-9e81-11cf-99d3-00aa004ae837}", // Send To
    "{e2bf9676-5f8f-435c-97eb-11607a5bedf7}", // ModernSharing
    "{3dad6c5d-2167-4cae-9914-f99e41c12cfa}", // Library Location
    "{a470f8cf-a1e8-4f65-8335-227475aa5c46}", // EncryptionMenu
    "{1d27f844-3a1f-4410-85ac-14651078412d}", // Compatibility
];

#[cfg(test)]
const GENERIC_SHELL_PROXY_DLLS: &[&str] = &[
    "shell32.dll",
    "shdocvw.dll",
    "explorerframe.dll",
    "windows.storage.dll",
];

pub fn is_protected_shell_verb(name: &str) -> bool {
    let lower = name.trim().to_ascii_lowercase();
    let stripped = lower.strip_prefix('-').unwrap_or(&lower);
    lower.is_empty()
        || lower.starts_with("windows.")
        || PROTECTED_SHELL_VERBS.contains(&lower.as_str())
        || PROTECTED_SHELL_CLSIDS.contains(&stripped)
}

#[cfg(test)]
fn expand_shell_path_with(raw: &str, env: &dyn EnvProvider) -> Option<String> {
    let cleaned = raw.trim().trim_matches('"').trim();
    if cleaned.is_empty() {
        return None;
    }
    let expanded = if cleaned.contains('%') {
        SafetyContext::from_env(env)
            .expand_env_path(cleaned)
            .map(|p| p.to_string_lossy().into_owned())
            .unwrap_or_else(|_| cleaned.to_string())
    } else {
        cleaned.to_string()
    };
    let norm = normalize_windows_like_path(&expanded);
    (!norm.trim().is_empty()).then_some(norm)
}

#[cfg(test)]
fn is_under_system_bin_dir(path_str: &str, env: &dyn EnvProvider) -> bool {
    let norm = expand_shell_path_with(path_str, env)
        .unwrap_or_else(|| normalize_windows_like_path(path_str))
        .to_ascii_lowercase();
    if norm.is_empty() {
        return false;
    }
    if norm.starts_with("%systemroot%\\system32\\")
        || norm.starts_with("%systemroot%\\syswow64\\")
        || norm.starts_with("%windir%\\system32\\")
        || norm.starts_with("%windir%\\syswow64\\")
        || norm.contains("\\windows\\system32\\")
        || norm.contains("\\windows\\syswow64\\")
        || norm.contains("\\windows\\systemapps\\")
        || norm.contains("\\program files\\windows defender\\")
    {
        return true;
    }
    for var in ["SystemRoot", "WINDIR"] {
        if let Some(root) = env.get_var(var) {
            let wr = normalize_windows_like_path(&root).to_ascii_lowercase();
            if norm.starts_with(&format!("{wr}\\system32\\"))
                || norm.starts_with(&format!("{wr}\\syswow64\\"))
                || norm.starts_with(&format!("{wr}\\systemapps\\"))
                || norm.ends_with(&format!("{wr}\\explorer.exe"))
            {
                return true;
            }
        }
    }
    false
}

#[cfg(test)]
fn is_system_shell_dll_path_with(raw_dll: &str, env: &dyn EnvProvider) -> bool {
    let Some(expanded) = expand_shell_path_with(raw_dll, env) else {
        return false;
    };
    if !is_under_system_bin_dir(&expanded, env) {
        return false;
    }
    let low = expanded.to_ascii_lowercase();
    let file_name = low.rsplit('\\').next().unwrap_or(&low);
    !GENERIC_SHELL_PROXY_DLLS.contains(&file_name)
}

#[cfg(test)]
fn clean_shell_display_name(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed.starts_with('@')
        || crate::system_tools::is_valid_braced_guid(trimmed.trim_start_matches('-'))
    {
        return None;
    }
    let mut out = String::with_capacity(trimmed.len());
    let mut chars = trimmed.chars().peekable();
    while let Some(ch) = chars.next() {
        if ch == '&' {
            if chars.peek() == Some(&'&') {
                out.push('&');
                let _ = chars.next();
            }
            continue;
        }
        out.push(ch);
    }
    let final_s = out.trim().to_string();
    (!final_s.is_empty()).then_some(final_s)
}

#[cfg(test)]
fn resolve_shell_handler_metadata(
    entry_name: &str,
    clsid: Option<&str>,
    inproc_dll: Option<&str>,
    clsid_friendly: Option<&str>,
    env: &dyn EnvProvider,
) -> (String, Option<PathBuf>, bool) {
    let protected = is_protected_shell_verb(entry_name)
        || clsid.is_some_and(is_protected_shell_verb)
        || inproc_dll.is_some_and(|d| is_system_shell_dll_path_with(d, env));

    let executable_path = inproc_dll.and_then(|dll| {
        let expanded = expand_shell_path_with(dll, env)?;
        if is_system_shell_dll_path_with(&expanded, env) {
            None
        } else {
            let low = expanded.to_ascii_lowercase();
            let file_name = low.rsplit('\\').next().unwrap_or(&low);
            if GENERIC_SHELL_PROXY_DLLS.contains(&file_name) {
                None
            } else {
                Some(PathBuf::from(expanded))
            }
        }
    });

    let entry_trimmed = entry_name.trim();
    let entry_is_guid =
        crate::system_tools::is_valid_braced_guid(entry_trimmed.trim_start_matches('-'));
    let display_name = if entry_trimmed.is_empty() || entry_is_guid {
        clsid_friendly
            .and_then(clean_shell_display_name)
            .unwrap_or_else(|| entry_name.to_string())
    } else {
        entry_name.to_string()
    };

    (display_name, executable_path, protected)
}

#[cfg(test)]
fn resolve_shell_verb_display_name(entry_name: &str, mui_verb: Option<&str>) -> String {
    mui_verb
        .and_then(clean_shell_display_name)
        .unwrap_or_else(|| entry_name.to_string())
}

/// Idempotently toggles a `ContextMenuHandlers` default CLSID value between enabled (`{...}`)
/// and reversibly disabled (`-{...}`).
pub fn toggle_clsid_disabled(value: &str, enabled: bool) -> String {
    let trimmed = value.trim();
    if trimmed.is_empty() {
        return String::new();
    }
    let clean = trimmed.strip_prefix('-').unwrap_or(trimmed);
    if enabled {
        clean.to_string()
    } else {
        format!("-{clean}")
    }
}

pub fn make_shell_menu_id(hive: RegistryHive, subkey: &str, entry_name: &str) -> String {
    let h = match hive {
        RegistryHive::Hkcu => "hkcu",
        RegistryHive::Hklm => "hklm",
        RegistryHive::Hkcr => "hkcr",
    };
    format!("shell:{h}:{subkey}\\{entry_name}")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn toggles_clsid_disabled_prefix_idempotently() {
        let clsid = "{12345678-1234-1234-1234-1234567890AB}";
        let dis1 = toggle_clsid_disabled(clsid, false);
        assert_eq!(dis1, "-{12345678-1234-1234-1234-1234567890AB}");
        assert_eq!(toggle_clsid_disabled(&dis1, false), dis1);
        assert_eq!(toggle_clsid_disabled(&dis1, true), clsid);
        assert_eq!(toggle_clsid_disabled(clsid, true), clsid);
    }

    #[test]
    fn protects_core_shell_verbs() {
        assert!(is_protected_shell_verb("open"));
        assert!(is_protected_shell_verb("Properties"));
        assert!(is_protected_shell_verb("WorkFolders"));
        assert!(is_protected_shell_verb("Sharing"));
        assert!(is_protected_shell_verb("ModernSharing"));
        assert!(is_protected_shell_verb("Windows.CopyAsPath"));
        assert!(is_protected_shell_verb("format"));
        assert!(is_protected_shell_verb("eject"));
        assert!(is_protected_shell_verb("manage"));
        assert!(is_protected_shell_verb("encrypt-bde"));
        assert!(is_protected_shell_verb("{90AA3A4E-1CBA-4233-B8BB-535773D48449}"));
        assert!(is_protected_shell_verb("-{a2a9545d-a0c2-42b4-9708-a0b2badd77c8}"));
        assert!(is_protected_shell_verb("{596AB062-B4D2-4215-9F74-E9109B0A8153}"));
        assert!(is_protected_shell_verb("{09A47860-11B0-4DA5-AFA5-26D86198A780}"));
        assert!(!is_protected_shell_verb("OpenWithSampleApp"));
        assert_eq!(STANDARD_SHELL_MENU_LOCATIONS.len(), 20);
        assert!(STANDARD_SHELL_MENU_LOCATIONS
            .iter()
            .all(|l| l.hive != RegistryHive::Hkcr));
        for loc in STANDARD_SHELL_MENU_LOCATIONS {
            let child = format!(r"{}\SampleExt", loc.subkey);
            assert!(
                is_allowlisted_shell_menu_subkey(loc.hive, &child),
                "expected allowlisted subkey: {child}"
            );
        }
        assert!(!is_allowlisted_shell_menu_subkey(
            RegistryHive::Hklm,
            r"SOFTWARE\Microsoft\Windows\CurrentVersion\Run\Evil"
        ));
    }

    #[test]
    fn classifies_all_five_shell_menu_scopes_accurately() {
        assert_eq!(
            classify_shell_menu_scope(r"HKEY_LOCAL_MACHINE\SOFTWARE\Classes\*\shell\MyApp"),
            ShellMenuScope::File
        );
        assert_eq!(
            classify_shell_menu_scope(
                r"HKEY_CURRENT_USER\Software\Classes\*\shellex\ContextMenuHandlers\Ext"
            ),
            ShellMenuScope::File
        );
        assert_eq!(
            classify_shell_menu_scope(r"HKEY_LOCAL_MACHINE\SOFTWARE\Classes\Directory\shell\MyDir"),
            ShellMenuScope::Directory
        );
        assert_eq!(
            classify_shell_menu_scope(
                r"HKEY_LOCAL_MACHINE\SOFTWARE\Classes\Directory\Background\shellex\ContextMenuHandlers\BgExt"
            ),
            ShellMenuScope::DirectoryBackground
        );
        assert_eq!(
            classify_shell_menu_scope(r"HKEY_LOCAL_MACHINE\SOFTWARE\Classes\Drive\shell\MyDrive"),
            ShellMenuScope::Drive
        );
        assert_eq!(
            classify_shell_menu_scope(
                r"HKEY_CURRENT_USER\Software\Classes\Folder\shellex\ContextMenuHandlers\MyFolder"
            ),
            ShellMenuScope::Folder
        );
        assert_eq!(
            classify_shell_menu_scope(r"HKEY_LOCAL_MACHINE\SOFTWARE\Other\Verb"),
            ShellMenuScope::Other
        );
    }

    #[test]
    fn protects_system32_dll_and_extracts_third_party_dll_and_friendly_names() {
        let mut env = crate::safety::MapEnvProvider::new();
        env.insert("SystemRoot", r"C:\Windows");

        // Built-in System32 handler DLL => protected = true, no third-party executable_path.
        let (sys_name, sys_exe, sys_prot) = resolve_shell_handler_metadata(
            "CustomCoreHandler",
            Some("{11111111-2222-3333-4444-555555555555}"),
            Some(r#""%SystemRoot%\System32\mycoreext.dll""#),
            Some("Core Extension"),
            &env,
        );
        assert_eq!(sys_name, "CustomCoreHandler");
        assert!(sys_exe.is_none());
        assert!(sys_prot);

        // Third-party DLL => executable_path filled, protected = false, friendly name resolved for GUID key.
        let (tp_name, tp_exe, tp_prot) = resolve_shell_handler_metadata(
            "{AAAAAAAA-BBBB-CCCC-DDDD-EEEEEEEEEEEE}",
            Some("{AAAAAAAA-BBBB-CCCC-DDDD-EEEEEEEEEEEE}"),
            Some(r#""C:\Apps\SampleSuite\shell_ext.dll""#),
            Some("Open with &Sample Suite"),
            &env,
        );
        assert_eq!(tp_name, "Open with Sample Suite");
        assert_eq!(tp_exe, Some(PathBuf::from(r"C:\Apps\SampleSuite\shell_ext.dll")));
        assert!(!tp_prot);

        // Generic shell proxy DLL does not falsely lock third-party handler as system-protected.
        let (_, proxy_exe, proxy_prot) = resolve_shell_handler_metadata(
            "SampleProxy",
            Some("{22222222-3333-4444-5555-666666666666}"),
            Some(r"%SystemRoot%\System32\shell32.dll"),
            None,
            &env,
        );
        assert!(proxy_exe.is_none());
        assert!(!proxy_prot);

        // MUIVerb prefers clean readable text and skips `@dll,-id` resources.
        assert_eq!(
            resolve_shell_verb_display_name("MyVerb", Some("&Sample Action")),
            "Sample Action"
        );
        assert_eq!(
            resolve_shell_verb_display_name("MyVerb", Some("@shell32.dll,-30312")),
            "MyVerb"
        );
    }
}
