//! Windows UWP / MSIX `StartupTask` enumeration and policy-respecting toggle logic.
//!
//! Reads and updates `HKCU\Software\Classes\Local Settings\Software\Microsoft\Windows\CurrentVersion\AppModel\SystemAppData\<PackageFamilyName>\<TaskId>\State`.
//! Policy-locked states (`3` DisabledByPolicy / `4` EnabledByPolicy) and OS core packages
//! are marked `protected = true` and strictly rejected on mutation.

use serde::{Deserialize, Serialize};

use crate::error::{CoreError, CoreResult};
use crate::startup::StartupItem;

/// Prefix placed on `StartupItem::id` for UWP/MSIX `StartupTask` entries.
pub const UWP_STARTUP_ID_PREFIX: &str = "uwp_startup:";

/// Per-user registry subkey under `HKCU` holding MSIX/UWP `StartupTask` states.
pub const UWP_SYSTEM_APP_DATA_SUBKEY: &str =
    r"Software\Classes\Local Settings\Software\Microsoft\Windows\CurrentVersion\AppModel\SystemAppData";

pub const UWP_STARTUP_STATE_DISABLED: u32 = 0;
pub const UWP_STARTUP_STATE_DISABLED_BY_USER: u32 = 1;
pub const UWP_STARTUP_STATE_ENABLED: u32 = 2;
pub const UWP_STARTUP_STATE_DISABLED_BY_POLICY: u32 = 3;
pub const UWP_STARTUP_STATE_ENABLED_BY_POLICY: u32 = 4;

/// Decoded UWP/MSIX `StartupTask` `State` value.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct UwpStartupStateInfo {
    pub enabled: bool,
    pub policy_locked: bool,
    pub raw_state: u32,
}

/// Maps Windows `StartupTaskState` DWORD (`0`–`4`) into enabled/policy-locked flags.
/// Unknown values fail closed (`enabled = false`, `policy_locked = true`).
pub fn decode_uwp_startup_state(state: u32) -> UwpStartupStateInfo {
    match state {
        UWP_STARTUP_STATE_DISABLED | UWP_STARTUP_STATE_DISABLED_BY_USER => UwpStartupStateInfo {
            enabled: false,
            policy_locked: false,
            raw_state: state,
        },
        UWP_STARTUP_STATE_ENABLED => UwpStartupStateInfo {
            enabled: true,
            policy_locked: false,
            raw_state: state,
        },
        UWP_STARTUP_STATE_DISABLED_BY_POLICY => UwpStartupStateInfo {
            enabled: false,
            policy_locked: true,
            raw_state: state,
        },
        UWP_STARTUP_STATE_ENABLED_BY_POLICY => UwpStartupStateInfo {
            enabled: true,
            policy_locked: true,
            raw_state: state,
        },
        other => UwpStartupStateInfo {
            enabled: false,
            policy_locked: true,
            raw_state: other,
        },
    }
}

/// Computes the target `REG_DWORD` `State` value for toggling a UWP/MSIX `StartupTask`.
/// Policy-locked states (`3` / `4`) and unknown values are strictly refused.
pub fn encode_uwp_startup_state(current_state: Option<u32>, enabled: bool) -> CoreResult<u32> {
    if let Some(cur) = current_state {
        let info = decode_uwp_startup_state(cur);
        if info.policy_locked {
            return Err(CoreError::ProtectedTarget {
                target: format!("UWP StartupTask state={cur}"),
                reason: "entry is locked by system policy or has an unrecognized state".to_string(),
            });
        }
    }
    Ok(if enabled {
        UWP_STARTUP_STATE_ENABLED
    } else {
        UWP_STARTUP_STATE_DISABLED_BY_USER
    })
}

const PROTECTED_UWP_PACKAGE_PREFIXES: &[&str] = &[
    "microsoft.windows.",
    "microsoftwindows.",
    "windows.",
    "microsoft.sechealthui_",
    "microsoft.desktopappinstaller_",
    "microsoft.aad.brokerplugin_",
    "microsoft.accountscontrol_",
    "microsoft.lockapp_",
    "microsoft.cloudexperiencehost_",
    "microsoft.startexperiencesapp_",
    "microsoft.ui.xaml.",
    "microsoft.vclibs.",
    "microsoft.services.store.",
    "microsoft.storepurchaseapp_",
    "microsoft.windowsstore_",
    "microsoft.xboxidentityprovider_",
    "microsoft.gamingservices_",
];

/// Returns `true` for core OS / store / security MSIX package families that must not be disabled.
pub fn is_protected_uwp_package(package_family_name: &str) -> bool {
    let low = package_family_name.trim().to_ascii_lowercase();
    if low.is_empty() {
        return true;
    }
    PROTECTED_UWP_PACKAGE_PREFIXES
        .iter()
        .any(|prefix| low.starts_with(prefix))
}

/// Builds the deterministic `StartupItem::id` for a UWP/MSIX `StartupTask`.
pub fn make_uwp_startup_id(package_family_name: &str, task_id: &str) -> String {
    format!("{UWP_STARTUP_ID_PREFIX}{package_family_name}:{task_id}")
}

/// Parses and validates `(package_family_name, task_id)` from a `uwp_startup:` item ID.
pub fn parse_uwp_startup_id(id: &str) -> Option<(&str, &str)> {
    let rest = id.strip_prefix(UWP_STARTUP_ID_PREFIX)?;
    let (pkg, task) = rest.split_once(':')?;
    let valid_seg = |s: &str| {
        !s.is_empty()
            && !s.contains(['\\', '/', '\0', ':'])
            && s != "."
            && s != ".."
    };
    if valid_seg(pkg) && valid_seg(task) {
        Some((pkg, task))
    } else {
        None
    }
}

/// Returns `true` when `item` originated from UWP/MSIX `StartupTask` discovery.
pub fn is_uwp_startup_item(item: &StartupItem) -> bool {
    item.id.starts_with(UWP_STARTUP_ID_PREFIX)
}

/// Strips the `_<publisher_hash>` suffix from a `PackageFamilyName` and maps known
/// Microsoft user apps into clean display names.
pub fn beautify_uwp_display_name(package_family_name: &str, task_id: &str) -> String {
    let trimmed = package_family_name.trim();
    let without_hash = match trimmed.rsplit_once('_') {
        Some((base, hash))
            if !base.is_empty()
                && hash.len() >= 11
                && hash.bytes().all(|b| b.is_ascii_alphanumeric()) =>
        {
            base
        }
        _ => trimmed,
    };
    let low = without_hash.to_ascii_lowercase();
    let mapped = match low.as_str() {
        "microsoft.windowsterminal" => Some("Windows Terminal"),
        "microsoft.microsoftofficehub" => Some("Microsoft 365 Copilot"),
        "microsoft.todos" => Some("Microsoft To Do"),
        "microsoft.yourphone" => Some("Phone Link"),
        "microsoft.skypeapp" => Some("Skype"),
        "microsoft.outlookforwindows" => Some("Outlook (New)"),
        "msteams" | "microsoft.teams" => Some("Microsoft Teams"),
        _ => None,
    };
    if let Some(label) = mapped {
        return label.to_string();
    }
    if let Some((_, tail)) = without_hash.rsplit_once('.') {
        let clean = tail.trim();
        if !clean.is_empty() {
            return clean.to_string();
        }
    }
    if !without_hash.is_empty() {
        without_hash.to_string()
    } else {
        task_id.trim().to_string()
    }
}

#[cfg(windows)]
struct RegKeyGuard(windows::Win32::System::Registry::HKEY);

#[cfg(windows)]
impl Drop for RegKeyGuard {
    fn drop(&mut self) {
        if !self.0.is_invalid() {
            // SAFETY: sole owner of valid `HKEY`.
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
fn enum_subkey_names(hkey: windows::Win32::System::Registry::HKEY) -> Vec<String> {
    use windows::core::PWSTR;
    use windows::Win32::Foundation::{ERROR_MORE_DATA, ERROR_NO_MORE_ITEMS, ERROR_SUCCESS};
    use windows::Win32::System::Registry::RegEnumKeyExW;

    let mut out = Vec::new();
    let mut index = 0u32;
    let mut name_buf = vec![0u16; 260];
    let mut retries = 0u8;
    loop {
        let mut name_len = name_buf.len() as u32;
        // SAFETY: `name_buf` is validly allocated for `name_len` UTF-16 code units.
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
        if rc == ERROR_NO_MORE_ITEMS {
            break;
        }
        if rc == ERROR_MORE_DATA {
            if retries < 3 && name_buf.len() < 4096 {
                retries += 1;
                name_buf.resize(name_buf.len() * 2, 0);
                continue;
            }
            retries = 0;
            index += 1;
            continue;
        }
        if rc != ERROR_SUCCESS {
            break;
        }
        retries = 0;
        index += 1;
        let name = String::from_utf16_lossy(&name_buf[..name_len as usize]);
        if !name.is_empty() {
            out.push(name);
        }
    }
    out
}

#[cfg(windows)]
fn read_dword_value(hkey: windows::Win32::System::Registry::HKEY, name: &str) -> Option<u32> {
    use windows::core::PCWSTR;
    use windows::Win32::Foundation::ERROR_SUCCESS;
    use windows::Win32::System::Registry::{RegQueryValueExW, REG_DWORD, REG_VALUE_TYPE};

    let name_w = to_wide(name);
    let mut val_type = REG_VALUE_TYPE::default();
    let mut data = [0u8; 4];
    let mut data_len = 4u32;
    // SAFETY: `data` holds 4 writable bytes matching `data_len`.
    let rc = unsafe {
        RegQueryValueExW(
            hkey,
            PCWSTR(name_w.as_ptr()),
            None,
            Some(&mut val_type),
            Some(data.as_mut_ptr()),
            Some(&mut data_len),
        )
    };
    if rc == ERROR_SUCCESS && val_type == REG_DWORD && data_len == 4 {
        Some(u32::from_le_bytes(data))
    } else {
        None
    }
}

#[cfg(windows)]
pub(crate) fn enumerate_uwp_startup_tasks() -> CoreResult<Vec<StartupItem>> {
    use windows::core::PCWSTR;
    use windows::Win32::Foundation::ERROR_SUCCESS;
    use windows::Win32::System::Registry::{RegOpenKeyExW, HKEY, HKEY_CURRENT_USER, KEY_READ};

    use crate::models::{RegistryHive, RegistryView, StartupSourceKind};

    let base_w = to_wide(UWP_SYSTEM_APP_DATA_SUBKEY);
    let mut base_hkey = HKEY::default();
    // SAFETY: strictly read-only open of HKCU `SystemAppData`.
    let rc = unsafe {
        RegOpenKeyExW(
            HKEY_CURRENT_USER,
            PCWSTR(base_w.as_ptr()),
            Some(0),
            KEY_READ,
            &mut base_hkey,
        )
    };
    if rc != ERROR_SUCCESS {
        return Ok(Vec::new());
    }
    let base_guard = RegKeyGuard(base_hkey);

    let mut items = Vec::new();
    for pkg in enum_subkey_names(base_guard.0) {
        let pkg_w = to_wide(&pkg);
        let mut pkg_hkey = HKEY::default();
        if unsafe {
            RegOpenKeyExW(
                base_guard.0,
                PCWSTR(pkg_w.as_ptr()),
                Some(0),
                KEY_READ,
                &mut pkg_hkey,
            )
        } != ERROR_SUCCESS
        {
            continue;
        }
        let pkg_guard = RegKeyGuard(pkg_hkey);

        for task_id in enum_subkey_names(pkg_guard.0) {
            let task_w = to_wide(&task_id);
            let mut task_hkey = HKEY::default();
            if unsafe {
                RegOpenKeyExW(
                    pkg_guard.0,
                    PCWSTR(task_w.as_ptr()),
                    Some(0),
                    KEY_READ,
                    &mut task_hkey,
                )
            } != ERROR_SUCCESS
            {
                continue;
            }
            let task_guard = RegKeyGuard(task_hkey);

            let Some(raw_state) = read_dword_value(task_guard.0, "State") else {
                continue;
            };
            let info = decode_uwp_startup_state(raw_state);
            let protected = info.policy_locked || is_protected_uwp_package(&pkg);
            let location = format!(
                "{}\\{}\\{}\\{}",
                RegistryHive::Hkcu.as_reg_export_prefix(),
                UWP_SYSTEM_APP_DATA_SUBKEY,
                pkg,
                task_id
            );

            items.push(StartupItem {
                id: make_uwp_startup_id(&pkg, &task_id),
                name: beautify_uwp_display_name(&pkg, &task_id),
                // Attached to `RegistryRun` so existing callers with exhaustive matches remain compatible.
                source: StartupSourceKind::RegistryRun,
                command: None,
                executable_path: None,
                publisher: None,
                enabled: info.enabled,
                protected,
                hive: Some(RegistryHive::Hkcu),
                view: Some(RegistryView::Wow64_64),
                location,
                service_start_type: None,
                raw_approved_bytes: None,
            });
        }
    }

    Ok(items)
}

#[cfg(windows)]
pub(crate) fn set_uwp_startup_enabled(item: &StartupItem, enabled: bool) -> CoreResult<()> {
    use windows::core::PCWSTR;
    use windows::Win32::Foundation::ERROR_SUCCESS;
    use windows::Win32::System::Registry::{
        RegOpenKeyExW, RegSetValueExW, HKEY, HKEY_CURRENT_USER, KEY_READ, KEY_SET_VALUE, REG_DWORD,
    };

    let (pkg, task_id) = parse_uwp_startup_id(&item.id).ok_or_else(|| {
        CoreError::ProtectedTarget {
            target: item.id.clone(),
            reason: "invalid UWP StartupTask identifier".to_string(),
        }
    })?;
    if is_protected_uwp_package(pkg) {
        return Err(CoreError::ProtectedTarget {
            target: pkg.to_string(),
            reason: "protected system UWP package cannot be modified".to_string(),
        });
    }

    let subkey = format!("{UWP_SYSTEM_APP_DATA_SUBKEY}\\{pkg}\\{task_id}");
    let subkey_w = to_wide(&subkey);
    let mut hkey = HKEY::default();
    // SAFETY: opens existing key only (never creates new registry keys).
    let open_rc = unsafe {
        RegOpenKeyExW(
            HKEY_CURRENT_USER,
            PCWSTR(subkey_w.as_ptr()),
            Some(0),
            KEY_READ | KEY_SET_VALUE,
            &mut hkey,
        )
    };
    if open_rc != ERROR_SUCCESS {
        return Err(CoreError::Win32 {
            api: "RegOpenKeyExW(UWP StartupTask)",
            code: open_rc.0,
            message: format!("failed opening UWP StartupTask key '{subkey}'"),
        });
    }
    let guard = RegKeyGuard(hkey);

    let current_state = read_dword_value(guard.0, "State");
    let next_state = encode_uwp_startup_state(current_state, enabled)?;
    let bytes = next_state.to_le_bytes();
    let val_w = to_wide("State");
    // SAFETY: `bytes` is a valid 4-byte `REG_DWORD` payload.
    let set_rc = unsafe {
        RegSetValueExW(
            guard.0,
            PCWSTR(val_w.as_ptr()),
            Some(0),
            REG_DWORD,
            Some(&bytes),
        )
    };
    if set_rc != ERROR_SUCCESS {
        return Err(CoreError::Win32 {
            api: "RegSetValueExW(UWP StartupTask State)",
            code: set_rc.0,
            message: format!("failed writing UWP StartupTask State={next_state}"),
        });
    }
    Ok(())
}

#[cfg(not(windows))]
pub(crate) fn enumerate_uwp_startup_tasks() -> CoreResult<Vec<StartupItem>> {
    Ok(Vec::new())
}

#[cfg(not(windows))]
pub(crate) fn set_uwp_startup_enabled(_item: &StartupItem, _enabled: bool) -> CoreResult<()> {
    Err(CoreError::UnsupportedPlatform("UWP StartupTask"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decodes_and_encodes_all_uwp_startup_states_with_policy_guard() {
        assert_eq!(
            decode_uwp_startup_state(0),
            UwpStartupStateInfo {
                enabled: false,
                policy_locked: false,
                raw_state: 0,
            }
        );
        assert_eq!(
            decode_uwp_startup_state(1),
            UwpStartupStateInfo {
                enabled: false,
                policy_locked: false,
                raw_state: 1,
            }
        );
        assert_eq!(
            decode_uwp_startup_state(2),
            UwpStartupStateInfo {
                enabled: true,
                policy_locked: false,
                raw_state: 2,
            }
        );
        assert_eq!(
            decode_uwp_startup_state(3),
            UwpStartupStateInfo {
                enabled: false,
                policy_locked: true,
                raw_state: 3,
            }
        );
        assert_eq!(
            decode_uwp_startup_state(4),
            UwpStartupStateInfo {
                enabled: true,
                policy_locked: true,
                raw_state: 4,
            }
        );
        // Unknown state fails closed.
        let unknown = decode_uwp_startup_state(99);
        assert!(!unknown.enabled);
        assert!(unknown.policy_locked);

        assert_eq!(encode_uwp_startup_state(Some(0), true).unwrap(), 2);
        assert_eq!(encode_uwp_startup_state(Some(1), true).unwrap(), 2);
        assert_eq!(encode_uwp_startup_state(Some(2), false).unwrap(), 1);
        assert!(matches!(
            encode_uwp_startup_state(Some(3), true),
            Err(CoreError::ProtectedTarget { .. })
        ));
        assert!(matches!(
            encode_uwp_startup_state(Some(4), false),
            Err(CoreError::ProtectedTarget { .. })
        ));
        assert!(matches!(
            encode_uwp_startup_state(Some(99), true),
            Err(CoreError::ProtectedTarget { .. })
        ));
    }

    #[test]
    fn protects_os_packages_beautifies_names_and_validates_ids() {
        assert!(is_protected_uwp_package("Microsoft.Windows.ShellExperienceHost_cw5n1h2txyewy"));
        assert!(is_protected_uwp_package("MicrosoftWindows.Client.CBS_cw5n1h2txyewy"));
        assert!(is_protected_uwp_package("Microsoft.SecHealthUI_8wekyb3d8bbwe"));
        assert!(is_protected_uwp_package("Microsoft.DesktopAppInstaller_8wekyb3d8bbwe"));
        assert!(!is_protected_uwp_package("Microsoft.WindowsTerminal_8wekyb3d8bbwe"));
        assert!(!is_protected_uwp_package("DemoVendor.SampleApp_1234567890abc"));

        assert_eq!(
            beautify_uwp_display_name("Microsoft.WindowsTerminal_8wekyb3d8bbwe", "StartTask"),
            "Windows Terminal"
        );
        assert_eq!(
            beautify_uwp_display_name(
                "Microsoft.MicrosoftOfficeHub_8wekyb3d8bbwe",
                "WebViewHostStartupId"
            ),
            "Microsoft 365 Copilot"
        );
        assert_eq!(
            beautify_uwp_display_name("DemoVendor.SampleApp_1234567890abc", "LaunchTask"),
            "SampleApp"
        );

        let id = make_uwp_startup_id("DemoVendor.SampleApp_1234567890abc", "LaunchTask");
        assert_eq!(
            parse_uwp_startup_id(&id),
            Some(("DemoVendor.SampleApp_1234567890abc", "LaunchTask"))
        );
        assert_eq!(parse_uwp_startup_id("uwp_startup:..\\evil:Task"), None);
        assert_eq!(parse_uwp_startup_id("uwp_startup:pkg/sub:Task"), None);
        assert_eq!(parse_uwp_startup_id("uwp_startup::Task"), None);
        assert_eq!(parse_uwp_startup_id("reg:hkcu:64:run:Foo"), None);
    }
}
