//! Windows 11 classic vs. modern context menu toggle (pure HKCU, zero elevation,
//! never terminates `explorer.exe`).

use serde::{Deserialize, Serialize};

use crate::error::CoreResult;

/// Parent CLSID subkey under `HKCU` controlling the Windows 11 classic context menu override.
pub const WIN11_CLASSIC_MENU_CLSID_SUBKEY: &str =
    r"Software\Classes\CLSID\{86ca1aa0-34aa-4e8b-a509-50c905bae2a2}";

/// Child `InprocServer32` subkey under `HKCU` whose empty `(Default)` enables classic menu on Win11.
pub const WIN11_CLASSIC_MENU_INPROC_SUBKEY: &str =
    r"Software\Classes\CLSID\{86ca1aa0-34aa-4e8b-a509-50c905bae2a2}\InprocServer32";

/// Minimum Windows build number recognized as Windows 11.
pub const WIN11_MIN_BUILD_NUMBER: u32 = 22_000;

/// Current state of the Windows 11 classic context menu override.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct Win11ClassicMenuStatus {
    pub classic_enabled: bool,
    pub is_win11_or_later: bool,
}

/// Parses a `CurrentBuildNumber` string and checks `>= 22000`.
pub fn is_win11_build_number(build: &str) -> bool {
    build
        .trim()
        .parse::<u32>()
        .is_ok_and(|n| n >= WIN11_MIN_BUILD_NUMBER)
}

/// Queries the current Windows 11 classic context menu status (read-only).
pub fn get_win11_classic_menu_status() -> Win11ClassicMenuStatus {
    #[cfg(windows)]
    {
        use windows::Win32::System::Registry::{
            HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE, KEY_READ, KEY_WOW64_64KEY, REG_SZ,
        };

        use crate::context_menu::metadata::win_reg::{
            open_reg_key, query_reg_raw_value, query_reg_string,
        };

        let is_win11_or_later = open_reg_key(
            HKEY_LOCAL_MACHINE,
            r"SOFTWARE\Microsoft\Windows NT\CurrentVersion",
            KEY_READ | KEY_WOW64_64KEY,
        )
        .ok()
        .and_then(|g| query_reg_string(g.0, Some("CurrentBuildNumber")))
        .is_some_and(|b| is_win11_build_number(&b));

        // Strictly require an empty REG_SZ default value (do not accept REG_EXPAND_SZ).
        let classic_enabled = open_reg_key(
            HKEY_CURRENT_USER,
            WIN11_CLASSIC_MENU_INPROC_SUBKEY,
            KEY_READ | KEY_WOW64_64KEY,
        )
        .ok()
        .and_then(|g| query_reg_raw_value(g.0, None).ok().flatten())
        .is_some_and(|(vtype, bytes)| {
            if vtype != REG_SZ {
                return false;
            }
            let units: Vec<u16> = bytes
                .as_chunks::<2>()
                .0
                .iter()
                .map(|c| u16::from_le_bytes(*c))
                .take_while(|&u| u != 0)
                .collect();
            units.is_empty()
        });

        Win11ClassicMenuStatus {
            classic_enabled,
            is_win11_or_later,
        }
    }
    #[cfg(not(windows))]
    {
        Win11ClassicMenuStatus {
            classic_enabled: false,
            is_win11_or_later: false,
        }
    }
}

#[cfg(any(windows, test))]
fn ensure_win11_or_later(is_win11_or_later: bool) -> CoreResult<()> {
    if !is_win11_or_later {
        return Err(crate::error::CoreError::UnsupportedPlatform(
            "经典右键菜单切换仅支持 Windows 11 及以上版本",
        ));
    }
    Ok(())
}

#[cfg(any(windows, test))]
fn format_win11_style_error_message(code: u32, fallback: &str) -> String {
    if matches!(code, 5 | 740 | 0x8007_0005 | 0x8007_02E4) {
        "没有权限切换右键菜单样式，请以管理员身份运行后重试".to_string()
    } else {
        fallback.to_string()
    }
}

/// Switches between the Windows 11 classic context menu (`enabled = true`) and modern menu
/// (`enabled = false`) via pure `HKCU` edits without killing `explorer.exe`.
pub fn set_win11_classic_menu_enabled(enabled: bool) -> CoreResult<Win11ClassicMenuStatus> {
    #[cfg(windows)]
    {
        ensure_win11_or_later(get_win11_classic_menu_status().is_win11_or_later)?;
        use windows::Win32::Foundation::ERROR_FILE_NOT_FOUND;
        use windows::Win32::System::Registry::{
            HKEY_CURRENT_USER, KEY_CREATE_SUB_KEY, KEY_READ, KEY_SET_VALUE, KEY_WOW64_64KEY,
        };

        use crate::context_menu::metadata::notify_shell_assoc_changed;
        use crate::context_menu::metadata::win_reg::{
            create_reg_key, delete_reg_tree, delete_reg_value, enum_reg_subkeys,
            enum_reg_value_names, open_reg_key, set_reg_sz,
        };
        use crate::error::CoreError;

        if enabled {
            let guard = create_reg_key(
                HKEY_CURRENT_USER,
                WIN11_CLASSIC_MENU_INPROC_SUBKEY,
                KEY_READ | KEY_SET_VALUE | KEY_CREATE_SUB_KEY | KEY_WOW64_64KEY,
            )
            .map_err(|code| CoreError::Win32 {
                api: "RegCreateKeyExW(Win11ClassicMenu)",
                code,
                message: format_win11_style_error_message(code, "启用经典右键菜单失败，请重试"),
            })?;
            set_reg_sz(guard.0, None, "").map_err(|code| CoreError::Win32 {
                api: "RegSetValueExW(Win11ClassicMenu)",
                code,
                message: format_win11_style_error_message(code, "写入经典右键菜单配置失败，请重试"),
            })?;
        } else {
            let inproc_exists = match open_reg_key(
                HKEY_CURRENT_USER,
                WIN11_CLASSIC_MENU_INPROC_SUBKEY,
                KEY_READ | KEY_SET_VALUE | KEY_WOW64_64KEY,
            ) {
                Ok(guard) => {
                    let subkeys = enum_reg_subkeys(guard.0);
                    let named_vals: Vec<String> = enum_reg_value_names(guard.0)
                        .into_iter()
                        .filter(|n| !n.is_empty())
                        .collect();
                    if subkeys.is_empty() && named_vals.is_empty() {
                        drop(guard);
                        delete_reg_tree(HKEY_CURRENT_USER, Some(WIN11_CLASSIC_MENU_INPROC_SUBKEY))
                            .map_err(|code| CoreError::Win32 {
                                api: "RegDeleteTreeW(Win11ClassicMenu)",
                                code,
                                message: format_win11_style_error_message(
                                    code,
                                    "恢复默认右键菜单样式失败，请重试",
                                ),
                            })?;
                    } else {
                        delete_reg_value(guard.0, None).map_err(|code| CoreError::Win32 {
                            api: "RegDeleteValueW(Win11ClassicMenu)",
                            code,
                            message: format_win11_style_error_message(
                                code,
                                "恢复默认右键菜单样式失败，请重试",
                            ),
                        })?;
                    }
                    true
                }
                Err(code) if code == ERROR_FILE_NOT_FOUND.0 => false,
                Err(code) => {
                    return Err(CoreError::Win32 {
                        api: "RegOpenKeyExW(Win11ClassicMenu)",
                        code,
                        message: format_win11_style_error_message(
                            code,
                            "读取右键菜单样式配置失败，请重试",
                        ),
                    });
                }
            };

            if inproc_exists {
                if let Ok(parent_guard) = open_reg_key(
                    HKEY_CURRENT_USER,
                    WIN11_CLASSIC_MENU_CLSID_SUBKEY,
                    KEY_READ | KEY_WOW64_64KEY,
                ) {
                    let subkeys = enum_reg_subkeys(parent_guard.0);
                    let vals = enum_reg_value_names(parent_guard.0);
                    if subkeys.is_empty() && vals.is_empty() {
                        drop(parent_guard);
                        let _ = delete_reg_tree(
                            HKEY_CURRENT_USER,
                            Some(WIN11_CLASSIC_MENU_CLSID_SUBKEY),
                        );
                    }
                }
            }

            // Safely clean empty WOW6432Node residue if present.
            const WOW32_INPROC: &str =
                r"Software\Classes\WOW6432Node\CLSID\{86ca1aa0-34aa-4e8b-a509-50c905bae2a2}\InprocServer32";
            const WOW32_CLSID: &str =
                r"Software\Classes\WOW6432Node\CLSID\{86ca1aa0-34aa-4e8b-a509-50c905bae2a2}";
            if let Ok(wguard) =
                open_reg_key(HKEY_CURRENT_USER, WOW32_INPROC, KEY_READ | KEY_WOW64_64KEY)
            {
                let subkeys = enum_reg_subkeys(wguard.0);
                let named_vals: Vec<String> = enum_reg_value_names(wguard.0)
                    .into_iter()
                    .filter(|n| !n.is_empty())
                    .collect();
                if subkeys.is_empty() && named_vals.is_empty() {
                    drop(wguard);
                    let _ = delete_reg_tree(HKEY_CURRENT_USER, Some(WOW32_INPROC));
                }
            }
            if let Ok(wparent) =
                open_reg_key(HKEY_CURRENT_USER, WOW32_CLSID, KEY_READ | KEY_WOW64_64KEY)
            {
                if enum_reg_subkeys(wparent.0).is_empty()
                    && enum_reg_value_names(wparent.0).is_empty()
                {
                    drop(wparent);
                    let _ = delete_reg_tree(HKEY_CURRENT_USER, Some(WOW32_CLSID));
                }
            }
        }

        notify_shell_assoc_changed();
        let status = get_win11_classic_menu_status();
        if status.classic_enabled != enabled {
            return Err(CoreError::Other(
                "切换经典右键菜单后状态校验不一致，请重试".to_string(),
            ));
        }
        Ok(status)
    }
    #[cfg(not(windows))]
    {
        let _ = enabled;
        Err(crate::error::CoreError::UnsupportedPlatform(
            "Win11 classic context menu toggle",
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_win11_build_threshold_accurately() {
        assert!(!is_win11_build_number("19045"));
        assert!(!is_win11_build_number("21999"));
        assert!(is_win11_build_number("22000"));
        assert!(is_win11_build_number("26100 "));
        assert!(!is_win11_build_number("invalid"));
        assert!(matches!(
            ensure_win11_or_later(false),
            Err(crate::error::CoreError::UnsupportedPlatform(_))
        ));
        assert!(ensure_win11_or_later(true).is_ok());
    }

    #[test]
    fn formats_win11_style_error_messages_plainly() {
        for perm_code in [5u32, 740, 0x8007_0005, 0x8007_02E4] {
            let msg = format_win11_style_error_message(perm_code, "操作失败，请重试");
            assert_eq!(msg, "没有权限切换右键菜单样式，请以管理员身份运行后重试");
            assert!(!msg.contains("错误码"));
        }
        let other = format_win11_style_error_message(183, "启用经典右键菜单失败，请重试");
        assert_eq!(other, "启用经典右键菜单失败，请重试");
        assert!(!other.contains("错误码"));
    }
}
