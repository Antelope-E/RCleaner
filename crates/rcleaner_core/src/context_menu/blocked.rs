//! Global `Shell Extensions\Blocked` CLSID inventory and controlled blocking/unblocking
//! across both `HKCU` and `HKLM`.

use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::context_menu::classic::is_protected_classic_clsid;
use crate::context_menu::metadata::{
    is_microsoft_system_pe_with, is_system_binary_path_with, parse_icon_location_with,
    PeVersionMeta,
};
use crate::error::{CoreError, CoreResult};
use crate::models::{serialize_opt_path_lossy, RegistryHive};
use crate::safety::EnvProvider;
use crate::system_tools::is_valid_braced_guid;

/// Registry subkey storing Explorer's globally blocked shell extension CLSIDs.
pub const BLOCKED_SHELL_EXT_SUBKEY: &str =
    r"Software\Microsoft\Windows\CurrentVersion\Shell Extensions\Blocked";

/// One entry in `HKCU` or `HKLM` `Shell Extensions\Blocked`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BlockedClsidEntry {
    pub hive: RegistryHive,
    pub clsid: String,
    pub display_name: String,
    pub blocked_label: Option<String>,
    #[serde(default, serialize_with = "serialize_opt_path_lossy")]
    pub dll_path: Option<PathBuf>,
    pub affected_items: Vec<String>,
    pub requires_admin: bool,
    pub protected: bool,
}

/// Evaluates whether a CLSID's `InprocServer32`/`LocalServer32` host binaries belong to Windows
/// system directories or Microsoft system PE files and must be refused global blocking.
#[cfg(any(windows, test))]
fn validate_clsid_host_paths_for_blocking_with(
    normalized_clsid: &str,
    inproc_server: Option<&str>,
    local_server: Option<&str>,
    pe_for_path: &mut dyn FnMut(&Path) -> Option<PeVersionMeta>,
    env: &dyn EnvProvider,
) -> CoreResult<()> {
    let mut host_paths = Vec::new();
    if let Some(srv) = inproc_server {
        if let Some((p, _)) = parse_icon_location_with(srv, env) {
            host_paths.push(p);
        }
    }
    if let Some(srv) = local_server {
        if let Some(p) =
            crate::context_menu::classic::extract_host_target_from_command_with(srv, env)
        {
            host_paths.push(p);
        }
    }
    for p in host_paths {
        if is_system_binary_path_with(&p, env) {
            return Err(CoreError::ProtectedTarget {
                target: normalized_clsid.to_string(),
                reason: "该右键扩展属于 Windows 系统核心组件，已受保护不可屏蔽".to_string(),
            });
        }
        let pe = pe_for_path(&p);
        if is_microsoft_system_pe_with(&p, pe.as_ref(), env) {
            return Err(CoreError::ProtectedTarget {
                target: normalized_clsid.to_string(),
                reason: "该右键扩展属于 Windows 系统核心组件，已受保护不可屏蔽".to_string(),
            });
        }
    }
    Ok(())
}

/// Validates a CLSID string for global blocking/unblocking and returns normalized uppercase `{GUID}`.
/// Refuses protected system CLSIDs and CLSIDs hosted by Windows system binaries / Microsoft system PEs
/// when `blocked == true`.
pub fn validate_clsid_for_blocking(clsid: &str, blocked: bool) -> CoreResult<String> {
    let trimmed = clsid.trim();
    if !is_valid_braced_guid(trimmed) {
        return Err(CoreError::UnsafePath {
            path: clsid.to_string(),
            reason: "扩展标识格式无效，无法加入屏蔽列表".to_string(),
        });
    }
    let norm = trimmed.to_ascii_uppercase();
    if blocked {
        if is_protected_classic_clsid(trimmed) {
            return Err(CoreError::ProtectedTarget {
                target: trimmed.to_string(),
                reason: "该右键扩展属于 Windows 系统核心组件，已受保护不可屏蔽".to_string(),
            });
        }
        #[cfg(windows)]
        {
            win_blocked::validate_clsid_host_for_blocking(&norm)?;
        }
    }
    Ok(norm)
}

#[cfg(windows)]
mod win_blocked {
    use std::collections::{HashMap, HashSet};
    use std::path::PathBuf;

    use windows::Win32::System::Registry::{KEY_CREATE_SUB_KEY, KEY_READ, KEY_SET_VALUE, KEY_WOW64_64KEY};

    use super::{
        validate_clsid_for_blocking, validate_clsid_host_paths_for_blocking_with, BlockedClsidEntry,
        BLOCKED_SHELL_EXT_SUBKEY,
    };
    use crate::context_menu::classic::{is_protected_classic_clsid, ContextMenuClassicItem};
    use crate::context_menu::metadata::win_reg::{
        create_reg_key, delete_reg_value, enum_reg_value_names, hkey_for_hive,
        lookup_clsid_meta_cached, open_reg_key, query_reg_string, set_reg_sz, ClsidMeta,
    };
    use crate::context_menu::metadata::{
        notify_shell_assoc_changed, parse_icon_location_with, read_pe_meta_cached,
        score_display_name_candidate, select_best_display_name, DisplayNameSource,
        PeVersionMeta, MIN_TRUSTED_DISPLAY_NAME_SCORE,
    };
    use crate::error::{CoreError, CoreResult};
    use crate::models::RegistryHive;
    use crate::safety::SystemEnvProvider;
    use crate::system_tools::is_valid_braced_guid;

    pub(super) fn validate_clsid_host_for_blocking(normalized_clsid: &str) -> CoreResult<()> {
        let env = SystemEnvProvider;
        let mut clsid_cache: HashMap<String, ClsidMeta> = HashMap::new();
        let mut pe_cache: HashMap<PathBuf, Option<PeVersionMeta>> = HashMap::new();
        let meta = lookup_clsid_meta_cached(normalized_clsid, &mut clsid_cache);
        validate_clsid_host_paths_for_blocking_with(
            normalized_clsid,
            meta.inproc_server.as_deref(),
            meta.local_server.as_deref(),
            &mut |p| read_pe_meta_cached(p, &mut pe_cache),
            &env,
        )
    }

    pub(crate) fn read_blocked_clsid_maps() -> (HashSet<String>, HashSet<String>) {
        let mut user = HashSet::new();
        let mut machine = HashSet::new();

        for (hive, target) in [
            (RegistryHive::Hkcu, &mut user),
            (RegistryHive::Hklm, &mut machine),
        ] {
            let Some(root) = hkey_for_hive(hive) else {
                continue;
            };
            let Ok(guard) =
                open_reg_key(root, BLOCKED_SHELL_EXT_SUBKEY, KEY_READ | KEY_WOW64_64KEY)
            else {
                continue;
            };
            for val_name in enum_reg_value_names(guard.0) {
                if is_valid_braced_guid(&val_name) {
                    target.insert(val_name.trim().to_ascii_lowercase());
                }
            }
        }
        (user, machine)
    }

    pub(crate) fn enumerate_blocked_clsids(
        classic_items: &[ContextMenuClassicItem],
    ) -> Vec<BlockedClsidEntry> {
        let env = SystemEnvProvider;
        let mut clsid_cache: HashMap<String, ClsidMeta> = HashMap::new();
        let mut pe_cache: HashMap<PathBuf, Option<PeVersionMeta>> = HashMap::new();
        let mut entries = Vec::new();

        for hive in [RegistryHive::Hkcu, RegistryHive::Hklm] {
            let Some(root) = hkey_for_hive(hive) else {
                continue;
            };
            let Ok(guard) =
                open_reg_key(root, BLOCKED_SHELL_EXT_SUBKEY, KEY_READ | KEY_WOW64_64KEY)
            else {
                continue;
            };
            for val_name in enum_reg_value_names(guard.0) {
                if !is_valid_braced_guid(&val_name) {
                    continue;
                }
                let clsid_up = val_name.trim().to_ascii_uppercase();
                let blocked_label = query_reg_string(guard.0, Some(&val_name))
                    .map(|s| s.trim().to_string())
                    .filter(|s| !s.is_empty());

                let meta = lookup_clsid_meta_cached(&clsid_up, &mut clsid_cache);
                let dll_path = meta
                    .inproc_server
                    .as_deref()
                    .and_then(|s| parse_icon_location_with(s, &env))
                    .map(|(p, _)| p)
                    .or_else(|| {
                        meta.local_server
                            .as_deref()
                            .and_then(|s| {
                                crate::context_menu::classic::extract_host_target_from_command_with(
                                    s, &env,
                                )
                            })
                    });
                let pe = dll_path
                    .as_deref()
                    .and_then(|p| read_pe_meta_cached(p, &mut pe_cache));

                let mut candidates = Vec::new();
                for (source, cand) in [
                    (DisplayNameSource::BlockedLabel, blocked_label.as_deref()),
                    (
                        DisplayNameSource::ClsidLocalizedString,
                        meta.localized_string.as_deref(),
                    ),
                    (DisplayNameSource::ClsidInfoTip, meta.info_tip.as_deref()),
                    (DisplayNameSource::ClsidDefault, meta.default_name.as_deref()),
                ] {
                    if let Some(scored) = cand.and_then(|s| {
                        score_display_name_candidate(s, source, &clsid_up)
                    }) {
                        candidates.push(scored);
                    }
                }
                if let Some(ref p) = pe {
                    if let Some(scored) = p.product_name.as_deref().and_then(|s| {
                        score_display_name_candidate(s, DisplayNameSource::PeProductName, &clsid_up)
                    }) {
                        candidates.push(scored);
                    }
                    if let Some(scored) = p.file_description.as_deref().and_then(|s| {
                        score_display_name_candidate(
                            s,
                            DisplayNameSource::PeFileDescription,
                            &clsid_up,
                        )
                    }) {
                        candidates.push(scored);
                    }
                }
                let display_name = select_best_display_name(
                    candidates,
                    Some(MIN_TRUSTED_DISPLAY_NAME_SCORE),
                )
                .map(|c| c.text)
                .or_else(|| blocked_label.clone())
                .or_else(|| meta.default_name.clone())
                .unwrap_or_else(|| clsid_up.clone());

                let mut affected_items = Vec::new();
                for item in classic_items {
                    if item
                        .clsid
                        .as_deref()
                        .is_some_and(|c| c.eq_ignore_ascii_case(&clsid_up))
                    {
                        let label = format!("{} ({})", item.display_name, item.id);
                        if !affected_items.contains(&label) {
                            affected_items.push(label);
                        }
                    }
                }

                let host_protected = validate_clsid_host_paths_for_blocking_with(
                    &clsid_up,
                    meta.inproc_server.as_deref(),
                    meta.local_server.as_deref(),
                    &mut |p| read_pe_meta_cached(p, &mut pe_cache),
                    &env,
                )
                .is_err();
                entries.push(BlockedClsidEntry {
                    hive,
                    protected: is_protected_classic_clsid(&clsid_up) || host_protected,
                    clsid: clsid_up,
                    display_name,
                    blocked_label,
                    dll_path,
                    affected_items,
                    requires_admin: hive == RegistryHive::Hklm,
                });
            }
        }

        entries.sort_by(|a, b| {
            a.hive
                .cmp(&b.hive)
                .then_with(|| a.clsid.cmp(&b.clsid))
        });
        entries
    }

    pub(crate) fn set_clsid_blocked_win32(
        hive: RegistryHive,
        clsid: &str,
        blocked: bool,
        display_label: Option<&str>,
    ) -> CoreResult<()> {
        if hive == RegistryHive::Hkcr {
            return Err(CoreError::ProtectedTarget {
                target: BLOCKED_SHELL_EXT_SUBKEY.to_string(),
                reason: "严禁写入合并视图根键".to_string(),
            });
        }
        let norm = validate_clsid_for_blocking(clsid, blocked)?;
        let root = hkey_for_hive(hive).ok_or_else(|| CoreError::ProtectedTarget {
            target: BLOCKED_SHELL_EXT_SUBKEY.to_string(),
            reason: "不支持的注册表根键".to_string(),
        })?;

        if blocked {
            let guard = create_reg_key(
                root,
                BLOCKED_SHELL_EXT_SUBKEY,
                KEY_READ | KEY_SET_VALUE | KEY_CREATE_SUB_KEY | KEY_WOW64_64KEY,
            )
            .map_err(|code| CoreError::Win32 {
                api: "RegCreateKeyExW(Blocked)",
                code,
                message: if matches!(code, 5 | 740) {
                    "没有权限修改屏蔽列表，请以管理员身份运行后重试"
                } else {
                    "无法打开或创建屏蔽列表，请稍后重试"
                }
                .to_string(),
            })?;
            let label = display_label.map(str::trim).unwrap_or("");
            set_reg_sz(guard.0, Some(&norm), label).map_err(|code| CoreError::Win32 {
                api: "RegSetValueExW(Blocked)",
                code,
                message: if matches!(code, 5 | 740) {
                    "没有权限屏蔽该右键扩展，请以管理员身份运行后重试"
                } else {
                    "添加至屏蔽列表失败，请稍后重试"
                }
                .to_string(),
            })?;
        } else {
            match open_reg_key(root, BLOCKED_SHELL_EXT_SUBKEY, KEY_READ | KEY_SET_VALUE | KEY_WOW64_64KEY) {
                Ok(guard) => {
                    delete_reg_value(guard.0, Some(&norm)).map_err(|code| CoreError::Win32 {
                        api: "RegDeleteValueW(Blocked)",
                        code,
                        message: if matches!(code, 5 | 740) {
                            "没有权限解除该右键扩展的屏蔽，请以管理员身份运行后重试"
                        } else {
                            "从屏蔽列表移除失败，请稍后重试"
                        }
                        .to_string(),
                    })?;
                }
                Err(code) if code == windows::Win32::Foundation::ERROR_FILE_NOT_FOUND.0 => {}
                Err(code) => {
                    return Err(CoreError::Win32 {
                        api: "RegOpenKeyExW(Blocked)",
                        code,
                        message: if matches!(code, 5 | 740) {
                            "没有权限读取屏蔽列表，请以管理员身份运行后重试"
                        } else {
                            "无法打开屏蔽列表，请稍后重试"
                        }
                        .to_string(),
                    });
                }
            }
        }
        notify_shell_assoc_changed();
        Ok(())
    }
}

#[cfg(windows)]
pub(crate) use win_blocked::{
    enumerate_blocked_clsids, read_blocked_clsid_maps, set_clsid_blocked_win32,
};

#[cfg(not(windows))]
pub(crate) fn read_blocked_clsid_maps() -> (std::collections::HashSet<String>, std::collections::HashSet<String>) {
    (std::collections::HashSet::new(), std::collections::HashSet::new())
}

#[cfg(not(windows))]
pub(crate) fn enumerate_blocked_clsids(
    _classic_items: &[crate::context_menu::classic::ContextMenuClassicItem],
) -> Vec<BlockedClsidEntry> {
    Vec::new()
}

#[cfg(not(windows))]
pub(crate) fn set_clsid_blocked_win32(
    _hive: RegistryHive,
    _clsid: &str,
    _blocked: bool,
    _display_label: Option<&str>,
) -> CoreResult<()> {
    Err(CoreError::UnsupportedPlatform("Shell Extensions Blocked"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validates_braced_guid_and_protects_core_clsids() {
        assert_eq!(
            validate_clsid_for_blocking("{aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee}", true).unwrap(),
            "{AAAAAAAA-BBBB-CCCC-DDDD-EEEEEEEEEEEE}"
        );
        assert!(matches!(
            validate_clsid_for_blocking("not-a-guid", true),
            Err(CoreError::UnsafePath { .. })
        ));
        assert!(matches!(
            validate_clsid_for_blocking("{09a47860-11b0-4da5-afa5-26d86198a780}", true),
            Err(CoreError::ProtectedTarget { .. })
        ));
        // Unblocking a protected CLSID is permitted so recovery never locks itself out.
        assert!(validate_clsid_for_blocking("{09a47860-11b0-4da5-afa5-26d86198a780}", false).is_ok());
    }

    #[test]
    fn refuses_blocking_clsids_hosted_by_system_dirs_or_microsoft_system_pe() {
        let mut env = crate::safety::MapEnvProvider::new();
        env.insert("SystemRoot", r"C:\Windows");
        let cid = "{12345678-1234-1234-1234-1234567890AB}";

        for sys_host in [
            r"%SystemRoot%\System32\shell32.dll",
            r"C:\Windows\SysWOW64\shdocvw.dll",
            r"C:\Windows\WinSxS\amd64_demo\ext.dll",
            r"C:\Windows\SystemApps\Microsoft.Windows.Shell\ext.dll",
            r"C:\Program Files\Windows Defender\shellext.dll",
            r"C:\Program Files\WindowsApps\Microsoft.Windows.Photos_1.0\ext.dll",
        ] {
            let err = validate_clsid_host_paths_for_blocking_with(
                cid,
                Some(sys_host),
                None,
                &mut |_| None,
                &env,
            );
            assert!(
                matches!(err, Err(CoreError::ProtectedTarget { .. })),
                "expected system host rejection for {sys_host}"
            );
        }

        // LocalServer32 in a system directory is also rejected.
        assert!(matches!(
            validate_clsid_host_paths_for_blocking_with(
                cid,
                None,
                Some(r#""C:\Windows\System32\host.exe" -Embedding"#),
                &mut |_| None,
                &env,
            ),
            Err(CoreError::ProtectedTarget { .. })
        ));

        // Microsoft system PE located under Windows directory is rejected.
        let ms_pe = PeVersionMeta {
            product_name: Some("Windows".to_string()),
            file_description: None,
            company_name: Some("Microsoft Corporation".to_string()),
        };
        assert!(matches!(
            validate_clsid_host_paths_for_blocking_with(
                cid,
                Some(r"C:\Windows\CustomSub\mscomp.dll"),
                None,
                &mut |_| Some(ms_pe.clone()),
                &env,
            ),
            Err(CoreError::ProtectedTarget { .. })
        ));

        // Third-party DLL outside OS directories is allowed.
        assert!(validate_clsid_host_paths_for_blocking_with(
            cid,
            Some(r"C:\Apps\ThirdParty\ext.dll"),
            None,
            &mut |_| None,
            &env,
        )
        .is_ok());

        // On Windows, verify layer 3 rejects a real non-hardcoded system CLSID if present.
        #[cfg(windows)]
        {
            let sharing_clsid = "{F81E9010-6EA4-11CE-A7FF-00AA003CA9F6}";
            if win_blocked::validate_clsid_host_for_blocking(sharing_clsid).is_err() {
                assert!(matches!(
                    validate_clsid_for_blocking(sharing_clsid, true),
                    Err(CoreError::ProtectedTarget { .. })
                ));
                assert!(validate_clsid_for_blocking(sharing_clsid, false).is_ok());
            }
        }
    }
}
