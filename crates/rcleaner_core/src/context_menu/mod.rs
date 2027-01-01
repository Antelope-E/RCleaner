//! Native Windows Explorer context menu management engine covering:
//! - Classic 7-scope verbs & `ContextMenuHandlers` (42 physical HKLM/HKCU containers)
//! - `ShellNew` ("New" submenu) reversible toggles
//! - Global `Shell Extensions\Blocked` CLSID inventory and controlled switching
//! - Windows 11 classic vs. modern context menu style toggle

pub mod blocked;
pub mod classic;
pub mod metadata;
pub mod shell_new;
pub mod win11_style;

use std::sync::Mutex;

use serde::{Deserialize, Serialize};

pub use blocked::{validate_clsid_for_blocking, BlockedClsidEntry, BLOCKED_SHELL_EXT_SUBKEY};
pub use classic::{
    classify_verb_activation_targets, compute_global_block_state, evaluate_shell_verb_state,
    evaluate_shell_verb_visibility, evaluate_shellex_state, is_allowlisted_classic_subkey,
    is_protected_classic_clsid, is_protected_classic_verb, make_classic_item_id, ClassicEntryKind,
    ContextMenuClassicItem, ContextMenuHiveScope, ContextMenuPhysicalTarget, ContextMenuScope,
    GlobalBlockState, VerbActivationTarget, VerbDisableState, VerbVisibilityEvaluation,
    VELOCITY_HIDE_VALUE,
};
pub use metadata::{
    expand_env_vars_with, notify_shell_assoc_changed, parse_icon_location,
    parse_icon_location_with, read_pe_version_metadata, resolve_indirect_string,
    score_display_name_candidate, select_best_display_name, strip_mnemonic_markers,
    DisplayNameCandidate, DisplayNameSource, PeVersionMeta, MIN_TRUSTED_DISPLAY_NAME_SCORE,
};
pub use shell_new::{
    is_allowlisted_shell_new_subkey, is_protected_shell_new, ShellNewItem,
    SHELL_NEW_TRIGGER_VALUES,
};
pub use win11_style::{
    get_win11_classic_menu_status, is_win11_build_number, set_win11_classic_menu_enabled,
    Win11ClassicMenuStatus, WIN11_CLASSIC_MENU_CLSID_SUBKEY, WIN11_CLASSIC_MENU_INPROC_SUBKEY,
    WIN11_MIN_BUILD_NUMBER,
};

use crate::error::{CoreError, CoreResult};
use crate::models::RegistryHive;

/// Full read-only snapshot of Explorer context menu state returned by `ContextMenuBackend::list_inventory`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ContextMenuInventory {
    pub classic_items: Vec<ContextMenuClassicItem>,
    pub shell_new_items: Vec<ShellNewItem>,
    pub blocked_clsids: Vec<BlockedClsidEntry>,
    pub win11_classic_status: Win11ClassicMenuStatus,
}

/// Platform abstraction for Explorer context menu inspection and safe reversible toggling.
pub trait ContextMenuBackend: Send + Sync {
    fn list_inventory(&self) -> CoreResult<ContextMenuInventory>;

    fn set_classic_item_enabled(
        &self,
        item: &ContextMenuClassicItem,
        enabled: bool,
    ) -> CoreResult<ContextMenuClassicItem>;

    fn set_shell_new_enabled(
        &self,
        item: &ShellNewItem,
        enabled: bool,
    ) -> CoreResult<ShellNewItem>;

    fn set_clsid_blocked(
        &self,
        hive: RegistryHive,
        clsid: &str,
        blocked: bool,
        display_label: Option<&str>,
    ) -> CoreResult<()>;

    fn get_win11_classic_menu_status(&self) -> CoreResult<Win11ClassicMenuStatus>;

    fn set_win11_classic_menu_enabled(&self, enabled: bool) -> CoreResult<Win11ClassicMenuStatus>;
}

/// Real Windows Explorer context menu backend reading and writing physical `HKCU`/`HKLM` keys.
#[cfg(windows)]
#[derive(Debug, Default, Clone, Copy)]
pub struct WindowsContextMenuBackend;

#[cfg(windows)]
impl ContextMenuBackend for WindowsContextMenuBackend {
    fn list_inventory(&self) -> CoreResult<ContextMenuInventory> {
        let (user_blocked, machine_blocked) = blocked::read_blocked_clsid_maps();
        let classic_items = classic::enumerate_classic_items(&user_blocked, &machine_blocked)?;
        let shell_new_items = shell_new::enumerate_shell_new_items()?;
        let blocked_clsids = blocked::enumerate_blocked_clsids(&classic_items);
        let win11_classic_status = win11_style::get_win11_classic_menu_status();
        Ok(ContextMenuInventory {
            classic_items,
            shell_new_items,
            blocked_clsids,
            win11_classic_status,
        })
    }

    fn set_classic_item_enabled(
        &self,
        item: &ContextMenuClassicItem,
        enabled: bool,
    ) -> CoreResult<ContextMenuClassicItem> {
        classic::set_classic_item_enabled_win32(item, enabled)
    }

    fn set_shell_new_enabled(
        &self,
        item: &ShellNewItem,
        enabled: bool,
    ) -> CoreResult<ShellNewItem> {
        shell_new::set_shell_new_enabled_win32(item, enabled)
    }

    fn set_clsid_blocked(
        &self,
        hive: RegistryHive,
        clsid: &str,
        blocked_flag: bool,
        display_label: Option<&str>,
    ) -> CoreResult<()> {
        blocked::set_clsid_blocked_win32(hive, clsid, blocked_flag, display_label)
    }

    fn get_win11_classic_menu_status(&self) -> CoreResult<Win11ClassicMenuStatus> {
        Ok(win11_style::get_win11_classic_menu_status())
    }

    fn set_win11_classic_menu_enabled(&self, enabled: bool) -> CoreResult<Win11ClassicMenuStatus> {
        win11_style::set_win11_classic_menu_enabled(enabled)
    }
}

/// Thread-safe in-memory mock backend for deterministic unit and integration tests.
#[derive(Debug)]
pub struct MockContextMenuBackend {
    inventory: Mutex<ContextMenuInventory>,
    deny_writes: Mutex<bool>,
}

impl Default for MockContextMenuBackend {
    fn default() -> Self {
        Self::new(ContextMenuInventory {
            classic_items: Vec::new(),
            shell_new_items: Vec::new(),
            blocked_clsids: Vec::new(),
            win11_classic_status: Win11ClassicMenuStatus {
                classic_enabled: false,
                is_win11_or_later: true,
            },
        })
    }
}

impl MockContextMenuBackend {
    pub fn new(inventory: ContextMenuInventory) -> Self {
        Self {
            inventory: Mutex::new(inventory),
            deny_writes: Mutex::new(false),
        }
    }

    pub fn set_deny_writes(&self, deny: bool) {
        *self.deny_writes.lock().unwrap_or_else(|e| e.into_inner()) = deny;
    }

    fn check_write_allowed(&self, api: &'static str) -> CoreResult<()> {
        if *self.deny_writes.lock().unwrap_or_else(|e| e.into_inner()) {
            return Err(CoreError::Win32 {
                api,
                code: 5,
                message: "Access is denied.".to_string(),
            });
        }
        Ok(())
    }
}

impl ContextMenuBackend for MockContextMenuBackend {
    fn list_inventory(&self) -> CoreResult<ContextMenuInventory> {
        Ok(self
            .inventory
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone())
    }

    fn set_classic_item_enabled(
        &self,
        item: &ContextMenuClassicItem,
        enabled: bool,
    ) -> CoreResult<ContextMenuClassicItem> {
        if item.protected
            || (item.entry_kind == ClassicEntryKind::ShellVerb
                && is_protected_classic_verb(&item.key_name))
            || is_protected_classic_clsid(&item.key_name)
            || item.clsid.as_deref().is_some_and(is_protected_classic_clsid)
        {
            return Err(CoreError::ProtectedTarget {
                target: item.id.clone(),
                reason: "受保护的系统内置右键菜单项禁止修改".to_string(),
            });
        }
        for target in &item.physical_targets {
            if !is_allowlisted_classic_subkey(&target.subkey) {
                return Err(CoreError::ProtectedTarget {
                    target: target.subkey.clone(),
                    reason: "目标子键不在白名单内".to_string(),
                });
            }
        }
        self.check_write_allowed("MockContextMenuBackend::set_classic_item_enabled")?;

        let mut inv = self.inventory.lock().unwrap_or_else(|e| e.into_inner());
        let slot = inv
            .classic_items
            .iter_mut()
            .find(|i| i.id == item.id)
            .ok_or_else(|| CoreError::NotFound(item.id.clone()))?;
        slot.enabled = enabled;
        for t in &mut slot.physical_targets {
            t.enabled = enabled;
        }
        slot.disable_reasons = if enabled {
            Vec::new()
        } else {
            vec!["ProgrammaticAccessOnly".to_string()]
        };
        Ok(slot.clone())
    }

    fn set_shell_new_enabled(
        &self,
        item: &ShellNewItem,
        enabled: bool,
    ) -> CoreResult<ShellNewItem> {
        if item.protected || is_protected_shell_new(&item.extension, item.prog_id.as_deref()) {
            return Err(CoreError::ProtectedTarget {
                target: item.id.clone(),
                reason: "受保护的系统内置新建菜单项禁止关闭".to_string(),
            });
        }
        if !is_allowlisted_shell_new_subkey(&item.active_subkey)
            || (!item.disabled_subkey.is_empty()
                && !is_allowlisted_shell_new_subkey(&item.disabled_subkey))
        {
            return Err(CoreError::ProtectedTarget {
                target: item.active_subkey.clone(),
                reason: "ShellNew 目标子键不在白名单内".to_string(),
            });
        }
        self.check_write_allowed("MockContextMenuBackend::set_shell_new_enabled")?;

        let mut inv = self.inventory.lock().unwrap_or_else(|e| e.into_inner());
        let slot = inv
            .shell_new_items
            .iter_mut()
            .find(|i| i.id == item.id)
            .ok_or_else(|| CoreError::NotFound(item.id.clone()))?;
        slot.enabled = enabled;
        Ok(slot.clone())
    }

    fn set_clsid_blocked(
        &self,
        hive: RegistryHive,
        clsid: &str,
        blocked_flag: bool,
        display_label: Option<&str>,
    ) -> CoreResult<()> {
        if hive == RegistryHive::Hkcr {
            return Err(CoreError::ProtectedTarget {
                target: BLOCKED_SHELL_EXT_SUBKEY.to_string(),
                reason: "严禁写入 HKCR".to_string(),
            });
        }
        let norm = validate_clsid_for_blocking(clsid, blocked_flag)?;
        self.check_write_allowed("MockContextMenuBackend::set_clsid_blocked")?;

        let mut inv = self.inventory.lock().unwrap_or_else(|e| e.into_inner());
        if blocked_flag {
            if !inv
                .blocked_clsids
                .iter()
                .any(|b| b.hive == hive && b.clsid.eq_ignore_ascii_case(&norm))
            {
                let label = display_label
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(str::to_string);
                inv.blocked_clsids.push(BlockedClsidEntry {
                    hive,
                    display_name: label.clone().unwrap_or_else(|| norm.clone()),
                    blocked_label: label,
                    clsid: norm,
                    dll_path: None,
                    affected_items: Vec::new(),
                    requires_admin: hive == RegistryHive::Hklm,
                    protected: is_protected_classic_clsid(clsid),
                });
            }
        } else {
            inv.blocked_clsids
                .retain(|b| !(b.hive == hive && b.clsid.eq_ignore_ascii_case(&norm)));
        }
        Ok(())
    }

    fn get_win11_classic_menu_status(&self) -> CoreResult<Win11ClassicMenuStatus> {
        Ok(self
            .inventory
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .win11_classic_status)
    }

    fn set_win11_classic_menu_enabled(&self, enabled: bool) -> CoreResult<Win11ClassicMenuStatus> {
        self.check_write_allowed("MockContextMenuBackend::set_win11_classic_menu_enabled")?;
        let mut inv = self.inventory.lock().unwrap_or_else(|e| e.into_inner());
        inv.win11_classic_status.classic_enabled = enabled;
        Ok(inv.win11_classic_status)
    }
}
