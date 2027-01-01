pub mod registry;
pub mod services;
pub mod shell_menu;
pub mod startup_approved;
pub mod tasks;
pub mod uwp;

use std::collections::{BTreeMap, BTreeSet};
use std::path::PathBuf;
use std::sync::Mutex;

use serde::{Deserialize, Deserializer, Serialize, Serializer};

use crate::error::{CoreError, CoreResult};
use crate::models::{RegistryHive, RegistryView, ServiceStartType, StartupSourceKind};
use crate::safety;

pub use registry::{
    extract_executable_from_command, extract_executable_from_command_with, RegistryRunLocation,
    StartupFolderSpec, STANDARD_RUN_LOCATIONS, STANDARD_STARTUP_FOLDERS,
};
pub use services::{
    is_third_party_service_path, is_third_party_service_path_with, make_service_startup_id,
};
pub use shell_menu::{
    classify_shell_menu_scope, is_protected_shell_verb, make_shell_menu_id, toggle_clsid_disabled,
    ShellMenuLocation, ShellMenuScope, STANDARD_SHELL_MENU_LOCATIONS,
};
pub use startup_approved::{
    decode_startup_approved, encode_startup_approved, StartupApprovedState,
    STANDARD_STARTUP_APPROVED_LEN,
};
pub use tasks::make_task_startup_id;
pub use uwp::{
    beautify_uwp_display_name, decode_uwp_startup_state, encode_uwp_startup_state,
    is_protected_uwp_package, is_uwp_startup_item, make_uwp_startup_id, parse_uwp_startup_id,
    UwpStartupStateInfo, UWP_STARTUP_ID_PREFIX, UWP_STARTUP_STATE_DISABLED,
    UWP_STARTUP_STATE_DISABLED_BY_POLICY, UWP_STARTUP_STATE_DISABLED_BY_USER,
    UWP_STARTUP_STATE_ENABLED, UWP_STARTUP_STATE_ENABLED_BY_POLICY, UWP_SYSTEM_APP_DATA_SUBKEY,
};

/// Internal sentinel stored in `StartupItem::raw_approved_bytes` for `Service` entries
/// to preserve `delayed_auto_start_hint` without breaking exhaustive struct literals in callers.
pub const SERVICE_DELAYED_AUTO_START_SENTINEL: &[u8] = b"RC_SVC_DELAYED\x01";

/// Unified representation of Run/RunOnce, Startup Folder, Scheduled Task, SCM Service,
/// and Shell Context Menu entries.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StartupItem {
    pub id: String,
    pub name: String,
    pub source: StartupSourceKind,
    pub command: Option<String>,
    pub executable_path: Option<PathBuf>,
    pub publisher: Option<String>,
    pub enabled: bool,
    pub protected: bool,
    pub hive: Option<RegistryHive>,
    pub view: Option<RegistryView>,
    pub location: String,
    pub service_start_type: Option<ServiceStartType>,
    pub raw_approved_bytes: Option<Vec<u8>>,
}

#[derive(Serialize, Deserialize)]
struct StartupItemWire {
    id: String,
    name: String,
    source: StartupSourceKind,
    command: Option<String>,
    executable_path: Option<PathBuf>,
    publisher: Option<String>,
    enabled: bool,
    protected: bool,
    hive: Option<RegistryHive>,
    view: Option<RegistryView>,
    location: String,
    service_start_type: Option<ServiceStartType>,
    raw_approved_bytes: Option<Vec<u8>>,
    #[serde(default)]
    delayed_auto_start_hint: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    shell_menu_scope: Option<ShellMenuScope>,
}

impl Serialize for StartupItem {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let is_sentinel = self.source == StartupSourceKind::Service
            && self.raw_approved_bytes.as_deref() == Some(SERVICE_DELAYED_AUTO_START_SENTINEL);
        let shell_menu_scope = (self.source == StartupSourceKind::ShellContextMenu)
            .then(|| classify_shell_menu_scope(&self.location));
        let wire = StartupItemWire {
            id: self.id.clone(),
            name: self.name.clone(),
            source: self.source,
            command: self.command.clone(),
            executable_path: self.executable_path.clone(),
            publisher: self.publisher.clone(),
            enabled: self.enabled,
            protected: self.protected,
            hive: self.hive,
            view: self.view,
            location: self.location.clone(),
            service_start_type: self.service_start_type,
            raw_approved_bytes: if is_sentinel {
                None
            } else {
                self.raw_approved_bytes.clone()
            },
            delayed_auto_start_hint: self.delayed_auto_start_hint(),
            shell_menu_scope,
        };
        wire.serialize(serializer)
    }
}

impl<'de> Deserialize<'de> for StartupItem {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let wire = StartupItemWire::deserialize(deserializer)?;
        let mut item = Self {
            id: wire.id,
            name: wire.name,
            source: wire.source,
            command: wire.command,
            executable_path: wire.executable_path,
            publisher: wire.publisher,
            enabled: wire.enabled,
            protected: wire.protected,
            hive: wire.hive,
            view: wire.view,
            location: wire.location,
            service_start_type: wire.service_start_type,
            raw_approved_bytes: wire.raw_approved_bytes,
        };
        if wire.delayed_auto_start_hint && item.source == StartupSourceKind::Service {
            item.set_delayed_auto_start_hint(true);
        }
        Ok(item)
    }
}

impl StartupItem {
    /// Returns `true` for controllable third-party items (`!self.protected`).
    pub fn is_third_party(&self) -> bool {
        !self.protected
    }

    /// Returns `true` if a Windows service should be restored as `AutomaticDelayed` on wake.
    pub fn delayed_auto_start_hint(&self) -> bool {
        self.source == StartupSourceKind::Service
            && (self.service_start_type == Some(ServiceStartType::AutomaticDelayed)
                || self.raw_approved_bytes.as_deref() == Some(SERVICE_DELAYED_AUTO_START_SENTINEL))
    }

    /// Updates the delayed-auto-start hint for `Service` entries (no-op for non-services).
    pub fn set_delayed_auto_start_hint(&mut self, delayed: bool) {
        if self.source != StartupSourceKind::Service {
            return;
        }
        if delayed && self.service_start_type != Some(ServiceStartType::AutomaticDelayed) {
            self.raw_approved_bytes = Some(SERVICE_DELAYED_AUTO_START_SENTINEL.to_vec());
        } else if self.raw_approved_bytes.as_deref() == Some(SERVICE_DELAYED_AUTO_START_SENTINEL) {
            self.raw_approved_bytes = None;
        }
    }

    /// Builder helper attaching `delayed_auto_start_hint` to a `Service` item.
    pub fn with_delayed_auto_start_hint(mut self, delayed: bool) -> Self {
        self.set_delayed_auto_start_hint(delayed);
        self
    }
}

/// Deduplicates startup items by `(source, hive, view_key, normalized_location, normalized_name)`.
/// For shared `HKCU` keys, `view` is ignored so a 64/32 shadow can never exist; entries with
/// explicit `raw_approved_bytes` (and `Wow64_64` on tie) win so disabled bits are preserved.
pub fn deduplicate_startup_items(items: Vec<StartupItem>) -> Vec<StartupItem> {
    type DedupKey = (
        StartupSourceKind,
        Option<RegistryHive>,
        Option<RegistryView>,
        String,
        String,
    );
    let mut chosen: BTreeMap<DedupKey, StartupItem> = BTreeMap::new();

    for item in items {
        let view_key = if item.hive == Some(RegistryHive::Hkcu) {
            None
        } else {
            item.view
        };
        let key = (
            item.source,
            item.hive,
            view_key,
            item.location.trim().replace('/', "\\").to_ascii_lowercase(),
            item.name.trim().to_ascii_lowercase(),
        );
        match chosen.get(&key) {
            Some(existing) => {
                let existing_score = (
                    u8::from(existing.raw_approved_bytes.is_some()),
                    u8::from(existing.view == Some(RegistryView::Wow64_64)),
                );
                let new_score = (
                    u8::from(item.raw_approved_bytes.is_some()),
                    u8::from(item.view == Some(RegistryView::Wow64_64)),
                );
                if new_score > existing_score {
                    chosen.insert(key, item);
                }
            }
            None => {
                chosen.insert(key, item);
            }
        }
    }

    chosen.into_values().collect()
}

/// Enforces hard protection checks before any startup/service/task/shell mutation runs.
pub fn assert_mutable_startup_item(item: &StartupItem) -> CoreResult<()> {
    if item.protected {
        return Err(CoreError::ProtectedTarget {
            target: item.id.clone(),
            reason: "entry is marked protected".to_string(),
        });
    }
    match item.source {
        StartupSourceKind::Service => {
            if safety::is_protected_service(&item.name)
                || item
                    .command
                    .as_deref()
                    .is_some_and(|c| !services::is_third_party_service_path(c))
                || item.executable_path.as_deref().is_some_and(|p| {
                    !services::is_third_party_service_path(&p.to_string_lossy())
                })
            {
                return Err(CoreError::ProtectedTarget {
                    target: item.name.clone(),
                    reason: "service is in the hard protection list".to_string(),
                });
            }
        }
        StartupSourceKind::ScheduledTask => {
            let sys_author = item
                .publisher
                .as_deref()
                .map(|a| a.trim_start().to_ascii_lowercase().starts_with("$(@%systemroot%"))
                .unwrap_or(false);
            let exe_str = item
                .executable_path
                .as_ref()
                .map(|p| p.to_string_lossy().into_owned());
            if sys_author
                || safety::is_protected_task_with_command(
                    &item.location,
                    item.command.as_deref(),
                    &safety::SystemEnvProvider,
                )
                || exe_str.as_deref().is_some_and(|e| {
                    safety::is_protected_task_with_command(
                        &item.location,
                        Some(e),
                        &safety::SystemEnvProvider,
                    )
                })
                || safety::is_protected_startup(&item.name, item.command.as_deref())
                || exe_str
                    .as_deref()
                    .is_some_and(|e| safety::is_protected_startup(&item.name, Some(e)))
            {
                return Err(CoreError::ProtectedTarget {
                    target: item.location.clone(),
                    reason: "scheduled task is in the hard protection list".to_string(),
                });
            }
        }
        StartupSourceKind::ShellContextMenu => {
            let leaf = item.location.rsplit('\\').next().unwrap_or(&item.name);
            if is_protected_shell_verb(&item.name)
                || is_protected_shell_verb(leaf)
                || item.command.as_deref().is_some_and(is_protected_shell_verb)
            {
                return Err(CoreError::ProtectedTarget {
                    target: item.name.clone(),
                    reason: "shell verb is protected".to_string(),
                });
            }
        }
        StartupSourceKind::RegistryRun
        | StartupSourceKind::RegistryRunOnce
        | StartupSourceKind::StartupFolder => {
            if uwp::is_uwp_startup_item(item) {
                let (pkg, _) = uwp::parse_uwp_startup_id(&item.id).ok_or_else(|| {
                    CoreError::ProtectedTarget {
                        target: item.id.clone(),
                        reason: "invalid UWP StartupTask identifier".to_string(),
                    }
                })?;
                if uwp::is_protected_uwp_package(pkg) {
                    return Err(CoreError::ProtectedTarget {
                        target: pkg.to_string(),
                        reason: "UWP package is in the hard protection list".to_string(),
                    });
                }
            } else {
                let exe_str = item
                    .executable_path
                    .as_ref()
                    .map(|p| p.to_string_lossy().into_owned());
                if safety::is_protected_startup(&item.name, item.command.as_deref())
                    || exe_str
                        .as_deref()
                        .is_some_and(|e| safety::is_protected_startup(&item.name, Some(e)))
                {
                    return Err(CoreError::ProtectedTarget {
                        target: item.name.clone(),
                        reason: "startup item is in the hard protection list".to_string(),
                    });
                }
            }
        }
    }
    Ok(())
}

/// Backend abstraction isolating all Win32 registry/COM/SCM operations for safe testing.
pub trait StartupBackend: Send + Sync {
    fn enumerate_all(&self) -> CoreResult<Vec<StartupItem>>;

    /// Raw platform write for toggling enabled state (only invoked after safety check).
    fn set_enabled_unchecked(&self, item: &StartupItem, enabled: bool) -> CoreResult<()>;

    /// Raw platform write for updating a service start type (only invoked after safety check).
    fn set_service_start_type_unchecked(
        &self,
        item: &StartupItem,
        start_type: ServiceStartType,
    ) -> CoreResult<()>;

    /// Raw platform restore preserving original `StartupApproved` bytes when present.
    fn restore_state_unchecked(
        &self,
        item: &StartupItem,
        enabled: bool,
        service_start_type: Option<ServiceStartType>,
        raw_approved_bytes: Option<&[u8]>,
    ) -> CoreResult<()> {
        if let Some(st) = service_start_type {
            if item.source == StartupSourceKind::Service {
                return self.set_service_start_type_unchecked(item, st);
            }
        }
        let _ = raw_approved_bytes;
        self.set_enabled_unchecked(item, enabled)
    }

    /// Safe public toggle enforcing `assert_mutable_startup_item`.
    fn set_enabled(&self, item: &StartupItem, enabled: bool) -> CoreResult<()> {
        assert_mutable_startup_item(item)?;
        self.set_enabled_unchecked(item, enabled)
    }

    /// Low-latency single-item toggle returning the updated `StartupItem` without re-enumerating
    /// hundreds of services/tasks.
    fn set_enabled_returning_item(
        &self,
        item: &StartupItem,
        enabled: bool,
    ) -> CoreResult<StartupItem> {
        self.set_enabled(item, enabled)?;
        let mut updated = item.clone();
        updated.enabled = enabled;
        if matches!(
            updated.source,
            StartupSourceKind::RegistryRun | StartupSourceKind::StartupFolder
        ) && !uwp::is_uwp_startup_item(&updated)
        {
            updated.raw_approved_bytes = Some(encode_startup_approved(
                updated.raw_approved_bytes.as_deref(),
                enabled,
                None,
            ));
        } else if updated.source == StartupSourceKind::Service {
            let was_delayed = item.delayed_auto_start_hint();
            updated.service_start_type = Some(if enabled {
                if was_delayed {
                    ServiceStartType::AutomaticDelayed
                } else {
                    ServiceStartType::Automatic
                }
            } else {
                ServiceStartType::Manual
            });
            updated.set_delayed_auto_start_hint(!enabled && was_delayed);
        } else if updated.source == StartupSourceKind::ShellContextMenu
            && updated
                .location
                .to_ascii_lowercase()
                .contains("contextmenuhandlers")
        {
            if let Some(cmd) = updated.command.as_deref() {
                updated.command = Some(toggle_clsid_disabled(cmd, enabled));
            }
        }
        Ok(updated)
    }

    /// Safe public service mode setter enforcing `assert_mutable_startup_item`.
    fn set_service_start_type(
        &self,
        item: &StartupItem,
        start_type: ServiceStartType,
    ) -> CoreResult<()> {
        assert_mutable_startup_item(item)?;
        self.set_service_start_type_unchecked(item, start_type)
    }

    /// Safe public rollback helper enforcing `assert_mutable_startup_item`.
    fn restore_item_state(
        &self,
        item: &StartupItem,
        enabled: bool,
        service_start_type: Option<ServiceStartType>,
        raw_approved_bytes: Option<&[u8]>,
    ) -> CoreResult<()> {
        assert_mutable_startup_item(item)?;
        self.restore_state_unchecked(item, enabled, service_start_type, raw_approved_bytes)
    }
}

/// Real Windows backend aggregating Registry Run/RunOnce, Startup Folder, Task Scheduler COM,
/// SCM Services, and Explorer Context Menu items.
#[cfg(windows)]
#[derive(Debug, Default, Clone, Copy)]
pub struct WindowsStartupBackend;

#[cfg(any(windows, test))]
fn resolve_restore_service_start_type(
    enabled: bool,
    service_start_type: Option<ServiceStartType>,
) -> ServiceStartType {
    service_start_type.unwrap_or(if enabled {
        ServiceStartType::Automatic
    } else {
        ServiceStartType::Manual
    })
}

#[cfg(windows)]
impl StartupBackend for WindowsStartupBackend {
    fn enumerate_all(&self) -> CoreResult<Vec<StartupItem>> {
        let mut items = Vec::new();
        items.extend(registry::enumerate_registry_and_folders()?);
        items.extend(uwp::enumerate_uwp_startup_tasks()?);
        items.extend(tasks::enumerate_scheduled_tasks()?);
        items.extend(services::enumerate_services()?);
        let mut items = deduplicate_startup_items(items);
        items.sort_by(|a, b| a.id.cmp(&b.id));
        Ok(items)
    }

    fn set_enabled_unchecked(&self, item: &StartupItem, enabled: bool) -> CoreResult<()> {
        match item.source {
            StartupSourceKind::RegistryRun
            | StartupSourceKind::RegistryRunOnce
            | StartupSourceKind::StartupFolder => {
                if uwp::is_uwp_startup_item(item) {
                    uwp::set_uwp_startup_enabled(item, enabled)?;
                } else {
                    registry::set_startup_approved_enabled(item, enabled, None)?;
                }
                Ok(())
            }
            StartupSourceKind::ScheduledTask => tasks::set_task_enabled(&item.location, enabled),
            StartupSourceKind::Service => {
                let target_mode = if enabled {
                    if item.delayed_auto_start_hint() {
                        ServiceStartType::AutomaticDelayed
                    } else {
                        ServiceStartType::Automatic
                    }
                } else {
                    ServiceStartType::Manual
                };
                services::set_service_start_type_win32(&item.name, target_mode)
            }
            StartupSourceKind::ShellContextMenu => Err(CoreError::ProtectedTarget {
                target: item.id.clone(),
                reason: "请使用「右键菜单」模块管理右键菜单项，已禁止旧路径修改".to_string(),
            }),
        }
    }

    fn set_enabled_returning_item(
        &self,
        item: &StartupItem,
        enabled: bool,
    ) -> CoreResult<StartupItem> {
        assert_mutable_startup_item(item)?;
        let mut updated = item.clone();
        match item.source {
            StartupSourceKind::RegistryRun
            | StartupSourceKind::RegistryRunOnce
            | StartupSourceKind::StartupFolder => {
                if uwp::is_uwp_startup_item(item) {
                    uwp::set_uwp_startup_enabled(item, enabled)?;
                    updated.raw_approved_bytes = None;
                } else {
                    updated.raw_approved_bytes =
                        registry::set_startup_approved_enabled(item, enabled, None)?;
                }
                updated.enabled = enabled;
            }
            StartupSourceKind::ScheduledTask => {
                tasks::set_task_enabled(&item.location, enabled)?;
                updated.enabled = enabled;
            }
            StartupSourceKind::Service => {
                let was_delayed = item.delayed_auto_start_hint();
                let target_mode = if enabled {
                    if was_delayed {
                        ServiceStartType::AutomaticDelayed
                    } else {
                        ServiceStartType::Automatic
                    }
                } else {
                    ServiceStartType::Manual
                };
                services::set_service_start_type_win32(&item.name, target_mode)?;
                updated.service_start_type = Some(target_mode);
                updated.set_delayed_auto_start_hint(!enabled && was_delayed);
                updated.enabled = enabled;
            }
            StartupSourceKind::ShellContextMenu => {
                return Err(CoreError::ProtectedTarget {
                    target: item.id.clone(),
                    reason: "请使用「右键菜单」模块管理右键菜单项，已禁止旧路径修改".to_string(),
                });
            }
        }
        Ok(updated)
    }

    fn set_service_start_type_unchecked(
        &self,
        item: &StartupItem,
        start_type: ServiceStartType,
    ) -> CoreResult<()> {
        if item.source != StartupSourceKind::Service {
            return Err(CoreError::Other(format!(
                "item '{}' is not a Windows service",
                item.id
            )));
        }
        services::set_service_start_type_win32(&item.name, start_type)
    }

    fn restore_state_unchecked(
        &self,
        item: &StartupItem,
        enabled: bool,
        service_start_type: Option<ServiceStartType>,
        raw_approved_bytes: Option<&[u8]>,
    ) -> CoreResult<()> {
        match item.source {
            StartupSourceKind::RegistryRun
            | StartupSourceKind::RegistryRunOnce
            | StartupSourceKind::StartupFolder => {
                if uwp::is_uwp_startup_item(item) {
                    uwp::set_uwp_startup_enabled(item, enabled)?;
                } else {
                    registry::set_startup_approved_enabled(item, enabled, raw_approved_bytes)?;
                }
                Ok(())
            }
            StartupSourceKind::Service => {
                let st = resolve_restore_service_start_type(enabled, service_start_type);
                services::set_service_start_type_win32(&item.name, st)
            }
            StartupSourceKind::ScheduledTask => tasks::set_task_enabled(&item.location, enabled),
            StartupSourceKind::ShellContextMenu => Err(CoreError::ProtectedTarget {
                target: item.id.clone(),
                reason: "请使用「右键菜单」模块管理右键菜单项，已禁止旧路径修改".to_string(),
            }),
        }
    }
}

/// Thread-safe in-memory mock backend with optional failure injection for tests.
#[derive(Debug, Default)]
pub struct MockStartupBackend {
    items: Mutex<BTreeMap<String, StartupItem>>,
    fail_ids: Mutex<BTreeSet<String>>,
    fail_permission_ids: Mutex<BTreeSet<String>>,
}

impl MockStartupBackend {
    pub fn new(initial: Vec<StartupItem>) -> Self {
        let map = initial
            .into_iter()
            .map(|item| (item.id.clone(), item))
            .collect();
        Self {
            items: Mutex::new(map),
            fail_ids: Mutex::new(BTreeSet::new()),
            fail_permission_ids: Mutex::new(BTreeSet::new()),
        }
    }

    pub fn inject_failure(&self, item_id: impl Into<String>) {
        self.fail_ids
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(item_id.into());
    }

    pub fn inject_permission_denied(&self, item_id: impl Into<String>) {
        self.fail_permission_ids
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(item_id.into());
    }

    pub fn clear_failure(&self, item_id: &str) {
        self.fail_ids
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(item_id);
    }

    pub fn get_item(&self, item_id: &str) -> Option<StartupItem> {
        self.items
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(item_id)
            .cloned()
    }
}

impl StartupBackend for MockStartupBackend {
    fn enumerate_all(&self) -> CoreResult<Vec<StartupItem>> {
        Ok(self
            .items
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .values()
            .cloned()
            .collect())
    }

    fn set_enabled_unchecked(&self, item: &StartupItem, enabled: bool) -> CoreResult<()> {
        if self
            .fail_permission_ids
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .contains(&item.id)
        {
            return Err(CoreError::Com {
                api: "IRegisteredTask::SetEnabled",
                hresult: 0x8007_0005,
                message: "Access is denied.".to_string(),
            });
        }
        if self
            .fail_ids
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .contains(&item.id)
        {
            return Err(CoreError::Other(format!(
                "injected mock failure for '{}'",
                item.id
            )));
        }
        let mut map = self.items.lock().unwrap_or_else(|e| e.into_inner());
        let entry = map
            .get_mut(&item.id)
            .ok_or_else(|| CoreError::NotFound(item.id.clone()))?;
        entry.enabled = enabled;
        if matches!(
            entry.source,
            StartupSourceKind::RegistryRun | StartupSourceKind::StartupFolder
        ) && !uwp::is_uwp_startup_item(entry)
        {
            entry.raw_approved_bytes = Some(encode_startup_approved(
                entry.raw_approved_bytes.as_deref(),
                enabled,
                None,
            ));
        } else if entry.source == StartupSourceKind::Service {
            let was_delayed = entry.delayed_auto_start_hint() || item.delayed_auto_start_hint();
            entry.service_start_type = Some(if enabled {
                if was_delayed {
                    ServiceStartType::AutomaticDelayed
                } else {
                    ServiceStartType::Automatic
                }
            } else {
                ServiceStartType::Manual
            });
            entry.set_delayed_auto_start_hint(!enabled && was_delayed);
        } else if entry.source == StartupSourceKind::ShellContextMenu
            && entry
                .location
                .to_ascii_lowercase()
                .contains("contextmenuhandlers")
        {
            if let Some(cmd) = entry.command.as_deref() {
                entry.command = Some(toggle_clsid_disabled(cmd, enabled));
            }
        }
        Ok(())
    }

    fn set_service_start_type_unchecked(
        &self,
        item: &StartupItem,
        start_type: ServiceStartType,
    ) -> CoreResult<()> {
        if self
            .fail_permission_ids
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .contains(&item.id)
        {
            return Err(CoreError::Com {
                api: "IRegisteredTask::SetEnabled",
                hresult: 0x8007_0005,
                message: "Access is denied.".to_string(),
            });
        }
        if self
            .fail_ids
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .contains(&item.id)
        {
            return Err(CoreError::Other(format!(
                "injected mock failure for '{}'",
                item.id
            )));
        }
        let mut map = self.items.lock().unwrap_or_else(|e| e.into_inner());
        let entry = map
            .get_mut(&item.id)
            .ok_or_else(|| CoreError::NotFound(item.id.clone()))?;
        let was_delayed = entry.delayed_auto_start_hint();
        entry.service_start_type = Some(start_type);
        entry.enabled = matches!(
            start_type,
            ServiceStartType::Automatic
                | ServiceStartType::AutomaticDelayed
                | ServiceStartType::Boot
                | ServiceStartType::System
        );
        entry.set_delayed_auto_start_hint(
            matches!(start_type, ServiceStartType::Disabled | ServiceStartType::Manual)
                && was_delayed,
        );
        Ok(())
    }

    fn restore_state_unchecked(
        &self,
        item: &StartupItem,
        enabled: bool,
        service_start_type: Option<ServiceStartType>,
        raw_approved_bytes: Option<&[u8]>,
    ) -> CoreResult<()> {
        if self
            .fail_permission_ids
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .contains(&item.id)
        {
            return Err(CoreError::Com {
                api: "IRegisteredTask::SetEnabled",
                hresult: 0x8007_0005,
                message: "Access is denied.".to_string(),
            });
        }
        if self
            .fail_ids
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .contains(&item.id)
        {
            return Err(CoreError::Other(format!(
                "injected mock failure during restore for '{}'",
                item.id
            )));
        }
        let mut map = self.items.lock().unwrap_or_else(|e| e.into_inner());
        let entry = map
            .get_mut(&item.id)
            .ok_or_else(|| CoreError::NotFound(item.id.clone()))?;
        entry.enabled = enabled;
        entry.service_start_type = service_start_type;
        entry.raw_approved_bytes = raw_approved_bytes.map(|b| b.to_vec());
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_service(name: &str, protected: bool) -> StartupItem {
        StartupItem {
            id: make_service_startup_id(name),
            name: name.to_string(),
            source: StartupSourceKind::Service,
            command: Some(format!(r"C:\Apps\{name}\{name}.exe")),
            executable_path: Some(PathBuf::from(format!(r"C:\Apps\{name}\{name}.exe"))),
            publisher: Some("SampleVendor".to_string()),
            enabled: true,
            protected,
            hive: None,
            view: None,
            location: format!("SCM\\{name}"),
            service_start_type: Some(ServiceStartType::Automatic),
            raw_approved_bytes: None,
        }
    }

    #[test]
    fn backend_rejects_protected_service_even_if_flag_false() {
        let vgk = sample_service("vgk", false);
        let defender = sample_service("WinDefend", false);
        let backend = MockStartupBackend::new(vec![vgk.clone(), defender.clone()]);

        assert!(matches!(
            backend.set_service_start_type(&vgk, ServiceStartType::Disabled),
            Err(CoreError::ProtectedTarget { .. })
        ));
        assert!(matches!(
            backend.set_enabled(&defender, false),
            Err(CoreError::ProtectedTarget { .. })
        ));
    }

    #[test]
    fn backend_rejects_protected_windows_task() {
        let task = StartupItem {
            id: make_task_startup_id(r"\Microsoft\Windows\Defrag\ScheduledDefrag"),
            name: "ScheduledDefrag".to_string(),
            source: StartupSourceKind::ScheduledTask,
            command: None,
            executable_path: None,
            publisher: Some("Microsoft".to_string()),
            enabled: true,
            protected: false,
            hive: None,
            view: None,
            location: r"\Microsoft\Windows\Defrag\ScheduledDefrag".to_string(),
            service_start_type: None,
            raw_approved_bytes: None,
        };
        let backend = MockStartupBackend::new(vec![task.clone()]);
        assert!(matches!(
            backend.set_enabled(&task, false),
            Err(CoreError::ProtectedTarget { .. })
        ));
    }

    #[test]
    fn single_item_toggle_returns_updated_state_and_third_party_flag() {
        let mut item = sample_service("DemoAgent", false);
        assert!(item.is_third_party());
        let backend = MockStartupBackend::new(vec![item.clone()]);
        item = backend.set_enabled_returning_item(&item, false).unwrap();
        assert!(!item.enabled);
        assert_eq!(item.service_start_type, Some(ServiceStartType::Manual));
        assert!(!sample_service("SysCore", true).is_third_party());
    }

    #[test]
    fn deduplicates_hkcu_run_shadow_and_preserves_approved_disabled_bit() {
        let enabled_shadow = StartupItem {
            id: "reg:hkcu:32:run:DemoApp".to_string(),
            name: "DemoApp".to_string(),
            source: StartupSourceKind::RegistryRun,
            command: Some(r"C:\Apps\DemoApp\demo.exe".to_string()),
            executable_path: Some(PathBuf::from(r"C:\Apps\DemoApp\demo.exe")),
            publisher: None,
            enabled: true,
            protected: false,
            hive: Some(RegistryHive::Hkcu),
            view: Some(RegistryView::Wow64_32),
            location: r"HKEY_CURRENT_USER\Software\Microsoft\Windows\CurrentVersion\Run".to_string(),
            service_start_type: None,
            raw_approved_bytes: None,
        };
        let disabled_real = StartupItem {
            id: "reg:hkcu:64:run:DemoApp".to_string(),
            view: Some(RegistryView::Wow64_64),
            enabled: false,
            raw_approved_bytes: Some(vec![0x03, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]),
            ..enabled_shadow.clone()
        };

        let dedup = deduplicate_startup_items(vec![enabled_shadow, disabled_real]);
        assert_eq!(dedup.len(), 1);
        assert!(!dedup[0].enabled);
        assert_eq!(dedup[0].view, Some(RegistryView::Wow64_64));
        assert!(dedup[0].raw_approved_bytes.is_some());
    }

    #[test]
    fn manual_service_stays_disabled_and_delayed_hint_roundtrips_json() {
        let mut svc = sample_service("DelayedDemo", false);
        svc.service_start_type = Some(ServiceStartType::Disabled);
        svc.enabled = false;
        svc.set_delayed_auto_start_hint(true);
        assert!(svc.delayed_auto_start_hint());

        // Wire JSON emits `delayed_auto_start_hint: true` and hides internal sentinel bytes.
        let json = serde_json::to_value(&svc).unwrap();
        assert_eq!(json["delayed_auto_start_hint"], true);
        assert!(json["raw_approved_bytes"].is_null());
        let decoded: StartupItem = serde_json::from_value(json).unwrap();
        assert!(decoded.delayed_auto_start_hint());

        // Switching service to Manual sets `enabled = false` (no bounce back).
        let backend = MockStartupBackend::new(vec![sample_service("ManualDemo", false)]);
        let demo = sample_service("ManualDemo", false);
        backend
            .set_service_start_type(&demo, ServiceStartType::Manual)
            .unwrap();
        let after_manual = backend.get_item(&demo.id).unwrap();
        assert!(!after_manual.enabled);
        assert_eq!(after_manual.service_start_type, Some(ServiceStartType::Manual));

        // Re-enabling a service with delayed hint restores `AutomaticDelayed`.
        let backend2 = MockStartupBackend::new(vec![svc.clone()]);
        let re_en = backend2.set_enabled_returning_item(&svc, true).unwrap();
        assert!(re_en.enabled);
        assert_eq!(re_en.service_start_type, Some(ServiceStartType::AutomaticDelayed));
    }

    #[test]
    fn shell_handler_toggle_syncs_clsid_prefix_and_emits_scope_json() {
        let handler = StartupItem {
            id: make_shell_menu_id(
                RegistryHive::Hkcu,
                r"Software\Classes\Directory\Background\shellex\ContextMenuHandlers",
                "DemoBgExt",
            ),
            name: "DemoBgExt".to_string(),
            source: StartupSourceKind::ShellContextMenu,
            command: Some("{AAAAAAAA-BBBB-CCCC-DDDD-EEEEEEEEEEEE}".to_string()),
            executable_path: Some(PathBuf::from(r"C:\Apps\Demo\bg.dll")),
            publisher: None,
            enabled: true,
            protected: false,
            hive: Some(RegistryHive::Hkcu),
            view: None,
            location: r"HKEY_CURRENT_USER\Software\Classes\Directory\Background\shellex\ContextMenuHandlers\DemoBgExt".to_string(),
            service_start_type: None,
            raw_approved_bytes: None,
        };
        let wire_json = serde_json::to_value(&handler).unwrap();
        assert_eq!(wire_json["shell_menu_scope"], "directory_background");

        let backend = MockStartupBackend::new(vec![handler.clone()]);
        let disabled = backend.set_enabled_returning_item(&handler, false).unwrap();
        assert!(!disabled.enabled);
        assert_eq!(
            disabled.command.as_deref(),
            Some("-{AAAAAAAA-BBBB-CCCC-DDDD-EEEEEEEEEEEE}")
        );
        let enabled = backend.set_enabled_returning_item(&disabled, true).unwrap();
        assert!(enabled.enabled);
        assert_eq!(
            enabled.command.as_deref(),
            Some("{AAAAAAAA-BBBB-CCCC-DDDD-EEEEEEEEEEEE}")
        );
        assert_eq!(
            resolve_restore_service_start_type(false, None),
            ServiceStartType::Manual
        );
        assert_eq!(
            resolve_restore_service_start_type(true, None),
            ServiceStartType::Automatic
        );
        assert_eq!(
            resolve_restore_service_start_type(false, Some(ServiceStartType::Disabled)),
            ServiceStartType::Disabled
        );
    }
}
