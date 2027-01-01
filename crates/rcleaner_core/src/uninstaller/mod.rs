//! Modular Win32 application uninstaller inventory, PE installer detection,
//! post-uninstall leftover scanner/cleaner, and Job-Object-backed execution engine.

use std::path::PathBuf;
use std::sync::{Arc, Mutex};

use serde::{Deserialize, Serialize};

use crate::cleaner::RegistryBackupValue;
use crate::error::{CoreError, CoreResult};
use crate::models::{
    serialize_opt_path_lossy, serialize_path_lossy, RegistryHive, RegistryView,
};

pub mod exec;
pub mod installer_detect;
pub mod inventory;
pub mod leftover;

pub use exec::{
    classify_uninstall_exit_code, execute_uninstall_and_wait,
    execute_uninstall_invocation_and_wait, UninstallExecOptions, UninstallExitClassification,
    UninstallWaitOutcome, ERROR_CANCELLED_CODE, ERROR_ELEVATION_REQUIRED_CODE,
    ERROR_INSTALL_ALREADY_RUNNING_CODE, ERROR_INSTALL_USEREXIT_CODE,
};
pub use installer_detect::{
    build_uninstall_invocation, detect_installer_type, detect_installer_type_from_binary,
    detect_installer_type_from_bytes, split_windows_command_line,
    split_windows_command_line_with_env,
};
pub use inventory::{
    compress_msi_guid, deduplicate_installed_apps, remove_broken_uninstall_entry_with_backup,
};
#[cfg(windows)]
pub use inventory::WindowsUninstallBackend;
pub use leftover::{
    clean_post_uninstall_leftovers_with_backup, extract_lnk_target_path,
    normalize_app_name_tokens, normalize_publisher_name, preview_leftovers,
    preview_leftovers_with_env, scan_post_uninstall_leftovers,
};
#[cfg(windows)]
pub use leftover::WindowsPostUninstallRegistryScanner;

/// Structured provenance describing why a leftover file or registry entry was matched.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LeftoverEvidenceKind {
    InstallLocation,
    InferredInstallDir,
    BrokenShortcut,
    PublisherAndApp,
    AppNameMatch,
    UninstallRegistry,
    StartupRun,
    AppPaths,
    MuiCache,
    AppCompat,
}

/// Recognized Win32 software installer family.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum InstallerType {
    Msi,
    InnoSetup,
    Nsis,
    Burn,
    Squirrel,
    InstallShield,
    SevenZipSfx,
    Unknown,
}

/// Read-only metadata extracted from Win32 `Uninstall` registry keys.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InstalledApp {
    pub id: String,
    pub display_name: String,
    pub display_version: Option<String>,
    pub publisher: Option<String>,
    pub install_location: Option<PathBuf>,
    pub uninstall_string: Option<String>,
    pub quiet_uninstall_string: Option<String>,
    pub installer_type: InstallerType,
    pub hive: RegistryHive,
    pub view: RegistryView,
    pub estimated_size_kb: Option<u64>,
    #[serde(default)]
    pub display_icon: Option<String>,
    #[serde(default)]
    pub install_date: Option<String>,
    #[serde(default)]
    pub install_date_unix: Option<u64>,
    #[serde(default)]
    pub is_broken: bool,
    #[serde(default)]
    pub install_location_inferred: bool,
    #[serde(default)]
    pub is_windows_installer: bool,
    #[serde(default)]
    pub url_info_about: Option<String>,
}

/// Classification of a leftover candidate directory discovered for an uninstalled app.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LeftoverKind {
    InstallDirectory,
    AppCache,
    UserConfig,
    UserDocuments,
}

/// Read-only leftover preview entry. User config and document directories are NEVER auto-checked.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LeftoverCandidate {
    pub path: PathBuf,
    pub kind: LeftoverKind,
    pub recommended_delete: bool,
    pub reason: String,
}

/// Parsed uninstall invocation ready for controlled subprocess execution.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UninstallInvocation {
    pub program: String,
    pub args: Vec<String>,
    pub is_quiet: bool,
    pub installer_type: InstallerType,
    pub used_quiet_string: bool,
}

/// Backend trait isolating Win32 `Uninstall` registry enumeration (`Send + Sync`).
pub trait UninstallBackend: Send + Sync {
    fn enumerate_installed_apps(&self) -> CoreResult<Vec<InstalledApp>>;
}

/// In-memory mock uninstall backend for unit and integration tests.
#[derive(Debug, Default, Clone)]
pub struct MockUninstallBackend {
    pub apps: Vec<InstalledApp>,
}

impl UninstallBackend for MockUninstallBackend {
    fn enumerate_installed_apps(&self) -> CoreResult<Vec<InstalledApp>> {
        Ok(self.apps.clone())
    }
}

/// Four-tier confidence classification protecting user configs, shared publisher folders, and OS paths.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LeftoverConfidence {
    VeryHigh,
    High,
    Questionable,
    Low,
}

impl LeftoverConfidence {
    /// Only `VeryHigh` and `High` leftovers are displayed by default.
    pub fn default_visible(&self) -> bool {
        matches!(self, Self::VeryHigh | Self::High)
    }

    /// Only `VeryHigh` leftovers are auto-selected by default.
    pub fn default_selected(&self) -> bool {
        matches!(self, Self::VeryHigh)
    }

    /// `Questionable` and `Low` leftovers must NEVER be included in select-all actions.
    pub fn allow_select_all(&self) -> bool {
        matches!(self, Self::VeryHigh | Self::High)
    }

    /// Concise Chinese label describing this confidence bucket.
    pub fn label_zh(&self) -> &'static str {
        match self {
            Self::VeryHigh => "极高置信度",
            Self::High => "较高置信度",
            Self::Questionable => "存疑",
            Self::Low => "低置信度",
        }
    }
}

/// Kind of filesystem leftover discovered after uninstalling a Win32 application.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DeepFileLeftoverKind {
    InstallDir,
    AppDataCache,
    AppDataConfig,
    ProgramData,
    BrokenShortcut,
    EmptyDir,
}

/// Single filesystem leftover item graded with confidence and safety guards.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeepFileLeftover {
    pub id: String,
    #[serde(serialize_with = "serialize_path_lossy")]
    pub path: PathBuf,
    pub is_dir: bool,
    pub size_bytes: u64,
    pub kind: DeepFileLeftoverKind,
    pub confidence: LeftoverConfidence,
    pub risk_note_zh: String,
    pub default_visible: bool,
    pub default_selected: bool,
    pub allow_select_all: bool,
    #[serde(default)]
    pub evidence_kind: Option<LeftoverEvidenceKind>,
    #[serde(default)]
    pub evidence_detail: String,
    #[serde(default)]
    pub document_count: usize,
    #[serde(default)]
    pub latest_modified_unix: Option<u64>,
    #[serde(default)]
    pub active_process_names: Vec<String>,
}

/// Kind of registry leftover discovered after uninstalling a Win32 application.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DeepRegistryLeftoverKind {
    UninstallKey,
    SoftwareKey,
    RunEntry,
    AppPath,
    MuiCache,
    AppCompat,
}

/// Captured recursive subkey snapshot preserved inside `.reg` backups before `RegDeleteTreeW`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeepRegistrySubkeyBackup {
    pub relative_subkey: String,
    #[serde(default)]
    pub values: Vec<(Option<String>, RegistryBackupValue)>,
}

/// Single registry leftover item preserving every value and nested subkey for mandatory `.reg` backup.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeepRegistryLeftover {
    pub id: String,
    pub hive: RegistryHive,
    pub view: RegistryView,
    pub subkey: String,
    pub value_name: Option<String>,
    pub kind: DeepRegistryLeftoverKind,
    pub confidence: LeftoverConfidence,
    pub risk_note_zh: String,
    pub default_visible: bool,
    pub default_selected: bool,
    pub allow_select_all: bool,
    pub backup_values: Vec<(Option<String>, RegistryBackupValue)>,
    #[serde(default)]
    pub backup_subkeys: Vec<DeepRegistrySubkeyBackup>,
    #[serde(default)]
    pub evidence_kind: Option<LeftoverEvidenceKind>,
    #[serde(default)]
    pub evidence_detail: String,
}

/// Read-only deep leftover report returned by `scan_post_uninstall_leftovers`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeepLeftoverScanReport {
    pub app_name: String,
    pub publisher: Option<String>,
    pub file_items: Vec<DeepFileLeftover>,
    pub registry_items: Vec<DeepRegistryLeftover>,
    pub total_reclaimable_bytes: u64,
    pub hidden_low_confidence_count: usize,
}

/// Outcome returned by `clean_post_uninstall_leftovers_with_backup`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeepLeftoverCleanReport {
    pub deleted_files: usize,
    pub failed_files: Vec<(String, String)>,
    pub deleted_registry_keys: usize,
    pub failed_registry_keys: Vec<(String, String)>,
    #[serde(serialize_with = "serialize_opt_path_lossy")]
    pub reg_backup_path: Option<PathBuf>,
    pub reclaimed_bytes: u64,
}

/// Backend trait isolating Windows registry leftover scanning and deletion (`Send + Sync`).
pub trait PostUninstallRegistryScanner: Send + Sync {
    fn scan_leftover_registry(
        &self,
        app: &InstalledApp,
        other_installed_apps: &[InstalledApp],
    ) -> CoreResult<Vec<DeepRegistryLeftover>>;

    fn delete_registry_leftover(&self, item: &DeepRegistryLeftover) -> CoreResult<()>;
}

/// Thread-safe mock registry scanner for transactional leftover tests.
#[derive(Debug, Default, Clone)]
pub struct MockPostUninstallRegistryScanner {
    pub items: Vec<DeepRegistryLeftover>,
    pub deleted: Arc<Mutex<Vec<DeepRegistryLeftover>>>,
    pub fail_id: Option<String>,
}

impl MockPostUninstallRegistryScanner {
    pub fn deleted_count(&self) -> usize {
        self.deleted
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .len()
    }
}

impl PostUninstallRegistryScanner for MockPostUninstallRegistryScanner {
    fn scan_leftover_registry(
        &self,
        _app: &InstalledApp,
        _other_installed_apps: &[InstalledApp],
    ) -> CoreResult<Vec<DeepRegistryLeftover>> {
        Ok(self.items.clone())
    }

    fn delete_registry_leftover(&self, item: &DeepRegistryLeftover) -> CoreResult<()> {
        if self.fail_id.as_deref() == Some(item.id.as_str()) {
            return Err(CoreError::Other(format!(
                "injected mock registry delete failure for '{}'",
                item.id
            )));
        }
        self.deleted
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .push(item.clone());
        Ok(())
    }
}
