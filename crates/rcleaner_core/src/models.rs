use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize, Serializer};

/// Serializes a `Path` lossily to a UTF-8 JSON string so unpaired UTF-16 surrogates
/// on Windows can never abort IPC serialization of an entire report.
pub(crate) fn serialize_path_lossy<S: Serializer>(path: &Path, serializer: S) -> Result<S::Ok, S::Error> {
    serializer.serialize_str(&path.to_string_lossy())
}

/// Serializes an `Option<PathBuf>` lossily to a nullable UTF-8 JSON string.
pub(crate) fn serialize_opt_path_lossy<S: Serializer>(
    path: &Option<PathBuf>,
    serializer: S,
) -> Result<S::Ok, S::Error> {
    match path {
        Some(p) => serializer.serialize_some(&p.to_string_lossy()),
        None => serializer.serialize_none(),
    }
}

/// Serializes a map of rule IDs to path lists lossily with sorted keys for deterministic JSON.
pub(crate) fn serialize_map_vec_path_lossy<S: Serializer>(
    map: &HashMap<String, Vec<PathBuf>>,
    serializer: S,
) -> Result<S::Ok, S::Error> {
    use serde::ser::SerializeMap;
    let mut keys: Vec<&String> = map.keys().collect();
    keys.sort();
    let mut ser_map = serializer.serialize_map(Some(keys.len()))?;
    for key in keys {
        let vals: Vec<std::borrow::Cow<'_, str>> =
            map[key].iter().map(|p| p.to_string_lossy()).collect();
        ser_map.serialize_entry(key, &vals)?;
    }
    ser_map.end()
}

/// Serializes a slice/vec of `PathBuf` lossily to a JSON string array.
pub(crate) fn serialize_vec_path_lossy<S: Serializer>(
    paths: &[std::path::PathBuf],
    serializer: S,
) -> Result<S::Ok, S::Error> {
    use serde::ser::SerializeSeq;
    let mut seq = serializer.serialize_seq(Some(paths.len()))?;
    for p in paths {
        seq.serialize_element(&p.to_string_lossy())?;
    }
    seq.end()
}

/// Legacy risk classification retained for compatibility alongside `RiskTier`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RiskLevel {
    Low,
    Medium,
    High,
    Protected,
}

/// Three-tier user-facing risk guard controlling default selection and select-all behavior.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RiskTier {
    /// 放心清：默认可勾选，允许全选。
    Safe,
    /// 可清：默认不勾选，允许用户主动全选。
    Moderate,
    /// 看清再清：默认不勾选，严禁纳入全选。
    Caution,
}

impl RiskTier {
    /// Only `Safe` items may be pre-selected by default.
    pub fn default_selected(&self) -> bool {
        matches!(self, RiskTier::Safe)
    }

    /// `Caution` items must NEVER be included in "select all" operations.
    pub fn allow_select_all(&self) -> bool {
        !matches!(self, RiskTier::Caution)
    }

    /// Concise Chinese display label for UI presentation.
    pub fn label_zh(&self) -> &'static str {
        match self {
            RiskTier::Safe => "放心清",
            RiskTier::Moderate => "可清",
            RiskTier::Caution => "看清再清",
        }
    }
}

impl From<RiskLevel> for RiskTier {
    fn from(level: RiskLevel) -> Self {
        match level {
            RiskLevel::Low => RiskTier::Safe,
            RiskLevel::Medium => RiskTier::Moderate,
            RiskLevel::High | RiskLevel::Protected => RiskTier::Caution,
        }
    }
}

impl From<RiskTier> for RiskLevel {
    fn from(tier: RiskTier) -> Self {
        match tier {
            RiskTier::Safe => RiskLevel::Low,
            RiskTier::Moderate => RiskLevel::Medium,
            RiskTier::Caution => RiskLevel::High,
        }
    }
}

/// Strategy used when executing cleanup plans.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DeleteStrategy {
    #[default]
    DryRun,
    RecycleBin,
    Permanent,
}

/// Functional category for declarative cleanup rules.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RuleCategory {
    SystemTemp,
    SystemLogs,
    MemoryDumps,
    BrowserCache,
    AiToolCache,
    Custom,
}

/// Reason why a file, rule target, or directory entry was skipped.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SkipReason {
    Locked,
    PermissionDenied,
    ProtectedPath,
    UnsafePath,
    MissingTarget,
    NotAFile,
    SymlinkOrReparsePoint,
    CloudPlaceholder,
    IoError(String),
}

/// Source kind for four-in-one startup items and shell context menu items.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum StartupSourceKind {
    RegistryRun,
    RegistryRunOnce,
    StartupFolder,
    ScheduledTask,
    Service,
    ShellContextMenu,
}

/// Windows registry hive abstraction.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RegistryHive {
    Hkcu,
    Hklm,
    Hkcr,
}

impl RegistryHive {
    pub fn as_reg_export_prefix(self) -> &'static str {
        match self {
            RegistryHive::Hkcu => "HKEY_CURRENT_USER",
            RegistryHive::Hklm => "HKEY_LOCAL_MACHINE",
            RegistryHive::Hkcr => "HKEY_CLASSES_ROOT",
        }
    }
}

/// 64-bit vs 32-bit WOW64 registry view.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RegistryView {
    Wow64_64,
    Wow64_32,
}

/// Windows SCM service startup mode.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ServiceStartType {
    Boot,
    System,
    Automatic,
    AutomaticDelayed,
    Manual,
    Disabled,
    Unknown(u32),
}

impl ServiceStartType {
    pub fn from_win32(code: u32) -> Self {
        match code {
            0 => Self::Boot,
            1 => Self::System,
            2 => Self::Automatic,
            3 => Self::Manual,
            4 => Self::Disabled,
            other => Self::Unknown(other),
        }
    }

    pub fn to_win32(self) -> u32 {
        match self {
            Self::Boot => 0,
            Self::System => 1,
            Self::Automatic | Self::AutomaticDelayed => 2,
            Self::Manual => 3,
            Self::Disabled => 4,
            Self::Unknown(code) => code,
        }
    }
}

/// Category used inside unified Health Check reports.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HealthCategory {
    JunkCleanup,
    SocialCleanup,
    AiCacheCleanup,
    BrowserExtension,
    StartupOptimization,
    ProcessSnapshot,
    SystemMaintenance,
    SoftwareUpdate,
}

/// Grouped expandable detail row embedded inside a `HealthCheckItem`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HealthCheckBreakdownEntry {
    pub label: String,
    pub bytes: u64,
    pub file_count: usize,
    #[serde(default)]
    pub sample_paths: Vec<String>,
}

/// Single checkable item in a unified Health Check scan report.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HealthCheckItem {
    pub id: String,
    pub category: HealthCategory,
    pub title: String,
    pub detail: String,
    pub reclaimable_bytes: u64,
    pub risk: RiskLevel,
    pub risk_tier: RiskTier,
    pub allow_select_all: bool,
    pub selectable: bool,
    pub default_selected: bool,
    #[serde(default)]
    pub impact_note: String,
    #[serde(default)]
    pub breakdown: Vec<HealthCheckBreakdownEntry>,
}

/// Aggregated read-only Health Check report DTO for future GUI consumption.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct HealthCheckReport {
    pub generated_at_unix_secs: u64,
    pub generated_at_utc: String,
    pub total_reclaimable_bytes: u64,
    pub social_reclaimable_bytes: u64,
    pub ai_cache_reclaimable_bytes: u64,
    pub windows_search_db_bytes: Option<u64>,
    pub outdated_driver_count: usize,
    pub total_startup_items: usize,
    pub total_app_groups: usize,
    pub total_extensions: usize,
    pub total_outdated_packages: usize,
    pub items: Vec<HealthCheckItem>,
    pub warnings: Vec<String>,
    #[serde(
        default,
        skip_serializing_if = "HashMap::is_empty",
        serialize_with = "serialize_map_vec_path_lossy"
    )]
    pub cleanable_rule_files: HashMap<String, Vec<PathBuf>>,
    #[serde(default)]
    pub safe_reclaimable_bytes: u64,
    #[serde(default)]
    pub running_browsers: Vec<crate::browsers::BrowserRunningStatus>,
}

/// Formats a byte count into a human-friendly binary unit string (`GB` / `MB` / `KB` / `B`).
pub fn format_bytes_human(bytes: u64) -> String {
    const KIB: f64 = 1024.0;
    const MIB: f64 = KIB * 1024.0;
    const GIB: f64 = MIB * 1024.0;
    let b = bytes as f64;
    if b >= GIB {
        format!("{:.2} GB", b / GIB)
    } else if b >= MIB {
        format!("{:.1} MB", b / MIB)
    } else if b >= KIB {
        format!("{:.1} KB", b / KIB)
    } else {
        format!("{bytes} B")
    }
}

/// Formats a count with ASCII thousands separators (e.g., `6620` -> `"6,620"`).
pub(crate) fn format_count_commas(n: usize) -> String {
    let s = n.to_string();
    let bytes = s.as_bytes();
    let len = bytes.len();
    let mut out = String::with_capacity(len + len / 3);
    for (i, &ch) in bytes.iter().enumerate() {
        if i > 0 && (len - i).is_multiple_of(3) {
            out.push(',');
        }
        out.push(ch as char);
    }
    out
}

/// Current Unix timestamp in seconds.
pub fn unix_timestamp_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// Formats a Unix epoch timestamp into UTC ISO-8601 (`YYYY-MM-DDTHH:MM:SSZ`) without extra crates.
pub fn format_utc_iso8601(unix_secs: u64) -> String {
    let secs_per_day = 86_400_u64;
    let days = (unix_secs / secs_per_day) as i64;
    let rem = unix_secs % secs_per_day;
    let hour = rem / 3_600;
    let minute = (rem % 3_600) / 60;
    let second = rem % 60;

    // Howard Hinnant's civil-from-days algorithm.
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let y = (yoe as i64) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = if m <= 2 { y + 1 } else { y };

    format!("{year:04}-{m:02}-{d:02}T{hour:02}:{minute:02}:{second:02}Z")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn health_check_report_omits_empty_cleanable_rule_files_on_serialize() {
        let report = HealthCheckReport {
            generated_at_unix_secs: 0,
            generated_at_utc: "1970-01-01T00:00:00Z".to_string(),
            total_reclaimable_bytes: 0,
            social_reclaimable_bytes: 0,
            ai_cache_reclaimable_bytes: 0,
            windows_search_db_bytes: None,
            outdated_driver_count: 0,
            total_startup_items: 0,
            total_app_groups: 0,
            total_extensions: 0,
            total_outdated_packages: 0,
            items: Vec::new(),
            warnings: Vec::new(),
            cleanable_rule_files: HashMap::new(),
            safe_reclaimable_bytes: 0,
            running_browsers: Vec::new(),
        };
        let json = serde_json::to_value(&report).unwrap();
        assert!(
            json.get("cleanable_rule_files").is_none(),
            "empty cleanable_rule_files must be omitted from JSON"
        );
        let decoded: HealthCheckReport = serde_json::from_value(json).unwrap();
        assert!(decoded.cleanable_rule_files.is_empty());
    }
}
