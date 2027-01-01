use std::collections::{HashMap, HashSet};
use std::fs;
use std::path::Path;

use serde::{Deserialize, Serialize};

use crate::error::{CoreError, CoreResult};
use crate::models::{RiskLevel, RiskTier, RuleCategory};

/// Built-in declarative cleanup rule definitions bundled at compile time.
///
/// Target directories are derived from documented public specifications:
/// - Windows Disk Cleanup (`HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\VolumeCaches`)
///   and Microsoft Learn references for `%TEMP%`, `%WINDIR%\Temp`, `SystemTemp`,
///   `SoftwareDistribution\Download`, Delivery Optimization, Explorer thumbnail/icon caches,
///   WER (`ReportArchive`/`ReportQueue`), CBS archives, and Windows Defender rebuildable subdirs.
/// - Chromium User Data Directory layout (`Cache\Cache_Data`, `Code Cache`, `GPUCache`,
///   `GrShaderCache`, `ShaderCache`, opt-in `Service Worker\CacheStorage`) and Mozilla Firefox
///   cache layout (`cache2/entries`, `cache2/doomed`, `startupCache`).
/// - Vendor-documented IDE, game launcher, communication client, media, and package-manager
///   cache subdirectories (VS Code, JetBrains, Steam, Epic Games, Battle.net, Discord, pip/uv/npm/Cargo).
pub const DEFAULT_RULES_JSON: &str = include_str!("default_rules.json");

/// Supported schema version for cleanup rule JSON documents.
pub const RULES_SCHEMA_VERSION: u32 = 1;

fn default_true() -> bool {
    true
}

fn default_include_patterns() -> Vec<String> {
    vec!["*".to_string()]
}

fn default_risk_tier() -> RiskTier {
    RiskTier::Moderate
}

/// A single declarative cleanup rule.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CleanRule {
    pub id: String,
    pub name: String,
    #[serde(default)]
    pub description: String,
    pub category: RuleCategory,
    pub risk: RiskLevel,
    #[serde(default = "default_risk_tier")]
    pub risk_tier: RiskTier,
    #[serde(default)]
    pub risk_note: String,
    #[serde(default)]
    pub default_selected: bool,
    #[serde(default = "default_true")]
    pub enabled: bool,
    pub paths: Vec<String>,
    #[serde(default = "default_include_patterns")]
    pub include_patterns: Vec<String>,
    #[serde(default)]
    pub exclude_patterns: Vec<String>,
    #[serde(default)]
    pub min_age_days: u32,
    #[serde(default = "default_true")]
    pub recursive: bool,
}

impl CleanRule {
    /// Returns whether this rule may be included in a "select all" action.
    pub fn allow_select_all(&self) -> bool {
        self.risk_tier.allow_select_all()
    }

    /// Returns the enforced default selection state (`Caution` is always `false`).
    pub fn effective_default_selected(&self) -> bool {
        self.default_selected && self.risk_tier.default_selected()
    }
}

/// Top-level JSON container for declarative cleanup rules.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RuleSet {
    pub schema_version: u32,
    pub rules: Vec<CleanRule>,
}

/// Rule loader and merger supporting built-in defaults plus external custom JSON overrides.
#[derive(Debug, Clone)]
pub struct RuleEngine {
    rules: Vec<CleanRule>,
    builtin_ids: HashSet<String>,
}

const MAX_RULES_FILE_BYTES: u64 = 4 * 1024 * 1024;

impl RuleEngine {
    /// Loads and validates the bundled default rules.
    pub fn load_builtin() -> CoreResult<Self> {
        let mut engine = Self::load_from_json_str(DEFAULT_RULES_JSON)?;
        engine.builtin_ids = engine
            .rules
            .iter()
            .map(|r| r.id.to_ascii_lowercase())
            .collect();
        Ok(engine)
    }

    /// Alias of `load_builtin()` loading and validating bundled default rules.
    pub fn load_default() -> CoreResult<Self> {
        Self::load_builtin()
    }

    /// Parses and validates a `RuleSet` from a JSON string.
    pub fn load_from_json_str(json: &str) -> CoreResult<Self> {
        let stripped = json.strip_prefix('\u{feff}').unwrap_or(json);
        let parsed: RuleSet = serde_json::from_str(stripped)?;
        if parsed.schema_version != RULES_SCHEMA_VERSION {
            return Err(CoreError::InvalidRule {
                rule_id: "<ruleset>".to_string(),
                reason: format!(
                    "unsupported schema_version {}, expected {RULES_SCHEMA_VERSION}",
                    parsed.schema_version
                ),
            });
        }
        let mut seen_ids = HashSet::with_capacity(parsed.rules.len());
        for rule in &parsed.rules {
            validate_rule(rule)?;
            if !seen_ids.insert(rule.id.clone()) {
                return Err(CoreError::InvalidRule {
                    rule_id: rule.id.clone(),
                    reason: "duplicate rule id in ruleset".to_string(),
                });
            }
        }
        Ok(Self {
            rules: parsed.rules,
            builtin_ids: HashSet::new(),
        })
    }

    /// Loads and validates a `RuleSet` from a JSON file path.
    pub fn load_from_file(path: &Path) -> CoreResult<Self> {
        use std::io::Read;

        if crate::safety::has_disallowed_reparse_in_ancestor_chain(path).unwrap_or(true) {
            return Err(CoreError::ProtectedTarget {
                target: path.to_string_lossy().into_owned(),
                reason: "rules file path or ancestor is a reparse point".to_string(),
            });
        }
        let meta = fs::symlink_metadata(path)?;
        if meta.file_type().is_symlink() {
            return Err(CoreError::ProtectedTarget {
                target: path.to_string_lossy().into_owned(),
                reason: "rules file path is a symbolic link".to_string(),
            });
        }
        if meta.len() > MAX_RULES_FILE_BYTES {
            return Err(CoreError::InvalidRule {
                rule_id: "<ruleset>".to_string(),
                reason: format!(
                    "rules file exceeds {MAX_RULES_FILE_BYTES} byte limit ({} bytes)",
                    meta.len()
                ),
            });
        }
        let file = fs::File::open(path)?;
        let mut buf = Vec::new();
        file.take(MAX_RULES_FILE_BYTES.saturating_add(1))
            .read_to_end(&mut buf)?;
        if buf.len() as u64 > MAX_RULES_FILE_BYTES {
            return Err(CoreError::InvalidRule {
                rule_id: "<ruleset>".to_string(),
                reason: format!(
                    "rules file exceeds {MAX_RULES_FILE_BYTES} byte limit ({} bytes)",
                    buf.len()
                ),
            });
        }
        let content = String::from_utf8(buf).map_err(|e| {
            CoreError::Io(std::io::Error::new(std::io::ErrorKind::InvalidData, e))
        })?;
        Self::load_from_json_str(&content)
    }

    /// Creates a rule engine from already constructed rules after validating them.
    pub fn from_rules(rules: Vec<CleanRule>) -> CoreResult<Self> {
        let mut seen_ids = HashSet::with_capacity(rules.len());
        for rule in &rules {
            validate_rule(rule)?;
            if !seen_ids.insert(rule.id.clone()) {
                return Err(CoreError::InvalidRule {
                    rule_id: rule.id.clone(),
                    reason: "duplicate rule id in ruleset".to_string(),
                });
            }
        }
        Ok(Self {
            rules,
            builtin_ids: HashSet::new(),
        })
    }

    /// Merges custom rules into this engine: forbids overriding built-in rule IDs or
    /// downgrading `risk_tier`/`risk` of an existing rule, and appends new IDs atomically.
    pub fn merge_custom_rules(&mut self, custom_rules: Vec<CleanRule>) -> CoreResult<()> {
        let mut index_by_id: HashMap<String, usize> = self
            .rules
            .iter()
            .enumerate()
            .map(|(i, r)| (r.id.to_ascii_lowercase(), i))
            .collect();

        let mut incoming_ids = HashSet::with_capacity(custom_rules.len());
        for rule in &custom_rules {
            validate_rule(rule)?;
            let id_key = rule.id.to_ascii_lowercase();
            if !incoming_ids.insert(id_key.clone()) {
                return Err(CoreError::InvalidRule {
                    rule_id: rule.id.clone(),
                    reason: "duplicate rule id in custom rules".to_string(),
                });
            }
            if self.builtin_ids.contains(&id_key) {
                return Err(CoreError::InvalidRule {
                    rule_id: rule.id.clone(),
                    reason: "custom rules cannot override built-in rule id".to_string(),
                });
            }
            if let Some(&idx) = index_by_id.get(&id_key) {
                let existing = &self.rules[idx];
                if rule.risk_tier < existing.risk_tier || rule.risk < existing.risk {
                    return Err(CoreError::InvalidRule {
                        rule_id: rule.id.clone(),
                        reason: "custom rule cannot downgrade risk_tier or risk of existing rule"
                            .to_string(),
                    });
                }
            }
        }

        for rule in custom_rules {
            let id_key = rule.id.to_ascii_lowercase();
            if let Some(&idx) = index_by_id.get(&id_key) {
                self.rules[idx] = rule;
            } else {
                let idx = self.rules.len();
                index_by_id.insert(id_key, idx);
                self.rules.push(rule);
            }
        }
        Ok(())
    }

    /// Merges custom rules parsed from a JSON string.
    pub fn merge_from_json_str(&mut self, json: &str) -> CoreResult<()> {
        let custom = Self::load_from_json_str(json)?;
        self.merge_custom_rules(custom.rules)
    }

    /// Merges custom rules loaded from an external JSON file.
    pub fn merge_from_file(&mut self, path: &Path) -> CoreResult<()> {
        let custom = Self::load_from_file(path)?;
        self.merge_custom_rules(custom.rules)
    }

    /// Returns all rules in deterministic order.
    pub fn rules(&self) -> &[CleanRule] {
        &self.rules
    }

    /// Returns only enabled rules.
    pub fn enabled_rules(&self) -> Vec<&CleanRule> {
        self.rules.iter().filter(|r| r.enabled).collect()
    }
}

impl AsRef<[CleanRule]> for RuleEngine {
    fn as_ref(&self) -> &[CleanRule] {
        &self.rules
    }
}

/// Validates structural invariants of a single rule (path safety is enforced during scan).
pub fn validate_rule(rule: &CleanRule) -> CoreResult<()> {
    if rule.id.trim().is_empty() {
        return Err(CoreError::InvalidRule {
            rule_id: "<empty>".to_string(),
            reason: "rule id must not be empty".to_string(),
        });
    }
    if rule.name.trim().is_empty() {
        return Err(CoreError::InvalidRule {
            rule_id: rule.id.clone(),
            reason: "rule name must not be empty".to_string(),
        });
    }
    if rule.paths.is_empty() {
        return Err(CoreError::InvalidRule {
            rule_id: rule.id.clone(),
            reason: "rule must specify at least one target path".to_string(),
        });
    }
    if rule.paths.iter().any(|p| p.trim().is_empty()) {
        return Err(CoreError::InvalidRule {
            rule_id: rule.id.clone(),
            reason: "rule contains an empty target path entry".to_string(),
        });
    }
    if rule.paths.iter().any(|p| p.contains("**")) {
        return Err(CoreError::InvalidRule {
            rule_id: rule.id.clone(),
            reason: "recursive '**' wildcard paths are disallowed".to_string(),
        });
    }
    if rule.include_patterns.is_empty()
        || rule.include_patterns.iter().any(|p| p.trim().is_empty())
    {
        return Err(CoreError::InvalidRule {
            rule_id: rule.id.clone(),
            reason: "rule include_patterns must be non-empty and contain no blank entries"
                .to_string(),
        });
    }
    if rule.risk_tier == RiskTier::Caution && rule.default_selected {
        return Err(CoreError::InvalidRule {
            rule_id: rule.id.clone(),
            reason: "Caution risk_tier rules must never set default_selected = true".to_string(),
        });
    }
    if rule.default_selected && rule.risk_tier != RiskTier::Safe {
        return Err(CoreError::InvalidRule {
            rule_id: rule.id.clone(),
            reason: "only Safe risk_tier rules may set default_selected = true".to_string(),
        });
    }
    if rule.risk == RiskLevel::Medium && rule.risk_tier == RiskTier::Safe {
        return Err(CoreError::InvalidRule {
            rule_id: rule.id.clone(),
            reason: "Medium risk rules must not be downgraded to RiskTier::Safe".to_string(),
        });
    }
    if matches!(rule.risk, RiskLevel::High | RiskLevel::Protected)
        && rule.risk_tier != RiskTier::Caution
    {
        return Err(CoreError::InvalidRule {
            rule_id: rule.id.clone(),
            reason: "High or Protected risk rules must use RiskTier::Caution".to_string(),
        });
    }
    Ok(())
}

/// Case-insensitive glob matcher supporting `*` and `?` wildcards across path separators.
pub fn matches_glob(pattern: &str, text: &str) -> bool {
    let p: Vec<char> = pattern.replace('\\', "/").to_lowercase().chars().collect();
    let t: Vec<char> = text.replace('\\', "/").to_lowercase().chars().collect();

    let (mut pi, mut ti) = (0usize, 0usize);
    let mut star_idx: Option<usize> = None;
    let mut match_idx = 0usize;

    while ti < t.len() {
        if pi < p.len() && (p[pi] == '?' || p[pi] == t[ti]) {
            pi += 1;
            ti += 1;
        } else if pi < p.len() && p[pi] == '*' {
            star_idx = Some(pi);
            match_idx = ti;
            pi += 1;
        } else if let Some(si) = star_idx {
            pi = si + 1;
            match_idx += 1;
            ti = match_idx;
        } else {
            return false;
        }
    }

    while pi < p.len() && p[pi] == '*' {
        pi += 1;
    }

    pi == p.len()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn loads_builtin_default_rules() {
        let engine = RuleEngine::load_builtin().expect("builtin rules should be valid");
        assert!(engine.rules().len() >= 10);
        assert!(engine
            .rules()
            .iter()
            .any(|r| r.category == RuleCategory::SystemTemp));
        assert!(engine
            .rules()
            .iter()
            .any(|r| r.category == RuleCategory::BrowserCache));
        assert!(engine
            .rules()
            .iter()
            .any(|r| r.category == RuleCategory::AiToolCache));
    }

    #[test]
    fn merges_custom_rules_override_and_append() {
        let mut engine = RuleEngine::load_builtin().unwrap();
        let initial_len = engine.rules().len();
        let override_builtin = r#"{
            "schema_version": 1,
            "rules": [
                {
                    "id": "custom.atomic_probe",
                    "name": "Should Not Be Added",
                    "category": "custom",
                    "risk": "low",
                    "risk_tier": "safe",
                    "enabled": true,
                    "paths": ["%TEMP%\\atomic"]
                },
                {
                    "id": "system.user_temp",
                    "name": "Custom Temp Name",
                    "category": "system_temp",
                    "risk": "low",
                    "risk_tier": "safe",
                    "enabled": false,
                    "paths": ["%TEMP%"]
                }
            ]
        }"#;
        assert!(matches!(
            engine.merge_from_json_str(override_builtin),
            Err(CoreError::InvalidRule { .. })
        ));
        assert_eq!(engine.rules().len(), initial_len);

        let append_custom = r#"{
            "schema_version": 1,
            "rules": [
                {
                    "id": "custom.app_cache",
                    "name": "Sample Custom Cache",
                    "category": "custom",
                    "risk": "medium",
                    "risk_tier": "moderate",
                    "enabled": true,
                    "paths": ["%TEMP%\\sample"]
                }
            ]
        }"#;
        engine.merge_from_json_str(append_custom).unwrap();
        assert_eq!(engine.rules().len(), initial_len + 1);

        let downgrade_custom = r#"{
            "schema_version": 1,
            "rules": [
                {
                    "id": "custom.app_cache",
                    "name": "Downgraded",
                    "category": "custom",
                    "risk": "low",
                    "risk_tier": "safe",
                    "enabled": true,
                    "paths": ["%TEMP%\\sample"]
                }
            ]
        }"#;
        assert!(matches!(
            engine.merge_from_json_str(downgrade_custom),
            Err(CoreError::InvalidRule { .. })
        ));

        let upgrade_custom = r#"{
            "schema_version": 1,
            "rules": [
                {
                    "id": "custom.app_cache",
                    "name": "Upgraded Custom Cache",
                    "category": "custom",
                    "risk": "high",
                    "risk_tier": "caution",
                    "enabled": true,
                    "paths": ["%TEMP%\\sample"]
                }
            ]
        }"#;
        engine.merge_from_json_str(upgrade_custom).unwrap();
        let updated = engine
            .rules()
            .iter()
            .find(|r| r.id == "custom.app_cache")
            .unwrap();
        assert_eq!(updated.risk_tier, RiskTier::Caution);
        assert_eq!(updated.name, "Upgraded Custom Cache");
    }

    #[test]
    fn rejects_wrong_schema_version() {
        let bad = r#"{"schema_version": 99, "rules": []}"#;
        assert!(matches!(
            RuleEngine::load_from_json_str(bad),
            Err(CoreError::InvalidRule { .. })
        ));
    }

    #[test]
    fn matches_case_insensitive_globs() {
        assert!(matches_glob("*.dmp", "CrashDump.DMP"));
        assert!(matches_glob("*/cache2/*", r"abc.default\cache2\entries\item1"));
        assert!(matches_glob("temp_?.log", "TEMP_3.log"));
        assert!(matches_glob("*.ÄBC", "file.äbc"));
        assert!(!matches_glob("*.log", "file.txt"));
    }

    #[test]
    fn rejects_caution_rule_with_default_selected() {
        let bad = r#"{
            "schema_version": 1,
            "rules": [
                {
                    "id": "bad.caution",
                    "name": "Bad Caution Rule",
                    "category": "custom",
                    "risk": "high",
                    "risk_tier": "caution",
                    "risk_note": "高风险测试",
                    "default_selected": true,
                    "enabled": true,
                    "paths": ["%TEMP%\\bad"]
                }
            ]
        }"#;
        assert!(matches!(
            RuleEngine::load_from_json_str(bad),
            Err(CoreError::InvalidRule { .. })
        ));
        assert!(!RiskTier::Caution.allow_select_all());
        assert!(!RiskTier::Caution.default_selected());
        assert!(RiskTier::Safe.default_selected());
        assert!(RiskTier::Safe.allow_select_all());
        assert!(!RiskTier::Moderate.default_selected());
        assert!(RiskTier::Moderate.allow_select_all());
    }

    #[test]
    fn rejects_high_risk_downgraded_below_caution() {
        let bad = r#"{
            "schema_version": 1,
            "rules": [
                {
                    "id": "bad.downgrade",
                    "name": "Bad Downgrade",
                    "category": "custom",
                    "risk": "high",
                    "risk_tier": "moderate",
                    "enabled": true,
                    "paths": ["%TEMP%\\x"]
                }
            ]
        }"#;
        assert!(matches!(
            RuleEngine::load_from_json_str(bad),
            Err(CoreError::InvalidRule { .. })
        ));
    }

    #[test]
    fn builtin_rules_satisfy_risk_tier_invariants() {
        let engine = RuleEngine::load_builtin().unwrap();
        for rule in engine.rules() {
            assert!(!rule.risk_note.trim().is_empty(), "missing risk_note on {}", rule.id);
            if rule.risk_tier == RiskTier::Caution {
                assert!(!rule.default_selected);
                assert!(!rule.allow_select_all());
            }
            assert!(!rule.name.contains("(Placeholder)"), "placeholder label left on {}", rule.id);
        }
        let user_temp = engine.rules().iter().find(|r| r.id == "system.user_temp").unwrap();
        assert_eq!(user_temp.min_age_days, 1);
        let crash = engine.rules().iter().find(|r| r.id == "system.user_crash_dumps").unwrap();
        assert_eq!(crash.risk_tier, RiskTier::Moderate);
        assert!(!crash.default_selected);
    }

    #[test]
    fn rejects_medium_safe_empty_patterns_and_duplicate_ids() {
        let med_safe = r#"{
            "schema_version": 1,
            "rules": [{
                "id": "bad.med_safe",
                "name": "Bad",
                "category": "custom",
                "risk": "medium",
                "risk_tier": "safe",
                "enabled": true,
                "paths": ["%TEMP%\\x"]
            }]
        }"#;
        assert!(matches!(
            RuleEngine::load_from_json_str(med_safe),
            Err(CoreError::InvalidRule { .. })
        ));

        let empty_pat = r#"{
            "schema_version": 1,
            "rules": [{
                "id": "bad.pat",
                "name": "Bad",
                "category": "custom",
                "risk": "low",
                "risk_tier": "safe",
                "include_patterns": [],
                "enabled": true,
                "paths": ["%TEMP%\\x"]
            }]
        }"#;
        assert!(matches!(
            RuleEngine::load_from_json_str(empty_pat),
            Err(CoreError::InvalidRule { .. })
        ));

        let dup = r#"{
            "schema_version": 1,
            "rules": [
                {"id": "dup.id", "name": "A", "category": "custom", "risk": "low", "risk_tier": "safe", "paths": ["%TEMP%\\a"]},
                {"id": "dup.id", "name": "B", "category": "custom", "risk": "low", "risk_tier": "safe", "paths": ["%TEMP%\\b"]}
            ]
        }"#;
        assert!(matches!(
            RuleEngine::load_from_json_str(dup),
            Err(CoreError::InvalidRule { .. })
        ));
    }

    #[test]
    fn loads_expanded_v101_default_rules_and_rejects_recursive_wildcard() {
        let engine = RuleEngine::load_default().expect("v1.0.0 default rules must validate");
        assert_eq!(engine.rules().len(), 36);
        let cbs = engine
            .rules()
            .iter()
            .find(|r| r.id == "system.cbs_logs")
            .unwrap();
        assert_eq!(
            cbs.include_patterns,
            vec!["CbsPersist_*.cab".to_string(), "CbsPersist_*.log".to_string()]
        );
        assert_eq!(cbs.min_age_days, 7);

        let nv = engine
            .rules()
            .iter()
            .find(|r| r.id == "system.nvidia_downloader")
            .unwrap();
        assert_eq!(nv.min_age_days, 3);
        assert!(!nv.default_selected);
        assert!(nv.paths.iter().any(|p| p.contains("ota-artifacts")));

        let wer = engine
            .rules()
            .iter()
            .find(|r| r.id == "system.wer_reports")
            .unwrap();
        assert!(wer.paths.iter().any(|p| p.contains("ReportQueue")));

        for rule in engine.rules() {
            if rule.risk_tier == RiskTier::Safe && rule.default_selected {
                for p in &rule.paths {
                    let low = p.to_ascii_lowercase();
                    assert!(
                        !low.contains("service worker\\cachestorage"),
                        "Service Worker cache must not be Safe default_selected in {}",
                        rule.id
                    );
                    assert!(
                        !low.contains("netease\\cloudmusic\\cache")
                            && !low.contains("tencent\\qqmusic\\cache"),
                        "music cache must not be Safe default_selected in {}",
                        rule.id
                    );
                }
            }
        }
        for id in [
            "system.system_temp",
            "system.windows_update_cache",
            "system.delivery_optimization",
            "system.gpu_shader_cache",
            "system.explorer_thumb_cache",
            "system.defender_cache",
            "system.wer_programdata",
            "system.nvidia_downloader",
            "system.inet_cache",
            "system.memory_dump",
            "system.windows_update_logs",
            "browser.chrome_cache",
            "browser.edge_cache",
            "browser.firefox_cache",
            "browser.brave_cache",
            "browser.opera_cache",
            "browser.vivaldi_cache",
            "browser.regional_chromium_cache",
            "dev.ide_cache",
            "app.game_launcher_cache",
            "app.desktop_comm_media_cache",
            "app.music_client_cache",
            "dev.npm_pnpm_cache",
            "dev.cargo_registry_cache",
        ] {
            assert!(
                engine.rules().iter().any(|r| r.id == id),
                "missing expected rule {id}"
            );
        }

        let bad_glob = r#"{
            "schema_version": 1,
            "rules": [{
                "id": "bad.globstar",
                "name": "Bad",
                "category": "custom",
                "risk": "low",
                "risk_tier": "safe",
                "paths": ["%TEMP%\\**\\cache"]
            }]
        }"#;
        assert!(matches!(
            RuleEngine::load_from_json_str(bad_glob),
            Err(CoreError::InvalidRule { .. })
        ));
    }

    #[test]
    fn load_from_file_enforces_size_limit() {
        let dir = tempfile::tempdir().unwrap();
        let big = dir.path().join("huge_rules.json");
        fs::write(&big, vec![b' '; (MAX_RULES_FILE_BYTES as usize) + 1]).unwrap();
        assert!(matches!(
            RuleEngine::load_from_file(&big),
            Err(CoreError::InvalidRule { .. })
        ));
    }
}
