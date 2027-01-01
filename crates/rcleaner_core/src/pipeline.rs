//! Read-only Health Check orchestration pipeline aggregating cleaner, social caches,
//! AI caches, browser extensions, startup groups, process snapshot, offline system
//! slimming diagnostics (`Windows.db` & old drivers), and WinGet update discovery.

use std::collections::{HashMap, HashSet};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use serde::{Deserialize, Deserializer, Serialize, Serializer};

use crate::ai_storage::{scan_ai_caches, AiCacheEntry, AiStorageScanOptions};
use crate::browsers::{BrowserInspector, BrowserKind, BrowserRunningStatus};
use crate::cleaner::{scan_rules_with_progress, MatchedFile};
use crate::error::{CoreError, CoreResult};
use crate::models::{
    format_bytes_human, format_count_commas, format_utc_iso8601, unix_timestamp_secs,
    HealthCategory, HealthCheckBreakdownEntry, HealthCheckItem, HealthCheckReport, RiskLevel,
    RiskTier, RuleCategory, StartupSourceKind,
};
use crate::optimizer::{
    group_startup_items, sample_processes_once_cancellable, InstalledAppHint, ProcessSampler,
};
use crate::progress::{CancelToken, NoopProgressReporter, ProgressEvent, ProgressReporter, ProgressStage};
use crate::rules::CleanRule;
use crate::safety::{expand_env_path_with, normalize_windows_like_path, EnvProvider};
use crate::social::{scan_social_data, SocialAppKind, SocialDataLocator, SocialScanEntry};
use crate::startup::StartupBackend;
use crate::system_tools::{
    analyze_old_drivers, inspect_windows_search_db, PnpUtilRunner, SearchDbAccessStatus,
    DEFAULT_SEARCH_DB_BLOAT_THRESHOLD_BYTES,
};
use crate::winget::{list_available_upgrades_cancellable, WinGetRunner};

fn serialize_duration_ms<S: Serializer>(d: &Duration, s: S) -> Result<S::Ok, S::Error> {
    s.serialize_u64(d.as_millis() as u64)
}

fn deserialize_duration_ms<'de, D: Deserializer<'de>>(d: D) -> Result<Duration, D::Error> {
    let ms = u64::deserialize(d)?;
    Ok(Duration::from_millis(ms))
}

/// Configuration for a read-only unified Health Check scan (serializable across IPC).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HealthCheckConfig {
    pub rules: Vec<CleanRule>,
    pub include_disabled_rules: bool,
    pub browser_profiles: Vec<(BrowserKind, PathBuf)>,
    pub installed_app_hints: Vec<InstalledAppHint>,
    #[serde(
        serialize_with = "serialize_duration_ms",
        deserialize_with = "deserialize_duration_ms"
    )]
    pub process_sample_interval: Duration,
    pub check_winget_updates: bool,
    pub check_social_cache: bool,
    pub check_ai_cache: bool,
    pub check_search_db_bloat: bool,
    pub search_db_bloat_threshold_bytes: u64,
    pub check_old_drivers: bool,
}

impl Default for HealthCheckConfig {
    fn default() -> Self {
        Self {
            rules: Vec::new(),
            include_disabled_rules: false,
            browser_profiles: Vec::new(),
            installed_app_hints: Vec::new(),
            process_sample_interval: Duration::from_millis(250),
            check_winget_updates: false,
            check_social_cache: true,
            check_ai_cache: true,
            check_search_db_bloat: true,
            search_db_bloat_threshold_bytes: DEFAULT_SEARCH_DB_BLOAT_THRESHOLD_BYTES,
            check_old_drivers: true,
        }
    }
}

/// Borrowed backend dependencies injected into `run_health_check`.
pub struct HealthCheckDeps<'a> {
    pub env: &'a dyn EnvProvider,
    pub browsers: &'a dyn BrowserInspector,
    pub startup: &'a dyn StartupBackend,
    pub sampler: &'a dyn ProcessSampler,
    pub winget: &'a dyn WinGetRunner,
    pub social_locator: Option<&'a dyn SocialDataLocator>,
    pub ai_options: Option<&'a AiStorageScanOptions>,
    pub pnputil: Option<&'a dyn PnpUtilRunner>,
}

/// Owned, `Send + Sync + 'static` dependency bundle suitable for `spawn_blocking` IPC tasks.
#[derive(Clone)]
pub struct OwnedHealthCheckDeps {
    pub env: Arc<dyn EnvProvider>,
    pub browsers: Arc<dyn BrowserInspector>,
    pub startup: Arc<dyn StartupBackend>,
    pub sampler: Arc<dyn ProcessSampler>,
    pub winget: Arc<dyn WinGetRunner>,
    pub social_locator: Option<Arc<dyn SocialDataLocator>>,
    pub ai_options: Option<AiStorageScanOptions>,
    pub pnputil: Option<Arc<dyn PnpUtilRunner>>,
}

impl OwnedHealthCheckDeps {
    pub fn as_deps(&self) -> HealthCheckDeps<'_> {
        HealthCheckDeps {
            env: self.env.as_ref(),
            browsers: self.browsers.as_ref(),
            startup: self.startup.as_ref(),
            sampler: self.sampler.as_ref(),
            winget: self.winget.as_ref(),
            social_locator: self.social_locator.as_deref(),
            ai_options: self.ai_options.as_ref(),
            pnputil: self.pnputil.as_deref(),
        }
    }
}

/// Convenience entry point running a read-only Health Check without cancellation callbacks.
pub fn run_health_check(
    config: &HealthCheckConfig,
    deps: &HealthCheckDeps<'_>,
) -> CoreResult<HealthCheckReport> {
    let cancel = CancelToken::new();
    run_health_check_with_progress(config, deps, &cancel, &NoopProgressReporter)
}

/// Executes a read-only Health Check using owned `Send + Sync + 'static` dependencies.
pub fn run_health_check_owned(
    config: &HealthCheckConfig,
    deps: &OwnedHealthCheckDeps,
    cancel: &CancelToken,
    reporter: &dyn ProgressReporter,
) -> CoreResult<HealthCheckReport> {
    run_health_check_with_progress(config, &deps.as_deps(), cancel, reporter)
}

fn slugify_id_segment(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    let mut last_underscore = false;
    for ch in raw.trim().chars() {
        if ch.is_ascii_alphanumeric() {
            out.push(ch.to_ascii_lowercase());
            last_underscore = false;
        } else if !last_underscore && !out.is_empty() {
            out.push('_');
            last_underscore = true;
        }
    }
    let trimmed = out.trim_matches('_').to_string();
    if trimmed.is_empty() {
        "default".to_string()
    } else {
        trimmed
    }
}

const MAX_BREAKDOWN_GROUPS: usize = 12;
const MAX_BREAKDOWN_SAMPLES: usize = 5;

fn push_sample_path(samples: &mut Vec<String>, path: &std::path::Path) {
    if samples.len() >= MAX_BREAKDOWN_SAMPLES {
        return;
    }
    let text = path.to_string_lossy().into_owned();
    if !samples.iter().any(|existing| existing == &text) {
        samples.push(text);
    }
}

fn finalize_breakdown(
    buckets: HashMap<String, (u64, usize, Vec<String>)>,
) -> Vec<HealthCheckBreakdownEntry> {
    let mut entries: Vec<HealthCheckBreakdownEntry> = buckets
        .into_iter()
        .map(|(label, (bytes, file_count, sample_paths))| HealthCheckBreakdownEntry {
            label,
            bytes,
            file_count,
            sample_paths,
        })
        .collect();
    entries.sort_by(|a, b| {
        b.bytes
            .cmp(&a.bytes)
            .then_with(|| b.file_count.cmp(&a.file_count))
            .then_with(|| a.label.cmp(&b.label))
    });
    if entries.len() > MAX_BREAKDOWN_GROUPS {
        let overflow = entries.split_off(MAX_BREAKDOWN_GROUPS - 1);
        let extra_count = overflow.len();
        let mut other_bytes = 0u64;
        let mut other_files = 0usize;
        let mut other_samples = Vec::new();
        for item in overflow {
            other_bytes = other_bytes.saturating_add(item.bytes);
            other_files = other_files.saturating_add(item.file_count);
            for s in item.sample_paths {
                if other_samples.len() >= MAX_BREAKDOWN_SAMPLES {
                    break;
                }
                if !other_samples.contains(&s) {
                    other_samples.push(s);
                }
            }
        }
        entries.push(HealthCheckBreakdownEntry {
            label: format!("其他目录（{extra_count} 项）"),
            bytes: other_bytes,
            file_count: other_files,
            sample_paths: other_samples,
        });
    }
    entries
}

fn browser_cache_group_label(path: &std::path::Path) -> String {
    let norm = normalize_windows_like_path(&path.to_string_lossy());
    let low = norm.to_ascii_lowercase();
    if let Some(pos) = low.find("\\user data\\") {
        let after = &norm[pos + "\\user data\\".len()..];
        if let Some((profile, rest)) = after.split_once('\\') {
            let rest_low = rest.to_ascii_lowercase();
            let cache_kind = if rest_low.starts_with("code cache") {
                "代码缓存"
            } else if rest_low.starts_with("cache") {
                "网页缓存"
            } else {
                "浏览器缓存"
            };
            return format!("{profile} · {cache_kind}");
        }
    }
    if let Some(pos) = low.find("\\profiles\\") {
        let after = &norm[pos + "\\profiles\\".len()..];
        if let Some((profile, _)) = after.split_once('\\') {
            return format!("{profile} · 网页缓存");
        }
    }
    "浏览器缓存".to_string()
}

fn build_rule_breakdown(
    rule: Option<&CleanRule>,
    env: &dyn EnvProvider,
    files: &[MatchedFile],
) -> Vec<HealthCheckBreakdownEntry> {
    let is_browser = rule.is_some_and(|r| r.category == RuleCategory::BrowserCache);
    let mut roots: Vec<String> = rule
        .map(|r| {
            r.paths
                .iter()
                .filter_map(|raw| expand_env_path_with(raw, env).ok())
                .map(|p| {
                    normalize_windows_like_path(&p.to_string_lossy())
                        .trim_end_matches('\\')
                        .to_string()
                })
                .filter(|s| !s.is_empty())
                .collect()
        })
        .unwrap_or_default();
    roots.sort_by_key(|a| std::cmp::Reverse(a.len()));

    let mut buckets: HashMap<String, (u64, usize, Vec<String>)> = HashMap::new();
    for file in files {
        let label = if is_browser {
            browser_cache_group_label(&file.path)
        } else {
            let norm = normalize_windows_like_path(&file.path.to_string_lossy());
            let low = norm.to_ascii_lowercase();
            let mut matched_label = None;
            for root in &roots {
                let root_low = root.to_ascii_lowercase();
                if let Some(rest) = low.strip_prefix(&root_low) {
                    if rest.starts_with('\\') {
                        let rel = &norm[root.len() + 1..];
                        matched_label = Some(if let Some((top_dir, _)) = rel.split_once('\\') {
                            top_dir.to_string()
                        } else {
                            "根目录临时文件".to_string()
                        });
                        break;
                    }
                }
            }
            matched_label.unwrap_or_else(|| {
                file.path
                    .parent()
                    .and_then(|p| p.file_name())
                    .map(|n| n.to_string_lossy().into_owned())
                    .filter(|s| !s.is_empty())
                    .unwrap_or_else(|| "根目录临时文件".to_string())
            })
        };
        let entry = buckets.entry(label).or_insert((0, 0, Vec::new()));
        entry.0 = entry.0.saturating_add(file.size_bytes);
        entry.1 = entry.1.saturating_add(1);
        push_sample_path(&mut entry.2, &file.path);
    }
    finalize_breakdown(buckets)
}

fn social_app_short_label(app: SocialAppKind) -> &'static str {
    match app {
        SocialAppKind::WeChat => "微信",
        SocialAppKind::Qq => "QQ",
        SocialAppKind::NtQq => "NTQQ",
        SocialAppKind::Telegram => "Telegram",
        SocialAppKind::DingTalk => "钉钉",
        SocialAppKind::Feishu => "飞书",
        SocialAppKind::WeCom => "企业微信",
    }
}

fn build_social_breakdown(entries: &[&SocialScanEntry]) -> Vec<HealthCheckBreakdownEntry> {
    let mut buckets: HashMap<String, (u64, usize, Vec<String>)> = HashMap::new();
    for item in entries {
        let label = social_app_short_label(item.app).to_string();
        let slot = buckets.entry(label).or_insert((0, 0, Vec::new()));
        slot.0 = slot.0.saturating_add(item.size_bytes);
        slot.1 = slot.1.saturating_add(1);
        push_sample_path(&mut slot.2, &item.path);
    }
    finalize_breakdown(buckets)
}

fn build_ai_breakdown(entries: &[&AiCacheEntry]) -> Vec<HealthCheckBreakdownEntry> {
    let mut buckets: HashMap<String, (u64, usize, Vec<String>)> = HashMap::new();
    for item in entries {
        let label = item.tool.display_name().to_string();
        let slot = buckets.entry(label).or_insert((0, 0, Vec::new()));
        slot.0 = slot.0.saturating_add(item.size_bytes);
        slot.1 = slot.1.saturating_add(1);
        push_sample_path(&mut slot.2, &item.path);
    }
    finalize_breakdown(buckets)
}

fn default_rule_impact_note(rule: Option<&CleanRule>, tier: RiskTier) -> String {
    if let Some(note) = rule.map(|r| r.risk_note.trim()).filter(|s| !s.is_empty()) {
        return note.to_string();
    }
    match tier {
        RiskTier::Safe => "均为可自动重建的临时缓存，清理后不影响个人数据。".to_string(),
        RiskTier::Moderate => "清理后可能影响排障日志或需要重新下载依赖，可按需选择。".to_string(),
        RiskTier::Caution => "可能包含较难恢复的数据或大体积下载文件，请展开明细看清后再清。".to_string(),
    }
}

/// Executes a strictly read-only Health Check scan across three parallel groups with
/// monotonic progress reporting, sibling-abort cooperative cancellation, startup error
/// degradation, unique multi-profile browser IDs, and exact `cleanable_rule_files` mappings.
pub fn run_health_check_with_progress(
    config: &HealthCheckConfig,
    deps: &HealthCheckDeps<'_>,
    cancel: &CancelToken,
    reporter: &dyn ProgressReporter,
) -> CoreResult<HealthCheckReport> {
    cancel.check()?;

    let internal_cancel = CancelToken::new();
    let hard_error_triggered = AtomicBool::new(false);
    let watcher_done = (Mutex::new(false), std::sync::Condvar::new());

    struct PanicCancelGuard<'a> {
        armed: bool,
        cancel: &'a CancelToken,
        hard_err: &'a AtomicBool,
    }
    impl Drop for PanicCancelGuard<'_> {
        fn drop(&mut self) {
            if self.armed {
                self.hard_err.store(true, Ordering::Release);
                self.cancel.cancel();
            }
        }
    }

    let run_social = config.check_social_cache && deps.social_locator.is_some();
    let run_ai = config.check_ai_cache;
    let run_browsers = !config.browser_profiles.is_empty();
    let run_search_db = config.check_search_db_bloat;
    let run_drivers = config.check_old_drivers && deps.pnputil.is_some();
    let run_winget = config.check_winget_updates;

    let total_steps: u64 = 3 // cleaner + startup + process snapshot
        + u64::from(run_social)
        + u64::from(run_ai)
        + u64::from(run_browsers)
        + u64::from(run_search_db)
        + u64::from(run_drivers)
        + u64::from(run_winget);

    let progress_state = Mutex::new((0u64, 0u64));

    let report_stage = |summary: &str, advance: bool, add_bytes: u64| {
        let (done, bytes) = {
            let mut guard = progress_state.lock().unwrap_or_else(|e| e.into_inner());
            if advance {
                guard.0 = guard.0.saturating_add(1).min(total_steps);
            }
            guard.1 = guard.1.saturating_add(add_bytes);
            *guard
        };
        reporter.report(ProgressEvent {
            stage: ProgressStage::HealthCheck,
            processed_items: done,
            estimated_total_items: Some(total_steps),
            scanned_bytes: bytes,
            current_path_summary: Some(summary.to_string()),
        });
    };

    let abort_siblings_on_err = |err: CoreError| -> CoreError {
        if !matches!(err, CoreError::Cancelled) {
            hard_error_triggered.store(true, Ordering::Release);
            internal_cancel.cancel();
        }
        err
    };

    let driver_backup_root = deps
        .env
        .get_var("LOCALAPPDATA")
        .map(PathBuf::from)
        .unwrap_or_else(std::env::temp_dir)
        .join("RCleaner")
        .join("driver_backups");

    report_stage("health_check:start", false, 0);

    struct GroupAOut {
        items: Vec<HealthCheckItem>,
        warnings: Vec<String>,
        cleanable_files: HashMap<String, Vec<PathBuf>>,
        social_bytes: u64,
        ai_bytes: u64,
    }
    struct GroupBOut {
        items: Vec<HealthCheckItem>,
        warnings: Vec<String>,
        running_browsers: Vec<BrowserRunningStatus>,
        total_extensions: usize,
        total_startup_items: usize,
        total_app_groups: usize,
    }
    struct GroupCOut {
        items: Vec<HealthCheckItem>,
        warnings: Vec<String>,
        windows_search_db_bytes: Option<u64>,
        outdated_driver_count: usize,
        total_outdated_packages: usize,
    }

    let (res_a, res_b, res_c) = std::thread::scope(|scope| {
        let sibling_cancel = &internal_cancel;
        let stop_watcher = || {
            let (lock, cvar) = &watcher_done;
            let mut done = lock.lock().unwrap_or_else(|e| e.into_inner());
            *done = true;
            cvar.notify_all();
        };
        let _watcher = scope.spawn(|| {
            let (lock, cvar) = &watcher_done;
            let mut done = lock.lock().unwrap_or_else(|e| e.into_inner());
            while !*done {
                if cancel.is_cancelled() {
                    sibling_cancel.cancel();
                    break;
                }
                let (next, _) = cvar
                    .wait_timeout(done, Duration::from_millis(15))
                    .unwrap_or_else(|e| e.into_inner());
                done = next;
            }
        });
        let handle_a = scope.spawn(|| -> CoreResult<GroupAOut> {
            let mut panic_guard = PanicCancelGuard {
                armed: true,
                cancel: sibling_cancel,
                hard_err: &hard_error_triggered,
            };
            let run = (|| -> CoreResult<GroupAOut> {
                let mut items = Vec::new();
                let mut warnings = Vec::new();
                let mut cleanable_files: HashMap<String, Vec<PathBuf>> = HashMap::new();
                let mut seen_cleanable_paths: HashSet<String> = HashSet::new();

                // A1. Cleaner Dry-Run scan (degrades non-cancel error to warning).
                sibling_cancel.check()?;
                report_stage("cleaner:start", false, 0);
                let mut cleaner_bytes = 0u64;
                match scan_rules_with_progress(
                    &config.rules,
                    config.include_disabled_rules,
                    deps.env,
                    sibling_cancel,
                    &NoopProgressReporter,
                ) {
                    Ok(clean_summary) => {
                        let rule_by_id: HashMap<&str, &CleanRule> =
                            config.rules.iter().map(|r| (r.id.as_str(), r)).collect();
                        for report in &clean_summary.reports {
                            let retained_files: Vec<MatchedFile> = report
                                .matched_files
                                .iter()
                                .filter(|f| {
                                    let key = normalize_windows_like_path(&f.path.to_string_lossy())
                                        .to_ascii_lowercase();
                                    seen_cleanable_paths.insert(key)
                                })
                                .cloned()
                                .collect();
                            if retained_files.is_empty() {
                                continue;
                            }
                            let item_bytes: u64 = retained_files
                                .iter()
                                .map(|f| f.size_bytes)
                                .fold(0u64, u64::saturating_add);
                            cleaner_bytes = cleaner_bytes.saturating_add(item_bytes);
                            let rule_ref = rule_by_id.get(report.rule_id.as_str()).copied();
                            let item_id = format!("clean:{}", report.rule_id);
                            cleanable_files.insert(
                                item_id.clone(),
                                retained_files.iter().map(|f| f.path.clone()).collect(),
                            );
                            items.push(HealthCheckItem {
                                id: item_id,
                                category: HealthCategory::JunkCleanup,
                                title: report.rule_name.clone(),
                                detail: format!(
                                    "共 {} 个文件（{}）{}",
                                    format_count_commas(retained_files.len()),
                                    format_bytes_human(item_bytes),
                                    if report.risk_tier == RiskTier::Safe {
                                        "可安全清理"
                                    } else if report.risk_tier == RiskTier::Moderate {
                                        "可按需清理"
                                    } else {
                                        "请确认后再清理"
                                    }
                                ),
                                reclaimable_bytes: item_bytes,
                                risk: report.risk,
                                risk_tier: report.risk_tier,
                                allow_select_all: report.risk_tier.allow_select_all(),
                                selectable: true,
                                default_selected: report.default_selected
                                    && report.risk_tier.default_selected(),
                                impact_note: default_rule_impact_note(rule_ref, report.risk_tier),
                                breakdown: build_rule_breakdown(
                                    rule_ref,
                                    deps.env,
                                    &retained_files,
                                ),
                            });
                        }
                    }
                    Err(CoreError::Cancelled) => return Err(CoreError::Cancelled),
                    Err(err) => warnings.push(format!("常规垃圾扫描失败，已跳过：{err}")),
                }
                report_stage("cleaner:done", true, cleaner_bytes);

                // A2. Optional social app cache summary (chat DBs permanently locked).
                sibling_cancel.check()?;
                let mut social_bytes = 0u64;
                if let Some(locator) = deps.social_locator.filter(|_| config.check_social_cache) {
                    report_stage("social:start", false, 0);
                    match scan_social_data(locator, deps.env, sibling_cancel, &NoopProgressReporter)
                    {
                        Ok(social) => {
                            let mut safe_entries = Vec::new();
                            let mut moderate_entries = Vec::new();
                            let mut caution_entries = Vec::new();
                            let mut social_safe_bytes = 0u64;
                            let mut social_moderate_bytes = 0u64;
                            let mut social_caution_bytes = 0u64;
                            for entry in &social.cleanable_files {
                                let key = normalize_windows_like_path(&entry.path.to_string_lossy())
                                    .to_ascii_lowercase();
                                if !seen_cleanable_paths.insert(key) {
                                    continue;
                                }
                                if let crate::social::SocialItemDisposition::Cleanable(tier) =
                                    entry.disposition
                                {
                                    match tier {
                                        RiskTier::Safe => {
                                            social_safe_bytes =
                                                social_safe_bytes.saturating_add(entry.size_bytes);
                                            safe_entries.push(entry);
                                        }
                                        RiskTier::Moderate => {
                                            social_moderate_bytes = social_moderate_bytes
                                                .saturating_add(entry.size_bytes);
                                            moderate_entries.push(entry);
                                        }
                                        RiskTier::Caution => {
                                            social_caution_bytes = social_caution_bytes
                                                .saturating_add(entry.size_bytes);
                                            caution_entries.push(entry);
                                        }
                                    }
                                }
                            }
                            social_bytes = social_safe_bytes
                                .saturating_add(social_moderate_bytes)
                                .saturating_add(social_caution_bytes);
                            if social_safe_bytes > 0 {
                                let tier = RiskTier::Safe;
                                let safe_paths: Vec<PathBuf> =
                                    safe_entries.iter().map(|e| e.path.clone()).collect();
                                cleanable_files.insert("social:safe_cache".to_string(), safe_paths);
                                items.push(HealthCheckItem {
                                    id: "social:safe_cache".to_string(),
                                    category: HealthCategory::SocialCleanup,
                                    title: "社交软件临时缓存与缩略图".to_string(),
                                    detail: format!(
                                        "可清理缓存 {}（已保护 {} 聊天记录数据库）",
                                        format_bytes_human(social_safe_bytes),
                                        format_bytes_human(social.total_locked_bytes)
                                    ),
                                    reclaimable_bytes: social_safe_bytes,
                                    risk: tier.into(),
                                    risk_tier: tier,
                                    allow_select_all: tier.allow_select_all(),
                                    selectable: true,
                                    default_selected: tier.default_selected(),
                                    impact_note: "仅清理可重建的临时缓存与缩略图，聊天记录数据库已保护不会删除。".to_string(),
                                    breakdown: build_social_breakdown(&safe_entries),
                                });
                            }
                            if social_moderate_bytes > 0 {
                                let tier = RiskTier::Moderate;
                                let moderate_paths: Vec<PathBuf> =
                                    moderate_entries.iter().map(|e| e.path.clone()).collect();
                                cleanable_files
                                    .insert("social:moderate_logs".to_string(), moderate_paths);
                                items.push(HealthCheckItem {
                                    id: "social:moderate_logs".to_string(),
                                    category: HealthCategory::SocialCleanup,
                                    title: "社交软件运行日志".to_string(),
                                    detail: format!(
                                        "共 {} 客户端运行日志，可按需清理",
                                        format_bytes_human(social_moderate_bytes)
                                    ),
                                    reclaimable_bytes: social_moderate_bytes,
                                    risk: tier.into(),
                                    risk_tier: tier,
                                    allow_select_all: tier.allow_select_all(),
                                    selectable: true,
                                    default_selected: tier.default_selected(),
                                    impact_note: "仅移除客户端历史运行日志，不影响聊天记录或登录态。".to_string(),
                                    breakdown: build_social_breakdown(&moderate_entries),
                                });
                            }
                            if social_caution_bytes > 0 {
                                let tier = RiskTier::Caution;
                                let caution_paths: Vec<PathBuf> =
                                    caution_entries.iter().map(|e| e.path.clone()).collect();
                                cleanable_files
                                    .insert("social:caution_media".to_string(), caution_paths);
                                items.push(HealthCheckItem {
                                    id: "social:caution_media".to_string(),
                                    category: HealthCategory::SocialCleanup,
                                    title: "社交软件接收的图片/视频/文件".to_string(),
                                    detail: format!(
                                        "共 {} 接收媒体文件，清理前请仔细确认",
                                        format_bytes_human(social_caution_bytes)
                                    ),
                                    reclaimable_bytes: social_caution_bytes,
                                    risk: tier.into(),
                                    risk_tier: tier,
                                    allow_select_all: tier.allow_select_all(),
                                    selectable: true,
                                    default_selected: tier.default_selected(),
                                    impact_note: "清理后本地已接收的图片、视频或文件可能无法再次打开，请确认已备份。".to_string(),
                                    breakdown: build_social_breakdown(&caution_entries),
                                });
                            }
                        }
                        Err(CoreError::Cancelled) => return Err(CoreError::Cancelled),
                        Err(err) => warnings.push(format!("社交缓存扫描失败，已跳过：{err}")),
                    }
                    report_stage("social:done", true, social_bytes);
                }

                // A3. Optional AI client cache summary (model weights read-only).
                sibling_cancel.check()?;
                let mut ai_bytes = 0u64;
                if config.check_ai_cache {
                    report_stage("ai_cache:start", false, 0);
                    let default_opts = AiStorageScanOptions::default();
                    let opts = deps.ai_options.unwrap_or(&default_opts);
                    match scan_ai_caches(deps.env, opts, sibling_cancel, &NoopProgressReporter) {
                        Ok(ai_report) => {
                            let mut safe_entries = Vec::new();
                            let mut moderate_entries = Vec::new();
                            let mut caution_entries = Vec::new();
                            let mut ai_safe_bytes = 0u64;
                            let mut ai_moderate_bytes = 0u64;
                            let mut ai_caution_bytes = 0u64;
                            for entry in &ai_report.entries {
                                let key = normalize_windows_like_path(&entry.path.to_string_lossy())
                                    .to_ascii_lowercase();
                                if !seen_cleanable_paths.insert(key) {
                                    continue;
                                }
                                match entry.risk_tier {
                                    RiskTier::Safe => {
                                        ai_safe_bytes =
                                            ai_safe_bytes.saturating_add(entry.size_bytes);
                                        safe_entries.push(entry);
                                    }
                                    RiskTier::Moderate => {
                                        ai_moderate_bytes =
                                            ai_moderate_bytes.saturating_add(entry.size_bytes);
                                        moderate_entries.push(entry);
                                    }
                                    RiskTier::Caution => {
                                        ai_caution_bytes =
                                            ai_caution_bytes.saturating_add(entry.size_bytes);
                                        caution_entries.push(entry);
                                    }
                                }
                            }
                            ai_bytes = ai_safe_bytes
                                .saturating_add(ai_moderate_bytes)
                                .saturating_add(ai_caution_bytes);
                            if ai_safe_bytes > 0 {
                                let tier = RiskTier::Safe;
                                let safe_paths: Vec<PathBuf> =
                                    safe_entries.iter().map(|e| e.path.clone()).collect();
                                cleanable_files.insert("ai:safe_cache".to_string(), safe_paths);
                                items.push(HealthCheckItem {
                                    id: "ai:safe_cache".to_string(),
                                    category: HealthCategory::AiCacheCleanup,
                                    title: "AI 工具临时缓存".to_string(),
                                    detail: format!(
                                        "共 {} AI 客户端临时缓存，可安全清理",
                                        format_bytes_human(ai_safe_bytes)
                                    ),
                                    reclaimable_bytes: ai_safe_bytes,
                                    risk: tier.into(),
                                    risk_tier: tier,
                                    allow_select_all: tier.allow_select_all(),
                                    selectable: true,
                                    default_selected: tier.default_selected(),
                                    impact_note: "仅清理 AI 客户端临时缓存，不影响本地模型权重、对话记录或账号配置。".to_string(),
                                    breakdown: build_ai_breakdown(&safe_entries),
                                });
                            }
                            if ai_moderate_bytes > 0 {
                                let tier = RiskTier::Moderate;
                                let moderate_paths: Vec<PathBuf> =
                                    moderate_entries.iter().map(|e| e.path.clone()).collect();
                                cleanable_files
                                    .insert("ai:moderate_logs".to_string(), moderate_paths);
                                items.push(HealthCheckItem {
                                    id: "ai:moderate_logs".to_string(),
                                    category: HealthCategory::AiCacheCleanup,
                                    title: "AI 工具运行日志".to_string(),
                                    detail: format!(
                                        "共 {} AI 客户端运行日志，可按需清理",
                                        format_bytes_human(ai_moderate_bytes)
                                    ),
                                    reclaimable_bytes: ai_moderate_bytes,
                                    risk: tier.into(),
                                    risk_tier: tier,
                                    allow_select_all: tier.allow_select_all(),
                                    selectable: true,
                                    default_selected: tier.default_selected(),
                                    impact_note: "仅清理历史运行日志，不影响模型权重或项目设置。".to_string(),
                                    breakdown: build_ai_breakdown(&moderate_entries),
                                });
                            }
                            if ai_caution_bytes > 0 {
                                let tier = RiskTier::Caution;
                                let caution_paths: Vec<PathBuf> =
                                    caution_entries.iter().map(|e| e.path.clone()).collect();
                                cleanable_files
                                    .insert("ai:caution_cache".to_string(), caution_paths);
                                items.push(HealthCheckItem {
                                    id: "ai:caution_cache".to_string(),
                                    category: HealthCategory::AiCacheCleanup,
                                    title: "AI 模型/数据集缓存".to_string(),
                                    detail: format!(
                                        "共 {}，删除后可能需重新下载",
                                        format_bytes_human(ai_caution_bytes)
                                    ),
                                    reclaimable_bytes: ai_caution_bytes,
                                    risk: tier.into(),
                                    risk_tier: tier,
                                    allow_select_all: tier.allow_select_all(),
                                    selectable: true,
                                    default_selected: tier.default_selected(),
                                    impact_note: "包含较大体积的下载缓存，删除后下次使用相关模型需要重新拉取。".to_string(),
                                    breakdown: build_ai_breakdown(&caution_entries),
                                });
                            }
                        }
                        Err(CoreError::Cancelled) => return Err(CoreError::Cancelled),
                        Err(err) => warnings.push(format!("AI 缓存扫描失败，已跳过：{err}")),
                    }
                    report_stage("ai_cache:done", true, ai_bytes);
                }

                Ok(GroupAOut {
                    items,
                    warnings,
                    cleanable_files,
                    social_bytes,
                    ai_bytes,
                })
            })();
            panic_guard.armed = false;
            run.map_err(abort_siblings_on_err)
        });

        let handle_b = scope.spawn(|| -> CoreResult<GroupBOut> {
            let mut panic_guard = PanicCancelGuard {
                armed: true,
                cancel: sibling_cancel,
                hard_err: &hard_error_triggered,
            };
            let run = (|| -> CoreResult<GroupBOut> {
                let mut items = Vec::new();
                let mut warnings = Vec::new();

                // B1. Read-only browser extension inventory (deduplicated kinds, unique profile IDs).
                sibling_cancel.check()?;
                let mut total_extensions = 0usize;
                let mut running_browsers: Vec<BrowserRunningStatus> = Vec::new();
                if !config.browser_profiles.is_empty() {
                    report_stage("browsers:start", false, 0);
                    let mut seen_kinds = HashSet::new();
                    let mut unique_browser_kinds = Vec::new();
                    for (k, _) in &config.browser_profiles {
                        let key = k.display_name().to_ascii_lowercase();
                        if seen_kinds.insert(key) {
                            unique_browser_kinds.push(k.clone());
                        }
                    }
                    match deps.browsers.running_status(&unique_browser_kinds) {
                        Ok(statuses) => {
                            let mut seen_running = HashSet::new();
                            for status in statuses {
                                if status.is_running {
                                    let name = status.browser.display_name().to_string();
                                    if seen_running.insert(name.to_ascii_lowercase()) {
                                        warnings.push(format!(
                                            "检测到 {name} 正在运行，部分浏览器缓存文件可能被占用，建议关闭后重新扫描"
                                        ));
                                        running_browsers.push(status);
                                    }
                                }
                            }
                        }
                        Err(err) => warnings.push(format!("浏览器运行状态检测失败：{err}")),
                    }
                    let mut seen_browser_ids: HashSet<String> = HashSet::new();
                    for (browser, profile_dir) in &config.browser_profiles {
                        sibling_cancel.check()?;
                        match deps.browsers.inspect_profile(browser.clone(), profile_dir) {
                            Ok(exts) => {
                                total_extensions += exts.len();
                                let enabled_count = exts.iter().filter(|e| e.enabled).count();
                                if !exts.is_empty() {
                                    let browser_slug = slugify_id_segment(browser.display_name());
                                    let profile_leaf = profile_dir
                                        .file_name()
                                        .map(|n| n.to_string_lossy().into_owned())
                                        .unwrap_or_else(|| "default".to_string());
                                    let profile_slug = slugify_id_segment(&profile_leaf);
                                    let base_id = format!("browser:{browser_slug}:{profile_slug}");
                                    let mut item_id = base_id.clone();
                                    let mut dup_idx = 2usize;
                                    while !seen_browser_ids.insert(item_id.clone()) {
                                        item_id = format!("{base_id}:{dup_idx}");
                                        dup_idx += 1;
                                    }
                                    let tier = RiskTier::Caution;
                                    items.push(HealthCheckItem {
                                        id: item_id,
                                        category: HealthCategory::BrowserExtension,
                                        title: format!(
                                            "{} 浏览器扩展（{}）",
                                            browser.display_name(),
                                            profile_leaf
                                        ),
                                        detail: format!(
                                            "已安装 {} 个扩展（{} 个已启用），仅只读盘点",
                                            format_count_commas(exts.len()),
                                            format_count_commas(enabled_count)
                                        ),
                                        reclaimable_bytes: 0,
                                        risk: RiskLevel::Protected,
                                        risk_tier: tier,
                                        allow_select_all: tier.allow_select_all(),
                                        selectable: false,
                                        default_selected: false,
                                        impact_note: "仅只读盘点已安装浏览器扩展，不会改动扩展状态或浏览器安全配置。".to_string(),
                                        breakdown: vec![HealthCheckBreakdownEntry {
                                            label: format!("{} · {}", browser.display_name(), profile_leaf),
                                            bytes: 0,
                                            file_count: exts.len(),
                                            sample_paths: exts
                                                .iter()
                                                .take(MAX_BREAKDOWN_SAMPLES)
                                                .map(|e| e.name.clone())
                                                .collect(),
                                        }],
                                    });
                                }
                            }
                            Err(err) => warnings.push(format!(
                                "读取 {} 配置目录 '{}' 失败：{err}",
                                browser.display_name(),
                                profile_dir.display()
                            )),
                        }
                    }
                    report_stage("browsers:done", true, 0);
                }

                // B2. Startup items + AppGroup clustering (degrade enumeration errors to warning).
                sibling_cancel.check()?;
                report_stage("startup:start", false, 0);
                let mut total_startup_items = 0usize;
                let mut total_app_groups = 0usize;
                match deps.startup.enumerate_all() {
                    Ok(raw_startup_items) => {
                        let startup_items: Vec<_> = raw_startup_items
                            .into_iter()
                            .filter(|i| i.source != StartupSourceKind::ShellContextMenu)
                            .collect();
                        total_startup_items = startup_items.len();
                        let app_groups =
                            group_startup_items(&startup_items, &config.installed_app_hints);
                        total_app_groups = app_groups.len();
                        for group in &app_groups {
                            let enabled_unprotected = group
                                .items
                                .iter()
                                .filter(|i| i.enabled && !i.protected)
                                .count();
                            if enabled_unprotected > 0 {
                                let tier = RiskTier::Moderate;
                                items.push(HealthCheckItem {
                                    id: format!("startup_group:{}", group.id),
                                    category: HealthCategory::StartupOptimization,
                                    title: group.name.clone(),
                                    detail: format!(
                                        "共 {} 个关联项，其中 {} 个可控自启项处于启用状态",
                                        format_count_commas(group.items.len()),
                                        format_count_commas(enabled_unprotected)
                                    ),
                                    reclaimable_bytes: 0,
                                    risk: RiskLevel::Medium,
                                    risk_tier: tier,
                                    allow_select_all: tier.allow_select_all(),
                                    selectable: true,
                                    default_selected: false,
                                    impact_note: "可在「启动项」或「性能优化」页面按需停用，停用后软件仍可手动打开。".to_string(),
                                    breakdown: vec![HealthCheckBreakdownEntry {
                                        label: group.name.clone(),
                                        bytes: 0,
                                        file_count: enabled_unprotected,
                                        sample_paths: group
                                            .items
                                            .iter()
                                            .filter(|i| i.enabled && !i.protected)
                                            .take(MAX_BREAKDOWN_SAMPLES)
                                            .map(|i| i.name.clone())
                                            .collect(),
                                    }],
                                });
                            }
                        }
                    }
                    Err(CoreError::Cancelled) => return Err(CoreError::Cancelled),
                    Err(err) => {
                        warnings.push(format!("启动项枚举失败，已跳过启动项分析：{err}"));
                    }
                }
                report_stage("startup:done", true, 0);

                // B3. Cancellable single-shot on-demand process snapshot.
                sibling_cancel.check()?;
                report_stage("process_snapshot:start", false, 0);
                match sample_processes_once_cancellable(
                    deps.sampler,
                    config.process_sample_interval,
                    sibling_cancel,
                ) {
                    Ok(metrics) => {
                        if let Some(top) = metrics.first() {
                            let tier = RiskTier::Safe;
                            items.push(HealthCheckItem {
                                id: format!("process:top:{}", top.pid),
                                category: HealthCategory::ProcessSnapshot,
                                title: format!("当前高占用进程：{}", top.name),
                                detail: format!(
                                    "PID {}，CPU {:.1}%，工作集内存 {}",
                                    top.pid,
                                    top.cpu_percent,
                                    format_bytes_human(top.working_set_bytes)
                                ),
                                reclaimable_bytes: 0,
                                risk: RiskLevel::Low,
                                risk_tier: tier,
                                allow_select_all: tier.allow_select_all(),
                                selectable: false,
                                default_selected: false,
                                impact_note: "仅展示单次即时采样结果，不会自动结束任何正在运行的进程。".to_string(),
                                breakdown: vec![HealthCheckBreakdownEntry {
                                    label: top.name.clone(),
                                    bytes: top.working_set_bytes,
                                    file_count: 1,
                                    sample_paths: vec![format!("PID {}", top.pid)],
                                }],
                            });
                        }
                    }
                    Err(CoreError::Cancelled) => return Err(CoreError::Cancelled),
                    Err(err) => warnings.push(format!("进程采样已跳过：{err}")),
                }
                report_stage("process_snapshot:done", true, 0);

                Ok(GroupBOut {
                    items,
                    warnings,
                    running_browsers,
                    total_extensions,
                    total_startup_items,
                    total_app_groups,
                })
            })();
            panic_guard.armed = false;
            run.map_err(abort_siblings_on_err)
        });

        let handle_c = scope.spawn(|| -> CoreResult<GroupCOut> {
            let mut panic_guard = PanicCancelGuard {
                armed: true,
                cancel: sibling_cancel,
                hard_err: &hard_error_triggered,
            };
            let run = (|| -> CoreResult<GroupCOut> {
                let mut items = Vec::new();
                let mut warnings = Vec::new();

                // C1. Optional Windows Search `Windows.db` / `Windows.edb` bloat check.
                sibling_cancel.check()?;
                let mut windows_search_db_bytes = None;
                if config.check_search_db_bloat {
                    report_stage("search_db:start", false, 0);
                    let threshold = if config.search_db_bloat_threshold_bytes == 0 {
                        DEFAULT_SEARCH_DB_BLOAT_THRESHOLD_BYTES
                    } else {
                        config.search_db_bloat_threshold_bytes
                    };
                    let status = inspect_windows_search_db(deps.env, threshold);
                    if status.access_status == SearchDbAccessStatus::RequiresElevation
                        || status.requires_elevation
                    {
                        warnings.push(
                            "需要管理员权限才能检测 Windows 搜索索引库体积".to_string(),
                        );
                    } else if status.exists {
                        windows_search_db_bytes = Some(status.size_bytes);
                        if status.is_bloated {
                            let tier = RiskTier::Caution;
                            items.push(HealthCheckItem {
                                id: "system:windows_search_db".to_string(),
                                category: HealthCategory::SystemMaintenance,
                                title: "Windows 搜索索引库偏大 (Windows.db)".to_string(),
                                detail: format!(
                                    "当前大小 {}，已超过建议阈值 {}",
                                    format_bytes_human(status.size_bytes),
                                    format_bytes_human(status.threshold_bytes)
                                ),
                                reclaimable_bytes: status.size_bytes,
                                risk: tier.into(),
                                risk_tier: tier,
                                allow_select_all: tier.allow_select_all(),
                                selectable: false,
                                default_selected: false,
                                impact_note: "索引库较大时可前往「系统维护」重建，重建期间搜索会短暂变慢但不丢失文件。".to_string(),
                                breakdown: vec![HealthCheckBreakdownEntry {
                                    label: "Windows 搜索索引库".to_string(),
                                    bytes: status.size_bytes,
                                    file_count: 1,
                                    sample_paths: vec![status.path.to_string_lossy().into_owned()],
                                }],
                            });
                        }
                    }
                    report_stage("search_db:done", true, 0);
                }

                // C2. Optional offline old third-party driver count (absolute backup dir).
                sibling_cancel.check()?;
                let mut outdated_driver_count = 0usize;
                if let Some(runner) = deps.pnputil.filter(|_| config.check_old_drivers) {
                    report_stage("old_drivers:start", false, 0);
                    match analyze_old_drivers(runner, &driver_backup_root) {
                        Ok(report) => {
                            outdated_driver_count = report.old_candidates.len();
                            warnings.extend(report.warnings);
                            if outdated_driver_count > 0 {
                                let tier = RiskTier::Caution;
                                items.push(HealthCheckItem {
                                    id: "system:old_drivers".to_string(),
                                    category: HealthCategory::SystemMaintenance,
                                    title: "检测到离线旧版第三方驱动包".to_string(),
                                    detail: format!(
                                        "共检测到 {} 个驱动包，其中 {} 个为可清理的离线旧版本",
                                        format_count_commas(report.total_drivers),
                                        format_count_commas(outdated_driver_count)
                                    ),
                                    reclaimable_bytes: 0,
                                    risk: tier.into(),
                                    risk_tier: tier,
                                    allow_select_all: tier.allow_select_all(),
                                    selectable: false,
                                    default_selected: false,
                                    impact_note: "仅识别未使用的离线旧版驱动包，清理前请前往「系统维护」先导出备份。".to_string(),
                                    breakdown: vec![HealthCheckBreakdownEntry {
                                        label: "离线旧版驱动包".to_string(),
                                        bytes: 0,
                                        file_count: outdated_driver_count,
                                        sample_paths: report
                                            .old_candidates
                                            .iter()
                                            .take(MAX_BREAKDOWN_SAMPLES)
                                            .map(|c| c.package.published_name.clone())
                                            .collect(),
                                    }],
                                });
                            }
                        }
                        Err(err) => warnings.push(format!("离线旧驱动检测失败：{err}")),
                    }
                    report_stage("old_drivers:done", true, 0);
                }

                // C3. Optional WinGet software update check (off by default to keep health check fast).
                sibling_cancel.check()?;
                let mut total_outdated_packages = 0usize;
                if config.check_winget_updates {
                    report_stage("winget:start", false, 0);
                    match list_available_upgrades_cancellable(deps.winget, sibling_cancel) {
                        Ok(report) => {
                            total_outdated_packages = report.items.len();
                            for pkg in report.items {
                                let tier = RiskTier::Safe;
                                items.push(HealthCheckItem {
                                    id: format!("winget:{}", pkg.id),
                                    category: HealthCategory::SoftwareUpdate,
                                    title: format!("发现可用更新：{}", pkg.name),
                                    detail: format!(
                                        "版本 {} → {}（{}）",
                                        pkg.current_version, pkg.available_version, pkg.id
                                    ),
                                    reclaimable_bytes: 0,
                                    risk: RiskLevel::Low,
                                    risk_tier: tier,
                                    allow_select_all: tier.allow_select_all(),
                                    selectable: true,
                                    default_selected: false,
                                    impact_note: "将调用官方 WinGet 源更新软件，升级前建议保存正在编辑的工作内容。".to_string(),
                                    breakdown: vec![HealthCheckBreakdownEntry {
                                        label: pkg.name.clone(),
                                        bytes: 0,
                                        file_count: 1,
                                        sample_paths: vec![format!(
                                            "{} → {}",
                                            pkg.current_version, pkg.available_version
                                        )],
                                    }],
                                });
                            }
                        }
                        Err(CoreError::Cancelled) => return Err(CoreError::Cancelled),
                        Err(CoreError::WinGetNotFound) => {
                            warnings.push("未检测到 WinGet 环境，已跳过软件更新检查".to_string());
                        }
                        Err(err) => {
                            warnings.push(format!("WinGet 软件更新检查失败：{err}"));
                        }
                    }
                    report_stage("winget:done", true, 0);
                }

                Ok(GroupCOut {
                    items,
                    warnings,
                    windows_search_db_bytes,
                    outdated_driver_count,
                    total_outdated_packages,
                })
            })();
            panic_guard.armed = false;
            run.map_err(abort_siblings_on_err)
        });

        let a = handle_a
            .join()
            .unwrap_or_else(|_| Err(CoreError::Other("health check group A panicked".to_string())));
        let b = handle_b
            .join()
            .unwrap_or_else(|_| Err(CoreError::Other("health check group B panicked".to_string())));
        let c = handle_c
            .join()
            .unwrap_or_else(|_| Err(CoreError::Other("health check group C panicked".to_string())));
        stop_watcher();
        (a, b, c)
    });

    // Prioritize external `CoreError::Cancelled` over sibling abort noise.
    if cancel.is_cancelled() && !hard_error_triggered.load(Ordering::Acquire) {
        return Err(CoreError::Cancelled);
    }
    let a = res_a?;
    let b = res_b?;
    let c = res_c?;

    let mut items = Vec::with_capacity(a.items.len() + b.items.len() + c.items.len());
    items.extend(a.items);
    items.extend(b.items);
    items.extend(c.items);

    let mut warnings = Vec::with_capacity(a.warnings.len() + b.warnings.len() + c.warnings.len());
    let mut seen_warnings = HashSet::new();
    for w in a.warnings.into_iter().chain(b.warnings).chain(c.warnings) {
        if seen_warnings.insert(w.clone()) {
            warnings.push(w);
        }
    }

    // Unified byte accounting matching every cleanable item shown to the user.
    let is_cleanable = |cat: HealthCategory| {
        matches!(
            cat,
            HealthCategory::JunkCleanup
                | HealthCategory::SocialCleanup
                | HealthCategory::AiCacheCleanup
        )
    };
    let total_reclaimable_bytes: u64 = items
        .iter()
        .filter(|i| is_cleanable(i.category))
        .map(|i| i.reclaimable_bytes)
        .fold(0u64, u64::saturating_add);
    let safe_reclaimable_bytes: u64 = items
        .iter()
        .filter(|i| {
            is_cleanable(i.category) && i.risk_tier == RiskTier::Safe && i.default_selected
        })
        .map(|i| i.reclaimable_bytes)
        .fold(0u64, u64::saturating_add);

    reporter.report(ProgressEvent {
        stage: ProgressStage::HealthCheck,
        processed_items: total_steps,
        estimated_total_items: Some(total_steps),
        scanned_bytes: total_reclaimable_bytes,
        current_path_summary: Some("health_check:done".to_string()),
    });

    let now = unix_timestamp_secs();
    Ok(HealthCheckReport {
        generated_at_unix_secs: now,
        generated_at_utc: format_utc_iso8601(now),
        total_reclaimable_bytes,
        social_reclaimable_bytes: a.social_bytes,
        ai_cache_reclaimable_bytes: a.ai_bytes,
        windows_search_db_bytes: c.windows_search_db_bytes,
        outdated_driver_count: c.outdated_driver_count,
        total_startup_items: b.total_startup_items,
        total_app_groups: b.total_app_groups,
        total_extensions: b.total_extensions,
        total_outdated_packages: c.total_outdated_packages,
        items,
        warnings,
        cleanable_rule_files: a.cleanable_files,
        safe_reclaimable_bytes,
        running_browsers: b.running_browsers,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex;
    use crate::browsers::{BrowserRunningStatus, ExtensionInfo};
    use crate::models::RuleCategory;
    use crate::optimizer::MockProcessSampler;
    use crate::progress::progress_reporter_fn;
    use crate::safety::MapEnvProvider;
    use crate::startup::MockStartupBackend;

    struct NoopBrowser;
    impl BrowserInspector for NoopBrowser {
        fn inspect_profile(
            &self,
            _browser: BrowserKind,
            _profile_dir: &std::path::Path,
        ) -> CoreResult<Vec<ExtensionInfo>> {
            Ok(Vec::new())
        }
        fn running_status(&self, browsers: &[BrowserKind]) -> CoreResult<Vec<BrowserRunningStatus>> {
            Ok(browsers
                .iter()
                .map(|b| BrowserRunningStatus {
                    browser: b.clone(),
                    is_running: false,
                    matched_process_names: Vec::new(),
                })
                .collect())
        }
    }

    struct PanicWinGet;
    impl WinGetRunner for PanicWinGet {
        fn run(&self, _spec: &crate::winget::WinGetCommandSpec) -> CoreResult<crate::winget::WinGetRawOutput> {
            panic!("default HealthCheckConfig must not invoke WinGet");
        }
    }

    #[test]
    fn parallel_health_check_emits_progress_skips_winget_by_default_and_maps_files() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("junk.tmp");
        std::fs::write(&file, b"abcd").unwrap();
        let mut env = MapEnvProvider::new();
        env.insert("TEMP", dir.path().to_string_lossy().into_owned())
            .insert("PROGRAMDATA", dir.path().join("no_pd").to_string_lossy().into_owned());

        let config = HealthCheckConfig {
            rules: vec![CleanRule {
                id: "t.temp".to_string(),
                name: "Temp".to_string(),
                description: String::new(),
                category: RuleCategory::SystemTemp,
                risk: RiskLevel::Low,
                risk_tier: RiskTier::Safe,
                risk_note: "ok".to_string(),
                default_selected: true,
                enabled: true,
                paths: vec!["%TEMP%".to_string()],
                include_patterns: vec!["*.tmp".to_string()],
                exclude_patterns: Vec::new(),
                min_age_days: 0,
                recursive: false,
            }],
            process_sample_interval: Duration::from_millis(0),
            check_social_cache: false,
            check_ai_cache: false,
            check_old_drivers: false,
            ..HealthCheckConfig::default()
        };
        assert!(!config.check_winget_updates);

        let events = Arc::new(Mutex::new(Vec::new()));
        let sink = Arc::clone(&events);
        let reporter = progress_reporter_fn(move |evt| {
            if evt.stage == ProgressStage::HealthCheck {
                sink.lock().unwrap().push(evt);
            }
        });

        let report = run_health_check_with_progress(
            &config,
            &HealthCheckDeps {
                env: &env,
                browsers: &NoopBrowser,
                startup: &MockStartupBackend::default(),
                sampler: &MockProcessSampler::new(vec![Vec::new(), Vec::new()], 1),
                winget: &PanicWinGet,
                social_locator: None,
                ai_options: None,
                pnputil: None,
            },
            &CancelToken::new(),
            &reporter,
        )
        .unwrap();

        assert_eq!(report.total_reclaimable_bytes, 4);
        assert_eq!(
            report.cleanable_rule_files.get("clean:t.temp").map(Vec::len),
            Some(1)
        );
        let captured = events.lock().unwrap();
        assert!(captured.len() >= 4, "expected multi-stage progress events, got {}", captured.len());

        // Verify zero raw English fragments in warnings or details.
        for w in &report.warnings {
            assert!(!w.contains("currently running"));
            assert!(!w.contains("requires administrator"));
        }
        for item in &report.items {
            assert!(!item.detail.contains("file(s)"));
            assert!(!item.detail.contains("byte(s)"));
        }

        let pre_cancel = CancelToken::new();
        pre_cancel.cancel();
        let err = run_health_check_with_progress(
            &config,
            &HealthCheckDeps {
                env: &env,
                browsers: &NoopBrowser,
                startup: &MockStartupBackend::default(),
                sampler: &MockProcessSampler::new(vec![Vec::new(), Vec::new()], 1),
                winget: &PanicWinGet,
                social_locator: None,
                ai_options: None,
                pnputil: None,
            },
            &pre_cancel,
            &NoopProgressReporter,
        );
        assert!(matches!(err, Err(CoreError::Cancelled)));
    }

    #[test]
    fn deduplicates_chrome_warnings_and_unifies_cleanable_byte_totals() {
        struct RunningChrome;
        impl BrowserInspector for RunningChrome {
            fn inspect_profile(
                &self,
                _browser: BrowserKind,
                _profile_dir: &std::path::Path,
            ) -> CoreResult<Vec<ExtensionInfo>> {
                Ok(Vec::new())
            }
            fn running_status(
                &self,
                browsers: &[BrowserKind],
            ) -> CoreResult<Vec<BrowserRunningStatus>> {
                Ok(browsers
                    .iter()
                    .map(|b| BrowserRunningStatus {
                        browser: b.clone(),
                        is_running: matches!(b, BrowserKind::Chrome),
                        matched_process_names: vec!["chrome.exe".to_string()],
                    })
                    .collect())
            }
        }
        struct TestSocial(PathBuf);
        impl SocialDataLocator for TestSocial {
            fn locate_roots(&self, _env: &dyn EnvProvider) -> Vec<crate::social::SocialAppRoots> {
                vec![crate::social::SocialAppRoots {
                    app: crate::social::SocialAppKind::WeChat,
                    roots: vec![self.0.clone()],
                }]
            }
        }

        let dir = tempfile::tempdir().unwrap();
        let temp_dir = dir.path().join("t");
        let wc_cache = dir.path().join("wc").join("acct").join("FileStorage").join("Cache");
        let wc_video = dir.path().join("wc").join("acct").join("FileStorage").join("Video");
        let ai_cache = dir.path().join("ai_cache");
        let ai_log = dir.path().join("ai_log");
        std::fs::create_dir_all(&temp_dir).unwrap();
        std::fs::create_dir_all(&wc_cache).unwrap();
        std::fs::create_dir_all(&wc_video).unwrap();
        std::fs::create_dir_all(&ai_cache).unwrap();
        std::fs::create_dir_all(&ai_log).unwrap();
        std::fs::write(temp_dir.join("a.tmp"), vec![0u8; 100]).unwrap();
        std::fs::write(wc_cache.join("c.tmp"), vec![0u8; 200]).unwrap();
        std::fs::write(wc_video.join("v.mp4"), vec![0u8; 300]).unwrap();
        std::fs::write(ai_cache.join("k.bin"), vec![0u8; 400]).unwrap();
        std::fs::write(ai_log.join("l.log"), vec![0u8; 500]).unwrap();

        let mut env = MapEnvProvider::new();
        env.insert("TEMP", temp_dir.to_string_lossy().into_owned())
            .insert("PROGRAMDATA", dir.path().join("no_pd").to_string_lossy().into_owned());

        let seven_chrome: Vec<(BrowserKind, PathBuf)> = (0..7)
            .map(|i| (BrowserKind::Chrome, dir.path().join(format!("p{i}"))))
            .collect();
        let config = HealthCheckConfig {
            rules: vec![CleanRule {
                id: "sys.tmp".to_string(),
                name: "系统临时文件".to_string(),
                description: String::new(),
                category: RuleCategory::SystemTemp,
                risk: RiskLevel::Low,
                risk_tier: RiskTier::Safe,
                risk_note: "ok".to_string(),
                default_selected: true,
                enabled: true,
                paths: vec!["%TEMP%".to_string()],
                include_patterns: vec!["*".to_string()],
                exclude_patterns: Vec::new(),
                min_age_days: 0,
                recursive: true,
            }],
            browser_profiles: seven_chrome,
            process_sample_interval: Duration::from_millis(0),
            check_social_cache: true,
            check_ai_cache: true,
            check_old_drivers: false,
            ..HealthCheckConfig::default()
        };

        let ai_opts = AiStorageScanOptions {
            extra_cache_targets: vec![
                (
                    crate::ai_storage::AiToolKind::Cursor,
                    ai_cache,
                    RiskTier::Safe,
                    "ok".to_string(),
                ),
                (
                    crate::ai_storage::AiToolKind::Cursor,
                    ai_log,
                    RiskTier::Moderate,
                    "ok".to_string(),
                ),
            ],
            extra_model_roots: Vec::new(),
            top_model_files: 5,
        };
        let social_loc = TestSocial(dir.path().join("wc"));

        let report = run_health_check_with_progress(
            &config,
            &HealthCheckDeps {
                env: &env,
                browsers: &RunningChrome,
                startup: &MockStartupBackend::default(),
                sampler: &MockProcessSampler::new(vec![Vec::new(), Vec::new()], 1),
                winget: &PanicWinGet,
                social_locator: Some(&social_loc),
                ai_options: Some(&ai_opts),
                pnputil: None,
            },
            &CancelToken::new(),
            &NoopProgressReporter,
        )
        .unwrap();

        let chrome_warns = report
            .warnings
            .iter()
            .filter(|w| w.contains("Google Chrome"))
            .count();
        assert_eq!(chrome_warns, 1);
        assert_eq!(report.running_browsers.len(), 1);
        assert_eq!(report.total_reclaimable_bytes, 100 + 200 + 300 + 400 + 500);
        assert_eq!(report.safe_reclaimable_bytes, 100 + 200 + 400);
        for w in &report.warnings {
            assert!(!w.contains("currently running"));
            assert!(!w.contains("requires administrator"));
        }
        for item in &report.items {
            assert!(!item.detail.contains("file(s)"));
            assert!(!item.detail.contains("byte(s)"));
            assert!(!item.impact_note.trim().is_empty());
            assert!(!item.breakdown.is_empty());
            assert!(item.breakdown.len() <= MAX_BREAKDOWN_GROUPS);
            for b in &item.breakdown {
                assert!(b.sample_paths.len() <= MAX_BREAKDOWN_SAMPLES);
            }
        }
        let social_safe = report.items.iter().find(|i| i.id == "social:safe_cache").unwrap();
        assert_eq!(social_safe.breakdown[0].label, "微信");
        assert_eq!(social_safe.breakdown[0].bytes, 200);
        let ai_safe = report.items.iter().find(|i| i.id == "ai:safe_cache").unwrap();
        assert_eq!(ai_safe.breakdown[0].label, "Cursor");
        assert_eq!(ai_safe.breakdown[0].bytes, 400);

        // Verify >12 rule subdirectories fold into 12 groups with descending order.
        let many_dir = dir.path().join("many");
        let mut many_files = Vec::new();
        for i in 0..15u64 {
            let p = many_dir.join(format!("sub_{i:02}")).join("f.tmp");
            many_files.push(MatchedFile {
                rule_id: "sys.many".to_string(),
                path: p,
                size_bytes: (i + 1) * 10,
                modified_unix_secs: None,
            });
        }
        let mut many_env = MapEnvProvider::new();
        many_env.insert("TEMP", many_dir.to_string_lossy().into_owned());
        let many_rule = CleanRule {
            id: "sys.many".to_string(),
            name: "测试临时目录".to_string(),
            description: String::new(),
            category: RuleCategory::SystemTemp,
            risk: RiskLevel::Low,
            risk_tier: RiskTier::Safe,
            risk_note: "可安全清理".to_string(),
            default_selected: true,
            enabled: true,
            paths: vec!["%TEMP%".to_string()],
            include_patterns: vec!["*".to_string()],
            exclude_patterns: Vec::new(),
            min_age_days: 0,
            recursive: true,
        };
        let folded = build_rule_breakdown(Some(&many_rule), &many_env, &many_files);
        assert_eq!(folded.len(), MAX_BREAKDOWN_GROUPS);
        assert!(folded[0].bytes >= folded[1].bytes);
        assert!(folded.last().unwrap().label.starts_with("其他目录"));
        assert_eq!(folded.iter().map(|e| e.bytes).sum::<u64>(), (1..=15u64).sum::<u64>() * 10);
    }

    #[test]
    fn multi_profile_browser_ids_are_unique_and_startup_failure_degrades() {
        struct MultiProfileBrowser;
        impl BrowserInspector for MultiProfileBrowser {
            fn inspect_profile(
                &self,
                browser: BrowserKind,
                profile_dir: &std::path::Path,
            ) -> CoreResult<Vec<ExtensionInfo>> {
                Ok(vec![ExtensionInfo {
                    browser,
                    id: "ext1".to_string(),
                    name: "Sample".to_string(),
                    version: "1.0.0".to_string(),
                    enabled: true,
                    disable_reasons: 0,
                    path: profile_dir.to_path_buf(),
                    manifest_missing: false,
                    warning: None,
                }])
            }
            fn running_status(
                &self,
                browsers: &[BrowserKind],
            ) -> CoreResult<Vec<BrowserRunningStatus>> {
                Ok(browsers
                    .iter()
                    .map(|b| BrowserRunningStatus {
                        browser: b.clone(),
                        is_running: false,
                        matched_process_names: Vec::new(),
                    })
                    .collect())
            }
        }
        struct FailingStartup;
        impl StartupBackend for FailingStartup {
            fn enumerate_all(&self) -> CoreResult<Vec<crate::startup::StartupItem>> {
                Err(CoreError::Other("COM unavailable".to_string()))
            }
            fn set_enabled_unchecked(
                &self,
                _item: &crate::startup::StartupItem,
                _enabled: bool,
            ) -> CoreResult<()> {
                Ok(())
            }
            fn set_service_start_type_unchecked(
                &self,
                _item: &crate::startup::StartupItem,
                _start_type: crate::models::ServiceStartType,
            ) -> CoreResult<()> {
                Ok(())
            }
        }

        let dir = tempfile::tempdir().unwrap();
        let mut env = MapEnvProvider::new();
        env.insert("LOCALAPPDATA", dir.path().to_string_lossy().into_owned())
            .insert("PROGRAMDATA", dir.path().join("no_pd").to_string_lossy().into_owned());

        let config = HealthCheckConfig {
            browser_profiles: vec![
                (BrowserKind::Chrome, dir.path().join("Default")),
                (BrowserKind::Chrome, dir.path().join("Profile 1")),
            ],
            process_sample_interval: Duration::from_millis(0),
            check_social_cache: false,
            check_ai_cache: false,
            check_old_drivers: false,
            ..HealthCheckConfig::default()
        };

        let report = run_health_check_with_progress(
            &config,
            &HealthCheckDeps {
                env: &env,
                browsers: &MultiProfileBrowser,
                startup: &FailingStartup,
                sampler: &MockProcessSampler::new(vec![Vec::new(), Vec::new()], 1),
                winget: &PanicWinGet,
                social_locator: None,
                ai_options: None,
                pnputil: None,
            },
            &CancelToken::new(),
            &NoopProgressReporter,
        )
        .unwrap();

        let browser_ids: Vec<&str> = report
            .items
            .iter()
            .filter(|i| i.category == HealthCategory::BrowserExtension)
            .map(|i| i.id.as_str())
            .collect();
        assert_eq!(browser_ids.len(), 2);
        assert_ne!(browser_ids[0], browser_ids[1]);
        assert!(browser_ids.contains(&"browser:google_chrome:default"));
        assert!(browser_ids.contains(&"browser:google_chrome:profile_1"));
        assert!(report
            .warnings
            .iter()
            .any(|w| w.contains("启动项枚举失败")));
    }

    #[test]
    fn health_check_excludes_shell_context_menu_from_startup_counts() {
        use crate::browsers::{DefaultBrowserInspector, MockBrowserProcessInspector};
        use crate::models::RegistryHive;
        use crate::startup::{MockStartupBackend, StartupItem};

        let dir = tempfile::tempdir().unwrap();
        let mut env = MapEnvProvider::new();
        env.insert("LOCALAPPDATA", dir.path().to_string_lossy().into_owned())
            .insert(
                "PROGRAMDATA",
                dir.path().join("no_pd").to_string_lossy().into_owned(),
            );

        let startup = MockStartupBackend::new(vec![
            StartupItem {
                id: "reg:hkcu:64:run:DemoTray".to_string(),
                name: "DemoTray".to_string(),
                source: StartupSourceKind::RegistryRun,
                command: Some(r"C:\Apps\Demo\tray.exe".to_string()),
                executable_path: Some(PathBuf::from(r"C:\Apps\Demo\tray.exe")),
                publisher: Some("DemoCorp".to_string()),
                enabled: true,
                protected: false,
                hive: Some(RegistryHive::Hkcu),
                view: None,
                location: r"HKEY_CURRENT_USER\Software\Microsoft\Windows\CurrentVersion\Run"
                    .to_string(),
                service_start_type: None,
                raw_approved_bytes: None,
            },
            StartupItem {
                id: "shell:hkcu:demo".to_string(),
                name: "DemoContextMenu".to_string(),
                source: StartupSourceKind::ShellContextMenu,
                command: Some(r"C:\Apps\Demo\ctx.dll".to_string()),
                executable_path: Some(PathBuf::from(r"C:\Apps\Demo\ctx.dll")),
                publisher: None,
                enabled: true,
                protected: false,
                hive: Some(RegistryHive::Hkcu),
                view: None,
                location: r"HKEY_CURRENT_USER\Software\Classes\*\shell\DemoContextMenu".to_string(),
                service_start_type: None,
                raw_approved_bytes: None,
            },
        ]);

        let browsers = DefaultBrowserInspector::new(MockBrowserProcessInspector::default());
        let report = run_health_check_with_progress(
            &HealthCheckConfig {
                process_sample_interval: Duration::from_millis(0),
                check_social_cache: false,
                check_ai_cache: false,
                check_old_drivers: false,
                check_winget_updates: false,
                ..HealthCheckConfig::default()
            },
            &HealthCheckDeps {
                env: &env,
                browsers: &browsers,
                startup: &startup,
                sampler: &MockProcessSampler::new(vec![Vec::new(), Vec::new()], 1),
                winget: &PanicWinGet,
                social_locator: None,
                ai_options: None,
                pnputil: None,
            },
            &CancelToken::new(),
            &NoopProgressReporter,
        )
        .unwrap();

        assert_eq!(report.total_startup_items, 1);
        assert!(report
            .items
            .iter()
            .all(|i| !i.title.contains("DemoContextMenu")));
    }

    #[test]
    fn group_a_error_degrades_without_polluting_external_cancel_token() {
        use crate::browsers::{DefaultBrowserInspector, MockBrowserProcessInspector};
        use crate::startup::MockStartupBackend;

        struct FailingSocialLocator;
        impl SocialDataLocator for FailingSocialLocator {
            fn locate_roots(&self, _env: &dyn EnvProvider) -> Vec<crate::social::SocialAppRoots> {
                Vec::new()
            }
        }
        struct FailingStartup;
        impl StartupBackend for FailingStartup {
            fn enumerate_all(&self) -> CoreResult<Vec<crate::startup::StartupItem>> {
                Err(CoreError::Other("startup failed".to_string()))
            }
            fn set_enabled_unchecked(
                &self,
                _item: &crate::startup::StartupItem,
                _enabled: bool,
            ) -> CoreResult<()> {
                Ok(())
            }
            fn set_service_start_type_unchecked(
                &self,
                _item: &crate::startup::StartupItem,
                _start_type: crate::models::ServiceStartType,
            ) -> CoreResult<()> {
                Ok(())
            }
        }

        let dir = tempfile::tempdir().unwrap();
        let mut env = MapEnvProvider::new();
        env.insert("LOCALAPPDATA", dir.path().to_string_lossy().into_owned())
            .insert(
                "PROGRAMDATA",
                dir.path().join("no_pd").to_string_lossy().into_owned(),
            );
        let cancel = CancelToken::new();
        let browsers = DefaultBrowserInspector::new(MockBrowserProcessInspector::default());
        let social = FailingSocialLocator;
        let report = run_health_check_with_progress(
            &HealthCheckConfig {
                process_sample_interval: Duration::from_millis(0),
                check_social_cache: true,
                check_ai_cache: false,
                check_old_drivers: false,
                check_winget_updates: false,
                ..HealthCheckConfig::default()
            },
            &HealthCheckDeps {
                env: &env,
                browsers: &browsers,
                startup: &FailingStartup,
                sampler: &MockProcessSampler::new(vec![Vec::new(), Vec::new()], 1),
                winget: &PanicWinGet,
                social_locator: Some(&social),
                ai_options: None,
                pnputil: None,
            },
            &cancel,
            &NoopProgressReporter,
        )
        .unwrap();
        assert!(!cancel.is_cancelled());
        assert!(!report.warnings.is_empty());
        let _ = MockStartupBackend::default();
    }

    #[test]
    fn deduplicates_bytes_across_rules_and_ai_storage_without_double_counting() {
        let dir = tempfile::tempdir().unwrap();
        let shared_temp = dir.path().join("SharedTemp");
        let ai_dir = dir.path().join("ollama_tmp");
        std::fs::create_dir_all(&shared_temp).unwrap();
        std::fs::create_dir_all(&ai_dir).unwrap();
        std::fs::write(shared_temp.join("t.tmp"), vec![1u8; 100]).unwrap();
        std::fs::write(ai_dir.join("part.tmp"), vec![2u8; 250]).unwrap();

        let mut env = MapEnvProvider::new();
        env.insert("TEMP", shared_temp.to_string_lossy().into_owned())
            .insert("WINDIR", dir.path().to_string_lossy().into_owned())
            .insert(
                "PROGRAMDATA",
                dir.path().join("no_pd").to_string_lossy().into_owned(),
            );

        let config = HealthCheckConfig {
            rules: vec![
                CleanRule {
                    id: "system.user_temp".to_string(),
                    name: "User Temp".to_string(),
                    description: String::new(),
                    category: RuleCategory::SystemTemp,
                    risk: RiskLevel::Low,
                    risk_tier: RiskTier::Safe,
                    risk_note: "ok".to_string(),
                    default_selected: true,
                    enabled: true,
                    paths: vec!["%TEMP%".to_string()],
                    include_patterns: vec!["*".to_string()],
                    exclude_patterns: Vec::new(),
                    min_age_days: 0,
                    recursive: true,
                },
                CleanRule {
                    id: "system.windir_temp".to_string(),
                    name: "Win Temp".to_string(),
                    description: String::new(),
                    category: RuleCategory::SystemTemp,
                    risk: RiskLevel::Low,
                    risk_tier: RiskTier::Safe,
                    risk_note: "ok".to_string(),
                    default_selected: true,
                    enabled: true,
                    paths: vec![r"%WINDIR%\SharedTemp".to_string()],
                    include_patterns: vec!["*".to_string()],
                    exclude_patterns: Vec::new(),
                    min_age_days: 0,
                    recursive: true,
                },
                CleanRule {
                    id: "ai.ollama_tmp".to_string(),
                    name: "Ollama Tmp".to_string(),
                    description: String::new(),
                    category: RuleCategory::AiToolCache,
                    risk: RiskLevel::Low,
                    risk_tier: RiskTier::Safe,
                    risk_note: "ok".to_string(),
                    default_selected: true,
                    enabled: true,
                    paths: vec![ai_dir.to_string_lossy().into_owned()],
                    include_patterns: vec!["*".to_string()],
                    exclude_patterns: Vec::new(),
                    min_age_days: 0,
                    recursive: true,
                },
            ],
            process_sample_interval: Duration::from_millis(0),
            check_social_cache: false,
            check_ai_cache: true,
            check_old_drivers: false,
            ..HealthCheckConfig::default()
        };

        let ai_opts = AiStorageScanOptions {
            extra_cache_targets: vec![(
                crate::ai_storage::AiToolKind::Ollama,
                ai_dir,
                RiskTier::Safe,
                "ollama tmp".to_string(),
            )],
            extra_model_roots: Vec::new(),
            top_model_files: 5,
        };

        let report = run_health_check_with_progress(
            &config,
            &HealthCheckDeps {
                env: &env,
                browsers: &NoopBrowser,
                startup: &MockStartupBackend::default(),
                sampler: &MockProcessSampler::new(vec![Vec::new(), Vec::new()], 1),
                winget: &PanicWinGet,
                social_locator: None,
                ai_options: Some(&ai_opts),
                pnputil: None,
            },
            &CancelToken::new(),
            &NoopProgressReporter,
        )
        .unwrap();

        assert_eq!(report.total_reclaimable_bytes, 350);
        assert_eq!(report.safe_reclaimable_bytes, 350);
        assert_eq!(report.ai_cache_reclaimable_bytes, 0);

        let mut seen = HashSet::new();
        for paths in report.cleanable_rule_files.values() {
            for p in paths {
                let key =
                    normalize_windows_like_path(&p.to_string_lossy()).to_ascii_lowercase();
                assert!(seen.insert(key), "duplicate cleanable path: {}", p.display());
            }
        }
    }
}
