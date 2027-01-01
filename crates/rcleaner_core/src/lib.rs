//! Pure-Rust core engine library for RCleaner.
//!
//! Exposes UI-free scanning, cooperative cancellation & progress hooks,
//! portable/standard storage routing with unified atomic persistence, three-tier
//! risk guards, reparse-point & IM chat-DB hard locks, social/AI analyzers,
//! dual-engine NTFS `$MFT` / `FindFirstFileExW` disk analyzer, offline system
//! slimming tools, modern STA-isolated `IFileOperation` Recycle Bin,
//! transactional registry orphan cleanup, read-only browser extension inventory,
//! controlled startup/shell menu management, scene profile snapshot/rollback
//! optimization, parallel duplicate finding, Win32 uninstall command splitting,
//! cancellable WinGet batch upgrades, Task Scheduler XML building, and IPC-ready
//! Health Check reporting.

pub mod ai_storage;
pub mod browsers;
pub mod cleaner;
pub mod context_menu;
pub mod disk_analyzer;
pub mod disk_health;
pub mod duplicates;
pub mod error;
pub mod memory_cleaner;
pub mod models;
pub mod optimizer;
pub mod pipeline;
pub mod progress;
pub mod recycle_bin;
pub mod rules;
pub mod safety;
pub mod scheduler_helper;
pub mod social;
pub mod startup;
pub mod storage;
pub mod system_tools;
pub mod uninstaller;
pub mod winget;

pub use ai_storage::{
    analyze_ai_model_space, detect_model_format, scan_ai_caches, AiCacheEntry, AiCacheReport,
    AiModelFileEntry, AiModelFormat, AiModelGroupSummary, AiModelSpaceReport, AiStorageScanOptions,
    AiToolKind,
};
pub use browsers::{
    detect_browser_running_status, inspect_chromium_profile, BrowserInspector, BrowserKind,
    BrowserProcessInspector, BrowserRunningStatus, DefaultBrowserInspector, ExtensionInfo,
    MockBrowserProcessInspector,
};
pub use cleaner::{
    clean_registry_orphans_with_backup, default_orphan_metadata, encode_reg_backup_utf16le_bom,
    escape_reg_text, execute_clean_with_deleter, execute_clean_with_options,
    execute_clean_with_progress, export_reg_backup, is_file_locked, is_windows_update_active,
    scan_registry_orphans, scan_registry_orphans_with_env, scan_rules,
    scan_rules_filtered_with_progress, scan_rules_with_env, scan_rules_with_progress,
    CleanExecutionReport, CleanScanSummary, CleanerOptions, FileCleanOutcome, FileCleanOutcomeKind,
    FileDeleter, MatchedFile, MockRegistryOrphanBackend, NoopDryRunDeleter, RecycleBinDeleter,
    RegistryBackupValue, RegistryCleanReport, RegistryOrphanBackend, RegistryOrphanEntry,
    RegistryScanScope, RuleScanReport, ScopedPermanentDeleter, SkippedEntry,
};
pub use context_menu::{
    classify_verb_activation_targets, compute_global_block_state, evaluate_shell_verb_state,
    evaluate_shell_verb_visibility, evaluate_shellex_state, expand_env_vars_with,
    get_win11_classic_menu_status, is_allowlisted_classic_subkey, is_allowlisted_shell_new_subkey,
    is_protected_classic_clsid, is_protected_classic_verb, is_protected_shell_new,
    is_win11_build_number, make_classic_item_id, notify_shell_assoc_changed, parse_icon_location,
    parse_icon_location_with, read_pe_version_metadata, resolve_indirect_string,
    score_display_name_candidate, select_best_display_name, set_win11_classic_menu_enabled,
    strip_mnemonic_markers, validate_clsid_for_blocking, BlockedClsidEntry, ClassicEntryKind,
    ContextMenuBackend, ContextMenuClassicItem, ContextMenuHiveScope, ContextMenuInventory,
    ContextMenuPhysicalTarget, ContextMenuScope, DisplayNameCandidate, DisplayNameSource,
    GlobalBlockState, MockContextMenuBackend, PeVersionMeta, ShellNewItem, VerbActivationTarget,
    VerbDisableState, VerbVisibilityEvaluation, Win11ClassicMenuStatus, BLOCKED_SHELL_EXT_SUBKEY,
    MIN_TRUSTED_DISPLAY_NAME_SCORE, SHELL_NEW_TRIGGER_VALUES, VELOCITY_HIDE_VALUE,
    WIN11_CLASSIC_MENU_CLSID_SUBKEY, WIN11_CLASSIC_MENU_INPROC_SUBKEY, WIN11_MIN_BUILD_NUMBER,
};
pub use disk_analyzer::{
    aggregate_mft_records, aggregate_mft_records_with_cancel, aggregate_mft_records_with_tree,
    analyze_disk, analyze_disk_with_mft_result, analyze_disk_with_progress, analyze_disk_with_tree,
    classify_top_file_entry, decode_data_runs, diff_disk_snapshots, list_local_drives,
    load_disk_snapshot, parse_mft_file_record, save_disk_snapshot_atomic, DataRun, DiskDiffEntry,
    DiskDiffReport, DiskFallbackKind, DiskFileEntry, DiskFileSummary, DiskNodeSummary,
    DiskScanEngineKind, DiskScanOptions, DiskScanReport, DiskSnapshot, DiskTreeChildrenPage,
    DiskTreeNode, DiskTreeSession, LocalDriveInfo, ParsedMftRecord, DISK_SNAPSHOT_SCHEMA_VERSION,
};
pub use disk_health::{
    compute_disk_deltas, compute_disk_uid, evaluate_disk_health_level,
    format_disk_health_text_report, inspect_disks_health, load_disk_health_ledger,
    parse_nvme_extended_health, parse_nvme_health_log, parse_sata_smart_attributes,
    parse_sata_smart_table, record_disk_health_snapshots, save_disk_health_ledger,
    set_disk_tbw_budget, DiskBusKind, DiskDeltaInterval, DiskHealthLedger, DiskHealthLevel,
    DiskHealthReport, DiskHealthSnapshot, DiskHealthTelemetryStatus, DiskLedgerRecord,
    NvmeCriticalWarnings, NvmeExtendedHealth, NvmeHealthLogParsed, PhysicalDiskHealth,
    SataSmartParsed, SmartAttributeRow, SmartAttributeStatus, AUTO_SNAPSHOT_MIN_COOLDOWN_SECS,
};
pub use duplicates::{
    find_duplicates, find_duplicates_with_progress, is_cloud_placeholder_attributes,
    DuplicateFileEntry, DuplicateGroup, DuplicateScanOptions, DuplicateScanReport, DuplicateSkip,
    FileIdentity, KeepStrategy,
};
pub use error::{CoreError, CoreResult};
pub use memory_cleaner::{
    compute_reclaimed_bytes, parse_system_pagefile_info, resolve_pagefile_fallback,
    MemoryCleanOptions, MemoryCleanReport, MemoryCleanerBackend, MemorySnapshot,
    MockMemoryCleanerBackend,
};
pub use models::{
    format_bytes_human, format_utc_iso8601, unix_timestamp_secs, DeleteStrategy, HealthCategory,
    HealthCheckBreakdownEntry, HealthCheckItem, HealthCheckReport, RegistryHive, RegistryView,
    RiskLevel, RiskTier, RuleCategory, ServiceStartType, SkipReason, StartupSourceKind,
};
pub use optimizer::{
    apply_profile, build_optimizer_app_cards, builtin_default_profiles, compute_process_metrics,
    group_startup_items, load_active_sleep_snapshots, load_optimizer_exclusions, load_snapshot,
    optimizer_exclusions_path, rollback_snapshot, sample_processes_once,
    sample_processes_once_cancellable, save_optimizer_exclusions_atomic, save_snapshot_atomic,
    sleep_optimizer_app, wake_all_optimizer_apps, wake_optimizer_app, wake_optimizer_app_card,
    AppGroup, AppSleepReport, ApplyItemOutcome, ApplyProfileReport, ImpactLevel, InstalledAppHint,
    MockProcessSampler, OptimizerAppCard, OptimizerAppStatus, OptimizerExclusions, ProcessMetric,
    ProcessSampler, ProfileAction, ProfileRule, RawProcessSample, RollbackItemOutcome,
    RollbackReport, SceneProfile, SceneProfileKind, SleepingSource, SnapshotEntry, StateSnapshot,
    APP_SLEEP_PROFILE_PREFIX, OPTIMIZER_EXCLUSIONS_FILENAME, SNAPSHOT_SCHEMA_VERSION,
};
pub use pipeline::{
    run_health_check, run_health_check_owned, run_health_check_with_progress, HealthCheckConfig,
    HealthCheckDeps, OwnedHealthCheckDeps,
};
pub use progress::{
    progress_reporter_fn, CancelToken, ClosureProgressReporter, NoopProgressReporter,
    ProgressEvent, ProgressReporter, ProgressStage,
};
pub use recycle_bin::{
    empty_recycle_bin, inspect_recycle_bin, validate_recycle_bin_drive_root,
    RecycleBinDriveSummary, RecycleBinEmptyReport, RecycleBinSummary,
};
pub use rules::{
    matches_glob, validate_rule, CleanRule, RuleEngine, RuleSet, DEFAULT_RULES_JSON,
    RULES_SCHEMA_VERSION,
};
pub use safety::{
    expand_env_path, expand_env_path_with, is_allowlisted_system_cache_path,
    is_disallowed_reparse_point, is_protected_ai_model_weight, is_protected_chat_database,
    is_protected_path, is_protected_path_with, is_protected_service, is_protected_startup, is_protected_system_dir,
    is_protected_task, is_protected_task_with_command, normalize_windows_like_path,
    validate_deletable_target, validate_deletable_target_with,
    validate_existing_file_for_deletion_with, EnvProvider, MapEnvProvider, SafetyContext,
    SystemEnvProvider, ALLOWED_ENV_VARS, IO_REPARSE_TAG_AF_UNIX, IO_REPARSE_TAG_WOF,
    is_af_unix_socket_file,
};
pub use scheduler_helper::{
    build_task_xml, encode_task_xml_utf16le_bom, extract_skip_uac_task_exe_path,
    generate_skip_uac_task_xml, validate_task_spec, xml_escape, RunLevel, ScheduledTaskSpec,
    TaskScheduleTrigger, Weekday, SKIP_UAC_LAUNCH_ARG, SKIP_UAC_TASK_NAME,
};
pub use social::{
    parse_qq_user_data_info_ini, resolve_wechat_save_path, scan_social_data, MockSocialDataLocator,
    SocialAppKind, SocialAppRoots, SocialAppSummary, SocialDataLocator, SocialItemCategory,
    SocialItemDisposition, SocialScanEntry, SocialScanReport,
};
pub use startup::{
    assert_mutable_startup_item, beautify_uwp_display_name, classify_shell_menu_scope,
    decode_startup_approved, decode_uwp_startup_state, deduplicate_startup_items,
    encode_startup_approved, encode_uwp_startup_state, extract_executable_from_command,
    extract_executable_from_command_with, is_protected_shell_verb, is_protected_uwp_package,
    is_third_party_service_path, is_third_party_service_path_with, is_uwp_startup_item,
    make_uwp_startup_id, parse_uwp_startup_id, toggle_clsid_disabled, MockStartupBackend,
    ShellMenuLocation, ShellMenuScope, StartupApprovedState, StartupBackend, StartupItem,
    UwpStartupStateInfo, SERVICE_DELAYED_AUTO_START_SENTINEL, STANDARD_RUN_LOCATIONS,
    STANDARD_SHELL_MENU_LOCATIONS, STANDARD_STARTUP_FOLDERS, UWP_STARTUP_ID_PREFIX,
    UWP_STARTUP_STATE_DISABLED, UWP_STARTUP_STATE_DISABLED_BY_POLICY,
    UWP_STARTUP_STATE_DISABLED_BY_USER, UWP_STARTUP_STATE_ENABLED,
    UWP_STARTUP_STATE_ENABLED_BY_POLICY, UWP_SYSTEM_APP_DATA_SUBKEY,
};
pub use storage::{
    atomic_write_bytes, inspect_backup_storage, is_search_db_backup_filename,
    purge_backup_storage, resolve_app_paths, resolve_current_app_paths, AppPaths,
    BackupCategorySummary, BackupPurgeReport, BackupPurgeScope, BackupStorageSummary,
    StorageMode, PORTABLE_MARKER_DOT, PORTABLE_MARKER_JSON,
};
pub use system_tools::{
    analyze_old_drivers, analyze_winsxs_component_store, build_driver_delete_command,
    build_driver_export_command, clean_winsxs_component_store, decode_windows_console_bytes,
    decode_windows_console_output, disable_this_pc_entries_with_backup,
    inspect_hibernation_status, inspect_legacy_windows_installations, inspect_windows_search_db,
    invalidate_cached_winsxs_analysis, is_critical_driver_class, is_critical_driver_class_guid,
    is_protected_this_pc_clsid, is_system_this_pc_entry, is_valid_braced_guid,
    is_valid_oem_inf_name, is_valid_search_db_path_with, load_cached_winsxs_analysis,
    parse_dism_component_store_output, parse_dism_progress_percent, parse_pnputil_active_drivers,
    parse_pnputil_drivers, probe_locked_file_size, rebuild_windows_search_index,
    rebuild_windows_search_index_with_env, rebuild_windows_search_index_with_options,
    resolve_this_pc_display_name, restore_backed_up_driver, save_cached_winsxs_analysis,
    set_hibernation_enabled, try_build_driver_delete_command, try_build_driver_export_command,
    DriverAnalysisReport, DriverPackageInfo, HibernationStatus, HibernationToggleReport,
    LegacyWindowsDirEntry, LegacyWindowsReport, MockPnpUtilRunner, MockThisPcNamespaceBackend,
    OldDriverCandidate, PnpUtilRunner, SearchDbAccessStatus, SearchDbKind, SearchDbStatus,
    SearchIndexRebuildBackend, SearchIndexRebuildOptions, SearchIndexRebuildReport,
    SystemCommandSpec, ThisPcAlternateViewBackup, ThisPcDisableReport, ThisPcNamespaceBackend,
    ThisPcNamespaceEntry, WinSxSAnalysisReport, WinSxSCleanReport,
    DEFAULT_SEARCH_DB_BLOAT_THRESHOLD_BYTES, PROTECTED_THIS_PC_CLSIDS, WINSXS_CACHE_TTL_SECS,
};
pub use uninstaller::{
    build_uninstall_invocation, classify_uninstall_exit_code,
    clean_post_uninstall_leftovers_with_backup, compress_msi_guid, deduplicate_installed_apps,
    detect_installer_type, detect_installer_type_from_binary, detect_installer_type_from_bytes,
    execute_uninstall_and_wait, execute_uninstall_invocation_and_wait, extract_lnk_target_path,
    normalize_app_name_tokens, normalize_publisher_name, preview_leftovers,
    preview_leftovers_with_env, remove_broken_uninstall_entry_with_backup,
    scan_post_uninstall_leftovers, split_windows_command_line,
    split_windows_command_line_with_env, DeepFileLeftover, DeepFileLeftoverKind,
    DeepLeftoverCleanReport, DeepLeftoverScanReport, DeepRegistryLeftover,
    DeepRegistryLeftoverKind, DeepRegistrySubkeyBackup, InstalledApp, InstallerType,
    LeftoverCandidate, LeftoverConfidence, LeftoverEvidenceKind, LeftoverKind,
    MockPostUninstallRegistryScanner, MockUninstallBackend, PostUninstallRegistryScanner,
    UninstallBackend, UninstallExecOptions, UninstallExitClassification, UninstallInvocation,
    UninstallWaitOutcome, ERROR_CANCELLED_CODE, ERROR_ELEVATION_REQUIRED_CODE,
    ERROR_INSTALL_ALREADY_RUNNING_CODE, ERROR_INSTALL_USEREXIT_CODE,
};
pub use winget::{
    build_upgrade_list_command, build_upgrade_package_command, compare_loose_versions,
    list_available_upgrades, list_available_upgrades_cancellable, parse_winget_stream_line,
    parse_winget_upgrade_output, read_pe_file_version, reconcile_winget_upgrade_versions,
    run_batch_upgrades, run_batch_upgrades_cancellable, BatchUpgradeReport, MockWinGetRunner,
    PackageUpgradeOutcome, PackageUpgradeStatus, SystemWinGetRunner, WinGetCommandSpec,
    WinGetRawOutput, WinGetRunner, WinGetUpgradeItem, WinGetUpgradeReport, WingetStreamStage,
    WINGET_EXIT_NO_APPLICABLE_UPGRADE, WINGET_EXIT_NO_UPDATES, WINGET_EXIT_REBOOT_REQUIRED,
};

#[cfg(windows)]
pub use browsers::WindowsBrowserProcessInspector;
#[cfg(windows)]
pub use cleaner::WindowsRegistryOrphanBackend;
#[cfg(windows)]
pub use context_menu::WindowsContextMenuBackend;
#[cfg(windows)]
pub use memory_cleaner::WindowsMemoryCleanerBackend;
#[cfg(windows)]
pub use optimizer::WindowsProcessSampler;
#[cfg(windows)]
pub use social::WindowsSocialDataLocator;
#[cfg(windows)]
pub use startup::WindowsStartupBackend;
#[cfg(windows)]
pub use system_tools::{
    SystemPnpUtilRunner, WindowsSearchIndexRebuildBackend, WindowsThisPcNamespaceBackend,
};
#[cfg(windows)]
pub use uninstaller::{WindowsPostUninstallRegistryScanner, WindowsUninstallBackend};
