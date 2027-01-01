// TypeScript DTO contracts strictly aligned with crates/rcleaner_core serde definitions.

// ---------------------------------------------------------------------------
// Navigation
// ---------------------------------------------------------------------------

export type NavRoute =
  | 'health'
  | 'custom_clean'
  | 'optimizer'
  | 'memory'
  | 'startup'
  | 'disk'
  | 'disk_health'
  | 'duplicates'
  | 'uninstaller'
  | 'context_menu'
  | 'updater'
  | 'system_tools'
  | 'settings';

export type CustomCleanTab = 'system_ai' | 'browser' | 'social' | 'registry';

// ---------------------------------------------------------------------------
// Core Models (models.rs)
// ---------------------------------------------------------------------------

export type RiskLevel = 'low' | 'medium' | 'high' | 'protected';

export type RiskTier = 'safe' | 'moderate' | 'caution';

export type DeleteStrategy = 'dry_run' | 'recycle_bin' | 'permanent';

export type RuleCategory =
  | 'system_temp'
  | 'system_logs'
  | 'memory_dumps'
  | 'browser_cache'
  | 'ai_tool_cache'
  | 'custom';

export type SkipReason =
  | 'locked'
  | 'permission_denied'
  | 'protected_path'
  | 'unsafe_path'
  | 'missing_target'
  | 'not_a_file'
  | 'symlink_or_reparse_point'
  | 'cloud_placeholder'
  | { io_error: string };

export type StartupSourceKind =
  | 'registry_run'
  | 'registry_run_once'
  | 'startup_folder'
  | 'scheduled_task'
  | 'service'
  | 'shell_context_menu';

export type ShellMenuScope =
  | 'file'
  | 'directory'
  | 'directory_background'
  | 'drive'
  | 'folder'
  | 'other';

export type RegistryHive = 'hkcu' | 'hklm' | 'hkcr';

export type RegistryView = 'wow64_64' | 'wow64_32';

export type ServiceStartType =
  | 'boot'
  | 'system'
  | 'automatic'
  | 'automatic_delayed'
  | 'manual'
  | 'disabled'
  | { unknown: number };

export type HealthCategory =
  | 'junk_cleanup'
  | 'social_cleanup'
  | 'ai_cache_cleanup'
  | 'browser_extension'
  | 'startup_optimization'
  | 'process_snapshot'
  | 'system_maintenance'
  | 'software_update';

export interface HealthCheckBreakdownEntry {
  label: string;
  bytes: number;
  file_count: number;
  sample_paths: string[];
}

export interface HealthCheckItem {
  id: string;
  category: HealthCategory;
  title: string;
  detail: string;
  reclaimable_bytes: number;
  risk: RiskLevel;
  risk_tier: RiskTier;
  allow_select_all: boolean;
  selectable: boolean;
  default_selected: boolean;
  impact_note?: string;
  breakdown?: HealthCheckBreakdownEntry[];
}

export interface HealthCheckReport {
  generated_at_unix_secs: number;
  generated_at_utc: string;
  total_reclaimable_bytes: number;
  social_reclaimable_bytes: number;
  ai_cache_reclaimable_bytes: number;
  windows_search_db_bytes: number | null;
  outdated_driver_count: number;
  total_startup_items: number;
  total_app_groups: number;
  total_extensions: number;
  total_outdated_packages: number;
  items: HealthCheckItem[];
  warnings: string[];
  cleanable_rule_files?: Record<string, string[]>;
  safe_reclaimable_bytes: number;
  running_browsers: BrowserRunningStatus[];
}

// ---------------------------------------------------------------------------
// Progress & Events (progress.rs + frozen Tauri event)
// ---------------------------------------------------------------------------

export type ProgressStage =
  | 'cleaner_scan'
  | 'cleaner_execute'
  | 'registry_orphan_scan'
  | 'registry_orphan_clean'
  | 'duplicate_walk'
  | 'duplicate_partial_hash'
  | 'duplicate_full_hash'
  | 'social_scan'
  | 'ai_storage_scan'
  | 'disk_mft_scan'
  | 'disk_fast_walk'
  | 'system_tools_scan'
  | 'win_get_batch_upgrade'
  | 'health_check';

export interface ProgressEvent {
  stage: ProgressStage;
  processed_items: number;
  estimated_total_items: number | null;
  scanned_bytes: number;
  current_path_summary: string | null;
}

export interface TaskProgressPayload {
  task_id: string;
  stage: ProgressStage;
  processed: number;
  total_estimate: number | null;
  scanned_bytes: number;
  current_path: string | null;
}

// ---------------------------------------------------------------------------
// Storage & Scheduler XML (storage.rs, scheduler_helper.rs)
// ---------------------------------------------------------------------------

export type StorageMode = 'portable' | 'standard';

export interface AppPaths {
  mode: StorageMode;
  root_dir: string;
  config_path: string;
  custom_rules_dir: string;
  optimizer_snapshots_dir: string;
  disk_snapshots_dir: string;
  reg_backups_dir: string;
  driver_backups_dir?: string;
}

// ---------------------------------------------------------------------------
// Cleaner & Registry (cleaner.rs)
// ---------------------------------------------------------------------------

export interface MatchedFile {
  rule_id: string;
  path: string;
  size_bytes: number;
  modified_unix_secs: number | null;
}

export interface SkippedEntry {
  rule_id: string;
  path: string;
  reason: SkipReason;
  detail: string;
}

export interface CoreErrorPayload {
  code: string;
  message: string;
  retryable: boolean;
  details: Record<string, unknown> | null;
}

export interface PrivilegeStatus {
  is_elevated: boolean;
  integrity_level: string;
}

export interface RuleScanReport {
  rule_id: string;
  rule_name: string;
  category: RuleCategory;
  risk: RiskLevel;
  risk_tier: RiskTier;
  risk_note: string;
  allow_select_all: boolean;
  default_selected: boolean;
  matched_files: MatchedFile[];
  skipped: SkippedEntry[];
  total_bytes: number;
}

export interface CleanScanSummary {
  reports: RuleScanReport[];
  total_files: number;
  total_bytes: number;
  total_skipped: number;
}

export interface CleanerOptions {
  strategy: DeleteStrategy;
  include_disabled_rules: boolean;
  allow_caution: boolean;
}

export type FileCleanOutcomeKind =
  | 'deleted'
  | 'not_immediately_completed'
  | 'skipped_protected'
  | 'failed';

export interface FileCleanOutcome {
  rule_id: string;
  path: string;
  size_bytes: number;
  kind: FileCleanOutcomeKind;
  reason: SkipReason | null;
  detail: string;
}

export interface CleanExecutionReport {
  strategy: DeleteStrategy;
  planned_files: number;
  planned_bytes: number;
  deleted_files: number;
  not_immediately_completed_files: number;
  skipped_protected_files: number;
  failed_files: number;
  freed_bytes: number;
  outcomes: FileCleanOutcome[];
  skipped: SkippedEntry[];
}

export type RegistryScanScope = 'mui_cache' | 'app_paths' | 'shared_dlls';

export type RegistryBackupValue =
  | { type: 'string'; value: string }
  | { type: 'expand_string'; value: string }
  | { type: 'multi_string'; value: string[] }
  | { type: 'dword'; value: number }
  | { type: 'qword'; value: number }
  | { type: 'binary'; value: number[] };

export interface DeepRegistrySubkeyBackup {
  relative_subkey: string;
  values: Array<[string | null, RegistryBackupValue]>;
}

export interface RegistryOrphanEntry {
  scope: RegistryScanScope;
  hive: RegistryHive;
  view: RegistryView;
  subkey: string;
  value_name: string | null;
  referenced_path: string;
  backup_value: RegistryBackupValue;
  reason: string;
  source_label_zh: string;
  reason_zh: string;
  risk_tier: RiskTier;
  companion_values: Array<[string, RegistryBackupValue]>;
}

export interface RegistryCleanReport {
  backup_path: string;
  backup_bytes: number;
  attempted_count: number;
  deleted_count: number;
  failed_count: number;
  errors: string[];
}

// ---------------------------------------------------------------------------
// Read-Only Browser Extensions (browsers.rs)
// ---------------------------------------------------------------------------

export type BrowserKind =
  | 'chrome'
  | 'edge'
  | 'brave'
  | { chromium_other: string };

export interface ExtensionInfo {
  browser: BrowserKind;
  id: string;
  name: string;
  version: string;
  enabled: boolean;
  disable_reasons: number;
  path: string;
  manifest_missing: boolean;
  warning: string | null;
}

export interface BrowserRunningStatus {
  browser: BrowserKind;
  is_running: boolean;
  matched_process_names: string[];
}

export interface BrowserInspectionReport {
  running_statuses: BrowserRunningStatus[];
  extensions: ExtensionInfo[];
  warnings: string[];
}

// ---------------------------------------------------------------------------
// Social Cleanup (social.rs)
// ---------------------------------------------------------------------------

export type SocialAppKind =
  | 'we_chat'
  | 'qq'
  | 'nt_qq'
  | 'telegram'
  | 'ding_talk'
  | 'feishu'
  | 'we_com';

export type SocialItemCategory =
  | 'temp_cache'
  | 'logs'
  | 'thumbnails'
  | 'received_images'
  | 'received_videos'
  | 'received_files'
  | 'chat_database';

export type SocialItemDisposition =
  | { kind: 'cleanable'; risk_tier: RiskTier }
  | { kind: 'locked_protected' };

export interface SocialScanEntry {
  app: SocialAppKind;
  category: SocialItemCategory;
  disposition: SocialItemDisposition;
  path: string;
  size_bytes: number;
  default_selected: boolean;
  allow_select_all: boolean;
  risk_note: string;
}

export interface SocialAppSummary {
  app: SocialAppKind;
  discovered_roots: string[];
  cleanable_bytes: number;
  caution_bytes: number;
  locked_protected_bytes: number;
  cleanable_file_count: number;
  locked_file_count: number;
}

export interface SocialScanReport {
  apps: SocialAppSummary[];
  cleanable_files: SocialScanEntry[];
  locked_entries: SocialScanEntry[];
  total_cleanable_bytes: number;
  total_safe_bytes: number;
  total_moderate_bytes: number;
  total_caution_bytes: number;
  total_locked_bytes: number;
  skipped_unsafe_count: number;
}

// ---------------------------------------------------------------------------
// AI Caches & Strictly Read-Only Model Weight Report (ai_storage.rs)
// ---------------------------------------------------------------------------

export type AiToolKind =
  | 'cursor'
  | 'claude'
  | 'codex'
  | 'windsurf'
  | 'lm_studio'
  | 'ollama'
  | 'antigravity'
  | 'hugging_face'
  | 'py_torch'
  | { custom: string };

export interface AiCacheEntry {
  tool: AiToolKind;
  path: string;
  size_bytes: number;
  risk_tier: RiskTier;
  default_selected: boolean;
  allow_select_all: boolean;
  risk_note: string;
}

export interface AiCacheReport {
  entries: AiCacheEntry[];
  total_bytes: number;
  safe_bytes: number;
  moderate_bytes: number;
  caution_bytes: number;
  skipped_unsafe_count: number;
}

export type AiModelFormat =
  | 'gguf'
  | 'safetensors'
  | 'onnx'
  | 'ckpt'
  | 'py_torch_pt'
  | 'py_torch_pth'
  | 'ollama_blob';

/** Strictly read-only descriptor — intentionally carries NO selection/deletion flags. */
export interface AiModelFileEntry {
  tool: AiToolKind;
  format: AiModelFormat;
  path: string;
  size_bytes: number;
}

/** Strictly read-only size rollup grouped by AI tool and root directory. */
export interface AiModelGroupSummary {
  tool: AiToolKind;
  root_dir: string;
  total_bytes: number;
  file_count: number;
}

/** Strictly read-only space report for local AI model weights. */
export interface AiModelSpaceReport {
  groups: AiModelGroupSummary[];
  bytes_by_format: Partial<Record<AiModelFormat, number>>;
  largest_files: AiModelFileEntry[];
  total_bytes: number;
  total_files: number;
}

// ---------------------------------------------------------------------------
// Startup & Explicit Scene Optimizer (startup/mod.rs, optimizer.rs)
// ---------------------------------------------------------------------------

export interface StartupItem {
  id: string;
  name: string;
  source: StartupSourceKind;
  command: string | null;
  executable_path: string | null;
  publisher: string | null;
  enabled: boolean;
  protected: boolean;
  hive: RegistryHive | null;
  view: RegistryView | null;
  location: string;
  service_start_type: ServiceStartType | null;
  raw_approved_bytes: number[] | null;
  delayed_auto_start_hint?: boolean;
  shell_menu_scope?: ShellMenuScope | null;
  icon_data_url?: string | null;
  friendly_name?: string;
}

export interface InstalledAppHint {
  display_name: string;
  publisher: string | null;
  install_location: string | null;
}

export interface AppGroup {
  id: string;
  name: string;
  publisher: string | null;
  install_root: string | null;
  items: StartupItem[];
  protected_count: number;
}

export interface ProcessMetric {
  pid: number;
  name: string;
  executable_path?: string | null;
  cpu_percent: number;
  working_set_bytes: number;
}

export type SceneProfileKind = 'game' | 'work' | 'default';

export type ProfileAction =
  | 'disable'
  | 'enable'
  | { set_service_start_type: ServiceStartType };

export interface ProfileRule {
  item_id: string;
  action: ProfileAction;
}

export interface SceneProfile {
  kind: SceneProfileKind;
  name: string;
  description: string;
  rules: ProfileRule[];
  rollback_on_partial_failure: boolean;
}

export interface SnapshotEntry {
  item: StartupItem;
  original_enabled: boolean;
  original_service_start_type: ServiceStartType | null;
  original_raw_approved_bytes: number[] | null;
}

export interface StateSnapshot {
  schema_version: number;
  snapshot_id: string;
  profile_kind: SceneProfileKind;
  profile_name?: string | null;
  created_at_unix_secs: number;
  entries: SnapshotEntry[];
}

export interface ApplyItemOutcome {
  item_id: string;
  succeeded: boolean;
  error: string | null;
}

export interface ApplyProfileReport {
  snapshot: StateSnapshot;
  outcomes: ApplyItemOutcome[];
  succeeded_count: number;
  failed_count: number;
  auto_rolled_back: boolean;
  rollback_report: RollbackReport | null;
}

export interface RollbackItemOutcome {
  item_id: string;
  succeeded: boolean;
  error: string | null;
}

export interface RollbackReport {
  snapshot_id: string;
  outcomes: RollbackItemOutcome[];
  restored_count: number;
  failed_count: number;
}

// ---------------------------------------------------------------------------
// Disk Analyzer & Snapshots (disk_analyzer.rs)
// ---------------------------------------------------------------------------

export type DiskScanEngineKind = 'ntfs_mft' | 'fast_parallel_walk';

export interface DiskScanOptions {
  root: string;
  prefer_mft: boolean;
  top_dirs: number;
  top_files: number;
  snapshot_depth: number;
  max_depth: number | null;
  max_entries: number | null;
}

export interface DiskNodeSummary {
  path: string;
  own_file_bytes: number;
  total_bytes: number;
  file_count: number;
  dir_count: number;
}

export interface DiskFileSummary {
  path: string;
  size_bytes: number;
  file_category?: string;
  risk_tier?: RiskTier;
  deletable?: boolean;
  protected_reason?: string | null;
}

export type DiskFileEntry = DiskFileSummary;

// ---------------------------------------------------------------------------
// Disk Health / S.M.A.R.T. (disk_health.rs)
// ---------------------------------------------------------------------------

export type DiskBusKind = 'nvme' | 'sata' | 'sas' | 'usb' | 'raid' | 'unknown';

export type DiskHealthTelemetryStatus =
  | 'ok'
  | 'permission_denied'
  | 'unsupported_controller'
  | 'read_error';

export type DiskHealthLevel = 'healthy' | 'warning' | 'critical' | 'unknown';

export interface NvmeCriticalWarnings {
  available_spare_below_threshold: boolean;
  temperature_exceeded: boolean;
  reliability_degraded: boolean;
  media_read_only: boolean;
  volatile_backup_failed: boolean;
  persistent_memory_read_only: boolean;
}

export type SmartAttributeStatus = 'ok' | 'warning' | 'critical' | 'unknown';

export interface SmartAttributeRow {
  id: number;
  id_hex: string;
  name: string;
  current: number;
  worst: number;
  threshold: number | null;
  raw_value: number;
  raw_hex: string;
  status: SmartAttributeStatus;
}

export interface NvmeExtendedHealth {
  host_read_commands: number;
  host_write_commands: number;
  controller_busy_minutes: number;
  warning_temp_time_minutes: number;
  critical_temp_time_minutes: number;
  temperature_sensors_celsius: number[];
  thermal_mgmt_t1_count: number;
  thermal_mgmt_t2_count: number;
  thermal_mgmt_t1_seconds: number;
  thermal_mgmt_t2_seconds: number;
}

export interface DiskHealthSnapshot {
  recorded_unix_secs: number;
  total_bytes_read: number | null;
  total_bytes_written: number | null;
  temperature_celsius: number | null;
  health_percent: number | null;
  power_on_hours: number | null;
  manual: boolean;
  note: string | null;
}

export interface DiskDeltaInterval {
  from_unix_secs: number;
  to_unix_secs: number;
  elapsed_secs: number;
  delta_read_bytes: number | null;
  delta_written_bytes: number | null;
  avg_read_bytes_per_hour: number | null;
  avg_written_bytes_per_hour: number | null;
  end_temperature_celsius: number | null;
  manual?: boolean;
  note: string | null;
}

export interface DiskLedgerViewRecord {
  disk_uid: string;
  model: string;
  tbw_budget_gb: number | null;
  snapshots: DiskHealthSnapshot[];
  deltas: DiskDeltaInterval[];
}

export interface DiskHealthLedgerView {
  schema_version: number;
  disks: DiskLedgerViewRecord[];
}

export interface PhysicalDiskHealth {
  disk_index: number;
  model: string;
  serial_number: string | null;
  firmware_revision: string | null;
  bus_type: DiskBusKind;
  capacity_bytes: number;
  drive_letters: string[];
  telemetry_status: DiskHealthTelemetryStatus;
  telemetry_note: string | null;
  health_level: DiskHealthLevel;
  health_percent: number | null;
  percentage_used: number | null;
  available_spare_percent: number | null;
  available_spare_threshold_percent: number | null;
  temperature_celsius: number | null;
  total_bytes_read: number | null;
  total_bytes_written: number | null;
  power_on_hours: number | null;
  power_cycles: number | null;
  unsafe_shutdowns: number | null;
  media_errors: number | null;
  error_log_entries: number | null;
  reallocated_sectors: number | null;
  pending_sectors: number | null;
  uncorrectable_sectors: number | null;
  critical_warnings: NvmeCriticalWarnings | null;
  disk_uid: string;
  nvme_extended: NvmeExtendedHealth | null;
  smart_attributes: SmartAttributeRow[];
}

export interface DiskHealthReport {
  disks: PhysicalDiskHealth[];
  elevated_required_any: boolean;
}

export interface DiskHealthSyncResult {
  report: DiskHealthReport;
  ledger: DiskHealthLedgerView;
}

export interface DiskSnapshot {
  schema_version: number;
  volume_root: string;
  captured_at_unix_secs: number;
  captured_at_utc: string;
  total_bytes: number;
  dir_sizes: Record<string, number>;
}

export type DiskFallbackKind =
  | 'permission_denied'
  | 'not_ntfs'
  | 'subdirectory'
  | 'mft_cross_check'
  | 'mft_error';

export interface DiskScanReport {
  root: string;
  engine: DiskScanEngineKind;
  fallback_reason: string | null;
  fallback_kind?: DiskFallbackKind | null;
  truncated: boolean;
  elapsed_ms: number;
  total_bytes: number;
  total_files: number;
  total_dirs: number;
  top_dirs: DiskNodeSummary[];
  top_files: DiskFileSummary[];
  snapshot: DiskSnapshot;
}

export interface DiskDiffEntry {
  path: string;
  old_bytes: number;
  new_bytes: number;
  delta_bytes: number;
}

export interface DiskDiffReport {
  net_delta_bytes: number;
  top_grown: DiskDiffEntry[];
  top_shrunk: DiskDiffEntry[];
  added_dirs: DiskDiffEntry[];
  removed_dirs: DiskDiffEntry[];
}

export interface DiskSnapshotRecord {
  id: string;
  label: string;
  file_path: string;
  snapshot: DiskSnapshot;
}

// ---------------------------------------------------------------------------
// Duplicate Finder (duplicates.rs)
// ---------------------------------------------------------------------------

export type KeepStrategy = 'keep_newest' | 'keep_oldest' | 'keep_shortest_path';

export interface DuplicateScanOptions {
  roots: string[];
  min_size_bytes: number;
  partial_chunk_bytes: number;
  skip_protected_system_dirs: boolean;
  keep_strategy: KeepStrategy;
}

export interface FileIdentity {
  volume_serial: number;
  file_index: number;
}

export interface DuplicateFileEntry {
  path: string;
  size_bytes: number;
  modified_unix_secs: number;
  identity: FileIdentity | null;
  recommended_keep: boolean;
}

export interface DuplicateGroup {
  blake3_hash: string;
  size_bytes: number;
  wasted_bytes: number;
  files: DuplicateFileEntry[];
}

export interface DuplicateSkip {
  path: string;
  reason: SkipReason;
  detail: string;
}

export interface DuplicateScanReport {
  groups: DuplicateGroup[];
  scanned_files: number;
  skipped_hardlinks: number;
  skipped_cloud_placeholders: number;
  total_wasted_bytes: number;
  skipped: DuplicateSkip[];
}

// ---------------------------------------------------------------------------
// Uninstaller (uninstaller.rs)
// ---------------------------------------------------------------------------

export type LeftoverEvidenceKind =
  | 'install_location'
  | 'inferred_install_dir'
  | 'broken_shortcut'
  | 'publisher_and_app'
  | 'app_name_match'
  | 'uninstall_registry'
  | 'startup_run'
  | 'app_paths'
  | 'mui_cache'
  | 'app_compat';

export type InstallerType =
  | 'msi'
  | 'inno_setup'
  | 'nsis'
  | 'burn'
  | 'squirrel'
  | 'install_shield'
  | 'seven_zip_sfx'
  | 'unknown';

export interface InstalledApp {
  id: string;
  display_name: string;
  display_version: string | null;
  publisher: string | null;
  install_location: string | null;
  uninstall_string: string | null;
  quiet_uninstall_string: string | null;
  installer_type: InstallerType;
  hive: RegistryHive;
  view: RegistryView;
  estimated_size_kb: number | null;
  display_icon?: string | null;
  install_date?: string | null;
  install_date_unix?: number | null;
  is_broken?: boolean;
  install_location_inferred?: boolean;
  is_windows_installer?: boolean;
  url_info_about?: string | null;
  icon_data_url?: string | null;
}

export interface UninstallWaitOutcome {
  exited: boolean;
  exit_code: number | null;
  used_job_object: boolean;
  used_elevated_runas: boolean;
  msi_busy_retries: number;
  cancelled: boolean;
  terminated_on_cancel: boolean;
}

export type LeftoverKind =
  | 'install_directory'
  | 'app_cache'
  | 'user_config'
  | 'user_documents';

export interface LeftoverCandidate {
  path: string;
  kind: LeftoverKind;
  recommended_delete: boolean;
  reason: string;
}

export interface UninstallInvocation {
  program: string;
  args: string[];
  is_quiet: boolean;
  installer_type: InstallerType;
  used_quiet_string: boolean;
}

export interface UninstallExecutionReport {
  app_id: string;
  invocation: UninstallInvocation;
  exit_code: number | null;
  succeeded: boolean;
  detail: string;
}

// ---------------------------------------------------------------------------
// WinGet Updater (winget.rs)
// ---------------------------------------------------------------------------

export type PackageUpgradeStatus =
  | 'succeeded'
  | 'failed'
  | 'skipped'
  | 'cancelled';

export interface PackageUpgradeOutcome {
  package_id: string;
  status: PackageUpgradeStatus;
  exit_code: number | null;
  detail: string;
}

export interface BatchUpgradeReport {
  outcomes: PackageUpgradeOutcome[];
  succeeded_count: number;
  failed_count: number;
  skipped_count: number;
  cancelled_count: number;
}

export interface WinGetUpgradeItem {
  name: string;
  id: string;
  current_version: string;
  available_version: string;
  source: string | null;
  detected_real_version?: string | null;
  version_mismatch_note?: string | null;
  icon_data_url?: string | null;
}

export interface WinGetUpgradeReport {
  items: WinGetUpgradeItem[];
  raw_line_count: number;
  exit_code: number;
  suppressed_up_to_date_count?: number;
}

// ---------------------------------------------------------------------------
// Native Recycle Bin (recycle_bin.rs)
// ---------------------------------------------------------------------------

export interface RecycleBinDriveSummary {
  drive_root: string;
  item_count: number;
  total_bytes: number;
}

export interface RecycleBinSummary {
  total_items: number;
  total_bytes: number;
  drives: RecycleBinDriveSummary[];
}

export interface RecycleBinEmptyReport {
  freed_bytes: number;
  emptied_items: number;
  drive_root: string | null;
  already_empty: boolean;
}

// ---------------------------------------------------------------------------
// Offline System Tools (system_tools.rs)
// ---------------------------------------------------------------------------

export interface SystemCommandSpec {
  program: string;
  args: string[];
}

export interface DriverPackageInfo {
  published_name: string;
  original_name: string;
  provider_name: string;
  class_name: string;
  class_guid?: string | null;
  driver_version_raw: string;
  version_tuple: number[];
  is_active: boolean;
  is_critical_class: boolean;
  estimated_bytes?: number;
  driver_store_dir?: string | null;
}

export interface DriverBackupEntry {
  name: string;
  inf_path: string;
  backup_dir: string;
  total_bytes: number;
  modified_unix_secs: number;
}

export interface HibernationStatus {
  enabled: boolean;
  hiberfil_exists: boolean;
  hiberfil_path: string;
  hiberfil_bytes: number;
  hiber_type_percent: number | null;
}

export interface HibernationToggleReport {
  enabled: boolean;
  before_bytes: number;
  after_bytes: number;
  freed_bytes: number;
}

export interface WinSxSAnalysisReport {
  component_store_bytes: number;
  shared_with_windows_bytes: number;
  backups_and_disabled_bytes: number;
  cache_and_temp_bytes: number;
  reclaimable_packages: number;
  cleanup_recommended: boolean;
  analyzed_unix_secs: number;
}

export interface WinSxSCleanReport {
  reset_base: boolean;
  completed: boolean;
  summary: string;
}

export interface LegacyWindowsDirEntry {
  name: string;
  path: string;
  total_bytes: number;
  file_count: number;
}

export interface LegacyWindowsReport {
  system_drive: string;
  entries: LegacyWindowsDirEntry[];
  total_bytes: number;
}

export interface OldDriverCandidate {
  package: DriverPackageInfo;
  superseded_by: string;
  export_command: SystemCommandSpec;
  delete_command: SystemCommandSpec;
}

export interface DriverAnalysisReport {
  total_drivers: number;
  active_driver_names: string[];
  all_drivers: DriverPackageInfo[];
  old_candidates: OldDriverCandidate[];
  warnings: string[];
}

export interface DriverCleanupOutcome {
  published_name: string;
  backup_dir: string;
  export_command: SystemCommandSpec;
  delete_command: SystemCommandSpec;
  exported: boolean;
  deleted: boolean;
  detail: string;
}

export type SearchDbAccessStatus =
  | 'accessible'
  | 'requires_elevation'
  | 'not_found'
  | 'error';

export type SearchDbKind = 'windows_db' | 'windows_edb' | 'none';

export interface SearchDbStatus {
  path: string;
  exists: boolean;
  size_bytes: number;
  threshold_bytes: number;
  is_bloated: boolean;
  requires_elevation: boolean;
  access_status: SearchDbAccessStatus;
  db_kind: SearchDbKind;
  detail: string | null;
  stale_backup_bytes?: number;
  stale_backup_count?: number;
}

export interface SearchIndexRebuildReport {
  original_path: string;
  backup_path: string;
  rebuilt: boolean;
  service_restarted: boolean;
  error: string | null;
  backup_deleted?: boolean;
  backup_freed_bytes?: number;
}

export interface ThisPcAlternateViewBackup {
  view: RegistryView;
  backup_values: Array<[string | null, RegistryBackupValue]>;
  backup_subkeys: DeepRegistrySubkeyBackup[];
}

export interface ThisPcNamespaceEntry {
  hive: RegistryHive;
  view: RegistryView;
  subkey: string;
  clsid: string;
  display_name: string;
  protected: boolean;
  backup_values: Array<[string | null, RegistryBackupValue]>;
  backup_subkeys?: DeepRegistrySubkeyBackup[];
  alternate_views?: RegistryView[];
  alternate_view_backups?: ThisPcAlternateViewBackup[];
}

export interface ThisPcDisableReport {
  backup_path: string;
  backup_bytes: number;
  disabled_count: number;
  failed_count: number;
  errors: string[];
}

// ---------------------------------------------------------------------------
// v0.2.0 Combined Scans, Minimalist Optimizer & Interactive Disk Tree DTOs
// ---------------------------------------------------------------------------

export interface SystemAndAiScanResult {
  clean_summary: CleanScanSummary;
  ai_cache_report: AiCacheReport;
}

export interface BrowserCachesScanResult {
  clean_summary: CleanScanSummary;
  browser_report: BrowserInspectionReport;
}

export type ImpactLevel = 'high' | 'medium' | 'low';

export type OptimizerAppStatus = 'active' | 'sleeping' | 'excluded';

export type SleepingSource = 'r_cleaner' | 'external';

export interface OptimizerBackgroundItem {
  id: string;
  name: string;
  source: StartupSourceKind;
  enabled: boolean;
  location: string;
}

export interface OptimizerAppViewCard {
  app_id: string;
  display_name: string;
  publisher: string | null;
  executable_path: string | null;
  impact_level: ImpactLevel;
  impact_score?: number;
  impact_reasons?: string[];
  status: OptimizerAppStatus;
  sleeping_source?: SleepingSource | null;
  item_ids: string[];
  enabled_item_count: number;
  total_item_count: number;
  running_process_count: number;
  working_set_bytes: number;
  cpu_percent: number;
  active_snapshot_id: string | null;
  icon_data_url: string | null;
  manual_only_services?: boolean;
  background_items: OptimizerBackgroundItem[];
}

export interface OptimizerAppsView {
  active: OptimizerAppViewCard[];
  sleeping: OptimizerAppViewCard[];
  excluded: OptimizerAppViewCard[];
  total_third_party: number;
}

export interface AppSleepReport {
  app_id: string;
  display_name: string;
  snapshot_id: string;
  snapshot_path: string;
  slept_count: number;
  failed_items: Array<[string, string]>;
}

export interface OptimizerExclusions {
  excluded_app_ids: string[];
}

export interface LocalDriveInfo {
  root_path: string;
  volume_label: string;
  file_system: string;
  total_bytes: number;
  free_bytes: number;
  used_bytes: number;
  used_percent: number;
  is_ntfs: boolean;
  is_fixed: boolean;
}

export interface DiskTreeNode {
  path: string;
  name: string;
  is_dir: boolean;
  total_bytes: number;
  self_bytes: number;
  file_count: number;
  dir_count: number;
  share_percent: number;
  has_children: boolean;
  is_protected: boolean;
}

export interface DiskTreeChildrenPage {
  current_path: string;
  parent_path: string | null;
  breadcrumbs: Array<[string, string]>;
  total_children: number;
  nodes: DiskTreeNode[];
}

export interface DiskAnalyzeResult {
  scan_id: string;
  report: DiskScanReport;
  root_children: DiskTreeChildrenPage;
}

// ---------------------------------------------------------------------------
// v0.3.0 Browser Close, Uninstall Wait & Four-Tier Confidence Deep Leftovers
// ---------------------------------------------------------------------------

export interface CloseBrowserReport {
  closed_browsers: string[];
  still_running: string[];
  terminated_pids: number;
  used_force: boolean;
  access_denied_browsers?: string[];
}

export interface UninstallWaitReport {
  launched: boolean;
  exited: boolean;
  exit_code: number | null;
  used_job_object?: boolean;
  used_elevated_runas?: boolean;
  msi_busy_retries?: number;
  cancelled?: boolean;
  terminated_on_cancel?: boolean;
  app: InstalledApp;
}

export type LeftoverConfidence = 'very_high' | 'high' | 'questionable' | 'low';

export type DeepFileLeftoverKind =
  | 'install_dir'
  | 'app_data_cache'
  | 'app_data_config'
  | 'program_data'
  | 'broken_shortcut'
  | 'empty_dir';

export interface DeepFileLeftover {
  id: string;
  path: string;
  is_dir: boolean;
  size_bytes: number;
  kind: DeepFileLeftoverKind;
  confidence: LeftoverConfidence;
  risk_note_zh: string;
  default_visible: boolean;
  default_selected: boolean;
  allow_select_all: boolean;
  evidence_kind?: LeftoverEvidenceKind | null;
  evidence_detail?: string;
  document_count?: number;
  latest_modified_unix?: number | null;
  active_process_names?: string[];
}

export type DeepRegistryLeftoverKind =
  | 'uninstall_key'
  | 'software_key'
  | 'run_entry'
  | 'app_path'
  | 'mui_cache'
  | 'app_compat';

export interface DeepRegistryLeftover {
  id: string;
  hive: RegistryHive;
  view: RegistryView;
  subkey: string;
  value_name: string | null;
  kind: DeepRegistryLeftoverKind;
  confidence: LeftoverConfidence;
  risk_note_zh: string;
  default_visible: boolean;
  default_selected: boolean;
  allow_select_all: boolean;
  backup_values: Array<[string | null, RegistryBackupValue]>;
  backup_subkeys?: DeepRegistrySubkeyBackup[];
  evidence_kind?: LeftoverEvidenceKind | null;
  evidence_detail?: string;
}

export interface DeepLeftoverScanReport {
  app_name: string;
  publisher: string | null;
  file_items: DeepFileLeftover[];
  registry_items: DeepRegistryLeftover[];
  total_reclaimable_bytes: number;
  hidden_low_confidence_count: number;
}

export interface DeepLeftoverCleanReport {
  deleted_files: number;
  failed_files: Array<[string, string]>;
  deleted_registry_keys: number;
  failed_registry_keys: Array<[string, string]>;
  reg_backup_path: string | null;
  reclaimed_bytes: number;
}

// ---------------------------------------------------------------------------
// v0.6.0 Physical Memory Cleaner & On-Demand Skip-UAC DTOs
// ---------------------------------------------------------------------------

export interface MemorySnapshot {
  total_physical_bytes: number;
  available_physical_bytes: number;
  used_physical_bytes: number;
  memory_load_percent: number;
  standby_cache_bytes: number;
  pagefile_total_bytes: number;
  pagefile_used_bytes: number;
  pagefile_configured: boolean;
  commit_total_bytes: number;
  commit_used_bytes: number;
}

export interface MemoryCleanOptions {
  working_set: boolean;
  system_file_cache: boolean;
  modified_page_list: boolean;
  standby_list: boolean;
  standby_list_low: boolean;
  modified_file_cache: boolean;
  registry_cache: boolean;
  combine_memory_lists: boolean;
}

export interface MemoryCleanReport {
  before: MemorySnapshot;
  after: MemorySnapshot;
  reclaimed_physical_bytes: number;
  reclaimed_standby_bytes: number;
  executed_regions: string[];
  failed_regions: Array<[string, string]>;
  elapsed_ms: number;
}

export interface MemoryCleanerSettings {
  options: MemoryCleanOptions;
  auto_clean_on_threshold: boolean;
  threshold_percent: number;
  auto_clean_on_interval: boolean;
  interval_minutes: number;
  hotkey_enabled: boolean;
  hotkey: string;
}

export interface MemoryCleanedEventPayload {
  trigger: 'threshold' | 'interval' | 'hotkey' | string;
  report: MemoryCleanReport;
}

export interface SkipUacStatus {
  enabled: boolean;
  task_exists: boolean;
  path_matches: boolean;
  requires_elevation: boolean;
  access_denied?: boolean;
}

// ---------------------------------------------------------------------------
// Context Menu, Backup Management, Preferences & Updater DTOs
// ---------------------------------------------------------------------------

export type ContextMenuScope =
  | 'file'
  | 'directory'
  | 'folder'
  | 'directory_background'
  | 'desktop_background'
  | 'drive'
  | 'all_filesystem_objects';

export type ClassicEntryKind = 'shell_verb' | 'shell_ex_handler';

export type GlobalBlockState = 'none' | 'user' | 'machine' | 'both';

export type ContextMenuHiveScope = 'user' | 'machine' | 'both';

export interface ContextMenuPhysicalTarget {
  hive: RegistryHive;
  subkey: string;
  in_disabled_container: boolean;
  has_pao: boolean;
  has_legacy_disable: boolean;
  has_velocity_hide: boolean;
  enabled: boolean;
  original_clsid_raw: string | null;
}

export interface ContextMenuClassicItem {
  id: string;
  scope: ContextMenuScope;
  entry_kind: ClassicEntryKind;
  key_name: string;
  display_name: string;
  command: string | null;
  clsid: string | null;
  executable_path: string | null;
  icon_path: string | null;
  icon_index: number | null;
  publisher: string | null;
  enabled: boolean;
  shift_only: boolean;
  disable_reasons: string[];
  global_block_state: GlobalBlockState;
  protected: boolean;
  requires_admin: boolean;
  hive_scope: ContextMenuHiveScope;
  physical_targets: ContextMenuPhysicalTarget[];
  icon_data_url?: string | null;
}

export interface ShellNewItem {
  id: string;
  extension: string;
  prog_id: string | null;
  display_name: string;
  icon_path: string | null;
  icon_index: number | null;
  enabled: boolean;
  protected: boolean;
  requires_admin: boolean;
  hive: RegistryHive;
  active_subkey: string;
  disabled_subkey: string;
  trigger_kind: string;
  icon_data_url?: string | null;
}

export interface BlockedClsidEntry {
  hive: RegistryHive;
  clsid: string;
  display_name: string;
  blocked_label: string | null;
  dll_path: string | null;
  affected_items: string[];
  requires_admin: boolean;
  protected: boolean;
}

export interface Win11ClassicMenuStatus {
  classic_enabled: boolean;
  is_win11_or_later: boolean;
}

export interface ContextMenuInventoryView {
  classic_items: ContextMenuClassicItem[];
  shell_new_items: ShellNewItem[];
  blocked_clsids: BlockedClsidEntry[];
  win11_classic_status: Win11ClassicMenuStatus;
}

export interface BackupCategorySummary {
  category: string;
  label: string;
  dir_path: string;
  file_count: number;
  total_bytes: number;
}

export interface BackupStorageSummary {
  reg_backups: BackupCategorySummary;
  driver_backups: BackupCategorySummary;
  search_db_backups: BackupCategorySummary;
  total_bytes: number;
  total_files: number;
}

export type BackupPurgeScope =
  | 'reg_backups'
  | 'driver_backups'
  | 'search_db_backups'
  | 'all';

export interface BackupPurgeReport {
  deleted_files: number;
  freed_bytes: number;
  failed_paths: Array<[string, string]>;
}

export type CloseBehavior = 'exit' | 'minimize_to_tray' | 'ask';

export interface AppPreferences {
  close_behavior: CloseBehavior;
  close_prompt_remembered: boolean;
  auto_check_updates: boolean;
  last_update_check_unix_secs: number;
}

export interface AppUpdateCheckResult {
  status:
    | 'up_to_date'
    | 'update_available'
    | 'no_release_yet'
    | 'skipped_throttled'
    | 'offline_or_error';
  current_version: string;
  latest_version: string | null;
  release_url: string | null;
  release_notes: string | null;
  published_at: string | null;
  checked_at_unix_secs: number;
  message: string | null;
}

export interface CloseConfirmEventPayload {
  has_active_memory_automation: boolean;
}
