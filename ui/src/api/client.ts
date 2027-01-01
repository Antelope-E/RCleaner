import { invoke } from '@tauri-apps/api/core';
import { listen } from '@tauri-apps/api/event';
import type {
  AiCacheReport,
  AiModelSpaceReport,
  AppGroup,
  AppPaths,
  AppPreferences,
  AppSleepReport,
  ApplyProfileReport,
  AppUpdateCheckResult,
  BackupPurgeReport,
  BackupPurgeScope,
  BackupStorageSummary,
  BatchUpgradeReport,
  BrowserCachesScanResult,
  BrowserInspectionReport,
  CleanExecutionReport,
  CleanScanSummary,
  CloseBrowserReport,
  CloseConfirmEventPayload,
  ContextMenuClassicItem,
  ContextMenuInventoryView,
  CoreErrorPayload,
  DeepFileLeftover,
  DeepLeftoverCleanReport,
  DeepLeftoverScanReport,
  DeepRegistryLeftover,
  DeleteStrategy,
  DiskAnalyzeResult,
  DiskDiffReport,
  DiskHealthLedgerView,
  DiskHealthReport,
  DiskHealthSyncResult,
  DiskScanOptions,
  DiskSnapshot,
  DiskSnapshotRecord,
  DiskTreeChildrenPage,
  DriverAnalysisReport,
  DriverBackupEntry,
  DriverCleanupOutcome,
  DuplicateScanOptions,
  DuplicateScanReport,
  FileCleanOutcome,
  HealthCheckReport,
  HibernationStatus,
  HibernationToggleReport,
  InstalledApp,
  LeftoverCandidate,
  LegacyWindowsReport,
  LocalDriveInfo,
  MemoryCleanedEventPayload,
  MemoryCleanerSettings,
  MemoryCleanOptions,
  MemoryCleanReport,
  MemorySnapshot,
  OptimizerAppsView,
  OptimizerExclusions,
  PackageUpgradeOutcome,
  PhysicalDiskHealth,
  PrivilegeStatus,
  ProcessMetric,
  ProgressStage,
  RecycleBinEmptyReport,
  RecycleBinSummary,
  RegistryCleanReport,
  RegistryHive,
  RegistryOrphanEntry,
  RegistryScanScope,
  RollbackReport,
  SceneProfile,
  SearchDbStatus,
  SearchIndexRebuildReport,
  ShellNewItem,
  SkipUacStatus,
  SocialScanReport,
  StartupItem,
  StateSnapshot,
  SystemAndAiScanResult,
  TaskProgressPayload,
  ThisPcDisableReport,
  ThisPcNamespaceEntry,
  UninstallExecutionReport,
  UninstallWaitReport,
  Win11ClassicMenuStatus,
  WinGetUpgradeReport,
  WinSxSAnalysisReport,
  WinSxSCleanReport,
} from './types';

export const PROGRESS_EVENT_NAME = 'rcleaner://progress';
export const MEMORY_CLEANED_EVENT_NAME = 'rcleaner://memory-cleaned';
export const MEMORY_PERMISSION_REQUIRED_EVENT_NAME = 'rcleaner://memory-permission-required';
export const CLOSE_CONFIRM_EVENT_NAME = 'rcleaner://close-confirm-needed';

const inFlightRequests = new Map<string, Promise<unknown>>();

function singleFlight<T>(key: string, runner: () => Promise<T>): Promise<T> {
  const existing = inFlightRequests.get(key);
  if (existing) {
    return existing as Promise<T>;
  }
  const promise = runner().finally(() => {
    if (inFlightRequests.get(key) === promise) {
      inFlightRequests.delete(key);
    }
  });
  inFlightRequests.set(key, promise);
  return promise;
}

export function invalidateSingleFlight(prefixes: string[]): void {
  if (prefixes.length === 0) return;
  for (const key of Array.from(inFlightRequests.keys())) {
    if (prefixes.some((p) => key === p || key.startsWith(`${p}:`))) {
      inFlightRequests.delete(key);
    }
  }
}

export class TaskCancelledError extends Error {
  constructor(taskId: string) {
    super(`任务已取消 (${taskId})`);
    this.name = 'TaskCancelledError';
  }
}

export class CoreInvokeError extends Error {
  readonly code: string;
  readonly retryable: boolean;
  readonly details: Record<string, unknown> | null;

  constructor(payload: CoreErrorPayload) {
    super(payload.message);
    this.name = 'CoreInvokeError';
    this.code = payload.code;
    this.retryable = payload.retryable;
    this.details = payload.details;
  }
}

const ERROR_CODE_LABELS: Record<string, string> = {
  CANCELLED: '操作已取消',
  PROTECTED_TARGET: '受系统保护，已跳过修改',
  PERMISSION_DENIED: '权限不足，请开启管理员运行后再试',
  FILE_LOCKED: '文件正被占用',
  ALREADY_EXISTS: '目标已存在',
  WINGET_NOT_FOUND: '未检测到系统软件管理工具',
  ROLLBACK_PARTIAL_FAILURE: '部分项目恢复失败，请检查明细',
  UNSAFE_PATH: '路径未通过安全校验',
  NOT_FOUND: '目标项目不存在或已过期',
  SNAPSHOT_ERROR: '备份或记录保存失败',
  INVALID_XML_INPUT: '任务参数有误',
  INVALID_RULE: '清理规则校验失败',
  WINGET_FAILED: '软件更新命令执行失败',
  WINGET_PARSE_ERROR: '软件更新列表解析失败',
  IO_ERROR: '文件读写失败',
  WIN32_ERROR: '系统接口调用失败',
  COM_ERROR: '系统组件调用失败',
  JSON_ERROR: '数据解析失败',
  UNSUPPORTED_PLATFORM: '当前环境不支持此功能',
  INTERNAL_ERROR: '内部处理错误',
};

const ERROR_CODE_FRIENDLY_DESC: Record<string, string> = {
  CANCELLED: '任务已按要求中止。',
  PROTECTED_TARGET: '该项属于系统关键组件或受保护数据，无法修改。',
  PERMISSION_DENIED: '当前权限不足以完成此操作，可在顶部开启「管理员运行」。',
  FILE_LOCKED: '目标文件正被其他程序占用，请关闭相关程序后重试。',
  ALREADY_EXISTS: '目标位置已存在同名记录或文件，为防止覆盖已中止操作。',
  WINGET_NOT_FOUND: '系统未安装 WinGet 软件管理工具，暂无法检测更新。',
  ROLLBACK_PARTIAL_FAILURE: '部分项目未能恢复到修改前状态，请查看下方明细。',
  UNSAFE_PATH: '目标路径不符合本地安全规则，已阻止执行。',
  NOT_FOUND: '目标记录或文件已不存在，可刷新列表后重试。',
  SNAPSHOT_ERROR: '未能保存或读取备份快照，已中止后续变更。',
  INVALID_XML_INPUT: '任务参数格式有误，请检查输入内容。',
  INVALID_RULE: '清理规则配置未通过安全校验，已跳过执行。',
  WINGET_FAILED: '软件管理工具返回异常状态，请确认网络或软件是否正在运行。',
  WINGET_PARSE_ERROR: '软件更新列表输出格式无法识别，请稍后重试。',
  JSON_ERROR: '本地数据格式异常，请刷新或重新扫描。',
  UNSUPPORTED_PLATFORM: '请在 RCleaner Windows 桌面端中运行此功能。',
  IO_ERROR: '文件可能正被其他程序占用，或磁盘空间不足。',
  WIN32_ERROR: '系统接口未完成请求，请确认权限及目标状态。',
  COM_ERROR: '系统外壳组件响应异常，请稍后重试。',
  INTERNAL_ERROR: '内部处理未完成，请稍后重试。',
};

function hasChineseText(text: string): boolean {
  return /[\u4e00-\u9fff]/.test(text);
}

export function parseCoreError(err: unknown): CoreErrorPayload | null {
  if (err instanceof CoreInvokeError) {
    return {
      code: err.code,
      message: err.message,
      retryable: err.retryable,
      details: err.details,
    };
  }
  if (typeof err === 'object' && err !== null && 'code' in err && 'message' in err) {
    const rec = err as Record<string, unknown>;
    if (typeof rec.code === 'string' && typeof rec.message === 'string') {
      return {
        code: rec.code,
        message: rec.message,
        retryable: Boolean(rec.retryable),
        details:
          typeof rec.details === 'object' &&
          rec.details !== null &&
          !Array.isArray(rec.details)
            ? (rec.details as Record<string, unknown>)
            : null,
      };
    }
  }
  return null;
}

export function isCancelledError(err: unknown): boolean {
  if (err instanceof TaskCancelledError) {
    return true;
  }
  return parseCoreError(err)?.code === 'CANCELLED';
}

function truncateHint(raw: string, maxLen = 140): string {
  const clean = raw.replace(/\s+/g, ' ').trim();
  if (clean.length <= maxLen) return clean;
  return `${clean.slice(0, maxLen)}…`;
}

function formatErrorDetailsHint(payload: CoreErrorPayload): string {
  const d = payload.details;
  if (!d) return '';
  const parts: string[] = [];
  if (payload.code === 'COM_ERROR') {
    if (typeof d.api === 'string' && d.api) parts.push(d.api);
    if (typeof d.hresult === 'string' && d.hresult) parts.push(d.hresult);
  } else if (
    payload.code === 'WIN32_ERROR' ||
    payload.code === 'PERMISSION_DENIED' ||
    payload.code === 'FILE_LOCKED' ||
    payload.code === 'ALREADY_EXISTS' ||
    payload.code === 'NOT_FOUND'
  ) {
    if (typeof d.api === 'string' && d.api) parts.push(d.api);
    if (d.code !== undefined && d.code !== null) parts.push(`错误码 ${String(d.code)}`);
    if (typeof d.hresult === 'string' && d.hresult) parts.push(d.hresult);
    if (d.os_error !== undefined && d.os_error !== null) parts.push(`错误码 ${String(d.os_error)}`);
  } else if (payload.code === 'IO_ERROR') {
    if (d.os_error !== null && d.os_error !== undefined) parts.push(`错误码 ${String(d.os_error)}`);
    if (typeof d.io_kind === 'string' && d.io_kind) parts.push(d.io_kind);
  } else if (payload.code === 'WINGET_FAILED') {
    if (d.exit_code !== undefined && d.exit_code !== null) parts.push(`退出码 ${String(d.exit_code)}`);
    if (typeof d.stderr === 'string' && d.stderr.trim()) parts.push(truncateHint(d.stderr, 100));
  }
  if (typeof d.rule_id === 'string' && d.rule_id.trim()) parts.push(`规则 ${d.rule_id.trim()}`);
  if (typeof d.path === 'string' && d.path.trim()) parts.push(truncateHint(d.path, 120));
  if (typeof d.target === 'string' && d.target.trim()) parts.push(truncateHint(d.target, 120));
  if (typeof d.reason === 'string' && d.reason.trim()) parts.push(truncateHint(d.reason, 120));
  return parts.join(' ');
}

function safeUnknownToText(err: unknown): string {
  if (err instanceof Error) {
    return err.message;
  }
  if (typeof err === 'string') {
    return err;
  }
  if (err === null || err === undefined) {
    return '';
  }
  if (typeof err === 'object') {
    try {
      const serialized = JSON.stringify(err);
      if (serialized && serialized !== '{}') {
        return truncateHint(serialized, 240);
      }
      return '';
    } catch {
      return '';
    }
  }
  return truncateHint(String(err), 240);
}

export function formatCoreError(err: unknown): {
  title: string;
  detail: string;
  code: string | null;
} {
  const payload = parseCoreError(err);
  if (payload) {
    const title = ERROR_CODE_LABELS[payload.code] ?? '操作未完成';
    const retryHint = payload.retryable ? '（可关闭占用程序或稍后重试）' : '';
    let extraDetails = '';
    if (payload.code === 'ROLLBACK_PARTIAL_FAILURE' && payload.details) {
      const failedCount = Number(payload.details.failed_count);
      const totalCount = Number(payload.details.total_count);
      const countPrefix =
        Number.isFinite(failedCount) && Number.isFinite(totalCount)
          ? `（失败 ${failedCount} / ${totalCount}）`
          : '';
      const list = Array.isArray(payload.details.details)
        ? (payload.details.details as unknown[]).map(String).join('；')
        : '';
      extraDetails = `${countPrefix}${list ? `：${list}` : ''}`;
    }
    if (payload.code === 'CANCELLED') {
      const baseMsg = hasChineseText(payload.message)
        ? payload.message
        : ERROR_CODE_FRIENDLY_DESC.CANCELLED;
      return { title, detail: `${baseMsg}${extraDetails}`, code: payload.code };
    }
    const diag = formatErrorDetailsHint(payload);
    const trimmedRaw = payload.message.trim();
    const baseMsg = hasChineseText(trimmedRaw)
      ? `${trimmedRaw}${diag && !trimmedRaw.includes(diag) ? `（${diag}）` : ''}`
      : `${ERROR_CODE_FRIENDLY_DESC[payload.code] ?? '请求未能完成，请稍后重试。'}${
          diag ? `（${diag}）` : trimmedRaw ? `（${truncateHint(trimmedRaw, 140)}）` : ''
        }`;
    return {
      title,
      detail: `${baseMsg}${extraDetails}${retryHint}`,
      code: payload.code,
    };
  }
  const fallbackMsg = safeUnknownToText(err);
  return {
    title: '操作未完成',
    detail: hasChineseText(fallbackMsg)
      ? fallbackMsg
      : `请求未能完成：${fallbackMsg.trim() || '未知异常'}`,
    code: null,
  };
}

async function invokeCore<T>(cmd: string, args?: Record<string, unknown>): Promise<T> {
  try {
    return await invoke<T>(cmd, args);
  } catch (err) {
    const parsed = parseCoreError(err);
    if (parsed) {
      throw new CoreInvokeError(parsed);
    }
    throw err;
  }
}

export function isTauriRuntime(): boolean {
  return typeof window !== 'undefined' && '__TAURI_INTERNALS__' in window;
}

// ---------------------------------------------------------------------------
// Dev-Only Lazy Mock Loader (dead-code-eliminated in production builds!)
// ---------------------------------------------------------------------------

type ProgressListener = (payload: TaskProgressPayload) => void;
type MemoryCleanedListener = (payload: MemoryCleanedEventPayload) => void;
type MemoryPermissionListener = (payload: { trigger: string }) => void;
const mockListeners = new Set<ProgressListener>();
const mockMemoryListeners = new Set<MemoryCleanedListener>();
const mockMemoryPermListeners = new Set<MemoryPermissionListener>();
const cancelledTaskIds = new Set<string>();

type MockModule = typeof import('./mockData');

interface MockSessionState {
  appPaths: AppPaths;
  startupItems: StartupItem[];
  optimizerSnapshots: StateSnapshot[];
  excludedAppIds: Set<string>;
  sleepingAppSnapshots: Map<string, string>;
  diskSnapshots: DiskSnapshotRecord[];
  registryOrphans: RegistryOrphanEntry[];
  installedApps: InstalledApp[];
  thisPcEntries: ThisPcNamespaceEntry[];
  removedDrivers: Set<string>;
  searchDbRebuilt: boolean;
  memorySettings: MemoryCleanerSettings;
  memoryStandbyRatio: number;
  skipUacStatus: SkipUacStatus;
  contextMenuInventory: ContextMenuInventoryView;
  appPreferences: AppPreferences;
  recycleBinSummary: RecycleBinSummary;
  hibernationEnabled: boolean;
  driverBackups: DriverBackupEntry[];
}

let cachedMockModule: MockModule | null = null;
let cachedMockState: MockSessionState | null = null;

async function loadMockEnv(): Promise<{ mock: MockModule; state: MockSessionState }> {
  if (!import.meta.env.DEV) {
    throw new CoreInvokeError({
      code: 'UNSUPPORTED_PLATFORM',
      message: '请在 RCleaner 桌面端中运行此功能。',
      retryable: false,
      details: null,
    });
  }
  if (!cachedMockModule) {
    cachedMockModule = await import('./mockData');
  }
  if (!cachedMockState) {
    const startupItems = cachedMockModule.createInitialMockStartupItems();
    cachedMockState = {
      appPaths: cachedMockModule.createMockAppPaths(),
      startupItems,
      optimizerSnapshots: cachedMockModule.createInitialMockOptimizerSnapshots(startupItems),
      excludedAppIds: new Set<string>(),
      sleepingAppSnapshots: new Map<string, string>(),
      diskSnapshots: cachedMockModule.createMockDiskSnapshots(),
      registryOrphans: cachedMockModule.createMockRegistryOrphans(),
      installedApps: cachedMockModule.createMockInstalledApps(),
      thisPcEntries: cachedMockModule.createMockThisPcNamespaces(),
      removedDrivers: new Set<string>(),
      searchDbRebuilt: false,
      memorySettings: cachedMockModule.createDefaultMemorySettings(),
      memoryStandbyRatio: 0.24,
      skipUacStatus: cachedMockModule.createMockSkipUacStatus(),
      contextMenuInventory: cachedMockModule.createMockContextMenuInventory(),
      appPreferences: cachedMockModule.createDefaultAppPreferences(),
      recycleBinSummary: cachedMockModule.createMockRecycleBinSummary(),
      hibernationEnabled: true,
      driverBackups: cachedMockModule.createMockDriverBackups(
        `${cachedMockModule.createMockAppPaths().root_dir}\\driver_backups`,
      ),
    };
  }
  return { mock: cachedMockModule, state: cachedMockState };
}

function emitMockProgress(payload: TaskProgressPayload): void {
  for (const listener of mockListeners) {
    listener(payload);
  }
}

function waitMs(ms: number): Promise<void> {
  return new Promise((resolve) => {
    window.setTimeout(resolve, ms);
  });
}

async function simulateProgress(
  taskId: string,
  steps: Array<{
    stage: ProgressStage;
    processed: number;
    total: number | null;
    bytes: number;
    path: string | null;
    delayMs?: number;
  }>,
): Promise<void> {
  cancelledTaskIds.delete(taskId);
  for (const step of steps) {
    if (cancelledTaskIds.has(taskId)) {
      cancelledTaskIds.delete(taskId);
      throw new TaskCancelledError(taskId);
    }
    emitMockProgress({
      task_id: taskId,
      stage: step.stage,
      processed: step.processed,
      total_estimate: step.total,
      scanned_bytes: step.bytes,
      current_path: step.path,
    });
    await waitMs(step.delayMs ?? 150);
    if (cancelledTaskIds.has(taskId)) {
      cancelledTaskIds.delete(taskId);
      throw new TaskCancelledError(taskId);
    }
  }
}

// ---------------------------------------------------------------------------
// Global Event Listener, Storage & Privilege (5)
// ---------------------------------------------------------------------------

export async function subscribeProgress(
  handler: (payload: TaskProgressPayload) => void,
): Promise<() => void> {
  if (isTauriRuntime()) {
    return listen<TaskProgressPayload>(PROGRESS_EVENT_NAME, (event) => {
      handler(event.payload);
    });
  }
  mockListeners.add(handler);
  return () => {
    mockListeners.delete(handler);
  };
}

export async function cancelTask(params: { taskId: string }): Promise<void> {
  if (isTauriRuntime()) {
    await invokeCore<void>('cancel_task', { taskId: params.taskId });
    return;
  }
  cancelledTaskIds.add(params.taskId);
}

export async function getAppPaths(): Promise<AppPaths> {
  if (isTauriRuntime()) {
    return invokeCore<AppPaths>('get_app_paths');
  }
  const { state } = await loadMockEnv();
  await waitMs(60);
  return { ...state.appPaths };
}

export async function getPrivilegeStatus(): Promise<PrivilegeStatus> {
  if (isTauriRuntime()) {
    return invokeCore<PrivilegeStatus>('get_privilege_status');
  }
  await waitMs(40);
  return { is_elevated: false, integrity_level: 'medium' };
}

export async function relaunchAsAdmin(
  pendingAction?: 'enable-skip-uac' | 'disable-skip-uac',
): Promise<void> {
  if (isTauriRuntime()) {
    await invokeCore<void>(
      'relaunch_as_admin',
      pendingAction ? { pendingAction } : undefined,
    );
    return;
  }
  throw new CoreInvokeError({
    code: 'UNSUPPORTED_PLATFORM',
    message: '演示预览模式不支持以管理员身份运行。',
    retryable: false,
    details: null,
  });
}

// ---------------------------------------------------------------------------
// Health Check (2)
// ---------------------------------------------------------------------------

export async function runHealthCheck(
  taskId: string,
  checkWingetUpdates = false,
): Promise<HealthCheckReport> {
  if (isTauriRuntime()) {
    return invokeCore<HealthCheckReport>('run_health_check', {
      taskId,
      checkWingetUpdates,
    });
  }
  const { mock, state } = await loadMockEnv();
  await simulateProgress(taskId, [
    { stage: 'cleaner_scan', processed: 1, total: 4, bytes: 320 * 1024 * 1024, path: '检查系统临时文件…' },
    { stage: 'social_scan', processed: 2, total: 4, bytes: 1480 * 1024 * 1024, path: '检查社交软件缓存…' },
    { stage: 'ai_storage_scan', processed: 3, total: 4, bytes: 2100 * 1024 * 1024, path: '检查 AI 工具缓存…' },
    { stage: 'health_check', processed: 4, total: 4, bytes: 2980 * 1024 * 1024, path: '汇总评估结果…' },
  ]);
  const clean = mock.createMockCleanScan(true);
  const social = mock.createMockSocialReport();
  const aiCache = mock.createMockAiCacheReport();
  const browsers = mock.createMockBrowserInspection();
  const drivers = mock.createMockDriverAnalysis(`${state.appPaths.root_dir}\\driver_backups`);
  const winget = checkWingetUpdates ? mock.createMockWingetUpgrades() : { items: [], raw_line_count: 0, exit_code: 0 };
  const searchDb = mock.createMockSearchDbStatus(1024 * 1024 * 1024, false);
  return mock.createMockHealthCheckReport(
    clean,
    social,
    aiCache,
    state.startupItems,
    browsers.extensions.length,
    drivers.old_candidates.length,
    winget.items.length,
    searchDb.exists ? searchDb.size_bytes : null,
  );
}

export async function executeHealthCheckClean(
  taskId: string,
  itemIds: string[],
  strategy: DeleteStrategy,
  allowCaution = false,
): Promise<CleanExecutionReport> {
  if (isTauriRuntime()) {
    const res = await invokeCore<CleanExecutionReport>('execute_health_check_clean', {
      taskId,
      itemIds,
      strategy,
      allowCaution,
    });
    invalidateSingleFlight(['inspectRecycleBin', 'listLocalDrives']);
    return res;
  }
  return executeCustomClean(taskId, itemIds, strategy, allowCaution);
}

// ---------------------------------------------------------------------------
// Cleaner & Registry (6)
// ---------------------------------------------------------------------------

export async function scanCustomClean(
  taskId: string,
  includeDisabledRules: boolean,
): Promise<CleanScanSummary> {
  if (isTauriRuntime()) {
    return invokeCore<CleanScanSummary>('scan_custom_clean', {
      taskId,
      includeDisabledRules,
    });
  }
  const { mock } = await loadMockEnv();
  await simulateProgress(taskId, [
    { stage: 'cleaner_scan', processed: 1, total: 2, bytes: 582 * 1024 * 1024, path: '扫描系统临时目录…' },
    { stage: 'cleaner_scan', processed: 2, total: 2, bytes: 1940 * 1024 * 1024, path: '汇总扫描结果…' },
  ]);
  return mock.createMockCleanScan(includeDisabledRules);
}

export async function scanSystemAndAi(
  taskId: string,
  includeDisabled: boolean,
): Promise<SystemAndAiScanResult> {
  if (isTauriRuntime()) {
    return invokeCore<SystemAndAiScanResult>('scan_system_and_ai', {
      taskId,
      includeDisabled,
    });
  }
  const { mock } = await loadMockEnv();
  await simulateProgress(taskId, [
    { stage: 'cleaner_scan', processed: 1, total: 2, bytes: 640 * 1024 * 1024, path: '扫描系统临时文件与日志…' },
    { stage: 'ai_storage_scan', processed: 2, total: 2, bytes: 1640 * 1024 * 1024, path: '扫描 AI 客户端临时缓存…' },
  ]);
  const full = mock.createMockCleanScan(includeDisabled);
  const filteredReports = full.reports.filter((r) => r.category !== 'browser_cache');
  return {
    clean_summary: {
      reports: filteredReports,
      total_files: filteredReports.reduce((a, r) => a + r.matched_files.length, 0),
      total_bytes: filteredReports.reduce((a, r) => a + r.total_bytes, 0),
      total_skipped: filteredReports.reduce((a, r) => a + r.skipped.length, 0),
    },
    ai_cache_report: mock.createMockAiCacheReport(),
  };
}

export async function scanBrowserCaches(
  taskId: string,
  includeDisabled: boolean,
): Promise<BrowserCachesScanResult> {
  if (isTauriRuntime()) {
    return invokeCore<BrowserCachesScanResult>('scan_browser_caches', {
      taskId,
      includeDisabled,
    });
  }
  const { mock } = await loadMockEnv();
  await simulateProgress(taskId, [
    { stage: 'cleaner_scan', processed: 1, total: 2, bytes: 420 * 1024 * 1024, path: '扫描浏览器网页缓存…' },
    { stage: 'cleaner_scan', processed: 2, total: 2, bytes: 1088 * 1024 * 1024, path: '读取已安装扩展信息（只读）…' },
  ]);
  const full = mock.createMockCleanScan(includeDisabled);
  const browserReports = full.reports.filter((r) => r.category === 'browser_cache');
  return {
    clean_summary: {
      reports: browserReports,
      total_files: browserReports.reduce((a, r) => a + r.matched_files.length, 0),
      total_bytes: browserReports.reduce((a, r) => a + r.total_bytes, 0),
      total_skipped: browserReports.reduce((a, r) => a + r.skipped.length, 0),
    },
    browser_report: mock.createMockBrowserInspection(),
  };
}

export async function executeCustomClean(
  taskId: string,
  selectedPaths: string[],
  strategy: DeleteStrategy,
  allowCaution = false,
): Promise<CleanExecutionReport> {
  if (isTauriRuntime()) {
    const res = await invokeCore<CleanExecutionReport>('execute_custom_clean', {
      taskId,
      selectedPaths,
      strategy,
      allowCaution,
    });
    invalidateSingleFlight(['inspectRecycleBin', 'listLocalDrives']);
    return res;
  }
  await loadMockEnv();
  const total = Math.max(selectedPaths.length, 1);
  await simulateProgress(
    taskId,
    selectedPaths.slice(0, 5).map((p, idx) => ({
      stage: 'cleaner_execute' as ProgressStage,
      processed: idx + 1,
      total,
      bytes: (idx + 1) * 48 * 1024 * 1024,
      path: p,
      delayMs: 120,
    })),
  );
  if (strategy === 'dry_run') {
    return {
      strategy,
      planned_files: selectedPaths.length,
      planned_bytes: selectedPaths.length * 64 * 1024 * 1024,
      deleted_files: 0,
      not_immediately_completed_files: 0,
      skipped_protected_files: 0,
      failed_files: 0,
      freed_bytes: 0,
      outcomes: [],
      skipped: [],
    };
  }
  const outcomes: FileCleanOutcome[] = selectedPaths.map((path) => {
    const lower = path.toLowerCase();
    const isCaution =
      lower.includes('caution') ||
      lower.includes('huggingface') ||
      lower.includes('torch') ||
      lower.includes('video') ||
      lower.includes('filerecv');
    if (isCaution && !allowCaution) {
      return {
        rule_id: 'safety.guard',
        path,
        size_bytes: 0,
        kind: 'skipped_protected',
        reason: 'protected_path',
        detail: '需二次确认的高风险条目尚未确认，已安全跳过。',
      };
    }
    return {
      rule_id: 'cleaner.exec',
      path,
      size_bytes: 96 * 1024 * 1024,
      kind: 'deleted',
      reason: null,
      detail: strategy === 'recycle_bin' ? '已移入系统回收站。' : '已彻底删除。',
    };
  });
  invalidateSingleFlight(['inspectRecycleBin', 'listLocalDrives']);
  return {
    strategy,
    planned_files: selectedPaths.length,
    planned_bytes: outcomes.reduce((a, o) => a + o.size_bytes, 0),
    deleted_files: outcomes.filter((o) => o.kind === 'deleted').length,
    not_immediately_completed_files: outcomes.filter((o) => o.kind === 'not_immediately_completed').length,
    skipped_protected_files: outcomes.filter((o) => o.kind === 'skipped_protected').length,
    failed_files: outcomes.filter((o) => o.kind === 'failed').length,
    freed_bytes: outcomes.filter((o) => o.kind === 'deleted').reduce((a, o) => a + o.size_bytes, 0),
    outcomes,
    skipped: [],
  };
}

export async function scanRegistryOrphans(
  taskId: string,
  scopes: RegistryScanScope[],
): Promise<RegistryOrphanEntry[]> {
  if (isTauriRuntime()) {
    return invokeCore<RegistryOrphanEntry[]>('scan_registry_orphans', { taskId, scopes });
  }
  const { state } = await loadMockEnv();
  await simulateProgress(taskId, [
    { stage: 'registry_orphan_scan', processed: 1, total: 3, bytes: 0, path: '检查应用显示名缓存…' },
    { stage: 'registry_orphan_scan', processed: 2, total: 3, bytes: 0, path: '检查程序快捷路径…' },
    { stage: 'registry_orphan_scan', processed: 3, total: 3, bytes: 0, path: '检查共享组件引用…' },
  ]);
  const set = new Set(scopes);
  return state.registryOrphans.filter((e) => set.has(e.scope));
}

export async function cleanRegistryOrphansWithBackup(
  entries: RegistryOrphanEntry[],
  backupPath: string,
): Promise<RegistryCleanReport> {
  if (isTauriRuntime()) {
    const res = await invokeCore<RegistryCleanReport>('clean_registry_orphans_with_backup', {
      entries,
      backupPath,
    });
    invalidateSingleFlight(['getBackupStorageSummary']);
    return res;
  }
  const { state } = await loadMockEnv();
  await waitMs(220);
  const removed = new Set(entries.map((e) => `${e.subkey}|${e.value_name ?? ''}`));
  state.registryOrphans = state.registryOrphans.filter(
    (e) => !removed.has(`${e.subkey}|${e.value_name ?? ''}`),
  );
  invalidateSingleFlight(['getBackupStorageSummary']);
  return {
    backup_path: backupPath,
    backup_bytes: Math.max(512, entries.length * 420),
    attempted_count: entries.length,
    deleted_count: entries.length,
    failed_count: 0,
    errors: [],
  };
}

// ---------------------------------------------------------------------------
// Browsers Strictly Read-Only & Whitelisted Close (2)
// ---------------------------------------------------------------------------

export async function inspectBrowsers(): Promise<BrowserInspectionReport> {
  if (isTauriRuntime()) {
    return invokeCore<BrowserInspectionReport>('inspect_browsers');
  }
  const { mock } = await loadMockEnv();
  await waitMs(160);
  return mock.createMockBrowserInspection();
}

export async function closeBrowserProcesses(
  browserNames: string[],
  force = false,
): Promise<CloseBrowserReport> {
  if (isTauriRuntime()) {
    return invokeCore<CloseBrowserReport>('close_browser_processes', {
      browserNames,
      force,
    });
  }
  await waitMs(260);
  return {
    closed_browsers: [...browserNames],
    still_running: [],
    terminated_pids: force ? browserNames.length : 0,
    used_force: force,
    access_denied_browsers: [],
  };
}

// ---------------------------------------------------------------------------
// Social & AI (3)
// ---------------------------------------------------------------------------

export async function scanSocialData(taskId: string): Promise<SocialScanReport> {
  if (isTauriRuntime()) {
    return invokeCore<SocialScanReport>('scan_social_data', { taskId });
  }
  const { mock } = await loadMockEnv();
  await simulateProgress(taskId, [
    { stage: 'social_scan', processed: 1, total: 2, bytes: 1400 * 1024 * 1024, path: '扫描微信与 QQ 缓存…' },
    { stage: 'social_scan', processed: 2, total: 2, bytes: 3104 * 1024 * 1024, path: '汇总社交应用数据…' },
  ]);
  return mock.createMockSocialReport();
}

export async function scanAiCaches(taskId: string): Promise<AiCacheReport> {
  if (isTauriRuntime()) {
    return invokeCore<AiCacheReport>('scan_ai_caches', { taskId });
  }
  const { mock } = await loadMockEnv();
  await simulateProgress(taskId, [
    { stage: 'ai_storage_scan', processed: 1, total: 1, bytes: 5150 * 1024 * 1024, path: '扫描 AI 客户端缓存…' },
  ]);
  return mock.createMockAiCacheReport();
}

export async function analyzeAiModelSpace(taskId: string): Promise<AiModelSpaceReport> {
  if (isTauriRuntime()) {
    return invokeCore<AiModelSpaceReport>('analyze_ai_model_space', { taskId });
  }
  const { mock } = await loadMockEnv();
  await simulateProgress(taskId, [
    { stage: 'ai_storage_scan', processed: 1, total: 1, bytes: 31000 * 1024 * 1024, path: '统计本地模型文件占用…' },
  ]);
  return mock.createMockAiModelSpaceReport();
}

// ---------------------------------------------------------------------------
// Startup & Minimalist 3-Tab Optimizer (12)
// ---------------------------------------------------------------------------

export async function listStartupItems(): Promise<StartupItem[]> {
  return singleFlight('listStartupItems', async () => {
    if (isTauriRuntime()) {
      return invokeCore<StartupItem[]>('list_startup_items');
    }
    const { state } = await loadMockEnv();
    await waitMs(120);
    return state.startupItems.map((i) => ({ ...i }));
  });
}

export async function setStartupItemEnabled(itemId: string, enabled: boolean): Promise<StartupItem> {
  if (isTauriRuntime()) {
    const res = await invokeCore<StartupItem>('set_startup_item_enabled', { itemId, enabled });
    invalidateSingleFlight(['listStartupItems', 'listOptimizerApps']);
    return res;
  }
  const { state } = await loadMockEnv();
  await waitMs(100);
  const idx = state.startupItems.findIndex((i) => i.id === itemId);
  if (idx < 0) {
    throw new Error('未找到对应的启动项。');
  }
  const target = state.startupItems[idx];
  if (target.protected) {
    throw new Error('系统受保护项不允许修改。');
  }
  const updated: StartupItem = {
    ...target,
    enabled,
    service_start_type:
      target.source === 'service' ? (enabled ? 'automatic' : 'manual') : target.service_start_type,
  };
  state.startupItems[idx] = updated;
  invalidateSingleFlight(['listStartupItems', 'listOptimizerApps']);
  return { ...updated };
}

export async function scanOptimizerGroups(): Promise<{
  groups: AppGroup[];
  profiles: SceneProfile[];
}> {
  if (isTauriRuntime()) {
    const groups = await invokeCore<AppGroup[]>('scan_optimizer_groups');
    return { groups, profiles: [] };
  }
  const { mock, state } = await loadMockEnv();
  await waitMs(120);
  return {
    groups: mock.buildAppGroupsFromItems(state.startupItems),
    profiles: mock.createMockSceneProfiles(),
  };
}

export async function sampleProcessesOnce(
  intervalMs: number,
  taskId?: string,
): Promise<ProcessMetric[]> {
  if (isTauriRuntime()) {
    return invokeCore<ProcessMetric[]>('sample_processes_once', {
      intervalMs,
      taskId: taskId ?? null,
    });
  }
  const { mock } = await loadMockEnv();
  await waitMs(Math.min(Math.max(intervalMs, 150), 600));
  return mock.createMockProcessMetrics();
}

export async function listOptimizerSnapshots(): Promise<StateSnapshot[]> {
  if (isTauriRuntime()) {
    return invokeCore<StateSnapshot[]>('list_optimizer_snapshots');
  }
  const { state } = await loadMockEnv();
  await waitMs(80);
  return [...state.optimizerSnapshots];
}

export async function applySceneProfile(profile: SceneProfile): Promise<ApplyProfileReport> {
  if (isTauriRuntime()) {
    const res = await invokeCore<ApplyProfileReport>('apply_scene_profile', { profile });
    invalidateSingleFlight(['listStartupItems', 'listOptimizerApps']);
    return res;
  }
  await waitMs(200);
  const now = Math.floor(Date.now() / 1000);
  const snapshot: StateSnapshot = {
    schema_version: 1,
    snapshot_id: `snap-${profile.kind}-${now}`,
    profile_kind: profile.kind,
    profile_name: profile.name,
    created_at_unix_secs: now,
    entries: [],
  };
  invalidateSingleFlight(['listStartupItems', 'listOptimizerApps']);
  return {
    snapshot,
    outcomes: [],
    succeeded_count: 0,
    failed_count: 0,
    auto_rolled_back: false,
    rollback_report: null,
  };
}

export async function rollbackOptimizerSnapshot(snapshotId: string): Promise<RollbackReport> {
  if (isTauriRuntime()) {
    const res = await invokeCore<RollbackReport>('rollback_optimizer_snapshot', { snapshotId });
    invalidateSingleFlight(['listStartupItems', 'listOptimizerApps']);
    return res;
  }
  await waitMs(160);
  invalidateSingleFlight(['listStartupItems', 'listOptimizerApps']);
  return {
    snapshot_id: snapshotId,
    outcomes: [],
    restored_count: 0,
    failed_count: 0,
  };
}

export async function listOptimizerApps(
  taskId?: string,
  sampleProcesses = true,
): Promise<OptimizerAppsView> {
  const exec = async () => {
    if (isTauriRuntime()) {
      return invokeCore<OptimizerAppsView>('list_optimizer_apps', {
        taskId: taskId ?? null,
        sampleProcesses,
      });
    }
    const { mock, state } = await loadMockEnv();
    await waitMs(sampleProcesses ? 180 : 80);
    return mock.createMockOptimizerAppsView(
      state.startupItems,
      state.excludedAppIds,
      state.sleepingAppSnapshots,
    );
  };
  if (taskId) {
    return exec();
  }
  return singleFlight(`listOptimizerApps:${sampleProcesses ? '1' : '0'}`, exec);
}

export async function sleepOptimizerApp(appId: string): Promise<AppSleepReport> {
  if (isTauriRuntime()) {
    const res = await invokeCore<AppSleepReport>('sleep_optimizer_app', { appId });
    invalidateSingleFlight(['listStartupItems', 'listOptimizerApps']);
    return res;
  }
  const { state } = await loadMockEnv();
  await waitMs(180);
  const snapId = `sleep-dev-${Date.now()}`;
  state.sleepingAppSnapshots.set(appId, snapId);
  invalidateSingleFlight(['listStartupItems', 'listOptimizerApps']);
  return {
    app_id: appId,
    display_name: appId,
    snapshot_id: snapId,
    snapshot_path: `${state.appPaths.optimizer_snapshots_dir}\\${snapId}.json`,
    slept_count: 1,
    failed_items: [],
  };
}

export async function wakeOptimizerApp(params: {
  appId?: string;
  snapshotId?: string;
}): Promise<RollbackReport> {
  if (isTauriRuntime()) {
    const res = await invokeCore<RollbackReport>('wake_optimizer_app', {
      appId: params.appId ?? null,
      snapshotId: params.snapshotId ?? null,
    });
    invalidateSingleFlight(['listStartupItems', 'listOptimizerApps']);
    return res;
  }
  const { state } = await loadMockEnv();
  await waitMs(140);
  if (params.appId) {
    state.sleepingAppSnapshots.delete(params.appId);
  }
  if (params.snapshotId) {
    for (const [appId, sid] of state.sleepingAppSnapshots.entries()) {
      if (sid === params.snapshotId) {
        state.sleepingAppSnapshots.delete(appId);
      }
    }
  }
  invalidateSingleFlight(['listStartupItems', 'listOptimizerApps']);
  return {
    snapshot_id: params.snapshotId ?? `external-wake:${params.appId ?? 'unknown'}`,
    outcomes: [],
    restored_count: 1,
    failed_count: 0,
  };
}

export async function wakeAllOptimizerApps(): Promise<RollbackReport[]> {
  if (isTauriRuntime()) {
    const res = await invokeCore<RollbackReport[]>('wake_all_optimizer_apps');
    invalidateSingleFlight(['listStartupItems', 'listOptimizerApps']);
    return res;
  }
  const { state } = await loadMockEnv();
  await waitMs(180);
  const reports: RollbackReport[] = [];
  for (const sid of state.sleepingAppSnapshots.values()) {
    reports.push({
      snapshot_id: sid,
      outcomes: [],
      restored_count: 1,
      failed_count: 0,
    });
  }
  state.sleepingAppSnapshots.clear();
  invalidateSingleFlight(['listStartupItems', 'listOptimizerApps']);
  return reports;
}

export async function setOptimizerAppExcluded(
  appId: string,
  excluded: boolean,
): Promise<OptimizerExclusions> {
  if (isTauriRuntime()) {
    const res = await invokeCore<OptimizerExclusions>('set_optimizer_app_excluded', {
      appId,
      excluded,
    });
    invalidateSingleFlight(['listOptimizerApps']);
    return res;
  }
  const { state } = await loadMockEnv();
  await waitMs(80);
  if (excluded) {
    state.excludedAppIds.add(appId);
  } else {
    state.excludedAppIds.delete(appId);
  }
  invalidateSingleFlight(['listOptimizerApps']);
  return { excluded_app_ids: Array.from(state.excludedAppIds) };
}

// ---------------------------------------------------------------------------
// Disk Analyzer, Interactive Tree & Snapshots (7)
// ---------------------------------------------------------------------------

export async function listLocalDrives(): Promise<LocalDriveInfo[]> {
  return singleFlight('listLocalDrives', async () => {
    if (isTauriRuntime()) {
      return invokeCore<LocalDriveInfo[]>('list_local_drives');
    }
    const { mock } = await loadMockEnv();
    await waitMs(60);
    return mock.createMockLocalDrives();
  });
}

export async function analyzeDisk(
  taskId: string,
  options: DiskScanOptions,
): Promise<DiskAnalyzeResult> {
  if (isTauriRuntime()) {
    return invokeCore<DiskAnalyzeResult>('analyze_disk', { taskId, options });
  }
  const { mock } = await loadMockEnv();
  await simulateProgress(taskId, [
    { stage: 'disk_fast_walk', processed: 1200, total: null, bytes: 14 * 1024 * 1024 * 1024, path: '正在扫描目录…' },
    { stage: 'disk_fast_walk', processed: 6420, total: null, bytes: 82 * 1024 * 1024 * 1024, path: '正在整理目录占比…' },
  ]);
  const report = mock.createMockDiskScanReport(options.root, options.prefer_mft);
  return {
    scan_id: `dev-scan-${Date.now()}`,
    report,
    root_children: mock.createMockDiskTreePage(options.root),
  };
}

export async function getDiskTreeChildren(
  scanId: string,
  dirPath: string,
  offset = 0,
  limit = 100,
): Promise<DiskTreeChildrenPage> {
  if (isTauriRuntime()) {
    return invokeCore<DiskTreeChildrenPage>('get_disk_tree_children', {
      scanId,
      dirPath,
      offset,
      limit,
    });
  }
  const { mock } = await loadMockEnv();
  await waitMs(80);
  return mock.createMockDiskTreePage(dirPath);
}

export async function openInExplorer(path: string): Promise<void> {
  if (isTauriRuntime()) {
    await invokeCore<void>('open_in_explorer', { path });
    return;
  }
  await waitMs(40);
}

export async function pickDirectory(title?: string): Promise<string | null> {
  if (isTauriRuntime()) {
    return invokeCore<string | null>('pick_directory', {
      title: title ?? null,
    });
  }
  await loadMockEnv();
  await waitMs(80);
  if (import.meta.env.DEV) {
    return ['C:', 'SampleData', 'SampleFolder'].join('\\');
  }
  return null;
}

export async function listDiskSnapshots(): Promise<DiskSnapshotRecord[]> {
  return singleFlight('listDiskSnapshots', async () => {
    if (isTauriRuntime()) {
      return invokeCore<DiskSnapshotRecord[]>('list_disk_snapshots');
    }
    const { state } = await loadMockEnv();
    await waitMs(80);
    return [...state.diskSnapshots];
  });
}

export async function saveDiskSnapshot(
  label: string,
  snapshot: DiskSnapshot,
): Promise<DiskSnapshotRecord> {
  if (isTauriRuntime()) {
    const res = await invokeCore<DiskSnapshotRecord>('save_disk_snapshot', { label, snapshot });
    invalidateSingleFlight(['listDiskSnapshots']);
    return res;
  }
  const { state } = await loadMockEnv();
  await waitMs(120);
  const id = `disk-snap-${Date.now()}`;
  const record: DiskSnapshotRecord = {
    id,
    label: label.trim() || `快照 ${new Date().toLocaleTimeString()}`,
    file_path: `${state.appPaths.disk_snapshots_dir}\\${id}.json`,
    snapshot,
  };
  state.diskSnapshots = [record, ...state.diskSnapshots];
  invalidateSingleFlight(['listDiskSnapshots']);
  return record;
}

export async function diffDiskSnapshots(
  baselineId: string,
  targetId: string,
): Promise<DiskDiffReport> {
  if (isTauriRuntime()) {
    return invokeCore<DiskDiffReport>('diff_disk_snapshots', { baselineId, targetId });
  }
  const { mock, state } = await loadMockEnv();
  await waitMs(80);
  const base = state.diskSnapshots.find((s) => s.id === baselineId);
  const target = state.diskSnapshots.find((s) => s.id === targetId);
  if (!base || !target) {
    throw new Error('所选基线或目标快照不存在。');
  }
  return mock.computeDiskDiff(base.snapshot, target.snapshot);
}

// ---------------------------------------------------------------------------
// Duplicates, Uninstaller, Leftovers & WinGet (10)
// ---------------------------------------------------------------------------

export async function findDuplicates(
  taskId: string,
  options: DuplicateScanOptions,
): Promise<DuplicateScanReport> {
  if (isTauriRuntime()) {
    return invokeCore<DuplicateScanReport>('find_duplicates', { taskId, options });
  }
  const { mock } = await loadMockEnv();
  await simulateProgress(taskId, [
    { stage: 'duplicate_walk', processed: 4200, total: null, bytes: 1800 * 1024 * 1024, path: '正在遍历目标目录…' },
    { stage: 'duplicate_full_hash', processed: 5, total: 5, bytes: 916 * 1024 * 1024, path: '文件内容比对完成。' },
  ]);
  return mock.createMockDuplicatesReport(options.keep_strategy);
}

export async function cleanDuplicates(
  taskId: string,
  paths: string[],
  strategy: DeleteStrategy,
  allowCaution = false,
): Promise<CleanExecutionReport> {
  if (isTauriRuntime()) {
    const res = await invokeCore<CleanExecutionReport>('clean_duplicates', {
      taskId,
      paths,
      strategy,
      allowCaution,
    });
    invalidateSingleFlight(['inspectRecycleBin', 'listLocalDrives']);
    return res;
  }
  return executeCustomClean(taskId, paths, strategy, allowCaution);
}

export async function listInstalledApps(): Promise<InstalledApp[]> {
  return singleFlight('listInstalledApps', async () => {
    if (isTauriRuntime()) {
      return invokeCore<InstalledApp[]>('list_installed_apps');
    }
    const { state } = await loadMockEnv();
    await waitMs(120);
    return [...state.installedApps];
  });
}

export async function previewAppLeftovers(appId: string): Promise<LeftoverCandidate[]> {
  if (isTauriRuntime()) {
    return invokeCore<LeftoverCandidate[]>('preview_app_leftovers', { appId });
  }
  const { mock, state } = await loadMockEnv();
  await waitMs(80);
  const app = state.installedApps.find((a) => a.id === appId);
  return app ? mock.createMockLeftovers(app) : [];
}

export async function runUninstallApp(
  appId: string,
  preferQuiet: boolean,
): Promise<UninstallExecutionReport> {
  if (isTauriRuntime()) {
    const res = await invokeCore<UninstallExecutionReport>('run_uninstall_app', {
      appId,
      preferQuiet,
    });
    invalidateSingleFlight([
      'listInstalledApps',
      'listStartupItems',
      'listOptimizerApps',
      'listContextMenuItems',
    ]);
    return res;
  }
  const { state } = await loadMockEnv();
  await waitMs(220);
  const app = state.installedApps.find((a) => a.id === appId);
  if (!app) {
    throw new Error('未找到对应的已安装程序。');
  }
  invalidateSingleFlight([
    'listInstalledApps',
    'listStartupItems',
    'listOptimizerApps',
    'listContextMenuItems',
  ]);
  return {
    app_id: appId,
    invocation: {
      program: 'uninstall.exe',
      args: preferQuiet ? ['/S'] : [],
      is_quiet: preferQuiet && app.installer_type !== 'unknown',
      installer_type: app.installer_type,
      used_quiet_string: Boolean(preferQuiet && app.quiet_uninstall_string),
    },
    exit_code: 0,
    succeeded: true,
    detail: '演示预览模式未修改本机已安装软件。',
  };
}

export async function runUninstallAndWait(
  taskId: string,
  appId: string,
  preferQuiet: boolean,
): Promise<UninstallWaitReport> {
  if (isTauriRuntime()) {
    const res = await invokeCore<UninstallWaitReport>('run_uninstall_and_wait', {
      taskId,
      appId,
      preferQuiet,
    });
    invalidateSingleFlight([
      'listInstalledApps',
      'listStartupItems',
      'listOptimizerApps',
      'listContextMenuItems',
    ]);
    return res;
  }
  const { state } = await loadMockEnv();
  await waitMs(400);
  const app = state.installedApps.find((a) => a.id === appId);
  if (!app) {
    throw new Error('未找到对应的已安装程序。');
  }
  invalidateSingleFlight([
    'listInstalledApps',
    'listStartupItems',
    'listOptimizerApps',
    'listContextMenuItems',
  ]);
  return {
    launched: true,
    exited: true,
    exit_code: 0,
    used_job_object: true,
    used_elevated_runas: false,
    msi_busy_retries: 0,
    cancelled: false,
    terminated_on_cancel: false,
    app: { ...app },
  };
}

export async function removeBrokenUninstallEntry(appId: string): Promise<string> {
  if (isTauriRuntime()) {
    const res = await invokeCore<string>('remove_broken_uninstall_entry', { appId });
    invalidateSingleFlight([
      'listInstalledApps',
      'listStartupItems',
      'listOptimizerApps',
      'listContextMenuItems',
      'getBackupStorageSummary',
    ]);
    return res;
  }
  const { state } = await loadMockEnv();
  await waitMs(120);
  state.installedApps = state.installedApps.filter((a) => a.id !== appId);
  invalidateSingleFlight([
    'listInstalledApps',
    'listStartupItems',
    'listOptimizerApps',
    'listContextMenuItems',
    'getBackupStorageSummary',
  ]);
  return `${state.appPaths.reg_backups_dir}\\broken-uninstall-entry-dev.reg`;
}

export async function scanPostUninstallLeftovers(
  taskId: string,
  app: InstalledApp,
): Promise<DeepLeftoverScanReport> {
  if (isTauriRuntime()) {
    return invokeCore<DeepLeftoverScanReport>('scan_post_uninstall_leftovers', {
      taskId,
      app,
    });
  }
  const { mock } = await loadMockEnv();
  await simulateProgress(taskId, [
    { stage: 'cleaner_scan', processed: 1, total: 2, bytes: 128 * 1024 * 1024, path: '扫描残余目录…' },
    { stage: 'registry_orphan_scan', processed: 2, total: 2, bytes: 174 * 1024 * 1024, path: '检查残留注册表项…' },
  ]);
  return mock.createMockDeepLeftoverScanReport(app.display_name, app.publisher);
}

export async function cleanPostUninstallLeftovers(
  taskId: string,
  fileItems: DeepFileLeftover[],
  regItems: DeepRegistryLeftover[],
  allowLowConfidence = false,
): Promise<DeepLeftoverCleanReport> {
  if (isTauriRuntime()) {
    const res = await invokeCore<DeepLeftoverCleanReport>('clean_post_uninstall_leftovers', {
      taskId,
      fileItems,
      regItems,
      allowLowConfidence,
    });
    invalidateSingleFlight([
      'listInstalledApps',
      'listStartupItems',
      'listOptimizerApps',
      'listContextMenuItems',
      'getBackupStorageSummary',
      'inspectRecycleBin',
    ]);
    return res;
  }
  const { state } = await loadMockEnv();
  await waitMs(240);
  const reclaimed = fileItems.reduce((s, f) => s + f.size_bytes, 0);
  invalidateSingleFlight([
    'listInstalledApps',
    'listStartupItems',
    'listOptimizerApps',
    'listContextMenuItems',
    'getBackupStorageSummary',
    'inspectRecycleBin',
  ]);
  return {
    deleted_files: fileItems.length,
    failed_files: [],
    deleted_registry_keys: regItems.length,
    failed_registry_keys: [],
    reg_backup_path:
      regItems.length > 0
        ? `${state.appPaths.reg_backups_dir}\\post-uninstall-leftover-dev.reg`
        : null,
    reclaimed_bytes: reclaimed,
  };
}

export async function listWingetUpgrades(taskId?: string): Promise<WinGetUpgradeReport> {
  if (isTauriRuntime()) {
    return invokeCore<WinGetUpgradeReport>(
      'list_winget_upgrades',
      taskId ? { taskId } : undefined,
    );
  }
  const { mock } = await loadMockEnv();
  await waitMs(180);
  return mock.createMockWingetUpgrades();
}

export async function runWingetBatchUpgrades(
  taskId: string,
  packageIds: string[],
  silent: boolean,
): Promise<BatchUpgradeReport> {
  if (isTauriRuntime()) {
    const res = await invokeCore<BatchUpgradeReport>('run_winget_batch_upgrades', {
      taskId,
      packageIds,
      silent,
    });
    invalidateSingleFlight([
      'listInstalledApps',
      'listStartupItems',
      'listOptimizerApps',
      'listContextMenuItems',
    ]);
    return res;
  }
  await loadMockEnv();
  cancelledTaskIds.delete(taskId);
  const outcomes: PackageUpgradeOutcome[] = [];
  for (let i = 0; i < packageIds.length; i += 1) {
    const pkgId = packageIds[i];
    if (cancelledTaskIds.has(taskId)) {
      outcomes.push({
        package_id: pkgId,
        status: 'cancelled',
        exit_code: null,
        detail: '已响应取消请求。',
      });
      continue;
    }
    const stages = [
      `${pkgId} · 正在准备软件源`,
      `${pkgId} · 正在下载 42.6 MB / 186 MB`,
      `${pkgId} · 正在校验安装包哈希`,
      `${pkgId} · 正在安装更新`,
    ];
    for (const msg of stages) {
      if (cancelledTaskIds.has(taskId)) break;
      emitMockProgress({
        task_id: taskId,
        stage: 'win_get_batch_upgrade',
        processed: i,
        total_estimate: packageIds.length,
        scanned_bytes: 0,
        current_path: msg,
      });
      await waitMs(140);
    }
    emitMockProgress({
      task_id: taskId,
      stage: 'win_get_batch_upgrade',
      processed: i + 1,
      total_estimate: packageIds.length,
      scanned_bytes: 0,
      current_path: pkgId,
    });
    outcomes.push({
      package_id: pkgId,
      status: 'succeeded',
      exit_code: 0,
      detail: '升级完成。',
    });
  }
  cancelledTaskIds.delete(taskId);
  invalidateSingleFlight([
    'listInstalledApps',
    'listStartupItems',
    'listOptimizerApps',
    'listContextMenuItems',
  ]);
  return {
    outcomes,
    succeeded_count: outcomes.filter((o) => o.status === 'succeeded').length,
    failed_count: outcomes.filter((o) => o.status === 'failed').length,
    skipped_count: outcomes.filter((o) => o.status === 'skipped').length,
    cancelled_count: outcomes.filter((o) => o.status === 'cancelled').length,
  };
}

// ---------------------------------------------------------------------------
// Offline System Slimming (6)
// ---------------------------------------------------------------------------

export async function analyzeOldDrivers(): Promise<DriverAnalysisReport> {
  if (isTauriRuntime()) {
    return invokeCore<DriverAnalysisReport>('analyze_old_drivers');
  }
  const { mock, state } = await loadMockEnv();
  await waitMs(180);
  const full = mock.createMockDriverAnalysis(`${state.appPaths.root_dir}\\driver_backups`);
  return {
    ...full,
    old_candidates: full.old_candidates.filter(
      (c) => !state.removedDrivers.has(c.package.published_name),
    ),
  };
}

export async function backupAndDeleteOldDriver(
  publishedName: string,
  backupDir: string,
  skipBackup = false,
): Promise<DriverCleanupOutcome> {
  if (isTauriRuntime()) {
    const res = await invokeCore<DriverCleanupOutcome>('backup_and_delete_old_driver', {
      publishedName,
      backupDir,
      skipBackup,
    });
    invalidateSingleFlight(['getBackupStorageSummary', 'listDriverBackups']);
    return res;
  }
  const { state } = await loadMockEnv();
  await waitMs(220);
  state.removedDrivers.add(publishedName);
  if (!skipBackup) {
    const stem = publishedName.replace(/\.inf$/i, '');
    const pkgDir = `${backupDir}\\${stem}`;
    state.driverBackups = [
      {
        name: `${stem}\\${stem}_backup.inf`,
        inf_path: `${pkgDir}\\${stem}_backup.inf`,
        backup_dir: pkgDir,
        total_bytes: 42 * 1024 * 1024,
        modified_unix_secs: Math.floor(Date.now() / 1000),
      },
      ...state.driverBackups,
    ];
  }
  invalidateSingleFlight(['getBackupStorageSummary', 'listDriverBackups']);
  return {
    published_name: publishedName,
    backup_dir: skipBackup ? '' : backupDir,
    export_command: {
      program: 'pnputil',
      args: ['/export-driver', publishedName, backupDir],
    },
    delete_command: {
      program: 'pnputil',
      args: ['/delete-driver', publishedName],
    },
    exported: !skipBackup,
    deleted: true,
    detail: skipBackup
      ? '已跳过备份并安全移除旧驱动包。'
      : `已先导出备份至 ${backupDir}，并安全移除旧驱动包。`,
  };
}

export async function inspectWindowsSearchDb(
  thresholdBytes: number,
  mockElevated = false,
): Promise<SearchDbStatus> {
  if (isTauriRuntime()) {
    return invokeCore<SearchDbStatus>('inspect_windows_search_db', { thresholdBytes });
  }
  const { mock, state } = await loadMockEnv();
  await waitMs(100);
  const status = mock.createMockSearchDbStatus(thresholdBytes, mockElevated);
  if (state.searchDbRebuilt) {
    return {
      ...status,
      size_bytes: 128 * 1024 * 1024,
      is_bloated: false,
    };
  }
  return status;
}

export async function rebuildWindowsSearchIndex(
  dbPath: string,
  options?: { mockElevated?: boolean; deleteBackupAfterRestart?: boolean },
): Promise<SearchIndexRebuildReport> {
  const deleteBackupAfterRestart = options?.deleteBackupAfterRestart ?? true;
  if (isTauriRuntime()) {
    const res = await invokeCore<SearchIndexRebuildReport>('rebuild_windows_search_index', {
      dbPath,
      deleteBackupAfterRestart,
    });
    invalidateSingleFlight(['getBackupStorageSummary']);
    return res;
  }
  const { state } = await loadMockEnv();
  await waitMs(220);
  const backupPath = `${dbPath}.${Math.floor(Date.now() / 1000)}.bak`;
  if (!options?.mockElevated) {
    return {
      original_path: dbPath,
      backup_path: backupPath,
      rebuilt: false,
      service_restarted: true,
      error: '需要管理员权限才能安全备份并重建搜索索引。',
      backup_deleted: false,
      backup_freed_bytes: 0,
    };
  }
  state.searchDbRebuilt = true;
  invalidateSingleFlight(['getBackupStorageSummary']);
  return {
    original_path: dbPath,
    backup_path: backupPath,
    rebuilt: true,
    service_restarted: true,
    error: null,
    backup_deleted: deleteBackupAfterRestart,
    backup_freed_bytes: deleteBackupAfterRestart ? 1280 * 1024 * 1024 : 0,
  };
}

export async function listThisPcNamespaces(): Promise<ThisPcNamespaceEntry[]> {
  if (isTauriRuntime()) {
    return invokeCore<ThisPcNamespaceEntry[]>('list_this_pc_namespaces');
  }
  const { state } = await loadMockEnv();
  await waitMs(120);
  return [...state.thisPcEntries];
}

export async function disableThisPcEntriesWithBackup(
  entries: ThisPcNamespaceEntry[],
  backupPath: string,
): Promise<ThisPcDisableReport> {
  if (isTauriRuntime()) {
    const res = await invokeCore<ThisPcDisableReport>('disable_this_pc_entries_with_backup', {
      entries,
      backupPath,
    });
    invalidateSingleFlight(['getBackupStorageSummary']);
    return res;
  }
  const { state } = await loadMockEnv();
  await waitMs(180);
  const blocked = entries.find((e) => e.protected);
  if (blocked) {
    throw new Error('系统内置图标受保护，禁止隐藏或移除。');
  }
  const disabledIds = new Set(entries.map((e) => e.clsid));
  state.thisPcEntries = state.thisPcEntries.filter((e) => !disabledIds.has(e.clsid));
  invalidateSingleFlight(['getBackupStorageSummary']);
  return {
    backup_path: backupPath,
    backup_bytes: Math.max(480, entries.length * 360),
    disabled_count: entries.length,
    failed_count: 0,
    errors: [],
  };
}

// ---------------------------------------------------------------------------
// Physical Memory Cleaner & On-Demand Skip-UAC (6)
// ---------------------------------------------------------------------------

export async function subscribeMemoryCleaned(
  handler: (payload: MemoryCleanedEventPayload) => void,
): Promise<() => void> {
  if (isTauriRuntime()) {
    return listen<MemoryCleanedEventPayload>(MEMORY_CLEANED_EVENT_NAME, (event) => {
      handler(event.payload);
    });
  }
  mockMemoryListeners.add(handler);
  return () => {
    mockMemoryListeners.delete(handler);
  };
}

export async function subscribeMemoryPermissionRequired(
  handler: (payload: { trigger: string }) => void,
): Promise<() => void> {
  if (isTauriRuntime()) {
    return listen<{ trigger: string }>(MEMORY_PERMISSION_REQUIRED_EVENT_NAME, (event) => {
      handler(event.payload);
    });
  }
  mockMemoryPermListeners.add(handler);
  return () => {
    mockMemoryPermListeners.delete(handler);
  };
}

export async function getMemorySnapshot(): Promise<MemorySnapshot> {
  if (isTauriRuntime()) {
    return invokeCore<MemorySnapshot>('get_memory_snapshot');
  }
  const { mock, state } = await loadMockEnv();
  await waitMs(40);
  return mock.createMockMemorySnapshot(state.memoryStandbyRatio);
}

export async function cleanMemoryNow(options: MemoryCleanOptions): Promise<MemoryCleanReport> {
  if (isTauriRuntime()) {
    return invokeCore<MemoryCleanReport>('clean_memory_now', { options });
  }
  const { mock, state } = await loadMockEnv();
  const before = mock.createMockMemorySnapshot(state.memoryStandbyRatio);
  await waitMs(220);
  state.memoryStandbyRatio = 0.04;
  const afterBase = mock.createMockMemorySnapshot(state.memoryStandbyRatio);
  const reclaimedPhys = options.working_set ? Math.round(before.used_physical_bytes * 0.14) : Math.round(before.used_physical_bytes * 0.04);
  const afterUsed = Math.max(0, before.used_physical_bytes - reclaimedPhys);
  const after: MemorySnapshot = {
    ...afterBase,
    used_physical_bytes: afterUsed,
    available_physical_bytes: afterBase.total_physical_bytes - afterUsed,
    memory_load_percent: Math.round((afterUsed / afterBase.total_physical_bytes) * 100),
  };
  const executed = Object.entries(options)
    .filter(([, v]) => Boolean(v))
    .map(([k]) => k);
  return {
    before,
    after,
    reclaimed_physical_bytes: Math.max(0, before.used_physical_bytes - after.used_physical_bytes),
    reclaimed_standby_bytes: Math.max(0, before.standby_cache_bytes - after.standby_cache_bytes),
    executed_regions: executed,
    failed_regions: [],
    elapsed_ms: 215,
  };
}

export async function getMemoryCleanerSettings(): Promise<MemoryCleanerSettings> {
  if (isTauriRuntime()) {
    return invokeCore<MemoryCleanerSettings>('get_memory_cleaner_settings');
  }
  const { state } = await loadMockEnv();
  await waitMs(40);
  return {
    ...state.memorySettings,
    options: { ...state.memorySettings.options },
  };
}

export async function saveMemoryCleanerSettings(
  settings: MemoryCleanerSettings,
): Promise<MemoryCleanerSettings> {
  if (isTauriRuntime()) {
    return invokeCore<MemoryCleanerSettings>('save_memory_cleaner_settings', { settings });
  }
  const { state } = await loadMockEnv();
  await waitMs(60);
  const sanitized: MemoryCleanerSettings = {
    ...settings,
    options: { ...settings.options },
    threshold_percent: Math.min(95, Math.max(60, Math.round(settings.threshold_percent))),
    interval_minutes: Math.min(1440, Math.max(5, Math.round(settings.interval_minutes))),
    hotkey: settings.hotkey.trim() || 'Ctrl+F1',
  };
  state.memorySettings = sanitized;
  return { ...sanitized, options: { ...sanitized.options } };
}

export async function getSkipUacStatus(): Promise<SkipUacStatus> {
  if (isTauriRuntime()) {
    return invokeCore<SkipUacStatus>('get_skip_uac_status');
  }
  const { state } = await loadMockEnv();
  await waitMs(40);
  return { ...state.skipUacStatus };
}

export async function setSkipUacEnabled(enabled: boolean): Promise<SkipUacStatus> {
  if (isTauriRuntime()) {
    return invokeCore<SkipUacStatus>('set_skip_uac_enabled', { enabled });
  }
  const { state } = await loadMockEnv();
  await waitMs(120);
  state.skipUacStatus = {
    enabled,
    task_exists: enabled,
    path_matches: enabled,
    requires_elevation: false,
  };
  return { ...state.skipUacStatus };
}

// ---------------------------------------------------------------------------
// Context Menu, Explorer Restart, Backup Management, Prefs, Close & Updater (13)
// ---------------------------------------------------------------------------

export async function subscribeCloseConfirmNeeded(
  handler: (payload: CloseConfirmEventPayload) => void,
): Promise<() => void> {
  if (isTauriRuntime()) {
    return listen<CloseConfirmEventPayload>(CLOSE_CONFIRM_EVENT_NAME, (event) => {
      handler(event.payload);
    });
  }
  return () => undefined;
}

export async function listContextMenuItems(): Promise<ContextMenuInventoryView> {
  return singleFlight('listContextMenuItems', async () => {
    if (isTauriRuntime()) {
      return invokeCore<ContextMenuInventoryView>('list_context_menu_items');
    }
    const { state } = await loadMockEnv();
    await waitMs(120);
    return {
      classic_items: state.contextMenuInventory.classic_items.map((i) => ({ ...i })),
      shell_new_items: state.contextMenuInventory.shell_new_items.map((i) => ({ ...i })),
      blocked_clsids: state.contextMenuInventory.blocked_clsids.map((i) => ({ ...i })),
      win11_classic_status: { ...state.contextMenuInventory.win11_classic_status },
    };
  });
}

export async function setContextMenuClassicEnabled(
  id: string,
  enabled: boolean,
): Promise<ContextMenuClassicItem> {
  if (isTauriRuntime()) {
    const res = await invokeCore<ContextMenuClassicItem>('set_context_menu_classic_enabled', {
      id,
      enabled,
    });
    invalidateSingleFlight(['listContextMenuItems']);
    return res;
  }
  const { state } = await loadMockEnv();
  await waitMs(80);
  const slot = state.contextMenuInventory.classic_items.find((i) => i.id === id);
  if (!slot) {
    throw new Error('未找到对应的右键菜单项。');
  }
  slot.enabled = enabled;
  slot.disable_reasons = enabled ? [] : ['ProgrammaticAccessOnly'];
  invalidateSingleFlight(['listContextMenuItems']);
  return { ...slot };
}

export async function setContextMenuShellNewEnabled(
  id: string,
  enabled: boolean,
): Promise<ShellNewItem> {
  if (isTauriRuntime()) {
    const res = await invokeCore<ShellNewItem>('set_context_menu_shell_new_enabled', {
      id,
      enabled,
    });
    invalidateSingleFlight(['listContextMenuItems']);
    return res;
  }
  const { state } = await loadMockEnv();
  await waitMs(80);
  const slot = state.contextMenuInventory.shell_new_items.find((i) => i.id === id);
  if (!slot) {
    throw new Error('未找到对应的新建菜单项。');
  }
  slot.enabled = enabled;
  invalidateSingleFlight(['listContextMenuItems']);
  return { ...slot };
}

export async function setContextMenuClsidBlocked(
  hive: RegistryHive,
  clsid: string,
  blocked: boolean,
  displayLabel?: string,
): Promise<void> {
  if (isTauriRuntime()) {
    await invokeCore<void>('set_context_menu_clsid_blocked', {
      hive,
      clsid,
      blocked,
      displayLabel: displayLabel ?? null,
    });
    invalidateSingleFlight(['listContextMenuItems']);
    return;
  }
  const { state } = await loadMockEnv();
  await waitMs(80);
  const upperClsid = clsid.toUpperCase();
  if (blocked) {
    const exists = state.contextMenuInventory.blocked_clsids.some(
      (b) => b.hive === hive && b.clsid.toUpperCase() === upperClsid,
    );
    if (!exists) {
      state.contextMenuInventory.blocked_clsids.push({
        hive,
        clsid: upperClsid,
        display_name: displayLabel ?? clsid,
        blocked_label: displayLabel ?? null,
        dll_path: null,
        affected_items: [],
        requires_admin: hive === 'hklm',
        protected: false,
      });
    }
  } else {
    state.contextMenuInventory.blocked_clsids =
      state.contextMenuInventory.blocked_clsids.filter(
        (b) => !(b.hive === hive && b.clsid.toUpperCase() === upperClsid),
      );
  }
  const hasUserBlock = state.contextMenuInventory.blocked_clsids.some(
    (b) => b.hive === 'hkcu' && b.clsid.toUpperCase() === upperClsid,
  );
  const hasMachineBlock = state.contextMenuInventory.blocked_clsids.some(
    (b) => b.hive === 'hklm' && b.clsid.toUpperCase() === upperClsid,
  );
  const nextBlockState =
    hasUserBlock && hasMachineBlock
      ? 'both'
      : hasMachineBlock
        ? 'machine'
        : hasUserBlock
          ? 'user'
          : 'none';
  for (const item of state.contextMenuInventory.classic_items) {
    if (item.clsid && item.clsid.toUpperCase() === upperClsid) {
      item.global_block_state = nextBlockState;
    }
  }
  invalidateSingleFlight(['listContextMenuItems']);
}

export async function setWin11ClassicMenuEnabled(
  enabled: boolean,
): Promise<Win11ClassicMenuStatus> {
  if (isTauriRuntime()) {
    const res = await invokeCore<Win11ClassicMenuStatus>('set_win11_classic_menu_enabled', {
      enabled,
    });
    invalidateSingleFlight(['listContextMenuItems']);
    return res;
  }
  const { state } = await loadMockEnv();
  await waitMs(80);
  state.contextMenuInventory.win11_classic_status = {
    ...state.contextMenuInventory.win11_classic_status,
    classic_enabled: enabled,
  };
  invalidateSingleFlight(['listContextMenuItems']);
  return { ...state.contextMenuInventory.win11_classic_status };
}

export async function restartExplorer(): Promise<void> {
  if (isTauriRuntime()) {
    await invokeCore<void>('restart_explorer');
    return;
  }
  await waitMs(220);
}

export async function getBackupStorageSummary(): Promise<BackupStorageSummary> {
  return singleFlight('getBackupStorageSummary', async () => {
    if (isTauriRuntime()) {
      return invokeCore<BackupStorageSummary>('get_backup_storage_summary');
    }
    const { mock, state } = await loadMockEnv();
    await waitMs(80);
    return mock.createMockBackupStorageSummary(state.appPaths);
  });
}

export async function purgeBackupStorage(
  scope: BackupPurgeScope,
  olderThanDays?: number,
): Promise<BackupPurgeReport> {
  if (isTauriRuntime()) {
    const res = await invokeCore<BackupPurgeReport>('purge_backup_storage', {
      scope,
      olderThanDays: olderThanDays ?? null,
    });
    invalidateSingleFlight(['getBackupStorageSummary', 'listDriverBackups']);
    return res;
  }
  await waitMs(120);
  invalidateSingleFlight(['getBackupStorageSummary', 'listDriverBackups']);
  return {
    deleted_files: scope === 'all' ? 4 : 1,
    freed_bytes: scope === 'search_db_backups' ? 1280 * 1024 * 1024 : 24 * 1024 * 1024,
    failed_paths: [],
  };
}

export async function getAppPreferences(): Promise<AppPreferences> {
  if (isTauriRuntime()) {
    return invokeCore<AppPreferences>('get_app_preferences');
  }
  const { state } = await loadMockEnv();
  await waitMs(40);
  return { ...state.appPreferences };
}

export async function saveAppPreferences(prefs: AppPreferences): Promise<AppPreferences> {
  if (isTauriRuntime()) {
    return invokeCore<AppPreferences>('save_app_preferences', { prefs });
  }
  const { state } = await loadMockEnv();
  await waitMs(50);
  state.appPreferences = { ...prefs };
  return { ...state.appPreferences };
}

export async function performWindowCloseAction(
  action: 'exit' | 'minimize_to_tray',
): Promise<void> {
  if (isTauriRuntime()) {
    await invokeCore<void>('perform_window_close_action', { action });
    return;
  }
  await waitMs(40);
}

export async function checkAppUpdate(force = false): Promise<AppUpdateCheckResult> {
  if (isTauriRuntime()) {
    return invokeCore<AppUpdateCheckResult>('check_app_update', { force });
  }
  await waitMs(120);
  return {
    status: force ? 'up_to_date' : 'skipped_throttled',
    current_version: __APP_VERSION__,
    latest_version: __APP_VERSION__,
    release_url: 'https://github.com/Antelope-E/RCleaner/releases',
    release_notes: null,
    published_at: null,
    checked_at_unix_secs: Math.floor(Date.now() / 1000),
    message: force ? '当前已是最新版本' : '演示模式跳过联网检查',
  };
}

export async function openExternalUrl(url: string): Promise<void> {
  if (isTauriRuntime()) {
    await invokeCore<void>('open_external_url', { url });
    return;
  }
  await waitMs(40);
}

// ---------------------------------------------------------------------------
// Native Recycle Bin Inspection & Controlled Emptying (2)
// ---------------------------------------------------------------------------

export async function inspectRecycleBin(): Promise<RecycleBinSummary> {
  return singleFlight('inspectRecycleBin', async () => {
    if (isTauriRuntime()) {
      return invokeCore<RecycleBinSummary>('inspect_recycle_bin');
    }
    const { state } = await loadMockEnv();
    await waitMs(60);
    return {
      ...state.recycleBinSummary,
      drives: state.recycleBinSummary.drives.map((d) => ({ ...d })),
    };
  });
}

export async function emptyRecycleBin(driveRoot?: string): Promise<RecycleBinEmptyReport> {
  if (isTauriRuntime()) {
    const res = await invokeCore<RecycleBinEmptyReport>('empty_recycle_bin', {
      driveRoot: driveRoot ?? null,
    });
    invalidateSingleFlight(['inspectRecycleBin', 'listLocalDrives']);
    return res;
  }
  const { state } = await loadMockEnv();
  await waitMs(160);
  const target = driveRoot?.trim() || null;
  const current = state.recycleBinSummary;
  if (target) {
    const hit = current.drives.find(
      (d) => d.drive_root.toLowerCase() === target.toLowerCase(),
    );
    if (!hit || (hit.item_count === 0 && hit.total_bytes === 0)) {
      invalidateSingleFlight(['inspectRecycleBin', 'listLocalDrives']);
      return {
        freed_bytes: 0,
        emptied_items: 0,
        drive_root: target,
        already_empty: true,
      };
    }
    const freed = hit.total_bytes;
    const emptied = hit.item_count;
    const nextDrives = current.drives.map((d) =>
      d.drive_root.toLowerCase() === target.toLowerCase()
        ? { ...d, item_count: 0, total_bytes: 0 }
        : d,
    );
    state.recycleBinSummary = {
      total_items: nextDrives.reduce((s, d) => s + d.item_count, 0),
      total_bytes: nextDrives.reduce((s, d) => s + d.total_bytes, 0),
      drives: nextDrives,
    };
    invalidateSingleFlight(['inspectRecycleBin', 'listLocalDrives']);
    return {
      freed_bytes: freed,
      emptied_items: emptied,
      drive_root: target,
      already_empty: false,
    };
  }

  if (current.total_items === 0 && current.total_bytes === 0) {
    invalidateSingleFlight(['inspectRecycleBin', 'listLocalDrives']);
    return {
      freed_bytes: 0,
      emptied_items: 0,
      drive_root: null,
      already_empty: true,
    };
  }
  const freed = current.total_bytes;
  const emptied = current.total_items;
  state.recycleBinSummary = {
    total_items: 0,
    total_bytes: 0,
    drives: current.drives.map((d) => ({ ...d, item_count: 0, total_bytes: 0 })),
  };
  invalidateSingleFlight(['inspectRecycleBin', 'listLocalDrives']);
  return {
    freed_bytes: freed,
    emptied_items: emptied,
    drive_root: null,
    already_empty: false,
  };
}

// ---------------------------------------------------------------------------
// Disk Health, Ledger, Top-File Recycle & System Slimming Additions (15)
// ---------------------------------------------------------------------------

export async function inspectDisksHealth(): Promise<DiskHealthReport> {
  return singleFlight('inspectDisksHealth', async () => {
    if (isTauriRuntime()) {
      return invokeCore<DiskHealthReport>('inspect_disks_health');
    }
    const { mock } = await loadMockEnv();
    await waitMs(120);
    return mock.createMockDiskHealthReport();
  });
}

export async function loadDiskHealthLedger(): Promise<DiskHealthLedgerView> {
  return singleFlight('loadDiskHealthLedger', async () => {
    if (isTauriRuntime()) {
      return invokeCore<DiskHealthLedgerView>('load_disk_health_ledger');
    }
    const { mock } = await loadMockEnv();
    await waitMs(60);
    return mock.createMockDiskHealthLedgerView();
  });
}

export async function recordDiskHealthSnapshot(
  manual: boolean,
  note: string | null = null,
): Promise<DiskHealthSyncResult> {
  if (isTauriRuntime()) {
    const res = await invokeCore<DiskHealthSyncResult>('record_disk_health_snapshot', {
      manual,
      note,
    });
    invalidateSingleFlight(['loadDiskHealthLedger', 'inspectDisksHealth']);
    return res;
  }
  const { mock } = await loadMockEnv();
  await waitMs(120);
  invalidateSingleFlight(['loadDiskHealthLedger', 'inspectDisksHealth']);
  return mock.createMockDiskHealthSyncResult(manual, note);
}

export async function setDiskTbwBudget(
  diskUid: string,
  model: string,
  tbwBudgetGb: number | null,
): Promise<DiskHealthLedgerView> {
  if (isTauriRuntime()) {
    const res = await invokeCore<DiskHealthLedgerView>('set_disk_tbw_budget', {
      diskUid,
      model,
      tbwBudgetGb,
    });
    invalidateSingleFlight(['loadDiskHealthLedger']);
    return res;
  }
  if (
    tbwBudgetGb !== null &&
    (!Number.isInteger(tbwBudgetGb) || tbwBudgetGb < 1 || tbwBudgetGb > 100_000_000)
  ) {
    throw new CoreInvokeError({
      code: 'INTERNAL_ERROR',
      message: 'TBW 预算必须在 1..=100000000 GB（最高 100,000 TB）之间',
      retryable: false,
      details: null,
    });
  }
  const { mock } = await loadMockEnv();
  await waitMs(60);
  invalidateSingleFlight(['loadDiskHealthLedger']);
  return mock.updateMockDiskTbwBudget(diskUid, model, tbwBudgetGb);
}

export async function formatDiskHealthTextReport(
  disk: PhysicalDiskHealth,
  tbwBudgetGb: number | null,
): Promise<string> {
  if (isTauriRuntime()) {
    return invokeCore<string>('format_disk_health_text_report', {
      disk,
      tbwBudgetGb,
    });
  }
  const { mock } = await loadMockEnv();
  await waitMs(40);
  return mock.createMockDiskHealthTextReport(disk, tbwBudgetGb);
}

export async function getCachedWinsxsAnalysis(): Promise<WinSxSAnalysisReport | null> {
  return singleFlight('getCachedWinsxsAnalysis', async () => {
    if (isTauriRuntime()) {
      return invokeCore<WinSxSAnalysisReport | null>('get_cached_winsxs_analysis');
    }
    const { mock } = await loadMockEnv();
    await waitMs(40);
    return mock.createMockCachedWinSxSAnalysis();
  });
}

export async function inspectHibernationStatus(): Promise<HibernationStatus> {
  return singleFlight('inspectHibernationStatus', async () => {
    if (isTauriRuntime()) {
      return invokeCore<HibernationStatus>('inspect_hibernation_status');
    }
    const { mock, state } = await loadMockEnv();
    await waitMs(60);
    return mock.createMockHibernationStatus(state.hibernationEnabled);
  });
}

export async function setHibernationEnabled(enabled: boolean): Promise<HibernationToggleReport> {
  if (isTauriRuntime()) {
    const res = await invokeCore<HibernationToggleReport>('set_hibernation_enabled', { enabled });
    invalidateSingleFlight(['inspectHibernationStatus', 'listLocalDrives']);
    return res;
  }
  const { mock, state } = await loadMockEnv();
  await waitMs(180);
  const before = mock.createMockHibernationStatus(state.hibernationEnabled);
  state.hibernationEnabled = enabled;
  const after = mock.createMockHibernationStatus(state.hibernationEnabled);
  invalidateSingleFlight(['inspectHibernationStatus', 'listLocalDrives']);
  return {
    enabled: after.enabled,
    before_bytes: before.hiberfil_bytes,
    after_bytes: after.hiberfil_bytes,
    freed_bytes: Math.max(0, before.hiberfil_bytes - after.hiberfil_bytes),
  };
}

export async function analyzeWinsxsComponentStore(
  taskId: string,
): Promise<WinSxSAnalysisReport> {
  if (isTauriRuntime()) {
    const res = await invokeCore<WinSxSAnalysisReport>('analyze_winsxs_component_store', { taskId });
    invalidateSingleFlight(['getCachedWinsxsAnalysis']);
    return res;
  }
  const { mock } = await loadMockEnv();
  await simulateProgress(taskId, [
    { stage: 'system_tools_scan', processed: 18, total: 100, bytes: 0, path: '正在分析 WinSxS 组件存储（18%）' },
    { stage: 'system_tools_scan', processed: 64, total: 100, bytes: 0, path: '正在分析 WinSxS 组件存储（64%）' },
    { stage: 'system_tools_scan', processed: 100, total: 100, bytes: 0, path: '正在分析 WinSxS 组件存储（100%）' },
  ]);
  invalidateSingleFlight(['getCachedWinsxsAnalysis']);
  return mock.createMockWinSxSAnalysis();
}

export async function cleanWinsxsComponentStore(
  taskId: string,
  resetBase: boolean,
): Promise<WinSxSCleanReport> {
  if (isTauriRuntime()) {
    const res = await invokeCore<WinSxSCleanReport>('clean_winsxs_component_store', {
      taskId,
      resetBase,
    });
    invalidateSingleFlight(['listLocalDrives', 'getCachedWinsxsAnalysis']);
    return res;
  }
  await loadMockEnv();
  await simulateProgress(taskId, [
    { stage: 'system_tools_scan', processed: 24, total: 100, bytes: 0, path: '正在清理 WinSxS 组件存储（24%）' },
    { stage: 'system_tools_scan', processed: 78, total: 100, bytes: 0, path: '正在清理 WinSxS 组件存储（78%）' },
    { stage: 'system_tools_scan', processed: 100, total: 100, bytes: 0, path: '正在清理 WinSxS 组件存储（100%）' },
  ]);
  invalidateSingleFlight(['listLocalDrives', 'getCachedWinsxsAnalysis']);
  return {
    reset_base: resetBase,
    completed: true,
    summary: resetBase
      ? 'WinSxS 组件存储深度清理（ResetBase）已完成'
      : 'WinSxS 组件存储清理已完成',
  };
}

export async function inspectLegacyWindowsInstallations(
  taskId: string,
): Promise<LegacyWindowsReport> {
  if (isTauriRuntime()) {
    return invokeCore<LegacyWindowsReport>('inspect_legacy_windows_installations', { taskId });
  }
  const { mock } = await loadMockEnv();
  await waitMs(120);
  return mock.createMockLegacyWindowsReport();
}

export async function openDiskCleanup(driveLetter?: string): Promise<void> {
  if (isTauriRuntime()) {
    await invokeCore<void>('open_disk_cleanup', {
      driveLetter: driveLetter ?? null,
    });
    return;
  }
  await waitMs(60);
}

export async function listDriverBackups(): Promise<DriverBackupEntry[]> {
  return singleFlight('listDriverBackups', async () => {
    if (isTauriRuntime()) {
      return invokeCore<DriverBackupEntry[]>('list_driver_backups');
    }
    const { state } = await loadMockEnv();
    await waitMs(60);
    return state.driverBackups.map((item) => ({ ...item }));
  });
}

export async function restoreBackedUpDriver(infPath: string): Promise<string> {
  if (isTauriRuntime()) {
    return invokeCore<string>('restore_backed_up_driver', { infPath });
  }
  await waitMs(160);
  return '驱动已恢复安装（预览模式）';
}

export async function recycleDiskTopFiles(
  taskId: string,
  paths: string[],
): Promise<CleanExecutionReport> {
  if (isTauriRuntime()) {
    const res = await invokeCore<CleanExecutionReport>('recycle_disk_top_files', {
      taskId,
      paths,
    });
    invalidateSingleFlight(['inspectRecycleBin', 'listLocalDrives']);
    return res;
  }
  await loadMockEnv();
  const total = Math.max(paths.length, 1);
  await simulateProgress(
    taskId,
    paths.slice(0, 5).map((p, idx) => ({
      stage: 'cleaner_execute' as ProgressStage,
      processed: idx + 1,
      total,
      bytes: (idx + 1) * 512 * 1024 * 1024,
      path: p,
      delayMs: 120,
    })),
  );
  const outcomes: FileCleanOutcome[] = paths.map((path) => ({
    rule_id: 'disk.top_files',
    path,
    size_bytes: 512 * 1024 * 1024,
    kind: 'deleted',
    reason: null,
    detail: '已移入系统回收站。',
  }));
  invalidateSingleFlight(['inspectRecycleBin', 'listLocalDrives']);
  return {
    strategy: 'recycle_bin',
    planned_files: paths.length,
    planned_bytes: outcomes.reduce((acc, o) => acc + o.size_bytes, 0),
    deleted_files: outcomes.length,
    not_immediately_completed_files: 0,
    skipped_protected_files: 0,
    failed_files: 0,
    freed_bytes: outcomes.reduce((acc, o) => acc + o.size_bytes, 0),
    outcomes,
    skipped: [],
  };
}
