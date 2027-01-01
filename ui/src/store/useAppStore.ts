import { useSyncExternalStore } from 'react';
import {
  cancelTask,
  checkAppUpdate,
  formatCoreError,
  getAppPaths,
  getAppPreferences,
  getPrivilegeStatus,
  getSkipUacStatus,
  isCancelledError,
  isTauriRuntime,
  listInstalledApps,
  relaunchAsAdmin,
  runUninstallAndWait,
  scanPostUninstallLeftovers,
  setSkipUacEnabled,
  subscribeMemoryCleaned,
  subscribeMemoryPermissionRequired,
  subscribeProgress,
} from '../api/client';
import type {
  AiCacheReport,
  AiModelSpaceReport,
  AppPaths,
  AppPreferences,
  AppUpdateCheckResult,
  BackupStorageSummary,
  BrowserInspectionReport,
  CleanExecutionReport,
  CleanScanSummary,
  ContextMenuInventoryView,
  CustomCleanTab,
  DeepLeftoverScanReport,
  DiskAnalyzeResult,
  DiskHealthLedgerView,
  DiskHealthReport,
  DriverAnalysisReport,
  DriverBackupEntry,
  DuplicateScanReport,
  HealthCheckReport,
  HibernationStatus,
  InstalledApp,
  LegacyWindowsReport,
  LocalDriveInfo,
  MemoryCleanedEventPayload,
  MemoryCleanerSettings,
  MemoryCleanReport,
  MemorySnapshot,
  NavRoute,
  OptimizerAppsView,
  PrivilegeStatus,
  ProgressStage,
  RecycleBinSummary,
  RegistryOrphanEntry,
  SearchDbStatus,
  SkipUacStatus,
  SocialScanReport,
  StartupItem,
  TaskProgressPayload,
  ThisPcNamespaceEntry,
  WinGetUpgradeReport,
  WinSxSAnalysisReport,
} from '../api/types';
import { formatBytes } from '../components/EmptyState';

export type ThemeMode = 'light' | 'dark';

export type TaskLane = 'disk_io' | 'pkg_ops';

export type RouteId = NavRoute;

export interface CancelEventRecord {
  seq: number;
  lane: TaskLane;
  owner: NavRoute;
}

export interface PendingLeftoverReport {
  report: DeepLeftoverScanReport;
  stillInstalled: boolean;
}

export const UNINSTALL_INVALIDATE_KEYS = [
  'startupItems',
  'optimizerView',
  'wingetReport',
  'contextMenuInventory',
  'backupSummary',
  'recycleBinSummary',
] as const;

const MEMORY_TRIGGER_LABELS: Record<string, string> = {
  threshold: '阈值自动清理',
  interval: '定时自动清理',
  hotkey: '快捷键清理',
  tray: '托盘快捷清理',
};

export interface ActiveTaskState {
  taskId: string;
  lane: TaskLane;
  owner: NavRoute;
  title: string;
  stage: ProgressStage | string;
  message: string;
  processed: number;
  totalEstimate: number | null;
  scannedBytes: number;
  currentPath: string | null;
  currentItem: string | null;
  logs: string[];
  logSeq: number;
  startedAt: number;
  cancelling: boolean;
}

export interface ToastItem {
  id: string;
  kind: 'info' | 'success' | 'warning' | 'error';
  title: string;
  detail?: string;
}

/** Persistent per-page scan cache so switching sidebar routes never loses scan results. */
export interface PageCacheState {
  healthReport: HealthCheckReport | null;
  healthExecReport: CleanExecutionReport | null;
  healthCleanedSinceScan: boolean;
  sysCleanSummary: CleanScanSummary | null;
  aiCacheReport: AiCacheReport | null;
  browserCleanSummary: CleanScanSummary | null;
  browserReport: BrowserInspectionReport | null;
  socialReport: SocialScanReport | null;
  registryEntries: RegistryOrphanEntry[] | null;
  optimizerView: OptimizerAppsView | null;
  memorySnapshot: MemorySnapshot | null;
  memorySettings: MemoryCleanerSettings | null;
  lastMemoryCleanReport: { triggerLabel: string; report: MemoryCleanReport } | null;
  skipUacStatus: SkipUacStatus | null;
  startupItems: StartupItem[] | null;
  contextMenuInventory: ContextMenuInventoryView | null;
  backupSummary: BackupStorageSummary | null;
  localDrives: LocalDriveInfo[] | null;
  diskResult: DiskAnalyzeResult | null;
  diskReportsByDrive: Record<string, DiskAnalyzeResult>;
  diskTreeExpiredDrives: Record<string, boolean>;
  diskHealthReport: DiskHealthReport | null;
  diskHealthLedger: DiskHealthLedgerView | null;
  selectedDiskUid: string | null;
  aiModelReport: AiModelSpaceReport | null;
  duplicatesReport: DuplicateScanReport | null;
  installedApps: InstalledApp[] | null;
  wingetReport: WinGetUpgradeReport | null;
  driverReport: DriverAnalysisReport | null;
  driverBackups: DriverBackupEntry[] | null;
  searchStatus: SearchDbStatus | null;
  thisPcEntries: ThisPcNamespaceEntry[] | null;
  hibernationStatus: HibernationStatus | null;
  winsxsAnalysis: WinSxSAnalysisReport | null;
  winsxsCacheChecked: boolean;
  legacyWindowsReport: LegacyWindowsReport | null;
  recycleBinSummary: RecycleBinSummary | null;
}

/** Core app state intentionally excludes 60ms per-lane progress ticks to avoid re-rendering pages. */
export interface AppStoreState {
  activeRoute: NavRoute;
  customCleanTab: CustomCleanTab;
  sidebarCollapsed: boolean;
  theme: ThemeMode;
  isTauri: boolean;
  appPaths: AppPaths | null;
  appPreferences: AppPreferences;
  updateCheckResult: AppUpdateCheckResult | null;
  healthAdminGuideDismissed: boolean;
  privilegeStatus: PrivilegeStatus | null;
  badges: Partial<Record<NavRoute, number>>;
  badgeTitles: Partial<Record<NavRoute, string>>;
  hasTaskByLane: Record<TaskLane, boolean>;
  laneOwner: Record<TaskLane, NavRoute | null>;
  lastCancelOwner: CancelEventRecord | null;
  waitingUninstallApp: InstalledApp | null;
  waitingUninstallTaskId: string | null;
  waitingUninstallStartedAt: number | null;
  pendingLeftoverReport: PendingLeftoverReport | null;
  customCleanConsumedCancelSeq: number;
  customCleanManualOnlyTabs: CustomCleanTab[];
  customCleanInFlightTab: CustomCleanTab | null;
  updaterSilent: boolean;
  pageCache: PageCacheState;
}

function loadInitialTheme(): ThemeMode {
  try {
    const saved = window.localStorage.getItem('rcleaner.theme');
    if (saved === 'dark' || saved === 'light') {
      return saved;
    }
  } catch {
    // Ignore storage access errors.
  }
  return 'light';
}

function applyThemeClass(theme: ThemeMode): void {
  if (typeof document === 'undefined') {
    return;
  }
  if (theme === 'dark') {
    document.documentElement.classList.add('dark');
  } else {
    document.documentElement.classList.remove('dark');
  }
}

let state: AppStoreState = {
  activeRoute: 'health',
  customCleanTab: 'system_ai',
  sidebarCollapsed: false,
  theme: loadInitialTheme(),
  isTauri: isTauriRuntime(),
  appPaths: null,
  appPreferences: {
    close_behavior: 'exit',
    close_prompt_remembered: false,
    auto_check_updates: true,
    last_update_check_unix_secs: 0,
  },
  updateCheckResult: null,
  healthAdminGuideDismissed: false,
  privilegeStatus: null,
  badges: {},
  badgeTitles: {},
  hasTaskByLane: { disk_io: false, pkg_ops: false },
  laneOwner: { disk_io: null, pkg_ops: null },
  lastCancelOwner: null,
  waitingUninstallApp: null,
  waitingUninstallTaskId: null,
  waitingUninstallStartedAt: null,
  pendingLeftoverReport: null,
  customCleanConsumedCancelSeq: 0,
  customCleanManualOnlyTabs: [],
  customCleanInFlightTab: null,
  updaterSilent: false,
  pageCache: {
    healthReport: null,
    healthExecReport: null,
    healthCleanedSinceScan: false,
    sysCleanSummary: null,
    aiCacheReport: null,
    browserCleanSummary: null,
    browserReport: null,
    socialReport: null,
    registryEntries: null,
    optimizerView: null,
    memorySnapshot: null,
    memorySettings: null,
    lastMemoryCleanReport: null,
    skipUacStatus: null,
    startupItems: null,
    contextMenuInventory: null,
    backupSummary: null,
    localDrives: null,
    diskResult: null,
    diskReportsByDrive: {},
    diskTreeExpiredDrives: {},
    diskHealthReport: null,
    diskHealthLedger: null,
    selectedDiskUid: null,
    aiModelReport: null,
    duplicatesReport: null,
    installedApps: null,
    wingetReport: null,
    driverReport: null,
    driverBackups: null,
    searchStatus: null,
    thisPcEntries: null,
    hibernationStatus: null,
    winsxsAnalysis: null,
    winsxsCacheChecked: false,
    legacyWindowsReport: null,
    recycleBinSummary: null,
  },
};

const MAX_TASK_LOG_LINES = 500;
const TASK_LANE_ORDER: readonly TaskLane[] = ['disk_io', 'pkg_ops'];

let tasksByLane: Record<TaskLane, ActiveTaskState | null> = {
  disk_io: null,
  pkg_ops: null,
};
let activeTasksSnapshot: ActiveTaskState[] = [];
let toastsState: ToastItem[] = [];

applyThemeClass(state.theme);

const listeners = new Set<() => void>();
const taskListeners = new Set<() => void>();
const toastListeners = new Set<() => void>();

function emitChange(): void {
  for (const listener of listeners) {
    listener();
  }
}

function emitTaskChange(): void {
  for (const listener of taskListeners) {
    listener();
  }
}

function emitToastChange(): void {
  for (const listener of toastListeners) {
    listener();
  }
}

function setState(updater: (prev: AppStoreState) => AppStoreState): void {
  state = updater(state);
  emitChange();
}

function rebuildActiveTasksSnapshot(): void {
  const next: ActiveTaskState[] = [];
  for (const lane of TASK_LANE_ORDER) {
    const task = tasksByLane[lane];
    if (task) next.push(task);
  }
  activeTasksSnapshot = next;
}

function getLaneTask(lane: TaskLane): ActiveTaskState | null {
  return tasksByLane[lane];
}

function setLaneTask(lane: TaskLane, next: ActiveTaskState | null): void {
  const prevBusy = state.hasTaskByLane[lane];
  const prevOwner = state.laneOwner[lane];
  tasksByLane = { ...tasksByLane, [lane]: next };
  rebuildActiveTasksSnapshot();
  emitTaskChange();

  const nextBusy = next !== null;
  const nextOwner = next ? next.owner : null;
  if (prevBusy !== nextBusy || prevOwner !== nextOwner) {
    setState((prev) => ({
      ...prev,
      hasTaskByLane: { ...prev.hasTaskByLane, [lane]: nextBusy },
      laneOwner: { ...prev.laneOwner, [lane]: nextOwner },
    }));
  }
}

function subscribe(listener: () => void): () => void {
  listeners.add(listener);
  return () => {
    listeners.delete(listener);
  };
}

function subscribeTask(listener: () => void): () => void {
  taskListeners.add(listener);
  return () => {
    taskListeners.delete(listener);
  };
}

function subscribeToasts(listener: () => void): () => void {
  toastListeners.add(listener);
  return () => {
    toastListeners.delete(listener);
  };
}

export function useAppStore<T>(selector: (s: AppStoreState) => T): T {
  return useSyncExternalStore(
    subscribe,
    () => selector(state),
    () => selector(state),
  );
}

/** High-frequency isolated hook: subscribes ONLY to a single conflict-domain lane. */
export function useLaneTask(lane: TaskLane): ActiveTaskState | null {
  return useSyncExternalStore(
    subscribeTask,
    () => tasksByLane[lane],
    () => tasksByLane[lane],
  );
}

/** High-frequency isolated hook: returns the referentially stable list of 0..2 active lane tasks. */
export function useActiveTasks(): ActiveTaskState[] {
  return useSyncExternalStore(
    subscribeTask,
    () => activeTasksSnapshot,
    () => activeTasksSnapshot,
  );
}

/** Low-frequency boolean hook: only re-renders when the specified lane toggles busy/idle. */
export function useHasLaneTask(lane: TaskLane): boolean {
  return useAppStore((s) => s.hasTaskByLane[lane]);
}

/** Low-frequency owner hook: only re-renders when the specified lane's owner route changes. */
export function useLaneOwner(lane: TaskLane): NavRoute | null {
  return useAppStore((s) => s.laneOwner[lane]);
}

export function useToasts(): ToastItem[] {
  return useSyncExternalStore(subscribeToasts, () => toastsState, () => toastsState);
}

export function updatePageCache(
  partialOrUpdater:
    | Partial<PageCacheState>
    | ((prev: PageCacheState) => Partial<PageCacheState>),
): void {
  setState((prev) => {
    const patch =
      typeof partialOrUpdater === 'function'
        ? partialOrUpdater(prev.pageCache)
        : partialOrUpdater;
    return {
      ...prev,
      pageCache: {
        ...prev.pageCache,
        ...patch,
      },
    };
  });
}

/** Atomically stores an analyzed disk report under its normalized uppercase drive key (`"C:\\"`). */
export function setDiskReportForDrive(
  driveKey: string,
  result: DiskAnalyzeResult,
  options?: { treeSessionExpired?: boolean },
): void {
  setState((prev) => {
    const nextExpired = { ...prev.pageCache.diskTreeExpiredDrives };
    if (options?.treeSessionExpired) {
      nextExpired[driveKey] = true;
    } else {
      delete nextExpired[driveKey];
    }
    return {
      ...prev,
      pageCache: {
        ...prev.pageCache,
        diskResult: result,
        diskReportsByDrive: {
          ...prev.pageCache.diskReportsByDrive,
          [driveKey]: result,
        },
        diskTreeExpiredDrives: nextExpired,
      },
    };
  });
}

/** Clears specified cached page entries and resets any linked sidebar badges. */
export function invalidatePageCache(keys: Array<keyof PageCacheState>): void {
  if (keys.length === 0) return;
  setState((prev) => {
    const nextCache: PageCacheState = { ...prev.pageCache };
    const nextBadges = { ...prev.badges };
    const nextBadgeTitles = { ...prev.badgeTitles };
    for (const key of keys) {
      if (key === 'diskReportsByDrive') {
        nextCache.diskReportsByDrive = {};
        nextCache.diskTreeExpiredDrives = {};
      } else if (key === 'diskTreeExpiredDrives') {
        nextCache.diskTreeExpiredDrives = {};
      } else if (key === 'winsxsCacheChecked') {
        nextCache.winsxsCacheChecked = false;
      } else if (key === 'healthCleanedSinceScan') {
        nextCache.healthCleanedSinceScan = false;
      } else {
        (nextCache as unknown as Record<string, unknown>)[key] = null;
        if (key === 'diskResult') {
          nextCache.diskReportsByDrive = {};
          nextCache.diskTreeExpiredDrives = {};
        }
      }
      if (key === 'startupItems') {
        delete nextBadges.startup;
        delete nextBadgeTitles.startup;
      }
    }
    return {
      ...prev,
      pageCache: nextCache,
      badges: nextBadges,
      badgeTitles: nextBadgeTitles,
    };
  });
}

export function setPendingLeftoverReport(pending: PendingLeftoverReport | null): void {
  setState((prev) => ({ ...prev, pendingLeftoverReport: pending }));
}

export function setCustomCleanInFlightTab(tab: CustomCleanTab | null): void {
  setState((prev) => ({ ...prev, customCleanInFlightTab: tab }));
}

export function clearCustomCleanInFlightTab(tab: CustomCleanTab): void {
  setState((prev) =>
    prev.customCleanInFlightTab === tab ? { ...prev, customCleanInFlightTab: null } : prev,
  );
}

export function markCustomCleanTabManualOnly(tab: CustomCleanTab, manualOnly: boolean): void {
  setState((prev) => {
    const exists = prev.customCleanManualOnlyTabs.includes(tab);
    if (manualOnly) {
      if (exists) return prev;
      return { ...prev, customCleanManualOnlyTabs: [...prev.customCleanManualOnlyTabs, tab] };
    }
    if (!exists) return prev;
    return {
      ...prev,
      customCleanManualOnlyTabs: prev.customCleanManualOnlyTabs.filter((t) => t !== tab),
    };
  });
}

export function setCustomCleanConsumedCancelSeq(seq: number): void {
  setState((prev) =>
    prev.customCleanConsumedCancelSeq === seq
      ? prev
      : { ...prev, customCleanConsumedCancelSeq: seq },
  );
}

export function setUpdaterSilent(silent: boolean): void {
  setState((prev) => (prev.updaterSilent === silent ? prev : { ...prev, updaterSilent: silent }));
}

export function navigateTo(route: NavRoute, customCleanTab?: CustomCleanTab): void {
  setState((prev) => ({
    ...prev,
    activeRoute: route,
    customCleanTab: customCleanTab ?? prev.customCleanTab,
  }));
}

export const setRoute = navigateTo;

export function setCustomCleanTab(tab: CustomCleanTab): void {
  setState((prev) => ({ ...prev, customCleanTab: tab }));
}

export function toggleSidebarCollapsed(): void {
  setState((prev) => ({ ...prev, sidebarCollapsed: !prev.sidebarCollapsed }));
}

export function setTheme(theme: ThemeMode): void {
  applyThemeClass(theme);
  try {
    window.localStorage.setItem('rcleaner.theme', theme);
  } catch {
    // Ignore storage access errors.
  }
  setState((prev) => ({ ...prev, theme }));
}

export function toggleTheme(): void {
  setTheme(state.theme === 'light' ? 'dark' : 'light');
}

export function setBadgeCount(
  route: NavRoute,
  count: number | undefined,
  title?: string,
): void {
  setState((prev) => {
    const next = { ...prev.badges };
    const nextTitles = { ...prev.badgeTitles };
    if (count === undefined || count <= 0) {
      delete next[route];
      delete nextTitles[route];
    } else {
      next[route] = count;
      if (title) {
        nextTitles[route] = title;
      } else {
        delete nextTitles[route];
      }
    }
    return { ...prev, badges: next, badgeTitles: nextTitles };
  });
}

let toastSeq = 0;
const toastTimers = new Map<string, number>();
const toastRecentMap = new Map<string, { id: string; ts: number }>();
const TOAST_DEDUP_MS = 1500;

export function pushToast(
  kind: ToastItem['kind'],
  title: string,
  detail?: string,
  durationMs = 4500,
): void {
  const dedupKey = `${kind}|${title}|${detail ?? ''}`;
  const now = Date.now();
  const recent = toastRecentMap.get(dedupKey);
  if (recent && now - recent.ts < TOAST_DEDUP_MS) {
    const existing = toastsState.find((t) => t.id === recent.id);
    if (existing) {
      recent.ts = now;
      const oldTimer = toastTimers.get(existing.id);
      if (oldTimer !== undefined) {
        window.clearTimeout(oldTimer);
        toastTimers.delete(existing.id);
      }
      if (durationMs > 0) {
        const timerId = window.setTimeout(() => {
          toastTimers.delete(existing.id);
          dismissToast(existing.id);
        }, durationMs);
        toastTimers.set(existing.id, timerId);
      }
      return;
    }
  }

  toastSeq += 1;
  const id = `toast-${now}-${toastSeq}`;
  toastRecentMap.set(dedupKey, { id, ts: now });
  if (toastsState.length >= 5) {
    const dropped = toastsState.slice(0, toastsState.length - 4);
    for (const item of dropped) {
      const timer = toastTimers.get(item.id);
      if (timer !== undefined) {
        window.clearTimeout(timer);
        toastTimers.delete(item.id);
      }
      for (const [k, entry] of toastRecentMap.entries()) {
        if (entry.id === item.id) {
          toastRecentMap.delete(k);
        }
      }
    }
  }
  toastsState = [...toastsState.slice(-4), { id, kind, title, detail }];
  emitToastChange();
  if (durationMs > 0) {
    const timerId = window.setTimeout(() => {
      toastTimers.delete(id);
      dismissToast(id);
    }, durationMs);
    toastTimers.set(id, timerId);
  }
}

export function dismissToast(id: string): void {
  const timer = toastTimers.get(id);
  if (timer !== undefined) {
    window.clearTimeout(timer);
    toastTimers.delete(id);
  }
  for (const [key, entry] of toastRecentMap.entries()) {
    if (entry.id === id) {
      toastRecentMap.delete(key);
    }
  }
  toastsState = toastsState.filter((t) => t.id !== id);
  emitToastChange();
}

export function setAppPreferencesState(prefs: AppPreferences): void {
  setState((prev) => ({ ...prev, appPreferences: prefs }));
}

export function setUpdateCheckResult(result: AppUpdateCheckResult | null): void {
  setState((prev) => ({ ...prev, updateCheckResult: result }));
}

export function setHealthAdminGuideDismissed(dismissed: boolean): void {
  setState((prev) => ({ ...prev, healthAdminGuideDismissed: dismissed }));
}

let unifiedAdminBusy = false;

export async function toggleUnifiedAdminRun(): Promise<void> {
  if (unifiedAdminBusy) return;
  const isElevated = Boolean(state.privilegeStatus?.is_elevated);
  const skipUac = state.pageCache.skipUacStatus;
  const effectiveOn = Boolean(
    isElevated && skipUac?.enabled && skipUac.task_exists && skipUac.path_matches,
  );

  if (!isElevated) {
    await triggerRelaunchAsAdmin('enable-skip-uac');
    return;
  }

  unifiedAdminBusy = true;
  const targetEnabled = !effectiveOn;
  try {
    const updated = await setSkipUacEnabled(targetEnabled);
    updatePageCache({ skipUacStatus: updated });
    pushToast(
      'success',
      targetEnabled ? '已开启管理员运行' : '已关闭自动管理员启动，下次打开生效',
    );
  } catch (err) {
    const formatted = formatCoreError(err);
    pushToast('error', formatted.title, formatted.detail);
  } finally {
    unifiedAdminBusy = false;
  }
}

let taskSeq = 0;
let cancelSeq = 0;

export interface RunTrackedTaskOptions<T> {
  lane: TaskLane;
  owner: NavRoute;
  onSuccess?: (result: T) => void;
}

const LANE_BUSY_TITLES: Record<TaskLane, string> = {
  disk_io: '当前已有磁盘扫描或清理任务正在运行',
  pkg_ops: '当前已有软件安装或更新任务正在运行',
};

export async function runTrackedTask<T>(
  title: string,
  initialStage: ProgressStage | string,
  runner: (taskId: string) => Promise<T>,
  options: RunTrackedTaskOptions<T>,
): Promise<T | null> {
  const { lane, owner, onSuccess } = options;
  if (tasksByLane[lane]) {
    pushToast('warning', LANE_BUSY_TITLES[lane], '请等待当前任务完成或先点击取消。');
    return null;
  }
  taskSeq += 1;
  const now = Date.now();
  const taskId = `task-${now}-${taskSeq}`;
  setLaneTask(lane, {
    taskId,
    lane,
    owner,
    title,
    stage: initialStage,
    message: '',
    processed: 0,
    totalEstimate: null,
    scannedBytes: 0,
    currentPath: null,
    currentItem: null,
    logs: [],
    logSeq: 0,
    startedAt: now,
    cancelling: false,
  });
  let result: T;
  try {
    result = await runner(taskId);
  } catch (err) {
    if (getLaneTask(lane)?.taskId === taskId) {
      setLaneTask(lane, null);
    }
    if (isCancelledError(err)) {
      cancelSeq += 1;
      const myCancelSeq = cancelSeq;
      setState((prev) => {
        const shouldMarkManual =
          owner === 'custom_clean' &&
          lane === 'disk_io' &&
          prev.customCleanInFlightTab !== null &&
          !prev.customCleanManualOnlyTabs.includes(prev.customCleanInFlightTab);
        return {
          ...prev,
          lastCancelOwner: { seq: myCancelSeq, lane, owner },
          customCleanManualOnlyTabs:
            shouldMarkManual && prev.customCleanInFlightTab
              ? [...prev.customCleanManualOnlyTabs, prev.customCleanInFlightTab]
              : prev.customCleanManualOnlyTabs,
        };
      });
      pushToast('info', '任务已取消', title);
      return null;
    }
    const formatted = formatCoreError(err);
    pushToast('error', `${title} · ${formatted.title}`, formatted.detail);
    return null;
  }

  // Run `onSuccess` outside the runner's catch block so callback bugs are never reported as backend failures.
  try {
    onSuccess?.(result);
  } catch (cbErr) {
    const formatted = formatCoreError(cbErr);
    pushToast('warning', `${title} · 界面更新异常`, formatted.detail);
  } finally {
    if (getLaneTask(lane)?.taskId === taskId) {
      setLaneTask(lane, null);
    }
  }
  return result;
}

export async function cancelLaneTask(lane: TaskLane): Promise<void> {
  const current = tasksByLane[lane];
  if (!current || current.cancelling) {
    return;
  }
  setLaneTask(lane, { ...current, cancelling: true });
  try {
    await cancelTask({ taskId: current.taskId });
  } catch (err) {
    const latest = getLaneTask(lane);
    if (latest && latest.taskId === current.taskId) {
      setLaneTask(lane, { ...latest, cancelling: false });
    }
    const formatted = formatCoreError(err);
    pushToast('error', formatted.title, formatted.detail);
  }
}

export async function refreshSkipUacStatus(): Promise<SkipUacStatus | null> {
  try {
    const status = await getSkipUacStatus();
    updatePageCache({ skipUacStatus: status });
    return status;
  } catch {
    return null;
  }
}

export async function triggerRelaunchAsAdmin(
  pendingAction?: 'enable-skip-uac' | 'disable-skip-uac',
): Promise<void> {
  try {
    await relaunchAsAdmin(pendingAction);
    pushToast('info', '正在切换至管理员运行', '请在弹出的系统提示中点击「是」。');
  } catch (err) {
    if (isCancelledError(err)) {
      pushToast('info', '已取消开启管理员运行', '当前继续以标准权限运行。');
      return;
    }
    const formatted = formatCoreError(err);
    pushToast('warning', formatted.title, formatted.detail);
  }
}

export async function triggerPostUninstallDeepScan(
  app: InstalledApp,
  stillInstalled: boolean,
): Promise<void> {
  const report = await runTrackedTask(
    `扫描「${app.display_name}」残留`,
    'cleaner_scan',
    (taskId) => scanPostUninstallLeftovers(taskId, app),
    { lane: 'pkg_ops', owner: 'uninstaller' },
  );
  if (!report) return;
  setPendingLeftoverReport({ report, stillInstalled });
  if (state.activeRoute !== 'uninstaller') {
    pushToast(
      'success',
      `「${app.display_name}」残留扫描完成`,
      '请切回「卸载程序」查看并清理残留。',
      6000,
    );
  }
}

export async function startUninstallAndWait(
  targetApp: InstalledApp,
  quiet: boolean,
): Promise<void> {
  if (state.waitingUninstallTaskId) return;
  const startedAt = Date.now();
  const localTaskId = `uninstall-wait-${startedAt}`;
  setState((prev) => ({
    ...prev,
    waitingUninstallApp: targetApp,
    waitingUninstallTaskId: localTaskId,
    waitingUninstallStartedAt: startedAt,
  }));

  try {
    const waitRes = await runUninstallAndWait(localTaskId, targetApp.id, quiet);
    if (state.waitingUninstallTaskId !== localTaskId) {
      return;
    }
    setState((prev) => ({
      ...prev,
      waitingUninstallApp: null,
      waitingUninstallTaskId: null,
      waitingUninstallStartedAt: null,
    }));

    let freshApps: InstalledApp[] | null = null;
    try {
      freshApps = await listInstalledApps();
      updatePageCache({ installedApps: freshApps });
    } catch (err) {
      const formatted = formatCoreError(err);
      pushToast('error', formatted.title, formatted.detail);
    }

    if (!freshApps) {
      pushToast('warning', '未能确认卸载结果', '请手动刷新列表核对程序是否已移除。');
      return;
    }
    const stillInstalled = freshApps.some((a) => a.id === targetApp.id);
    if (!waitRes.exited || stillInstalled) {
      pushToast(
        'warning',
        '检测到程序仍处于已安装状态，已中止自动残留扫描',
        waitRes.exited
          ? `「${targetApp.display_name}」仍在已安装列表中（可能已取消卸载）。`
          : `等待「${targetApp.display_name}」卸载超时，请确认卸载向导是否已关闭。`,
      );
      return;
    }

    invalidatePageCache([...UNINSTALL_INVALIDATE_KEYS]);
    pushToast('success', `「${targetApp.display_name}」已完成卸载`, '正在扫描残留…');
    await triggerPostUninstallDeepScan(waitRes.app, false);
  } catch (err) {
    if (state.waitingUninstallTaskId === localTaskId) {
      setState((prev) => ({
        ...prev,
        waitingUninstallApp: null,
        waitingUninstallTaskId: null,
        waitingUninstallStartedAt: null,
      }));
    }
    const formatted = formatCoreError(err);
    if (formatted.code !== 'CANCELLED') {
      pushToast('error', formatted.title, formatted.detail);
    }
  }
}

export async function cancelUninstallWait(): Promise<void> {
  const tid = state.waitingUninstallTaskId;
  setState((prev) => ({
    ...prev,
    waitingUninstallApp: null,
    waitingUninstallTaskId: null,
    waitingUninstallStartedAt: null,
  }));
  if (tid) {
    await cancelTask({ taskId: tid }).catch(() => undefined);
  }
  pushToast('info', '已取消等待卸载追踪');
}

export async function finishUninstallWaitManually(): Promise<{
  stillInstalled: boolean;
  app: InstalledApp;
} | null> {
  const target = state.waitingUninstallApp;
  const tid = state.waitingUninstallTaskId;
  setState((prev) => ({
    ...prev,
    waitingUninstallApp: null,
    waitingUninstallTaskId: null,
    waitingUninstallStartedAt: null,
  }));
  if (tid) {
    await cancelTask({ taskId: tid }).catch(() => undefined);
  }
  if (!target) return null;

  let freshApps: InstalledApp[] | null = null;
  try {
    freshApps = await listInstalledApps();
    updatePageCache({ installedApps: freshApps });
  } catch (err) {
    const formatted = formatCoreError(err);
    pushToast('error', formatted.title, formatted.detail);
  }

  const stillInstalled = freshApps ? freshApps.some((a) => a.id === target.id) : true;
  if (stillInstalled) {
    pushToast(
      'warning',
      '检测到程序仍处于已安装状态',
      '如需预览其关联残留，请确认风险提示后再扫描。',
    );
    return { stillInstalled: true, app: target };
  }
  invalidatePageCache([...UNINSTALL_INVALIDATE_KEYS]);
  await triggerPostUninstallDeepScan(target, false);
  return { stillInstalled: false, app: target };
}

let bridgeInitPromise: Promise<void> | null = null;
let bridgeUnlisten: (() => void) | null = null;
let memoryPermUnlisten: (() => void) | null = null;
let memoryCleanedUnlisten: (() => void) | null = null;
let updateTimerId: number | null = null;
let bridgeEpoch = 0;

export function initAppBridge(): Promise<void> {
  if (bridgeInitPromise) {
    return bridgeInitPromise;
  }
  const myEpoch = ++bridgeEpoch;
  bridgeInitPromise = (async () => {
    try {
      const [paths, privilege, skipUac, prefs] = await Promise.all([
        getAppPaths(),
        getPrivilegeStatus().catch(() => null),
        getSkipUacStatus().catch(() => null),
        getAppPreferences().catch(() => null),
      ]);
      if (myEpoch !== bridgeEpoch) {
        return;
      }
      setState((prev) => ({
        ...prev,
        appPaths: paths,
        privilegeStatus: privilege,
        appPreferences: prefs ?? prev.appPreferences,
        pageCache: {
          ...prev.pageCache,
          skipUacStatus: skipUac,
        },
      }));
    } catch (err) {
      if (myEpoch !== bridgeEpoch) {
        return;
      }
      const formatted = formatCoreError(err);
      pushToast('warning', '未能读取配置目录', formatted.detail);
    }

    if (updateTimerId !== null) {
      window.clearTimeout(updateTimerId);
    }
    updateTimerId = window.setTimeout(() => {
      updateTimerId = null;
      if (myEpoch !== bridgeEpoch) return;
      void checkAppUpdate(false)
        .then((res) => {
          if (myEpoch !== bridgeEpoch) return;
          if (
            res.status === 'update_available' ||
            res.status === 'up_to_date' ||
            res.status === 'no_release_yet'
          ) {
            setUpdateCheckResult(res);
          }
        })
        .catch(() => undefined);
    }, 3000);

    const [unlisten, unlistenMemPerm, unlistenMemCleaned] = await Promise.all([
      subscribeProgress((payload: TaskProgressPayload) => {
        if (myEpoch !== bridgeEpoch) {
          return;
        }
        const matchedLane = TASK_LANE_ORDER.find(
          (lane) => tasksByLane[lane]?.taskId === payload.task_id,
        );
        if (!matchedLane) {
          return;
        }
        const current = tasksByLane[matchedLane];
        if (!current) {
          return;
        }
        const line = payload.current_path?.trim() ?? '';
        let nextLogs = current.logs;
        let nextLogSeq = current.logSeq;
        if (line && current.logs[current.logs.length - 1] !== line) {
          nextLogs = [...current.logs, line].slice(-MAX_TASK_LOG_LINES);
          nextLogSeq = current.logSeq + 1;
        }
        tasksByLane = {
          ...tasksByLane,
          [matchedLane]: {
            ...current,
            stage: payload.stage,
            message: line || current.message,
            processed: payload.processed,
            totalEstimate: payload.total_estimate,
            scannedBytes: payload.scanned_bytes,
            currentPath: payload.current_path,
            currentItem: line || current.currentItem,
            logs: nextLogs,
            logSeq: nextLogSeq,
          },
        };
        rebuildActiveTasksSnapshot();
        emitTaskChange();
      }).catch(() => () => undefined),
      subscribeMemoryPermissionRequired(() => {
        if (myEpoch !== bridgeEpoch) {
          return;
        }
        pushToast(
          'warning',
          '后台内存清理需要管理员权限',
          '请在顶部开启「管理员运行」开关。',
          6500,
        );
      }).catch(() => () => undefined),
      subscribeMemoryCleaned((payload: MemoryCleanedEventPayload) => {
        if (myEpoch !== bridgeEpoch) {
          return;
        }
        const triggerLabel = MEMORY_TRIGGER_LABELS[payload.trigger] ?? '自动清理';
        updatePageCache({
          memorySnapshot: payload.report.after,
          lastMemoryCleanReport: { triggerLabel, report: payload.report },
        });
        pushToast(
          'success',
          `${triggerLabel}完成`,
          `释放 ${formatBytes(payload.report.reclaimed_physical_bytes)} · 待机缓存释放 ${formatBytes(payload.report.reclaimed_standby_bytes)}`,
        );
      }).catch(() => () => undefined),
    ]);
    if (myEpoch !== bridgeEpoch) {
      unlisten();
      unlistenMemPerm();
      unlistenMemCleaned();
      return;
    }
    bridgeUnlisten = unlisten;
    memoryPermUnlisten = unlistenMemPerm;
    memoryCleanedUnlisten = unlistenMemCleaned;
  })();
  return bridgeInitPromise;
}

export function disposeAppBridge(): void {
  bridgeEpoch += 1;
  if (updateTimerId !== null) {
    window.clearTimeout(updateTimerId);
    updateTimerId = null;
  }
  if (bridgeUnlisten) {
    bridgeUnlisten();
    bridgeUnlisten = null;
  }
  if (memoryPermUnlisten) {
    memoryPermUnlisten();
    memoryPermUnlisten = null;
  }
  if (memoryCleanedUnlisten) {
    memoryCleanedUnlisten();
    memoryCleanedUnlisten = null;
  }
  bridgeInitPromise = null;
}
