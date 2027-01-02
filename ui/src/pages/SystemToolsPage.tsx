import { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import {
  AlertTriangle,
  ArchiveRestore,
  ChevronDown,
  ChevronRight,
  Database,
  ExternalLink,
  HardDriveDownload,
  History,
  Layers,
  Monitor,
  Power,
  RefreshCw,
  ShieldAlert,
  XCircle,
} from 'lucide-react';
import {
  analyzeOldDrivers,
  analyzeWinsxsComponentStore,
  backupAndDeleteOldDriver,
  cleanWinsxsComponentStore,
  disableThisPcEntriesWithBackup,
  formatCoreError,
  getCachedWinsxsAnalysis,
  inspectHibernationStatus,
  inspectLegacyWindowsInstallations,
  inspectWindowsSearchDb,
  listDriverBackups,
  listThisPcNamespaces,
  openDiskCleanup,
  parseCoreError,
  purgeBackupStorage,
  rebuildWindowsSearchIndex,
  restoreBackedUpDriver,
  setHibernationEnabled,
} from '../api/client';
import type {
  DriverBackupEntry,
  DriverCleanupOutcome,
  OldDriverCandidate,
  SearchIndexRebuildReport,
  ThisPcDisableReport,
  ThisPcNamespaceEntry,
  WinSxSCleanReport,
} from '../api/types';
import { ConfirmModal } from '../components/ConfirmModal';
import {
  formatBytes,
  formatElapsedMmSs,
  formatUnixTimestamp,
} from '../components/EmptyState';
import { ProtectedLockBadge } from '../components/RiskBadge';
import { sanitizeUserDetail } from '../i18n/labels';
import {
  cancelLaneTask,
  invalidatePageCache,
  pushToast,
  runTrackedTask,
  triggerRelaunchAsAdmin,
  updatePageCache,
  useAppStore,
  useHasLaneTask,
  useLaneOwner,
  useLaneTask,
} from '../store/useAppStore';

const SEARCH_THRESHOLD_BYTES = 1024 * 1024 * 1024;

function thisPcEntryKey(entry: ThisPcNamespaceEntry): string {
  return `${entry.hive}|${entry.view}|${entry.clsid}`;
}

function parseTaskStartMs(taskId: string): number {
  const match = /^task-(\d+)-/.exec(taskId);
  if (match) {
    const parsed = Number(match[1]);
    if (Number.isFinite(parsed) && parsed > 0) {
      return parsed;
    }
  }
  return Date.now();
}

function WinsxsInlineProgress() {
  const diskTask = useLaneTask('disk_io');
  const activeTaskId = diskTask && diskTask.owner === 'system_tools' ? diskTask.taskId : null;
  const [nowMs, setNowMs] = useState(() => Date.now());
  const startMs = useMemo(
    () => (activeTaskId ? parseTaskStartMs(activeTaskId) : null),
    [activeTaskId],
  );

  useEffect(() => {
    if (!activeTaskId) return;
    setNowMs(Date.now());
    const timer = window.setInterval(() => setNowMs(Date.now()), 1000);
    return () => window.clearInterval(timer);
  }, [activeTaskId]);

  if (!diskTask || diskTask.owner !== 'system_tools' || startMs === null) return null;
  const pct =
    diskTask.totalEstimate && diskTask.totalEstimate > 0
      ? Math.min(100, Math.max(0, Math.round((diskTask.processed / diskTask.totalEstimate) * 100)))
      : null;

  return (
    <div className="rc-card-subtle space-y-2 px-3.5 py-2.5 text-xs">
      <div className="flex items-center justify-between gap-2">
        <span className="min-w-0 flex-1 break-words font-medium leading-relaxed text-[var(--text-primary)]">
          {diskTask.message || diskTask.currentPath || diskTask.title}
        </span>
        <div className="flex shrink-0 items-center gap-2">
          <span className="rc-num text-[11px] text-[var(--text-muted)]">
            已耗时 {formatElapsedMmSs(startMs, nowMs)}
          </span>
          {pct !== null ? (
            <span className="rc-num text-[11px] font-semibold text-[var(--accent-text)]">
              {pct}%
            </span>
          ) : null}
          <button
            type="button"
            disabled={diskTask.cancelling}
            onClick={() => void cancelLaneTask('disk_io')}
            className="rc-ghost-btn inline-flex items-center gap-1 px-2 py-0.5 text-[11px]"
          >
            <XCircle className="h-3.5 w-3.5" strokeWidth={1.65} />
            {diskTask.cancelling ? '取消中…' : '取消'}
          </button>
        </div>
      </div>
      <div className="rc-bar-track h-1.5 w-full">
        <div
          className="rc-bar-fill bg-[var(--accent)]"
          style={{
            transform: `scaleX(${pct !== null ? pct / 100 : 0.25})`,
          }}
        />
      </div>
    </div>
  );
}

export function SystemToolsPage() {
  const appPaths = useAppStore((s) => s.appPaths);
  const isTauri = useAppStore((s) => s.isTauri);
  const diskBusy = useHasLaneTask('disk_io');
  const diskOwner = useLaneOwner('disk_io');
  const isWinsxsTaskRunning = diskBusy && diskOwner === 'system_tools';
  const driverReport = useAppStore((s) => s.pageCache.driverReport);
  const driverBackups = useAppStore((s) => s.pageCache.driverBackups);
  const searchStatus = useAppStore((s) => s.pageCache.searchStatus);
  const thisPcEntries = useAppStore((s) => s.pageCache.thisPcEntries);
  const hibernationStatus = useAppStore((s) => s.pageCache.hibernationStatus);
  const winsxsAnalysis = useAppStore((s) => s.pageCache.winsxsAnalysis);
  const legacyWindowsReport = useAppStore((s) => s.pageCache.legacyWindowsReport);

  const [mockElevated, setMockElevated] = useState(false);
  const [driverLoading, setDriverLoading] = useState(false);
  const [deletingDriver, setDeletingDriver] = useState(false);
  const [driverOutcome, setDriverOutcome] = useState<DriverCleanupOutcome | null>(null);
  const [confirmDriver, setConfirmDriver] = useState<OldDriverCandidate | null>(null);
  const [skipDriverBackup, setSkipDriverBackup] = useState(false);
  const [backupsOpen, setBackupsOpen] = useState(false);
  const [backupsLoading, setBackupsLoading] = useState(false);
  const [confirmRestoreBackup, setConfirmRestoreBackup] = useState<DriverBackupEntry | null>(null);
  const [restoringDriver, setRestoringDriver] = useState(false);

  const [hiberLoading, setHiberLoading] = useState(false);
  const [hiberToggling, setHiberToggling] = useState(false);
  const [confirmHiberTarget, setConfirmHiberTarget] = useState<boolean | null>(null);

  const [winsxsCleanReport, setWinsxsCleanReport] = useState<WinSxSCleanReport | null>(null);
  const [confirmWinsxsStandardOpen, setConfirmWinsxsStandardOpen] = useState(false);
  const [confirmWinsxsDeepOpen, setConfirmWinsxsDeepOpen] = useState(false);
  const [deepAckChecked, setDeepAckChecked] = useState(false);

  const [openingCleanmgr, setOpeningCleanmgr] = useState(false);

  const [searchLoading, setSearchLoading] = useState(false);
  const [rebuildingSearch, setRebuildingSearch] = useState(false);
  const [purgingSearchBak, setPurgingSearchBak] = useState(false);
  const [searchRebuildReport, setSearchRebuildReport] =
    useState<SearchIndexRebuildReport | null>(null);
  const [confirmRebuildOpen, setConfirmRebuildOpen] = useState(false);
  const [deleteBakAfterRestart, setDeleteBakAfterRestart] = useState(true);

  const [thisPcLoading, setThisPcLoading] = useState(false);
  const [disablingThisPc, setDisablingThisPc] = useState(false);
  const [showSystemThisPc, setShowSystemThisPc] = useState(false);
  const [selectedClsids, setSelectedClsids] = useState<Set<string>>(() => new Set());
  const [thisPcReport, setThisPcReport] = useState<ThisPcDisableReport | null>(null);
  const [confirmThisPcOpen, setConfirmThisPcOpen] = useState(false);
  const [frozenThisPcTs, setFrozenThisPcTs] = useState(() => Math.floor(Date.now() / 1000));
  const [adminPromptReason, setAdminPromptReason] = useState<string | null>(null);
  const attemptedAutoRef = useRef<{
    drivers: boolean;
    backups: boolean;
    hibernation: boolean;
    search: boolean;
    thisPc: boolean;
  }>({
    drivers: false,
    backups: false,
    hibernation: false,
    search: false,
    thisPc: false,
  });
  const mountedRef = useRef(true);
  const winsxsCacheLookupRef = useRef(false);

  useEffect(() => {
    mountedRef.current = true;
    return () => {
      mountedRef.current = false;
    };
  }, []);

  useEffect(() => {
    if (winsxsAnalysis || isWinsxsTaskRunning || winsxsCacheLookupRef.current) return;
    winsxsCacheLookupRef.current = true;
    void (async () => {
      try {
        const cached = await getCachedWinsxsAnalysis();
        if (cached) {
          updatePageCache({ winsxsAnalysis: cached, winsxsCacheChecked: true });
        }
      } catch {
        // 静默忽略缓存读取失败，等待用户手动分析。
      }
    })();
  }, [winsxsAnalysis, isWinsxsTaskRunning]);

  const anyWriteBusy =
    deletingDriver ||
    restoringDriver ||
    hiberToggling ||
    rebuildingSearch ||
    disablingThisPc ||
    purgingSearchBak ||
    diskBusy;

  const totalOldDriverBytes = useMemo(
    () =>
      (driverReport?.old_candidates ?? []).reduce(
        (sum, cand) => sum + (cand.package.estimated_bytes ?? 0),
        0,
      ),
    [driverReport],
  );

  const protectedThisPcCount = useMemo(
    () => (thisPcEntries ?? []).filter((e) => e.protected).length,
    [thisPcEntries],
  );
  const visibleThisPcEntries = useMemo(() => {
    if (!thisPcEntries) return null;
    return showSystemThisPc ? thisPcEntries : thisPcEntries.filter((e) => !e.protected);
  }, [thisPcEntries, showSystemThisPc]);

  useEffect(() => {
    if (confirmThisPcOpen) {
      setFrozenThisPcTs(Math.floor(Date.now() / 1000));
    }
  }, [confirmThisPcOpen]);

  const driverBackupDir =
    appPaths?.driver_backups_dir ||
    (appPaths?.root_dir ? `${appPaths.root_dir}\\driver_backups` : '');
  const thisPcBackupPath = useMemo(
    () =>
      appPaths?.reg_backups_dir
        ? `${appPaths.reg_backups_dir}\\this-pc-backup-${frozenThisPcTs}.reg`
        : '',
    [appPaths?.reg_backups_dir, frozenThisPcTs],
  );

  const handleAnalyzeDrivers = useCallback(async (quiet = false) => {
    if (mountedRef.current) {
      setDriverLoading(true);
      setDriverOutcome(null);
    }
    try {
      const report = await analyzeOldDrivers();
      updatePageCache({ driverReport: report });
      if (!quiet) {
        pushToast('success', '检测完成', `发现 ${report.old_candidates.length} 个旧版本驱动包。`);
      }
    } catch (err) {
      const formatted = formatCoreError(err);
      pushToast('error', formatted.title, formatted.detail);
    } finally {
      if (mountedRef.current) setDriverLoading(false);
    }
  }, []);

  const handleLoadDriverBackups = useCallback(async () => {
    if (mountedRef.current) setBackupsLoading(true);
    try {
      const list = await listDriverBackups();
      updatePageCache({ driverBackups: list });
    } catch (err) {
      const formatted = formatCoreError(err);
      pushToast('warning', '读取历史驱动备份失败', formatted.detail);
    } finally {
      if (mountedRef.current) setBackupsLoading(false);
    }
  }, []);

  const handleLoadHibernation = useCallback(async () => {
    if (mountedRef.current) setHiberLoading(true);
    try {
      const status = await inspectHibernationStatus();
      updatePageCache({ hibernationStatus: status });
    } catch (err) {
      const formatted = formatCoreError(err);
      pushToast('warning', '读取休眠状态失败', formatted.detail);
    } finally {
      if (mountedRef.current) setHiberLoading(false);
    }
  }, []);

  const handleConfirmToggleHibernation = async () => {
    if (confirmHiberTarget === null || anyWriteBusy) return;
    const targetEnabled = confirmHiberTarget;
    setHiberToggling(true);
    try {
      const report = await setHibernationEnabled(targetEnabled);
      if (mountedRef.current) setConfirmHiberTarget(null);
      invalidatePageCache(['diskResult', 'localDrives']);
      if (targetEnabled) {
        pushToast(
          'success',
          '已开启系统休眠',
          report.after_bytes > 0
            ? `当前休眠文件占用 ${formatBytes(report.after_bytes)}。`
            : '休眠功能已重新启用。',
        );
      } else {
        pushToast(
          'success',
          '已关闭系统休眠',
          report.freed_bytes > 0
            ? `已释放 ${formatBytes(report.freed_bytes)} 系统盘空间。`
            : '已关闭休眠与快速启动，后续可随时重新开启。',
        );
      }
      try {
        const refreshed = await inspectHibernationStatus();
        updatePageCache({ hibernationStatus: refreshed });
      } catch (refreshErr) {
        const rf = formatCoreError(refreshErr);
        pushToast('warning', '设置已更新，刷新休眠状态失败', rf.detail);
      }
    } catch (err) {
      if (mountedRef.current) setConfirmHiberTarget(null);
      if (parseCoreError(err)?.code === 'PERMISSION_DENIED') {
        if (mountedRef.current) {
          setAdminPromptReason('调整系统休眠设置需要管理员权限，是否立即开启管理员运行？');
        } else {
          pushToast('warning', '需要管理员权限', '调整系统休眠设置需要开启管理员运行。');
        }
        return;
      }
      const formatted = formatCoreError(err);
      pushToast('error', formatted.title, formatted.detail);
    } finally {
      if (mountedRef.current) setHiberToggling(false);
    }
  };

  const handleAnalyzeWinsxs = async () => {
    if (anyWriteBusy) return;
    setWinsxsCleanReport(null);
    let permDenied = false;
    const res = await runTrackedTask(
      '分析 WinSxS 组件存储',
      'system_tools_scan',
      async (taskId) => {
        try {
          return {
            ok: true as const,
            data: await analyzeWinsxsComponentStore(taskId),
          };
        } catch (err) {
          if (parseCoreError(err)?.code === 'PERMISSION_DENIED') {
            permDenied = true;
            return { ok: false as const };
          }
          throw err;
        }
      },
      {
        lane: 'disk_io',
        owner: 'system_tools',
        onSuccess: (payload) => {
          if (!payload.ok) return;
          updatePageCache({ winsxsAnalysis: payload.data, winsxsCacheChecked: true });
          pushToast(
            'success',
            '组件存储分析完成',
            `总占用 ${formatBytes(payload.data.component_store_bytes)}，可回收组件包 ${payload.data.reclaimable_packages} 个。`,
          );
        },
      },
    );
    if (permDenied) {
      if (mountedRef.current) {
        setAdminPromptReason('分析系统组件存储需要管理员权限，是否立即开启管理员运行？');
      } else {
        pushToast('warning', '需要管理员权限', '分析系统组件存储需要开启管理员运行。');
      }
      return;
    }
    if (!res || !res.ok) return;
  };

  const handleRunWinsxsClean = async (resetBase: boolean) => {
    if (anyWriteBusy) return;
    setConfirmWinsxsStandardOpen(false);
    setConfirmWinsxsDeepOpen(false);
    setDeepAckChecked(false);
    let permDenied = false;
    const res = await runTrackedTask(
      resetBase ? '深度清理 WinSxS 组件存储' : '标准清理 WinSxS 组件存储',
      'system_tools_scan',
      async (taskId) => {
        try {
          return {
            ok: true as const,
            data: await cleanWinsxsComponentStore(taskId, resetBase),
          };
        } catch (err) {
          if (parseCoreError(err)?.code === 'PERMISSION_DENIED') {
            permDenied = true;
            return { ok: false as const };
          }
          throw err;
        }
      },
      {
        lane: 'disk_io',
        owner: 'system_tools',
        onSuccess: (payload) => {
          if (!payload.ok) return;
          updatePageCache({
            winsxsAnalysis: null,
            winsxsCacheChecked: true,
          });
          invalidatePageCache(['diskResult', 'localDrives']);
          pushToast(
            'success',
            '组件存储清理完成',
            `${payload.data.summary}，可重新分析查看最新占用。`,
          );
        },
      },
    );
    if (permDenied) {
      if (mountedRef.current) {
        setAdminPromptReason('清理系统组件存储需要管理员权限，是否立即开启管理员运行？');
      } else {
        pushToast('warning', '需要管理员权限', '清理系统组件存储需要开启管理员运行。');
      }
      return;
    }
    if (!res || !res.ok) return;
    if (mountedRef.current) setWinsxsCleanReport(res.data);
  };

  const handleInspectLegacyWindows = async () => {
    if (anyWriteBusy) return;
    await runTrackedTask(
      '检测旧版 Windows 安装文件',
      'system_tools_scan',
      (taskId) => inspectLegacyWindowsInstallations(taskId),
      {
        lane: 'disk_io',
        owner: 'system_tools',
        onSuccess: (report) => {
          updatePageCache({ legacyWindowsReport: report });
          pushToast(
            'success',
            '检测完成',
            report.entries.length > 0
              ? `检测到 ${report.entries.length} 个旧版系统目录，共 ${formatBytes(report.total_bytes)}。`
              : '未检测到旧版 Windows 残留文件。',
          );
        },
      },
    );
  };

  const handleOpenDiskCleanup = async (driveLetter?: string) => {
    setOpeningCleanmgr(true);
    try {
      await openDiskCleanup(driveLetter);
      pushToast('info', '已打开系统磁盘清理', '请在官方工具中勾选「以前的 Windows 安装」进行移除。');
    } catch (err) {
      if (parseCoreError(err)?.code === 'PERMISSION_DENIED') {
        if (mountedRef.current) {
          setAdminPromptReason('打开系统磁盘清理需要管理员权限，是否立即开启管理员运行？');
        } else {
          pushToast('warning', '需要管理员权限', '打开系统磁盘清理需要开启管理员运行。');
        }
        return;
      }
      const formatted = formatCoreError(err);
      pushToast('error', formatted.title, formatted.detail);
    } finally {
      if (mountedRef.current) setOpeningCleanmgr(false);
    }
  };

  const handleConfirmRestoreDriver = async () => {
    if (!confirmRestoreBackup || anyWriteBusy) return;
    const entry = confirmRestoreBackup;
    setRestoringDriver(true);
    try {
      const summary = await restoreBackedUpDriver(entry.inf_path);
      if (mountedRef.current) setConfirmRestoreBackup(null);
      pushToast('success', '驱动已恢复安装', summary);
      try {
        const refreshed = await analyzeOldDrivers();
        updatePageCache({ driverReport: refreshed });
      } catch (refreshErr) {
        const rf = formatCoreError(refreshErr);
        pushToast('warning', '驱动已恢复，刷新列表失败', rf.detail);
      }
    } catch (err) {
      if (mountedRef.current) setConfirmRestoreBackup(null);
      if (parseCoreError(err)?.code === 'PERMISSION_DENIED') {
        if (mountedRef.current) {
          setAdminPromptReason('恢复备份驱动需要管理员权限，是否立即开启管理员运行？');
        } else {
          pushToast('warning', '需要管理员权限', '恢复备份驱动需要开启管理员运行。');
        }
        return;
      }
      const formatted = formatCoreError(err);
      pushToast('error', formatted.title, formatted.detail);
    } finally {
      if (mountedRef.current) setRestoringDriver(false);
    }
  };

  const handleConfirmDeleteDriver = async () => {
    if (!confirmDriver || !appPaths || anyWriteBusy) return;
    const target = confirmDriver;
    const skipBackup = skipDriverBackup;
    setDeletingDriver(true);
    try {
      const outcome = await backupAndDeleteOldDriver(
        target.package.published_name,
        driverBackupDir,
        skipBackup,
      );
      if (mountedRef.current) {
        setConfirmDriver(null);
        setSkipDriverBackup(false);
        setDriverOutcome(outcome);
      }
      pushToast(
        outcome.deleted ? 'success' : 'warning',
        outcome.deleted ? (skipBackup ? '已直接移除旧驱动' : '已备份并移除旧驱动') : '未完全移除',
        outcome.detail,
      );
      updatePageCache({ backupSummary: null });
      try {
        const [refreshed, refreshedBackups] = await Promise.all([
          analyzeOldDrivers(),
          listDriverBackups(),
        ]);
        updatePageCache({ driverReport: refreshed, driverBackups: refreshedBackups });
      } catch (refreshErr) {
        const rf = formatCoreError(refreshErr);
        pushToast('warning', '操作已完成，刷新驱动列表失败', rf.detail);
      }
    } catch (err) {
      if (mountedRef.current) {
        setConfirmDriver(null);
        setSkipDriverBackup(false);
      }
      if (parseCoreError(err)?.code === 'PERMISSION_DENIED') {
        if (mountedRef.current) {
          setAdminPromptReason('清理旧版本驱动需要管理员权限，是否立即开启管理员运行？');
        } else {
          pushToast('warning', '需要管理员权限', '清理旧版本驱动需要开启管理员运行。');
        }
        return;
      }
      const formatted = formatCoreError(err);
      pushToast('error', formatted.title, formatted.detail);
    } finally {
      if (mountedRef.current) setDeletingDriver(false);
    }
  };

  const handleInspectSearchDb = useCallback(async () => {
    if (mountedRef.current) {
      setSearchLoading(true);
      setSearchRebuildReport(null);
    }
    try {
      const status = await inspectWindowsSearchDb(SEARCH_THRESHOLD_BYTES, mockElevated);
      updatePageCache({ searchStatus: status });
    } catch (err) {
      const formatted = formatCoreError(err);
      pushToast('error', formatted.title, formatted.detail);
    } finally {
      if (mountedRef.current) setSearchLoading(false);
    }
  }, [mockElevated]);

  const handleConfirmRebuildSearch = async () => {
    if (!searchStatus || anyWriteBusy) return;
    const deleteBak = deleteBakAfterRestart;
    setRebuildingSearch(true);
    try {
      const res = await rebuildWindowsSearchIndex(searchStatus.path, {
        mockElevated,
        deleteBackupAfterRestart: deleteBak,
      });
      if (mountedRef.current) {
        setConfirmRebuildOpen(false);
        setSearchRebuildReport(res);
      }
      pushToast(
        res.rebuilt ? (res.service_restarted ? 'success' : 'warning') : 'warning',
        res.rebuilt
          ? res.service_restarted
            ? '索引已重建'
            : '索引已重置，但搜索服务未自动重启'
          : '未能重建索引',
        res.error ??
          (res.backup_deleted
            ? `已自动释放旧索引备份 ${formatBytes(res.backup_freed_bytes ?? 0)}`
            : res.backup_path),
      );
      updatePageCache({ backupSummary: null });
      try {
        const refreshed = await inspectWindowsSearchDb(SEARCH_THRESHOLD_BYTES, mockElevated);
        updatePageCache({ searchStatus: refreshed });
      } catch (refreshErr) {
        const rf = formatCoreError(refreshErr);
        pushToast('warning', '操作已完成，刷新索引状态失败', rf.detail);
      }
    } catch (err) {
      if (mountedRef.current) setConfirmRebuildOpen(false);
      if (parseCoreError(err)?.code === 'PERMISSION_DENIED') {
        if (mountedRef.current) {
          setAdminPromptReason('备份并重建搜索索引需要管理员权限，是否立即开启管理员运行？');
        } else {
          pushToast('warning', '需要管理员权限', '备份并重建搜索索引需要开启管理员运行。');
        }
        return;
      }
      const formatted = formatCoreError(err);
      pushToast('error', formatted.title, formatted.detail);
    } finally {
      if (mountedRef.current) setRebuildingSearch(false);
    }
  };

  const handlePurgeSearchStaleBackups = async () => {
    if (anyWriteBusy) return;
    setPurgingSearchBak(true);
    try {
      const res = await purgeBackupStorage('search_db_backups');
      pushToast(
        res.failed_paths.length > 0 ? 'warning' : 'success',
        '旧索引备份清理完成',
        `删除 ${res.deleted_files} 个文件，释放 ${formatBytes(res.freed_bytes)}。`,
      );
      updatePageCache({ backupSummary: null });
      try {
        const refreshed = await inspectWindowsSearchDb(SEARCH_THRESHOLD_BYTES, mockElevated);
        updatePageCache({ searchStatus: refreshed });
      } catch (refreshErr) {
        const rf = formatCoreError(refreshErr);
        pushToast('warning', '备份已清理，刷新索引状态失败', rf.detail);
      }
    } catch (err) {
      if (parseCoreError(err)?.code === 'PERMISSION_DENIED') {
        if (mountedRef.current) {
          setAdminPromptReason('清理旧索引备份需要管理员权限，是否立即开启管理员运行？');
        } else {
          pushToast('warning', '需要管理员权限', '清理旧索引备份需要开启管理员运行。');
        }
        return;
      }
      const formatted = formatCoreError(err);
      pushToast('error', formatted.title, formatted.detail);
    } finally {
      if (mountedRef.current) setPurgingSearchBak(false);
    }
  };

  const handleListThisPc = useCallback(async () => {
    if (mountedRef.current) {
      setThisPcLoading(true);
      setThisPcReport(null);
    }
    try {
      const list = await listThisPcNamespaces();
      updatePageCache({ thisPcEntries: list });
      if (mountedRef.current) setSelectedClsids(new Set());
    } catch (err) {
      const formatted = formatCoreError(err);
      pushToast('error', formatted.title, formatted.detail);
    } finally {
      if (mountedRef.current) setThisPcLoading(false);
    }
  }, []);

  useEffect(() => {
    if (!hibernationStatus && !attemptedAutoRef.current.hibernation) {
      attemptedAutoRef.current.hibernation = true;
      void handleLoadHibernation();
    }
    if (!driverReport && !attemptedAutoRef.current.drivers) {
      attemptedAutoRef.current.drivers = true;
      void handleAnalyzeDrivers(true);
    }
    if (!driverBackups && !attemptedAutoRef.current.backups) {
      attemptedAutoRef.current.backups = true;
      void handleLoadDriverBackups();
    }
    if (!searchStatus && !attemptedAutoRef.current.search) {
      attemptedAutoRef.current.search = true;
      void handleInspectSearchDb();
    }
    if (!thisPcEntries && !attemptedAutoRef.current.thisPc) {
      attemptedAutoRef.current.thisPc = true;
      void handleListThisPc();
    }
  }, [
    hibernationStatus,
    driverReport,
    driverBackups,
    searchStatus,
    thisPcEntries,
    handleLoadHibernation,
    handleAnalyzeDrivers,
    handleLoadDriverBackups,
    handleInspectSearchDb,
    handleListThisPc,
  ]);

  const handleConfirmDisableThisPc = async () => {
    if (!appPaths || anyWriteBusy) return;
    const targets = (thisPcEntries ?? []).filter(
      (e) => !e.protected && selectedClsids.has(thisPcEntryKey(e)),
    );
    if (targets.length === 0) return;
    setDisablingThisPc(true);
    try {
      const report = await disableThisPcEntriesWithBackup(targets, thisPcBackupPath);
      if (mountedRef.current) {
        setConfirmThisPcOpen(false);
        setThisPcReport(report);
      }
      if (report.disabled_count === 0 && report.failed_count > 0) {
        pushToast('error', '未能隐藏所选图标', `${report.failed_count} 项操作失败，请查看明细。`);
      } else {
        pushToast(
          report.failed_count > 0 ? 'warning' : 'success',
          `已备份并隐藏 ${report.disabled_count} 项`,
          report.failed_count > 0 ? `${report.failed_count} 项未成功隐藏，请查看明细。` : undefined,
        );
      }
      updatePageCache({ backupSummary: null });
      try {
        const refreshed = await listThisPcNamespaces();
        updatePageCache({ thisPcEntries: refreshed });
        if (mountedRef.current) setSelectedClsids(new Set());
      } catch (refreshErr) {
        const rf = formatCoreError(refreshErr);
        pushToast('warning', '操作已完成，刷新图标列表失败', rf.detail);
      }
    } catch (err) {
      if (mountedRef.current) setConfirmThisPcOpen(false);
      if (parseCoreError(err)?.code === 'PERMISSION_DENIED') {
        if (mountedRef.current) {
          setAdminPromptReason('隐藏「此电脑」中的系统级图标需要管理员权限，是否立即开启管理员运行？');
        } else {
          pushToast('warning', '需要管理员权限', '隐藏「此电脑」中的系统级图标需要开启管理员运行。');
        }
        return;
      }
      const formatted = formatCoreError(err);
      pushToast('error', formatted.title, formatted.detail);
    } finally {
      if (mountedRef.current) setDisablingThisPc(false);
    }
  };

  const searchRatio = searchStatus
    ? Math.min(1, Math.max(0, searchStatus.size_bytes / Math.max(1, searchStatus.threshold_bytes)))
    : 0;

  return (
    <div className="mx-auto max-w-[980px] space-y-6">
      <div className="rc-divider flex flex-wrap items-end justify-between gap-3 border-b pb-4">
        <div>
          <h1 className="text-[18px] font-semibold tracking-tight text-[var(--text-primary)]">
            系统瘦身
          </h1>
          <p className="mt-0.5 text-xs text-[var(--text-muted)]">清理系统冗余，操作前自动备份</p>
        </div>

        {!isTauri ? (
          <label className="rc-banner-warn flex cursor-pointer items-center gap-1.5 px-3 py-1.5 text-xs">
            <input
              type="checkbox"
              checked={mockElevated}
              onChange={(e) => setMockElevated(e.target.checked)}
              className="rc-check-warn h-3.5 w-3.5"
            />
            <span>模拟管理员权限</span>
          </label>
        ) : null}
      </div>

      {/* 1. 休眠文件管理（hiberfil.sys） */}
      <section className="rc-divider space-y-3 border-b pb-6">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div>
            <div className="flex items-center gap-2 text-sm font-semibold text-[var(--text-primary)]">
              <Power className="h-4 w-4 text-[var(--accent)]" strokeWidth={1.65} />
              休眠文件管理
            </div>
            <p className="mt-0.5 text-[11.5px] text-[var(--text-muted)]">
              管理 Windows 休眠与快速启动占用的系统盘空间（hiberfil.sys），关闭后可随时重新开启。
            </p>
          </div>
          <div className="flex flex-wrap items-center gap-2">
            <button
              type="button"
              disabled={hiberLoading || hiberToggling}
              onClick={() => void handleLoadHibernation()}
              className="rc-btn-secondary inline-flex items-center gap-1.5 px-3 py-1.5 text-xs"
            >
              <RefreshCw
                className={`h-3.5 w-3.5 ${hiberLoading ? 'animate-spin' : ''}`}
                strokeWidth={1.65}
              />
              刷新状态
            </button>
            {hibernationStatus ? (
              <button
                type="button"
                disabled={anyWriteBusy}
                onClick={() => setConfirmHiberTarget(!hibernationStatus.enabled)}
                className={
                  hibernationStatus.enabled
                    ? 'rc-btn-warn px-3 py-1.5 text-xs'
                    : 'rc-btn-primary px-3 py-1.5 text-xs'
                }
              >
                {hibernationStatus.enabled ? '关闭休眠' : '开启休眠'}
              </button>
            ) : null}
          </div>
        </div>

        {hibernationStatus ? (
          <div className="rc-card-subtle flex flex-wrap items-center justify-between gap-3 px-4 py-3 text-xs">
            <div className="min-w-0 flex-1 space-y-0.5">
              <div className="flex items-center gap-2 font-medium text-[var(--text-primary)]">
                <span
                  className="h-1.5 w-1.5 rounded-full"
                  style={{
                    backgroundColor: hibernationStatus.enabled
                      ? 'var(--dot-safe)'
                      : 'var(--dot-neutral)',
                  }}
                />
                <span>
                  {hibernationStatus.enabled && !hibernationStatus.hiberfil_exists
                    ? '已开启（当前未生成休眠文件，占用 0 B）'
                    : hibernationStatus.enabled
                      ? '已开启'
                      : '已关闭'}
                </span>
              </div>
              <div className="break-all font-mono text-[11px] text-[var(--text-muted)]">
                {hibernationStatus.hiberfil_path}
              </div>
            </div>
            <div className="rc-num shrink-0 text-right">
              <div className="text-[11px] text-[var(--text-muted)]">当前占用</div>
              <div className="text-sm font-semibold text-[var(--text-primary)]">
                {formatBytes(hibernationStatus.hiberfil_bytes)}
              </div>
            </div>
          </div>
        ) : null}
      </section>

      {/* 2. 系统组件存储（WinSxS） */}
      <section className="rc-divider space-y-3 border-b pb-6">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div>
            <div className="flex items-center gap-2 text-sm font-semibold text-[var(--text-primary)]">
              <Layers className="h-4 w-4 text-[var(--text-secondary)]" strokeWidth={1.65} />
              系统组件存储（WinSxS）
            </div>
            <p className="mt-0.5 text-[11.5px] text-[var(--text-muted)]">
              通过 Windows 官方组件维护工具分析并回收旧版系统更新组件，耗时视硬盘速度而定。
            </p>
            <p className="mt-0.5 text-[11px] text-[var(--text-muted)]">
              分析在 95%～100% 阶段需由系统核算组件共享占用，耗时可能较长，也可跳过分析直接执行「标准清理」。
            </p>
          </div>
          <div className="flex flex-wrap items-center gap-2">
            <button
              type="button"
              disabled={anyWriteBusy}
              onClick={() => void handleAnalyzeWinsxs()}
              className="rc-btn-secondary inline-flex items-center gap-1.5 px-3 py-1.5 text-xs"
            >
              <RefreshCw className="h-3.5 w-3.5" strokeWidth={1.65} />
              {winsxsAnalysis ? '重新分析' : '分析组件存储'}
            </button>
            <button
              type="button"
              disabled={anyWriteBusy}
              onClick={() => setConfirmWinsxsStandardOpen(true)}
              className="rc-btn-primary px-3 py-1.5 text-xs"
            >
              标准清理
            </button>
            <button
              type="button"
              disabled={anyWriteBusy}
              onClick={() => {
                setDeepAckChecked(false);
                setConfirmWinsxsDeepOpen(true);
              }}
              className="rc-btn-secondary border-[var(--badge-warn-border)] px-3 py-1.5 text-xs text-[var(--badge-warn-fg)]"
            >
              深度清理
            </button>
          </div>
        </div>

        <WinsxsInlineProgress />

        {winsxsCleanReport ? (
          <div className="rc-banner-safe px-3 py-2 text-xs">
            {winsxsCleanReport.summary}，可点击「分析组件存储」查看最新占用。
          </div>
        ) : null}

        {winsxsAnalysis ? (
          <div className="space-y-2.5">
            <div className="grid grid-cols-2 gap-2.5 sm:grid-cols-4">
              <div className="rc-card-subtle px-3 py-2.5">
                <div className="text-[11px] text-[var(--text-muted)]">组件存储总占用</div>
                <div className="rc-num mt-0.5 text-sm font-semibold text-[var(--text-primary)]">
                  {formatBytes(winsxsAnalysis.component_store_bytes)}
                </div>
              </div>
              <div className="rc-card-subtle px-3 py-2.5">
                <div className="text-[11px] text-[var(--text-muted)]">备份与已停用功能</div>
                <div className="rc-num mt-0.5 text-sm font-semibold text-[var(--text-primary)]">
                  {formatBytes(winsxsAnalysis.backups_and_disabled_bytes)}
                </div>
              </div>
              <div className="rc-card-subtle px-3 py-2.5">
                <div className="text-[11px] text-[var(--text-muted)]">缓存与临时数据</div>
                <div className="rc-num mt-0.5 text-sm font-semibold text-[var(--text-primary)]">
                  {formatBytes(winsxsAnalysis.cache_and_temp_bytes)}
                </div>
              </div>
              <div className="rc-card-subtle px-3 py-2.5">
                <div className="text-[11px] text-[var(--text-muted)]">可回收组件包</div>
                <div className="rc-num mt-0.5 text-sm font-semibold text-[var(--text-primary)]">
                  {winsxsAnalysis.reclaimable_packages} 个
                </div>
              </div>
            </div>
            <div className="flex flex-wrap items-center justify-between gap-2 text-[11px] text-[var(--text-muted)]">
              <span className="rc-num">
                分析时间：{formatUnixTimestamp(winsxsAnalysis.analyzed_unix_secs)} · 与 Windows 共享{' '}
                {formatBytes(winsxsAnalysis.shared_with_windows_bytes)}
              </span>
              <span
                className={`inline-flex items-center gap-1.5 font-medium ${
                  winsxsAnalysis.cleanup_recommended
                    ? 'text-[var(--badge-warn-fg)]'
                    : 'text-[var(--badge-safe-fg)]'
                }`}
              >
                <span
                  className="h-1.5 w-1.5 rounded-full"
                  style={{
                    backgroundColor: winsxsAnalysis.cleanup_recommended
                      ? 'var(--dot-warn)'
                      : 'var(--dot-safe)',
                  }}
                />
                {winsxsAnalysis.cleanup_recommended ? '建议清理' : '当前无需清理'}
              </span>
            </div>
          </div>
        ) : null}
      </section>

      {/* 3. 旧版 Windows 安装文件（Windows.old 等 · 纯只读） */}
      <section className="rc-divider space-y-3 border-b pb-6">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div>
            <div className="flex items-center gap-2 text-sm font-semibold text-[var(--text-primary)]">
              <History className="h-4 w-4 text-[var(--text-secondary)]" strokeWidth={1.65} />
              旧版 Windows 安装文件
              <ProtectedLockBadge label="只读检测" />
            </div>
            <p className="mt-0.5 text-[11.5px] text-[var(--text-muted)]">
              由 Windows 官方磁盘清理工具安全移除，不支持直接删除。
            </p>
          </div>
          <div className="flex flex-wrap items-center gap-2">
            <button
              type="button"
              disabled={anyWriteBusy}
              onClick={() => void handleInspectLegacyWindows()}
              className="rc-btn-secondary inline-flex items-center gap-1.5 px-3 py-1.5 text-xs"
            >
              <RefreshCw className="h-3.5 w-3.5" strokeWidth={1.65} />
              检测旧版系统文件
            </button>
            {legacyWindowsReport && legacyWindowsReport.entries.length > 0 ? (
              <button
                type="button"
                disabled={openingCleanmgr}
                onClick={() => void handleOpenDiskCleanup(legacyWindowsReport.system_drive)}
                className="rc-btn-primary inline-flex items-center gap-1.5 px-3 py-1.5 text-xs"
              >
                <ExternalLink className="h-3.5 w-3.5" strokeWidth={1.65} />
                打开系统磁盘清理
              </button>
            ) : null}
          </div>
        </div>

        {legacyWindowsReport ? (
          legacyWindowsReport.entries.length === 0 ? (
            <div className="text-xs text-[var(--text-muted)]">未检测到旧版 Windows 残留文件</div>
          ) : (
            <div className="space-y-2">
              <div className="rc-divider divide-y">
                {legacyWindowsReport.entries.map((entry) => (
                  <div
                    key={entry.path}
                    className="flex flex-wrap items-center justify-between gap-3 py-2.5 text-xs"
                  >
                    <div className="min-w-0 flex-1">
                      <div className="font-medium text-[var(--text-primary)]">{entry.name}</div>
                      <div className="truncate font-mono text-[11px] text-[var(--text-muted)]" title={entry.path}>
                        {entry.path}
                      </div>
                    </div>
                    <div className="rc-num shrink-0 text-right">
                      <div className="font-medium text-[var(--text-primary)]">
                        {formatBytes(entry.total_bytes)}
                      </div>
                      <div className="text-[11px] text-[var(--text-muted)]">
                        {entry.file_count.toLocaleString('zh-CN')} 个文件
                      </div>
                    </div>
                  </div>
                ))}
              </div>
              <div className="rc-num text-right text-[11px] text-[var(--text-muted)]">
                合计占用：{formatBytes(legacyWindowsReport.total_bytes)}
              </div>
            </div>
          )
        ) : null}
      </section>

      {/* 4. 旧驱动备份与清理 */}
      <section className="rc-divider space-y-3 border-b pb-6">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div>
            <div className="flex flex-wrap items-center gap-2 text-sm font-semibold text-[var(--text-primary)]">
              <HardDriveDownload className="h-4 w-4 text-[var(--text-secondary)]" strokeWidth={1.65} />
              <span>旧版本驱动清理</span>
              {totalOldDriverBytes > 0 ? (
                <span className="rc-num rounded bg-[var(--accent-soft)] px-2 py-0.5 text-[11px] font-medium text-[var(--accent-text)]">
                  预计可释放 {formatBytes(totalOldDriverBytes)}
                </span>
              ) : null}
            </div>
            <p className="mt-0.5 text-[11.5px] text-[var(--text-muted)]">
              检测并备份已被新版本替代的旧驱动包，清理后可按备份随时恢复。
            </p>
          </div>
          <button
            type="button"
            disabled={driverLoading}
            onClick={() => void handleAnalyzeDrivers()}
            className="rc-btn-secondary inline-flex items-center gap-1.5 px-3 py-1.5 text-xs"
          >
            <RefreshCw className={`h-3.5 w-3.5 ${driverLoading ? 'animate-spin' : ''}`} strokeWidth={1.65} />
            {driverReport ? '重新检测' : '检测旧驱动'}
          </button>
        </div>

        {driverReport && driverReport.warnings.length > 0 ? (
          <div className="rc-banner-warn flex items-start gap-2 px-3 py-2 text-[11px]">
            <AlertTriangle className="mt-0.5 h-3.5 w-3.5 shrink-0" strokeWidth={1.65} />
            <ul className="space-y-0.5">
              {driverReport.warnings.map((w, idx) => (
                <li key={`${idx}-${w}`}>{sanitizeUserDetail(w, '部分驱动信息未能读取，请以管理员身份运行后重试')}</li>
              ))}
            </ul>
          </div>
        ) : null}

        {driverOutcome ? (
          <div className="rc-banner-safe px-3 py-2 text-xs">{driverOutcome.detail}</div>
        ) : null}

        {driverReport ? (
          driverReport.old_candidates.length === 0 ? (
            <div className="rc-num text-xs text-[var(--text-muted)]">
              已检查 {driverReport.total_drivers} 个驱动包，暂无可清理旧版本。
            </div>
          ) : (
            <div className="rc-divider divide-y">
              {driverReport.old_candidates.map((cand) => (
                <div key={cand.package.published_name} className="py-3">
                  <div className="flex flex-wrap items-center justify-between gap-3">
                    <div className="min-w-0 flex-1 space-y-0.5 text-xs">
                      <div className="font-medium text-[var(--text-primary)]">
                        {cand.package.provider_name || '未知厂商'} · {cand.package.class_name || '设备驱动'}
                      </div>
                      <div className="rc-num text-[11px] text-[var(--text-muted)]">
                        {cand.package.original_name} · v{cand.package.driver_version_raw}（已被 {cand.superseded_by} 替代）
                        {(cand.package.estimated_bytes ?? 0) > 0
                          ? ` · 约 ${formatBytes(cand.package.estimated_bytes ?? 0)}`
                          : ''}
                      </div>
                    </div>
                    <button
                      type="button"
                      disabled={!appPaths || anyWriteBusy}
                      onClick={() => {
                        setSkipDriverBackup(false);
                        setConfirmDriver(cand);
                      }}
                      className="rc-btn-secondary px-3 py-1.5 text-xs"
                    >
                      备份并清理
                    </button>
                  </div>
                  <details className="mt-1.5 text-[11px] text-[var(--text-muted)]">
                    <summary className="cursor-pointer hover:text-[var(--text-primary)]">
                      查看命令详情
                    </summary>
                    <div className="mt-1 space-y-0.5 border-l border-[var(--border-subtle)] pl-2.5 text-[10px]">
                      <div className="break-all">
                        导出：
                        <span className="font-mono">
                          {cand.export_command.program} {cand.export_command.args.join(' ')}
                        </span>
                      </div>
                      <div className="break-all">
                        移除：
                        <span className="font-mono">
                          {cand.delete_command.program} {cand.delete_command.args.join(' ')}
                        </span>
                      </div>
                    </div>
                  </details>
                </div>
              ))}
            </div>
          )
        ) : null}

        <div className="pt-1">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <button
              type="button"
              onClick={() => setBackupsOpen((prev) => !prev)}
              className="rc-ghost-btn rc-num inline-flex items-center gap-1.5 px-2 py-1 text-xs font-medium text-[var(--text-secondary)]"
            >
              {backupsOpen ? (
                <ChevronDown className="h-3.5 w-3.5" strokeWidth={1.65} />
              ) : (
                <ChevronRight className="h-3.5 w-3.5" strokeWidth={1.65} />
              )}
              历史驱动备份（{(driverBackups ?? []).length}）
            </button>
            {backupsOpen ? (
              <button
                type="button"
                disabled={backupsLoading}
                onClick={() => void handleLoadDriverBackups()}
                className="rc-ghost-btn inline-flex items-center gap-1 px-2 py-1 text-[11px]"
              >
                <RefreshCw
                  className={`h-3 w-3 ${backupsLoading ? 'animate-spin' : ''}`}
                  strokeWidth={1.65}
                />
                刷新备份
              </button>
            ) : null}
          </div>
          {backupsOpen ? (
            <div className="rc-card-subtle mt-2 px-3 py-2">
              {!driverBackups || driverBackups.length === 0 ? (
                <div className="py-1 text-xs text-[var(--text-muted)]">暂无可恢复的历史驱动备份。</div>
              ) : (
                <div className="rc-divider divide-y">
                  {driverBackups.map((bak) => (
                    <div
                      key={bak.inf_path}
                      className="flex flex-wrap items-center justify-between gap-3 py-2 text-xs"
                    >
                      <div className="min-w-0 flex-1 space-y-0.5">
                        <div className="truncate font-mono text-[11.5px] font-medium text-[var(--text-primary)]" title={bak.inf_path}>
                          {bak.name}
                        </div>
                        <div className="rc-num text-[11px] text-[var(--text-muted)]">
                          {formatUnixTimestamp(bak.modified_unix_secs)} · {formatBytes(bak.total_bytes)}
                        </div>
                      </div>
                      <button
                        type="button"
                        disabled={anyWriteBusy}
                        onClick={() => setConfirmRestoreBackup(bak)}
                        className="rc-btn-secondary inline-flex shrink-0 items-center gap-1 px-2.5 py-1 text-[11px]"
                      >
                        <ArchiveRestore className="h-3.5 w-3.5" strokeWidth={1.65} />
                        恢复驱动
                      </button>
                    </div>
                  ))}
                </div>
              )}
            </div>
          ) : null}
        </div>
      </section>

      {/* 2. Windows 搜索索引维护 */}
      <section className="rc-divider space-y-3 border-b pb-6">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div className="flex items-center gap-2 text-sm font-semibold text-[var(--text-primary)]">
            <Database className="h-4 w-4 text-[var(--accent)]" strokeWidth={1.65} />
            Windows 搜索索引瘦身
          </div>
          <button
            type="button"
            disabled={searchLoading}
            onClick={() => void handleInspectSearchDb()}
            className="rc-btn-secondary inline-flex items-center gap-1.5 px-3 py-1.5 text-xs"
          >
            <RefreshCw className={`h-3.5 w-3.5 ${searchLoading ? 'animate-spin' : ''}`} strokeWidth={1.65} />
            {searchStatus ? '重新检测' : '检测索引大小'}
          </button>
        </div>

        {searchRebuildReport ? (
          <div className="space-y-2">
            <div
              className={`px-3 py-2 text-xs ${
                searchRebuildReport.rebuilt && searchRebuildReport.service_restarted
                  ? 'rc-banner-safe'
                  : 'rc-banner-warn'
              }`}
            >
              {(searchRebuildReport.error
                ? sanitizeUserDetail(searchRebuildReport.error, '重建搜索索引未能完成，请以管理员身份运行后重试')
                : null) ??
                (searchRebuildReport.backup_deleted
                  ? `已重置索引并清理旧备份（释放 ${formatBytes(searchRebuildReport.backup_freed_bytes ?? 0)}）`
                  : `已备份并重置：${searchRebuildReport.backup_path}`)}
            </div>
            {searchRebuildReport.rebuilt && !searchRebuildReport.service_restarted ? (
              <div className="rc-banner-warn flex items-start gap-2 px-3 py-2 text-[11px]">
                <AlertTriangle className="mt-0.5 h-3.5 w-3.5 shrink-0" strokeWidth={1.65} />
                <span>Windows 搜索服务未能自动重启，请重启电脑或在系统服务中手动启动 Windows Search。</span>
              </div>
            ) : null}
          </div>
        ) : null}

        {searchStatus ? (
          searchStatus.requires_elevation ? (
            <div className="rc-banner-warn flex flex-wrap items-center justify-between gap-3 px-4 py-3 text-xs">
              <div className="flex items-center gap-2">
                <ShieldAlert className="h-4 w-4 shrink-0" strokeWidth={1.65} />
                <span>需要管理员权限才能读取搜索索引文件。</span>
              </div>
              {isTauri ? (
                <button
                  type="button"
                  onClick={() => void triggerRelaunchAsAdmin('enable-skip-uac')}
                  className="rc-btn-primary px-3 py-1.5 text-xs"
                >
                  开启管理员运行
                </button>
              ) : null}
            </div>
          ) : !searchStatus.exists ? (
            <div className="text-xs text-[var(--text-muted)]">
              {searchStatus.detail
                ? sanitizeUserDetail(searchStatus.detail, '未检测到搜索索引文件。')
                : '未检测到搜索索引文件。'}
            </div>
          ) : (
            <div className="space-y-2.5">
              <div className="flex items-center justify-between text-xs">
                <span className="rc-num font-medium text-[var(--text-primary)]">
                  当前 {formatBytes(searchStatus.size_bytes)}（超过 {formatBytes(searchStatus.threshold_bytes)} 建议瘦身）
                </span>
                <span
                  className={`inline-flex items-center gap-1.5 text-[11px] font-medium ${
                    searchStatus.is_bloated ? 'text-[var(--badge-warn-fg)]' : 'text-[var(--badge-safe-fg)]'
                  }`}
                >
                  <span
                    className="h-1.5 w-1.5 rounded-full"
                    style={{
                      backgroundColor: searchStatus.is_bloated ? 'var(--dot-warn)' : 'var(--dot-safe)',
                    }}
                  />
                  {searchStatus.is_bloated ? '偏大，可瘦身' : '大小正常'}
                </span>
              </div>
              <div className="rc-bar-track h-1.5 w-full">
                <div
                  className="rc-bar-fill"
                  style={{
                    transform: `scaleX(${searchRatio})`,
                    backgroundColor: searchStatus.is_bloated
                      ? 'var(--dot-warn)'
                      : 'var(--dot-safe)',
                  }}
                />
              </div>
              <div className="flex flex-wrap items-center justify-between gap-2 pt-1">
                <span className="truncate font-mono text-[11px] text-[var(--text-muted)]" title={searchStatus.path}>
                  {searchStatus.path}
                </span>
                <button
                  type="button"
                  disabled={anyWriteBusy}
                  onClick={() => {
                    setDeleteBakAfterRestart(true);
                    setConfirmRebuildOpen(true);
                  }}
                  className="rc-btn-secondary px-3 py-1.5 text-xs"
                >
                  备份并重建索引
                </button>
              </div>
              {(searchStatus.stale_backup_count ?? 0) > 0 ? (
                <div className="rc-banner-info flex flex-wrap items-center justify-between gap-3 px-3.5 py-2 text-xs">
                  <span className="rc-num">
                    检测到 {searchStatus.stale_backup_count} 个历史旧索引备份，占用{' '}
                    <strong>{formatBytes(searchStatus.stale_backup_bytes ?? 0)}</strong>
                  </span>
                  <button
                    type="button"
                    disabled={anyWriteBusy}
                    onClick={() => void handlePurgeSearchStaleBackups()}
                    className="rc-btn-secondary px-3 py-1 text-[11px]"
                  >
                    {purgingSearchBak ? '清理中…' : '清理旧备份'}
                  </button>
                </div>
              ) : null}
            </div>
          )
        ) : null}
      </section>

      {/* 3. 「此电脑」多余图标管理 */}
      <section className="space-y-3">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div>
            <div className="flex items-center gap-2 text-sm font-semibold text-[var(--text-primary)]">
              <Monitor className="h-4 w-4 text-[var(--text-secondary)]" strokeWidth={1.65} />
              「此电脑」多余图标管理
            </div>
            <p className="mt-0.5 text-[11.5px] text-[var(--text-muted)]">
              隐藏第三方软件在「此电脑」中留下的快捷图标，隐藏前自动备份记录。
            </p>
          </div>
          <div className="flex flex-wrap items-center gap-2.5">
            {thisPcEntries && protectedThisPcCount > 0 ? (
              <label className="flex cursor-pointer items-center gap-1.5 text-xs text-[var(--text-secondary)]">
                <input
                  type="checkbox"
                  checked={showSystemThisPc}
                  onChange={(e) => setShowSystemThisPc(e.target.checked)}
                  className="h-3.5 w-3.5"
                />
                <span className="rc-num">显示系统内置项 ({protectedThisPcCount})</span>
              </label>
            ) : null}
            <button
              type="button"
              disabled={thisPcLoading}
              onClick={() => void handleListThisPc()}
              className="rc-btn-secondary inline-flex items-center gap-1.5 px-3 py-1.5 text-xs"
            >
              <RefreshCw className={`h-3.5 w-3.5 ${thisPcLoading ? 'animate-spin' : ''}`} strokeWidth={1.65} />
              读取列表
            </button>
            {thisPcEntries && selectedClsids.size > 0 ? (
              <button
                type="button"
                disabled={!appPaths || anyWriteBusy}
                onClick={() => setConfirmThisPcOpen(true)}
                className="rc-btn-primary rc-num px-3 py-1.5 text-xs"
              >
                备份并隐藏（{selectedClsids.size}）
              </button>
            ) : null}
          </div>
        </div>

        {thisPcReport ? (
          <div className="space-y-2">
            <div className={`px-3 py-2 text-xs ${thisPcReport.failed_count > 0 ? 'rc-banner-warn' : 'rc-banner-safe'}`}>
              <span className="rc-num">
                已隐藏 {thisPcReport.disabled_count} 项
                {thisPcReport.failed_count > 0 ? `，失败 ${thisPcReport.failed_count} 项` : ''}，备份：
              </span>
              <span className="ml-1 break-all font-mono">{thisPcReport.backup_path}</span>
            </div>
            {thisPcReport.errors.length > 0 ? (
              <div className="rc-banner-warn space-y-1 px-3 py-2 text-[11px]">
                <div className="font-semibold">失败明细：</div>
                <ul className="rc-num max-h-24 list-inside list-disc space-y-0.5 overflow-y-auto">
                  {thisPcReport.errors.map((line, idx) => (
                    <li key={`${idx}-${line}`} className="break-all">
                      {sanitizeUserDetail(line, '该快捷入口未能隐藏，请确认权限后重试')}
                    </li>
                  ))}
                </ul>
              </div>
            ) : null}
          </div>
        ) : null}

        {visibleThisPcEntries ? (
          visibleThisPcEntries.length === 0 ? (
            <div className="text-xs text-[var(--text-muted)]">
              {protectedThisPcCount > 0
                ? '未检测到可隐藏的第三方图标（可勾选上方查看系统内置项）。'
                : '未检测到第三方多余图标。'}
            </div>
          ) : (
            <div className="rc-divider divide-y">
              {visibleThisPcEntries.map((entry) => {
                const entryKey = thisPcEntryKey(entry);
                return (
                <div
                  key={entryKey}
                  className="rc-row-hover flex items-center justify-between gap-3 px-2 py-2.5 text-xs"
                >
                  <div className="flex min-w-0 flex-1 items-center gap-2.5">
                    {entry.protected ? (
                      <ProtectedLockBadge label="系统内置" />
                    ) : (
                      <input
                        type="checkbox"
                        checked={selectedClsids.has(entryKey)}
                        onChange={() => {
                          setSelectedClsids((prev) => {
                            const next = new Set(prev);
                            if (next.has(entryKey)) next.delete(entryKey);
                            else next.add(entryKey);
                            return next;
                          });
                        }}
                        className="h-4 w-4 shrink-0"
                      />
                    )}
                    <div className="min-w-0 flex-1">
                      <div className="truncate font-medium text-[var(--text-primary)]">
                        {entry.display_name}
                      </div>
                      <details className="text-[10.5px] text-[var(--text-muted)]">
                        <summary className="cursor-pointer hover:text-[var(--text-primary)]">
                          查看标识
                        </summary>
                        <div className="mt-0.5 break-all font-mono">
                          {entry.hive.toUpperCase()} / {entry.subkey}
                        </div>
                      </details>
                    </div>
                  </div>
                </div>
                );
              })}
            </div>
          )
        ) : null}
      </section>

      <ConfirmModal
        open={Boolean(confirmDriver)}
        title="确认清理旧驱动"
        description={
          confirmDriver
            ? skipDriverBackup
              ? `将跳过导出备份并直接安全移除「${confirmDriver.package.original_name} (${confirmDriver.package.driver_version_raw})」。`
              : `将先导出备份「${confirmDriver.package.original_name} (${confirmDriver.package.driver_version_raw})」，再安全移除。`
            : ''
        }
        backupPath={
          skipDriverBackup ? undefined : driverBackupDir || '应用数据备份目录（自动创建）'
        }
        tone={skipDriverBackup ? 'danger' : 'warning'}
        busy={deletingDriver}
        extraContent={
          <label className="rc-card-subtle flex cursor-pointer items-start gap-2 p-3 text-xs leading-relaxed text-[var(--text-secondary)]">
            <input
              type="checkbox"
              disabled={deletingDriver}
              checked={skipDriverBackup}
              onChange={(e) => setSkipDriverBackup(e.target.checked)}
              className="mt-0.5 h-4 w-4 shrink-0"
            />
            <span>跳过导出备份直接清理（彻底释放 C 盘空间，删除后不可撤回）</span>
          </label>
        }
        confirmLabel={deletingDriver ? '处理中…' : skipDriverBackup ? '直接清理' : '备份并清理'}
        onConfirm={() => void handleConfirmDeleteDriver()}
        onCancel={() => {
          if (!deletingDriver) {
            setConfirmDriver(null);
            setSkipDriverBackup(false);
          }
        }}
      />

      <ConfirmModal
        open={confirmRebuildOpen}
        title="确认备份并重建搜索索引"
        description="搜索服务将短暂停止以备份并重置索引，随后自动重启。"
        tone="warning"
        busy={rebuildingSearch}
        extraContent={
          <label className="rc-card-subtle flex cursor-pointer items-start gap-2 p-3 text-xs leading-relaxed text-[var(--text-secondary)]">
            <input
              type="checkbox"
              disabled={rebuildingSearch}
              checked={deleteBakAfterRestart}
              onChange={(e) => setDeleteBakAfterRestart(e.target.checked)}
              className="mt-0.5 h-4 w-4 shrink-0"
            />
            <span>服务恢复正常后自动清理旧索引备份以释放空间</span>
          </label>
        }
        confirmLabel={rebuildingSearch ? '重建中…' : '开始重建'}
        onConfirm={() => void handleConfirmRebuildSearch()}
        onCancel={() => {
          if (!rebuildingSearch) setConfirmRebuildOpen(false);
        }}
      />

      <ConfirmModal
        open={confirmThisPcOpen}
        title="确认备份并隐藏图标"
        description={`将先导出备份，再隐藏选中的 ${selectedClsids.size} 个图标。`}
        backupPath={thisPcBackupPath || '应用数据备份目录（自动创建）'}
        tone="warning"
        busy={disablingThisPc}
        confirmLabel={disablingThisPc ? '处理中…' : '备份并隐藏'}
        onConfirm={() => void handleConfirmDisableThisPc()}
        onCancel={() => {
          if (!disablingThisPc) setConfirmThisPcOpen(false);
        }}
      />

      <ConfirmModal
        open={confirmHiberTarget !== null}
        title={confirmHiberTarget ? '确认开启系统休眠' : '确认关闭系统休眠'}
        description={
          confirmHiberTarget
            ? '开启休眠将重新生成休眠文件并恢复快速启动功能，会占用一定系统盘空间。'
            : '关闭休眠将删除休眠文件并停用快速启动，后续可随时一键重新开启。'
        }
        tone={confirmHiberTarget ? 'primary' : 'warning'}
        busy={hiberToggling}
        confirmLabel={hiberToggling ? '处理中…' : confirmHiberTarget ? '开启休眠' : '关闭休眠'}
        onConfirm={() => void handleConfirmToggleHibernation()}
        onCancel={() => {
          if (!hiberToggling) setConfirmHiberTarget(null);
        }}
      />

      <ConfirmModal
        open={confirmWinsxsStandardOpen}
        title="确认执行 WinSxS 标准清理"
        description="将清理不再需要的旧版组件与更新缓存，保留后续卸载已安装 Windows 更新的能力。"
        tone="warning"
        confirmLabel="开始标准清理"
        onConfirm={() => void handleRunWinsxsClean(false)}
        onCancel={() => setConfirmWinsxsStandardOpen(false)}
      />

      <ConfirmModal
        open={confirmWinsxsDeepOpen}
        title="确认执行 WinSxS 深度清理"
        description="深度清理将移除所有旧版组件备份以最大化释放系统盘空间，清理耗时可能较长。"
        tone="danger"
        requireAckText="我已了解深度清理后将无法卸载此前已安装的 Windows 更新"
        ackChecked={deepAckChecked}
        onAckChange={setDeepAckChecked}
        confirmLabel="开始深度清理"
        onConfirm={() => void handleRunWinsxsClean(true)}
        onCancel={() => {
          setConfirmWinsxsDeepOpen(false);
          setDeepAckChecked(false);
        }}
      />

      <ConfirmModal
        open={Boolean(confirmRestoreBackup)}
        title="确认恢复备份驱动"
        description={
          confirmRestoreBackup
            ? `将从应用备份目录重新安装「${confirmRestoreBackup.name}」。`
            : ''
        }
        backupPath={confirmRestoreBackup?.inf_path}
        tone="primary"
        busy={restoringDriver}
        confirmLabel={restoringDriver ? '恢复中…' : '恢复驱动'}
        onConfirm={() => void handleConfirmRestoreDriver()}
        onCancel={() => {
          if (!restoringDriver) setConfirmRestoreBackup(null);
        }}
      />

      <ConfirmModal
        open={Boolean(adminPromptReason)}
        title="需要管理员权限"
        description={adminPromptReason ?? ''}
        tone="primary"
        confirmLabel="开启管理员运行"
        onConfirm={() => {
          setAdminPromptReason(null);
          void triggerRelaunchAsAdmin('enable-skip-uac');
        }}
        onCancel={() => setAdminPromptReason(null)}
      />
    </div>
  );
}
