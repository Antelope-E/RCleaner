import { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import { m } from 'motion/react';
import {
  ArrowLeft,
  Brain,
  ChevronRight,
  ExternalLink,
  File,
  Folder,
  FolderOpen,
  HardDrive,
  RefreshCw,
  Save,
  Search,
  Trash2,
} from 'lucide-react';
import {
  analyzeAiModelSpace,
  analyzeDisk,
  diffDiskSnapshots,
  formatCoreError,
  getDiskTreeChildren,
  listDiskSnapshots,
  listLocalDrives,
  openInExplorer,
  parseCoreError,
  recycleDiskTopFiles,
  saveDiskSnapshot,
} from '../api/client';
import type {
  AiModelFormat,
  DiskAnalyzeResult,
  DiskDiffReport,
  DiskSnapshotRecord,
  DiskTreeChildrenPage,
  LocalDriveInfo,
} from '../api/types';
import { ConfirmModal } from '../components/ConfirmModal';
import { CustomSelect } from '../components/CustomSelect';
import {
  EmptyState,
  formatAiModelFormat,
  formatAiToolName,
  formatBytes,
  formatDurationMs,
  formatSignedBytes,
  formatUnixTimestamp,
} from '../components/EmptyState';
import { ProtectedLockBadge } from '../components/RiskBadge';
import { formatDiskFallbackReason } from '../i18n/labels';
import {
  pushToast,
  runTrackedTask,
  setDiskReportForDrive,
  triggerRelaunchAsAdmin,
  updatePageCache,
  useAppStore,
  useHasLaneTask,
} from '../store/useAppStore';

type AnalyzerTab = 'tree' | 'top' | 'snapshots' | 'ai_models';

function normalizeDriveKey(path: string): string {
  const trimmed = path.trim();
  if (trimmed.length >= 2 && /^[a-zA-Z]:/.test(trimmed)) {
    return `${trimmed.slice(0, 2).toUpperCase()}\\`;
  }
  return trimmed.toUpperCase();
}

function isDriveRootKey(key: string): boolean {
  return /^[A-Z]:\\$/.test(key);
}

export function DiskAnalyzerPage() {
  const diskBusy = useHasLaneTask('disk_io');
  const localDrives = useAppStore((s) => s.pageCache.localDrives);
  const diskReportsByDrive = useAppStore((s) => s.pageCache.diskReportsByDrive);
  const diskTreeExpiredDrives = useAppStore((s) => s.pageCache.diskTreeExpiredDrives);
  const fallbackDiskResult = useAppStore((s) => s.pageCache.diskResult);
  const aiModelReport = useAppStore((s) => s.pageCache.aiModelReport);
  const privilegeStatus = useAppStore((s) => s.privilegeStatus);
  const isTauri = useAppStore((s) => s.isTauri);
  const isElevated = Boolean(privilegeStatus?.is_elevated);
  const drives = localDrives ?? [];

  const initialPath = fallbackDiskResult?.report.root ?? '';
  const initialDriveKey = normalizeDriveKey(initialPath);
  const initialDiskResult = initialDriveKey
    ? (diskReportsByDrive[initialDriveKey] ?? null)
    : null;

  const [tab, setTab] = useState<AnalyzerTab>('tree');
  const [targetPath, setTargetPath] = useState<string>(initialPath);
  const [selectedDriveKey, setSelectedDriveKey] = useState<string>(initialDriveKey);
  const [currentPage, setCurrentPage] = useState<DiskTreeChildrenPage | null>(
    initialDiskResult?.root_children ?? null,
  );
  const [treeLoading, setTreeLoading] = useState(false);
  const [selectedTopFilePaths, setSelectedTopFilePaths] = useState<Set<string>>(() => new Set());
  const [confirmRecycleOpen, setConfirmRecycleOpen] = useState(false);
  const [topFilesCleanedHint, setTopFilesCleanedHint] = useState(false);
  const navSeqRef = useRef(0);
  const selectedDriveKeyRef = useRef(initialDriveKey);
  selectedDriveKeyRef.current = selectedDriveKey;

  const diskResult = selectedDriveKey
    ? (diskReportsByDrive[selectedDriveKey] ?? null)
    : null;
  const isTreeExpired = Boolean(selectedDriveKey && diskTreeExpiredDrives[selectedDriveKey]);

  const [snapshots, setSnapshots] = useState<DiskSnapshotRecord[]>([]);
  const [snapshotLabel, setSnapshotLabel] = useState('');
  const [baselineId, setBaselineId] = useState('');
  const [targetId, setTargetId] = useState('');
  const [diffReport, setDiffReport] = useState<DiskDiffReport | null>(null);
  const defaultPathAppliedRef = useRef(Boolean(initialPath));
  const aiAutoAttemptedRef = useRef(false);
  const drivesAttemptedRef = useRef(false);
  const snapshotsAttemptedRef = useRef(false);
  const mountedRef = useRef(true);

  useEffect(() => {
    mountedRef.current = true;
    return () => {
      mountedRef.current = false;
    };
  }, []);

  const applyDriveSelection = useCallback(
    (nextPath: string) => {
      const nextKey = normalizeDriveKey(nextPath);
      setTargetPath(nextPath);
      if (nextKey !== selectedDriveKeyRef.current) {
        navSeqRef.current += 1;
        setTreeLoading(false);
        setSelectedDriveKey(nextKey);
        selectedDriveKeyRef.current = nextKey;
        setSelectedTopFilePaths(new Set());
        setTopFilesCleanedHint(false);
        const cached = nextKey ? (diskReportsByDrive[nextKey] ?? null) : null;
        setCurrentPage(cached?.root_children ?? null);
      }
    },
    [diskReportsByDrive],
  );

  const handleDriveCardClick = (driveRoot: string) => {
    const nextKey = normalizeDriveKey(driveRoot);
    navSeqRef.current += 1;
    setTreeLoading(false);
    setTargetPath(driveRoot);
    setSelectedDriveKey(nextKey);
    selectedDriveKeyRef.current = nextKey;
    setSelectedTopFilePaths(new Set());
    setTopFilesCleanedHint(false);
    const cached = diskReportsByDrive[nextKey] ?? null;
    setCurrentPage(cached?.root_children ?? null);
  };

  const loadDrives = useCallback(async () => {
    try {
      const list = await listLocalDrives();
      updatePageCache({ localDrives: list });
      if (!mountedRef.current) return;
      if (list.length > 0 && !defaultPathAppliedRef.current) {
        defaultPathAppliedRef.current = true;
        const firstRoot = list[0].root_path;
        setTargetPath((prev) => {
          if (prev) return prev;
          const firstKey = normalizeDriveKey(firstRoot);
          setSelectedDriveKey(firstKey);
          selectedDriveKeyRef.current = firstKey;
          return firstRoot;
        });
      }
    } catch (err) {
      const formatted = formatCoreError(err);
      pushToast('warning', '读取磁盘分区失败', formatted.detail);
    }
  }, []);

  const loadSnapshots = useCallback(async () => {
    try {
      const list = await listDiskSnapshots();
      if (!mountedRef.current) return;
      setSnapshots(list);
      if (list.length >= 2) {
        setBaselineId((prev) => prev || list[list.length - 1].id);
        setTargetId((prev) => prev || list[0].id);
      } else if (list.length === 1) {
        setBaselineId((prev) => prev || list[0].id);
        setTargetId((prev) => prev || list[0].id);
      }
    } catch (err) {
      if (!mountedRef.current) return;
      const formatted = formatCoreError(err);
      pushToast('warning', '读取空间快照失败', formatted.detail);
    }
  }, []);

  useEffect(() => {
    if (localDrives || drivesAttemptedRef.current) return;
    drivesAttemptedRef.current = true;
    void loadDrives();
  }, [localDrives, loadDrives]);

  useEffect(() => {
    if (snapshotsAttemptedRef.current) return;
    snapshotsAttemptedRef.current = true;
    void loadSnapshots();
  }, [loadSnapshots]);

  useEffect(() => {
    if (localDrives && localDrives.length > 0 && !defaultPathAppliedRef.current) {
      defaultPathAppliedRef.current = true;
      const firstRoot = localDrives[0].root_path;
      setTargetPath((prev) => {
        if (prev) return prev;
        const firstKey = normalizeDriveKey(firstRoot);
        setSelectedDriveKey(firstKey);
        selectedDriveKeyRef.current = firstKey;
        return firstRoot;
      });
    }
  }, [localDrives]);

  useEffect(() => {
    if (!diskResult) {
      setCurrentPage(null);
      return;
    }
    setCurrentPage((prev) => {
      if (prev && normalizeDriveKey(prev.current_path) === selectedDriveKey) {
        return prev;
      }
      return diskResult.root_children;
    });
  }, [diskResult, selectedDriveKey]);

  const handleAnalyze = async (overridePath?: string) => {
    const root = (overridePath ?? targetPath).trim();
    if (!root) {
      pushToast('warning', '请选择或输入分析路径');
      return;
    }
    const reqKey = normalizeDriveKey(root);
    applyDriveSelection(root);
    navSeqRef.current += 1;
    setTreeLoading(false);
    const res = await runTrackedTask(
      `分析 ${root}`,
      'disk_fast_walk',
      (taskId) =>
        analyzeDisk(taskId, {
          root,
          prefer_mft: true,
          top_dirs: 25,
          top_files: 25,
          snapshot_depth: 3,
          max_depth: null,
          max_entries: null,
        }),
      {
        lane: 'disk_io',
        owner: 'disk',
        onSuccess: (analyzed) => {
          const resDriveKey = normalizeDriveKey(analyzed.report.root || reqKey);
          setDiskReportForDrive(resDriveKey, analyzed);
          pushToast(
            'success',
            '磁盘空间分析完成',
            `扫描 ${analyzed.report.total_files.toLocaleString()} 个文件，占用 ${formatBytes(analyzed.report.total_bytes)}。`,
          );
        },
      },
    );
    if (!res || !mountedRef.current) return;
    const resDriveKey = normalizeDriveKey(res.report.root || reqKey);
    if (resDriveKey === selectedDriveKeyRef.current) {
      navSeqRef.current += 1;
      setCurrentPage(res.root_children);
      setSelectedTopFilePaths(new Set());
      setTopFilesCleanedHint(false);
      setTab('tree');
    }
  };

  const handleNavigateTree = async (dirPath: string) => {
    if (!diskResult || diskBusy || isTreeExpired) return;
    const targetDriveKey = selectedDriveKey;
    const seq = ++navSeqRef.current;
    setTreeLoading(true);
    try {
      const next = await getDiskTreeChildren(diskResult.scan_id, dirPath, 0, 100);
      if (!mountedRef.current || seq !== navSeqRef.current) return;
      setCurrentPage(next);
    } catch (err) {
      if (parseCoreError(err)?.code === 'NOT_FOUND' && targetDriveKey) {
        updatePageCache((prev) => ({
          diskTreeExpiredDrives: { ...prev.diskTreeExpiredDrives, [targetDriveKey]: true },
        }));
      }
      if (!mountedRef.current || seq !== navSeqRef.current) return;
      const formatted = formatCoreError(err);
      pushToast('error', formatted.title, formatted.detail);
    } finally {
      if (mountedRef.current && seq === navSeqRef.current) setTreeLoading(false);
    }
  };

  const handleLoadMoreChildren = async () => {
    if (!diskResult || !currentPage || diskBusy || isTreeExpired) return;
    const targetDriveKey = selectedDriveKey;
    const seq = ++navSeqRef.current;
    setTreeLoading(true);
    try {
      const next = await getDiskTreeChildren(
        diskResult.scan_id,
        currentPage.current_path,
        currentPage.nodes.length,
        100,
      );
      if (!mountedRef.current || seq !== navSeqRef.current) return;
      if (next.nodes.length === 0) {
        setCurrentPage({
          ...currentPage,
          total_children: currentPage.nodes.length,
        });
      } else {
        setCurrentPage({ ...next, nodes: [...currentPage.nodes, ...next.nodes] });
      }
    } catch (err) {
      if (parseCoreError(err)?.code === 'NOT_FOUND' && targetDriveKey) {
        updatePageCache((prev) => ({
          diskTreeExpiredDrives: { ...prev.diskTreeExpiredDrives, [targetDriveKey]: true },
        }));
      }
      if (!mountedRef.current || seq !== navSeqRef.current) return;
      const formatted = formatCoreError(err);
      pushToast('error', formatted.title, formatted.detail);
    } finally {
      if (mountedRef.current && seq === navSeqRef.current) setTreeLoading(false);
    }
  };

  const handleOpenExplorer = async (path: string) => {
    try {
      await openInExplorer(path);
    } catch (err) {
      const formatted = formatCoreError(err);
      pushToast('error', formatted.title, formatted.detail);
    }
  };

  const handleSaveSnapshot = async () => {
    if (!diskResult) return;
    try {
      const label =
        snapshotLabel.trim() ||
        `${diskResult.report.root} ${new Date().toLocaleDateString('zh-CN')}`;
      const record = await saveDiskSnapshot(label, diskResult.report.snapshot);
      if (!mountedRef.current) return;
      setSnapshotLabel('');
      await loadSnapshots();
      if (!mountedRef.current) return;
      setTargetId(record.id);
      pushToast('success', '已保存快照', record.label);
    } catch (err) {
      if (!mountedRef.current) return;
      const formatted = formatCoreError(err);
      pushToast('error', formatted.title, formatted.detail);
    }
  };

  const handleDiff = async () => {
    if (!baselineId || !targetId) {
      pushToast('warning', '请先选择基线快照和对比快照');
      return;
    }
    if (baselineId === targetId) {
      pushToast('warning', '请选择两个不同的快照进行对比');
      return;
    }
    try {
      const diff = await diffDiskSnapshots(baselineId, targetId);
      if (!mountedRef.current) return;
      setDiffReport(diff);
    } catch (err) {
      if (!mountedRef.current) return;
      const formatted = formatCoreError(err);
      pushToast('error', formatted.title, formatted.detail);
    }
  };

  const selectedTopFiles = useMemo(() => {
    if (!diskResult) return [];
    return diskResult.report.top_files.filter(
      (f) => f.deletable === true && selectedTopFilePaths.has(f.path),
    );
  }, [diskResult, selectedTopFilePaths]);

  const selectedTopBytes = useMemo(
    () => selectedTopFiles.reduce((acc, f) => acc + f.size_bytes, 0),
    [selectedTopFiles],
  );

  const toggleTopFileSelect = (filePath: string) => {
    setSelectedTopFilePaths((prev) => {
      const next = new Set(prev);
      if (next.has(filePath)) next.delete(filePath);
      else next.add(filePath);
      return next;
    });
  };

  const handleConfirmRecycleTopFiles = async () => {
    if (!diskResult || selectedTopFiles.length === 0) return;
    const paths = selectedTopFiles.map((f) => f.path);
    const targetDriveKey = normalizeDriveKey(diskResult.report.root);
    setConfirmRecycleOpen(false);
    const report = await runTrackedTask(
      '将大文件移入回收站',
      'cleaner_execute',
      (taskId) => recycleDiskTopFiles(taskId, paths),
      { lane: 'disk_io', owner: 'disk' },
    );
    if (!report) return;
    const deletedSet = new Set(
      report.outcomes
        .filter((o) => o.kind === 'deleted')
        .map((o) => o.path.toLowerCase()),
    );
    if (deletedSet.size > 0) {
      updatePageCache((prev) => {
        const existing: DiskAnalyzeResult | undefined =
          prev.diskReportsByDrive[targetDriveKey] ??
          (prev.diskResult && normalizeDriveKey(prev.diskResult.report.root) === targetDriveKey
            ? prev.diskResult
            : undefined);
        const nextExpired = {
          ...prev.diskTreeExpiredDrives,
          [targetDriveKey]: true,
        };
        if (!existing) {
          return {
            recycleBinSummary: null,
            diskTreeExpiredDrives: nextExpired,
          };
        }
        const removedFiles = existing.report.top_files.filter((f) =>
          deletedSet.has(f.path.toLowerCase()),
        );
        const removedBytes = removedFiles.reduce((sum, f) => sum + f.size_bytes, 0);
        const nextTopFiles = existing.report.top_files.filter(
          (f) => !deletedSet.has(f.path.toLowerCase()),
        );
        const updatedResult: DiskAnalyzeResult = {
          ...existing,
          report: {
            ...existing.report,
            total_bytes: Math.max(0, existing.report.total_bytes - removedBytes),
            total_files: Math.max(0, existing.report.total_files - removedFiles.length),
            top_files: nextTopFiles,
          },
        };
        return {
          diskResult:
            prev.diskResult &&
            normalizeDriveKey(prev.diskResult.report.root) === targetDriveKey
              ? updatedResult
              : prev.diskResult,
          diskReportsByDrive: {
            ...prev.diskReportsByDrive,
            [targetDriveKey]: updatedResult,
          },
          diskTreeExpiredDrives: nextExpired,
          recycleBinSummary: null,
        };
      });
      void loadDrives();
      if (mountedRef.current) {
        setSelectedTopFilePaths((prev) => {
          const next = new Set<string>();
          for (const p of prev) {
            if (!deletedSet.has(p.toLowerCase())) next.add(p);
          }
          return next;
        });
        setTopFilesCleanedHint(true);
      }
    }
    pushToast(
      report.failed_files > 0 ? 'warning' : 'success',
      `已移入回收站 ${report.deleted_files} 项（${formatBytes(report.freed_bytes)}）`,
      report.failed_files > 0
        ? `${report.failed_files} 项未能移入回收站，清空回收站后释放磁盘空间。`
        : '清空系统回收站后将释放对应磁盘空间；如需继续下钻目录树或清理其他大文件，请先重新分析。',
      6000,
    );
  };

  const handleAnalyzeAiModels = useCallback(async () => {
    await runTrackedTask(
      '统计本地 AI 模型占用',
      'ai_storage_scan',
      (taskId) => analyzeAiModelSpace(taskId),
      {
        lane: 'disk_io',
        owner: 'disk',
        onSuccess: (report) => {
          updatePageCache({ aiModelReport: report });
          pushToast(
            'success',
            '模型统计完成',
            `共 ${report.total_files} 个文件，${formatBytes(report.total_bytes)}。`,
          );
        },
      },
    );
  }, []);

  useEffect(() => {
    if (tab !== 'ai_models' || aiModelReport || diskBusy || aiAutoAttemptedRef.current) return;
    aiAutoAttemptedRef.current = true;
    void handleAnalyzeAiModels();
  }, [tab, aiModelReport, diskBusy, handleAnalyzeAiModels]);

  const busy = diskBusy;
  const navDisabled = busy || treeLoading || isTreeExpired;

  const sortedAiFormats = useMemo(() => {
    if (!aiModelReport) return [];
    return Object.entries(aiModelReport.bytes_by_format)
      .filter(([, b]) => (b ?? 0) > 0)
      .sort((a, b) => (b[1] ?? 0) - (a[1] ?? 0));
  }, [aiModelReport]);

  const displayBreadcrumbs = useMemo(() => {
    const crumbs = currentPage?.breadcrumbs ?? [];
    if (crumbs.length <= 5) {
      return crumbs.map((c, idx) => ({ label: c[0], path: c[1], isEllipsis: false, isLast: idx === crumbs.length - 1 }));
    }
    const tail = crumbs.slice(-3);
    return [
      { label: crumbs[0][0], path: crumbs[0][1], isEllipsis: false, isLast: false },
      { label: '…', path: '', isEllipsis: true, isLast: false },
      ...tail.map((c, idx) => ({ label: c[0], path: c[1], isEllipsis: false, isLast: idx === tail.length - 1 })),
    ];
  }, [currentPage?.breadcrumbs]);

  return (
    <div className="space-y-4">
      <div className="flex flex-wrap items-end justify-between gap-3">
        <div>
          <h1 className="text-[18px] font-semibold tracking-tight text-[var(--text-primary)]">
            磁盘空间分析
          </h1>
          <p className="mt-0.5 text-xs text-[var(--text-muted)]">定位大文件夹与大文件</p>
        </div>
        <button
          type="button"
          disabled={busy}
          onClick={() => void loadDrives()}
          className="rc-ghost-btn inline-flex items-center gap-1.5 px-2.5 py-1.5 text-xs"
        >
          <RefreshCw className="h-3.5 w-3.5" strokeWidth={1.65} />
          刷新分区
        </button>
      </div>

      {drives.length > 0 ? (
        <div className="grid grid-cols-1 gap-3 sm:grid-cols-2 lg:grid-cols-3">
          {drives.map((drive: LocalDriveInfo) => {
            const driveKey = normalizeDriveKey(drive.root_path);
            const selected = selectedDriveKey === driveKey;
            const ratio = Math.min(1, Math.max(0, drive.used_percent / 100));
            return (
              <button
                key={drive.root_path}
                type="button"
                onClick={() => handleDriveCardClick(drive.root_path)}
                className={`rounded-xl border p-3.5 text-left transition-colors ${
                  selected
                    ? 'border-[var(--accent)] bg-[var(--accent-soft)]'
                    : 'border-[var(--border-subtle)] bg-[var(--bg-card)] hover:bg-[var(--bg-hover)]'
                }`}
              >
                <div className="flex items-center justify-between gap-2">
                  <span className="truncate text-xs font-semibold text-[var(--text-primary)]">
                    {drive.volume_label ? `${drive.volume_label} (${drive.root_path})` : drive.root_path}
                  </span>
                  <span className="text-[10.5px] text-[var(--text-muted)]">{drive.file_system}</span>
                </div>
                <div className="rc-bar-track mt-2.5 h-1.5 w-full">
                  <div
                    className="rc-bar-fill"
                    style={{
                      transform: `scaleX(${ratio})`,
                      backgroundColor:
                        ratio >= 0.9
                          ? 'var(--dot-danger)'
                          : ratio >= 0.75
                            ? 'var(--dot-warn)'
                            : 'var(--accent)',
                    }}
                  />
                </div>
                <div className="rc-num mt-1.5 flex items-center justify-between text-[11px] text-[var(--text-muted)]">
                  <span>可用 {formatBytes(drive.free_bytes)}</span>
                  <span>
                    {formatBytes(drive.used_bytes)} / {formatBytes(drive.total_bytes)}
                  </span>
                </div>
              </button>
            );
          })}
        </div>
      ) : null}

      <div className="flex flex-wrap items-center gap-2">
        <input
          type="text"
          value={targetPath}
          onChange={(e) => applyDriveSelection(e.target.value)}
          placeholder="选择上方分区或输入目录路径…"
          className="rc-input min-w-[220px] flex-1 px-3 py-2 font-mono text-xs"
        />
        <button
          type="button"
          disabled={navDisabled || !targetPath.trim()}
          onClick={() => void handleAnalyze()}
          className="rc-btn-primary inline-flex items-center gap-1.5 px-4 py-2 text-xs"
        >
          <Search className="h-3.5 w-3.5" strokeWidth={1.65} />
          开始分析
        </button>
      </div>

      {/* Sliding tab underline */}
      <div className="rc-divider flex flex-wrap gap-5 border-b">
        {(
          [
            { id: 'tree', label: '目录树下钻' },
            { id: 'top', label: '大文件与目录排行' },
            { id: 'snapshots', label: '空间变化快照' },
            { id: 'ai_models', label: '本地 AI 模型占用' },
          ] as const
        ).map((t) => {
          const active = tab === t.id;
          return (
            <button
              key={t.id}
              type="button"
              onClick={() => setTab(t.id)}
              className={`relative pb-2.5 text-xs font-medium transition-colors ${
                active
                  ? 'text-[var(--text-primary)]'
                  : 'text-[var(--text-muted)] hover:text-[var(--text-primary)]'
              }`}
            >
              {t.label}
              {active ? (
                <m.div
                  layoutId="disk-tab"
                  transition={{ duration: 0.18, ease: [0.22, 1, 0.36, 1] }}
                  className="absolute right-0 bottom-0 left-0 h-[2px] rounded-full bg-[var(--accent)]"
                />
              ) : null}
            </button>
          );
        })}
      </div>

      {tab === 'tree' ? (
        !diskResult || !currentPage ? (
          <EmptyState
            icon={<FolderOpen className="h-5 w-5" strokeWidth={1.65} />}
            title={
              isDriveRootKey(selectedDriveKey)
                ? `尚未分析 ${selectedDriveKey}`
                : '选择分区后开始分析'
            }
            description={
              isDriveRootKey(selectedDriveKey)
                ? `点击上方「开始分析」扫描 ${selectedDriveKey} 空间占用`
                : '支持逐层下钻查看占比并打开位置。'
            }
          />
        ) : (
          <div className="space-y-2">
            {isTreeExpired ? (
              <div className="rc-banner-warn flex flex-wrap items-center justify-between gap-2.5 px-3.5 py-2 text-xs">
                <span>
                  该分区刚清理过大文件，当前目录树快照已过期；重新分析后可继续下钻查看最新占用。
                </span>
                <button
                  type="button"
                  disabled={busy}
                  onClick={() => void handleAnalyze(diskResult.report.root)}
                  className="rc-btn-warn inline-flex shrink-0 items-center gap-1.5 px-3 py-1 text-[11px]"
                >
                  <RefreshCw className="h-3 w-3" strokeWidth={1.65} />
                  重新分析
                </button>
              </div>
            ) : null}

            <div className="rc-divider flex flex-wrap items-center justify-between gap-2 border-b pb-2.5 text-xs">
              <div className="flex min-w-0 flex-wrap items-center gap-1">
                {currentPage.parent_path ? (
                  <button
                    type="button"
                    disabled={navDisabled}
                    onClick={() => void handleNavigateTree(currentPage.parent_path!)}
                    className="rc-ghost-btn mr-1 inline-flex items-center gap-1 px-2 py-1 text-[11px]"
                  >
                    <ArrowLeft className="h-3 w-3" strokeWidth={1.65} />
                    返回上级
                  </button>
                ) : null}
                {displayBreadcrumbs.map((crumb, idx) => (
                  <span key={`${idx}-${crumb.path}-${crumb.label}`} className="inline-flex items-center gap-1">
                    {idx > 0 ? <ChevronRight className="h-3 w-3 text-[var(--text-muted)]" strokeWidth={1.65} /> : null}
                    {crumb.isEllipsis ? (
                      <span className="px-1 text-[11px] text-[var(--text-muted)]">…</span>
                    ) : (
                      <button
                        type="button"
                        disabled={navDisabled}
                        onClick={() => void handleNavigateTree(crumb.path)}
                        className={`rounded px-1.5 py-0.5 text-[11px] transition-colors ${
                          crumb.isLast
                            ? 'font-semibold text-[var(--text-primary)]'
                            : 'text-[var(--accent-text)] hover:bg-[var(--accent-soft)]'
                        }`}
                      >
                        {crumb.label}
                      </button>
                    )}
                  </span>
                ))}
              </div>
              <div className="rc-num flex shrink-0 flex-wrap items-center gap-2 text-[11px] text-[var(--text-muted)]">
                <span>
                  {diskResult.report.engine === 'ntfs_mft' ? '高速扫描' : '常规扫描'} ·{' '}
                  {formatDurationMs(diskResult.report.elapsed_ms)} ·{' '}
                  {formatBytes(diskResult.report.total_bytes)}
                </span>
                {diskResult.report.fallback_kind === 'permission_denied' && !isElevated ? (
                  <>
                    <span className="text-[var(--text-muted)]">·</span>
                    <span>开启管理员运行可启用高速分析</span>
                    {isTauri ? (
                      <button
                        type="button"
                        onClick={() => void triggerRelaunchAsAdmin('enable-skip-uac')}
                        className="rc-ghost-btn px-2 py-0.5 text-[11px] text-[var(--accent)]"
                      >
                        开启管理员运行
                      </button>
                    ) : null}
                  </>
                ) : null}
              </div>
            </div>

            {diskResult.report.fallback_reason &&
            (diskResult.report.fallback_kind === 'mft_cross_check' ||
              diskResult.report.fallback_kind === 'mft_error' ||
              (diskResult.report.fallback_kind === 'permission_denied' && isElevated) ||
              !diskResult.report.fallback_kind) ? (
              <div className="rc-banner-warn px-3.5 py-2 text-[11px]">
                {formatDiskFallbackReason(
                  diskResult.report.fallback_kind,
                  diskResult.report.fallback_reason,
                )}
              </div>
            ) : null}

            {diskResult.report.truncated ? (
              <div className="rc-banner-warn px-3.5 py-2 text-[11px]">
                目录条目数量超过扫描上限，结果已截断显示；如需精确定位，请直接选择目标子目录重新分析。
              </div>
            ) : null}

            <div className="rc-divider divide-y">
              {currentPage.nodes.map((node) => {
                const ratio = Math.min(1, Math.max(0, node.share_percent / 100));
                return (
                  <div
                    key={node.path}
                    className="rc-row-hover flex items-center justify-between gap-3 px-2 py-2.5 text-xs"
                  >
                    <button
                      type="button"
                      disabled={!node.is_dir || navDisabled}
                      onClick={() => {
                        if (node.is_dir) void handleNavigateTree(node.path);
                      }}
                      className={`flex min-w-0 flex-1 items-center gap-2.5 text-left ${
                        node.is_dir ? 'cursor-pointer' : 'cursor-default'
                      }`}
                    >
                      {node.is_dir ? (
                        <Folder className="h-4 w-4 shrink-0 text-[var(--dot-warn)]" strokeWidth={1.65} />
                      ) : (
                        <File className="h-4 w-4 shrink-0 text-[var(--text-muted)]" strokeWidth={1.65} />
                      )}
                      <div className="min-w-0 flex-1">
                        <div className="flex items-center gap-2">
                          <span className="truncate font-medium text-[var(--text-primary)]" title={node.path}>
                            {node.name}
                          </span>
                          {node.is_protected ? <ProtectedLockBadge label="系统目录" /> : null}
                        </div>
                        <div className="mt-1 flex items-center gap-2">
                          <div className="rc-bar-track h-1 w-28">
                            <div
                              className="rc-bar-fill bg-[var(--accent)]"
                              style={{ transform: `scaleX(${ratio})` }}
                            />
                          </div>
                          <span className="rc-num text-[10.5px] text-[var(--text-muted)]">
                            {node.share_percent.toFixed(1)}%
                            {node.is_dir ? ` · ${node.file_count.toLocaleString()} 文件` : ''}
                          </span>
                        </div>
                      </div>
                    </button>

                    <div className="flex shrink-0 items-center gap-2.5">
                      <span className="rc-num w-20 text-right font-medium text-[var(--text-primary)]">
                        {formatBytes(node.total_bytes)}
                      </span>
                      <button
                        type="button"
                        onClick={() => void handleOpenExplorer(node.path)}
                        className="rc-ghost-btn inline-flex items-center gap-1 px-2 py-1 text-[11px]"
                        title="打开所在位置"
                      >
                        <ExternalLink className="h-3 w-3" strokeWidth={1.65} />
                        打开
                      </button>
                    </div>
                  </div>
                );
              })}
            </div>

            {currentPage.nodes.length < currentPage.total_children ? (
              <div className="pt-2 text-center">
                <button
                  type="button"
                  disabled={navDisabled}
                  onClick={() => void handleLoadMoreChildren()}
                  className="rc-btn-secondary rc-num px-4 py-1.5 text-xs"
                >
                  {treeLoading
                    ? '加载中…'
                    : `加载更多（${currentPage.nodes.length} / ${currentPage.total_children}）`}
                </button>
              </div>
            ) : null}
          </div>
        )
      ) : null}

      {tab === 'top' ? (
        !diskResult ? (
          <EmptyState
            icon={<HardDrive className="h-5 w-5" strokeWidth={1.65} />}
            title={
              isDriveRootKey(selectedDriveKey)
                ? `尚未分析 ${selectedDriveKey}`
                : '暂无排行数据'
            }
            description={
              isDriveRootKey(selectedDriveKey)
                ? `点击上方「开始分析」扫描 ${selectedDriveKey} 空间占用`
                : '请先完成一次空间分析。'
            }
          />
        ) : (
          <div className="grid grid-cols-1 gap-6 xl:grid-cols-2">
            <section>
              <div className="rc-divider border-b pb-2 text-xs font-semibold text-[var(--text-secondary)]">
                占用最大的目录
              </div>
              <div className="rc-divider divide-y">
                {diskResult.report.top_dirs.map((d) => (
                  <div key={d.path} className="rc-row-hover flex items-center justify-between gap-2 px-1 py-2 text-xs">
                    <span className="min-w-0 flex-1 truncate font-mono text-[11px] text-[var(--text-secondary)]" title={d.path}>
                      {d.path}
                    </span>
                    <span className="rc-num shrink-0 font-medium text-[var(--text-primary)]">
                      {formatBytes(d.total_bytes)}
                    </span>
                    <button
                      type="button"
                      onClick={() => void handleOpenExplorer(d.path)}
                      className="rc-ghost-btn p-1"
                      title="打开位置"
                    >
                      <ExternalLink className="h-3.5 w-3.5" strokeWidth={1.65} />
                    </button>
                  </div>
                ))}
              </div>
            </section>

            <section>
              <div className="rc-divider flex flex-wrap items-center justify-between gap-2 border-b pb-2">
                <span className="text-xs font-semibold text-[var(--text-secondary)]">
                  占用最大的文件
                </span>
                {selectedTopFiles.length > 0 ? (
                  <button
                    type="button"
                    disabled={busy}
                    onClick={() => setConfirmRecycleOpen(true)}
                    className="rc-btn-warn rc-num inline-flex items-center gap-1.5 px-2.5 py-1 text-[11px]"
                  >
                    <Trash2 className="h-3 w-3" strokeWidth={1.65} />
                    移入回收站（{selectedTopFiles.length} 项 · {formatBytes(selectedTopBytes)}）
                  </button>
                ) : null}
              </div>
              {topFilesCleanedHint ? (
                <div className="rc-banner-info mt-2 px-3 py-1.5 text-[11px]">
                  已将所选大文件移入回收站，清空回收站后可释放磁盘空间；继续操作其他文件前请先重新分析磁盘。
                </div>
              ) : null}
              <div className="rc-divider divide-y">
                {diskResult.report.top_files.map((f) => {
                  const isDeletable = f.deletable === true;
                  const checked = isDeletable && selectedTopFilePaths.has(f.path);
                  return (
                    <div
                      key={f.path}
                      className="rc-row-hover flex items-center justify-between gap-2 px-1 py-2 text-xs"
                    >
                      <div className="flex min-w-0 flex-1 items-center gap-2">
                        {isDeletable ? (
                          <input
                            type="checkbox"
                            checked={checked}
                            onChange={() => toggleTopFileSelect(f.path)}
                            aria-label={`选择 ${f.path}`}
                            className="h-3.5 w-3.5 shrink-0"
                          />
                        ) : (
                          <span className="w-3.5 shrink-0" aria-hidden="true" />
                        )}
                        <div className="min-w-0 flex-1 space-y-0.5">
                          <div className="truncate font-mono text-[11px] text-[var(--text-secondary)]" title={f.path}>
                            {f.path}
                          </div>
                          <div className="flex flex-wrap items-center gap-1.5">
                            {f.file_category ? (
                              <span className="rounded bg-[var(--bg-subtle)] px-1.5 py-0.5 text-[10px] text-[var(--text-muted)]">
                                {f.file_category}
                              </span>
                            ) : null}
                            {!isDeletable ? (
                              <ProtectedLockBadge label={f.protected_reason ?? '受保护'} />
                            ) : null}
                          </div>
                        </div>
                      </div>
                      <span className="rc-num shrink-0 font-medium text-[var(--text-primary)]">
                        {formatBytes(f.size_bytes)}
                      </span>
                      <button
                        type="button"
                        onClick={() => void handleOpenExplorer(f.path)}
                        className="rc-ghost-btn shrink-0 p-1"
                        title="打开位置"
                      >
                        <ExternalLink className="h-3.5 w-3.5" strokeWidth={1.65} />
                      </button>
                    </div>
                  );
                })}
              </div>
            </section>
          </div>
        )
      ) : null}

      {tab === 'snapshots' ? (
        <div className="space-y-4">
          <div className="rc-divider space-y-3 border-b pb-4">
            <div className="flex flex-wrap items-center gap-2">
              <input
                type="text"
                value={snapshotLabel}
                onChange={(e) => setSnapshotLabel(e.target.value)}
                placeholder="输入快照名称…"
                className="rc-input min-w-[200px] flex-1 px-3 py-1.5 text-xs"
              />
              <button
                type="button"
                disabled={!diskResult}
                onClick={() => void handleSaveSnapshot()}
                className="rc-btn-secondary inline-flex items-center gap-1.5 px-3.5 py-1.5 text-xs"
              >
                <Save className="h-3.5 w-3.5" strokeWidth={1.65} />
                保存当前快照
              </button>
            </div>
            <div className="flex flex-wrap items-center gap-2">
              <CustomSelect
                value={baselineId}
                onChange={setBaselineId}
                options={[
                  { value: '', label: '选择基线快照…' },
                  ...snapshots.map((s) => ({
                    value: s.id,
                    label: `${s.label}（${formatUnixTimestamp(s.snapshot.captured_at_unix_secs)}）`,
                  })),
                ]}
                size="sm"
                className="min-w-[200px]"
                ariaLabel="选择基线快照"
              />
              <span className="text-xs text-[var(--text-muted)]">对比</span>
              <CustomSelect
                value={targetId}
                onChange={setTargetId}
                options={[
                  { value: '', label: '选择目标快照…' },
                  ...snapshots.map((s) => ({
                    value: s.id,
                    label: `${s.label}（${formatUnixTimestamp(s.snapshot.captured_at_unix_secs)}）`,
                  })),
                ]}
                size="sm"
                className="min-w-[200px]"
                ariaLabel="选择目标快照"
              />
              <button
                type="button"
                disabled={!baselineId || !targetId || baselineId === targetId}
                onClick={() => void handleDiff()}
                className="rc-btn-secondary px-3 py-1.5 text-xs"
              >
                开始对比
              </button>
            </div>
          </div>

          {diffReport ? (
            <div className="space-y-4">
              <div className="text-xs font-semibold text-[var(--text-primary)]">
                总体变化：
                <span
                  className={`rc-num ml-1 ${
                    diffReport.net_delta_bytes > 0
                      ? 'text-[var(--badge-danger-fg)]'
                      : 'text-[var(--badge-safe-fg)]'
                  }`}
                >
                  {formatSignedBytes(diffReport.net_delta_bytes)}
                </span>
              </div>
              <div className="grid grid-cols-1 gap-6 md:grid-cols-2">
                <section>
                  <div className="rc-divider border-b pb-1.5 text-[11px] font-medium text-[var(--badge-danger-fg)]">
                    增长最多的目录
                  </div>
                  <div className="rc-divider divide-y text-[11px]">
                    {diffReport.top_grown.map((e) => (
                      <div key={e.path} className="flex justify-between gap-2 py-1.5">
                        <span className="truncate font-mono text-[var(--text-secondary)]" title={e.path}>
                          {e.path}
                        </span>
                        <span className="rc-num shrink-0 text-[var(--badge-danger-fg)]">
                          {formatSignedBytes(e.delta_bytes)}
                        </span>
                      </div>
                    ))}
                  </div>
                </section>
                <section>
                  <div className="rc-divider border-b pb-1.5 text-[11px] font-medium text-[var(--badge-safe-fg)]">
                    释放最多的目录
                  </div>
                  <div className="rc-divider divide-y text-[11px]">
                    {diffReport.top_shrunk.map((e) => (
                      <div key={e.path} className="flex justify-between gap-2 py-1.5">
                        <span className="truncate font-mono text-[var(--text-secondary)]" title={e.path}>
                          {e.path}
                        </span>
                        <span className="rc-num shrink-0 text-[var(--badge-safe-fg)]">
                          {formatSignedBytes(e.delta_bytes)}
                        </span>
                      </div>
                    ))}
                  </div>
                </section>
              </div>
            </div>
          ) : null}
        </div>
      ) : null}

      {tab === 'ai_models' ? (
        <div className="space-y-4">
          <div className="flex flex-wrap items-center justify-between gap-3">
            <div className="flex items-center gap-2 text-xs font-medium text-[var(--text-secondary)]">
              <Brain className="h-4 w-4 text-[var(--accent)]" strokeWidth={1.65} />
              <span>本地 AI 模型权重占用统计</span>
              <ProtectedLockBadge label="只读保护" />
            </div>
            <button
              type="button"
              disabled={busy}
              onClick={() => void handleAnalyzeAiModels()}
              className="rc-btn-secondary px-3.5 py-1.5 text-xs"
            >
              {aiModelReport ? '重新统计' : '扫描模型占用'}
            </button>
          </div>

          {!aiModelReport ? (
            <EmptyState
              icon={<Brain className="h-5 w-5" strokeWidth={1.65} />}
              title="尚未统计本地模型文件"
              description="仅只读统计占用体积，不提供删除。"
            />
          ) : (
            <div className="space-y-4">
              <div className="grid grid-cols-2 gap-3 sm:grid-cols-4">
                <div className="rc-card p-3.5">
                  <div className="text-[11px] text-[var(--text-muted)]">总占用</div>
                  <div className="rc-num mt-1 text-lg font-semibold text-[var(--text-primary)]">
                    {formatBytes(aiModelReport.total_bytes)}
                  </div>
                </div>
                <div className="rc-card p-3.5">
                  <div className="text-[11px] text-[var(--text-muted)]">模型文件数</div>
                  <div className="rc-num mt-1 text-lg font-semibold text-[var(--text-primary)]">
                    {aiModelReport.total_files}
                  </div>
                </div>
                {sortedAiFormats.slice(0, 2).map(([fmt, bytes]) => (
                    <div key={fmt} className="rc-card p-3.5">
                      <div className="text-[11px] text-[var(--text-muted)]">
                        {formatAiModelFormat(fmt as AiModelFormat)}
                      </div>
                      <div className="rc-num mt-1 text-lg font-semibold text-[var(--text-primary)]">
                        {formatBytes(bytes ?? 0)}
                      </div>
                    </div>
                  ))}
              </div>

              <div className="rc-divider divide-y">
                {aiModelReport.groups.map((g, idx) => (
                  <div
                    key={`${idx}-${g.root_dir}`}
                    className="rc-row-hover flex items-center justify-between gap-3 px-2 py-2.5 text-xs"
                  >
                    <div className="min-w-0 flex-1">
                      <div className="font-medium text-[var(--text-primary)]">
                        {formatAiToolName(g.tool)}
                      </div>
                      <div className="truncate font-mono text-[11px] text-[var(--text-muted)]" title={g.root_dir}>
                        {g.root_dir}
                      </div>
                    </div>
                    <div className="rc-num shrink-0 text-right">
                      <div className="font-medium text-[var(--text-primary)]">
                        {formatBytes(g.total_bytes)}
                      </div>
                      <div className="text-[11px] text-[var(--text-muted)]">{g.file_count} 文件</div>
                    </div>
                    <button
                      type="button"
                      onClick={() => void handleOpenExplorer(g.root_dir)}
                      className="rc-ghost-btn px-2 py-1 text-[11px]"
                    >
                      打开位置
                    </button>
                  </div>
                ))}
              </div>

              {aiModelReport.largest_files.length > 0 ? (
                <section className="space-y-1.5 pt-2">
                  <div className="rc-divider flex items-center justify-between border-b pb-1.5 text-xs font-semibold text-[var(--text-secondary)]">
                    <span>最大的模型文件（只读）</span>
                    <ProtectedLockBadge label="不可删除" />
                  </div>
                  <div className="rc-divider divide-y">
                    {aiModelReport.largest_files.map((mf, idx) => (
                      <div
                        key={`${idx}-${mf.path}`}
                        className="rc-row-hover flex items-center justify-between gap-3 px-2 py-2 text-xs"
                      >
                        <div className="min-w-0 flex-1">
                          <div className="flex items-center gap-2">
                            <span className="font-medium text-[var(--text-primary)]">
                              {formatAiToolName(mf.tool)}
                            </span>
                            <span className="text-[10.5px] text-[var(--text-muted)]">
                              {formatAiModelFormat(mf.format)}
                            </span>
                          </div>
                          <div className="truncate font-mono text-[11px] text-[var(--text-muted)]" title={mf.path}>
                            {mf.path}
                          </div>
                        </div>
                        <span className="rc-num shrink-0 font-medium text-[var(--text-primary)]">
                          {formatBytes(mf.size_bytes)}
                        </span>
                        <button
                          type="button"
                          onClick={() => void handleOpenExplorer(mf.path)}
                          className="rc-ghost-btn px-2 py-1 text-[11px]"
                        >
                          打开位置
                        </button>
                      </div>
                    ))}
                  </div>
                </section>
              ) : null}
            </div>
          )}
        </div>
      ) : null}
      <ConfirmModal
        open={confirmRecycleOpen}
        title="确认移入回收站"
        description={`将把选中的 ${selectedTopFiles.length} 个大文件（共 ${formatBytes(selectedTopBytes)}）移入系统回收站。清空回收站前可随时还原，不支持直接永久删除。`}
        tone="warning"
        showLockedFileNotice
        details={selectedTopFiles.map((f) => f.path)}
        confirmLabel="移入回收站"
        onConfirm={() => void handleConfirmRecycleTopFiles()}
        onCancel={() => setConfirmRecycleOpen(false)}
      />
    </div>
  );
}
