import { useEffect, useMemo, useRef, useState } from 'react';
import { AnimatePresence, m } from 'motion/react';
import {
  Activity,
  AlertTriangle,
  ArrowLeft,
  ArrowRight,
  CheckCircle2,
  ChevronDown,
  ChevronRight,
  Cpu,
  Eraser,
  ExternalLink,
  Globe,
  HardDrive,
  MessageSquare,
  RefreshCw,
  ShieldCheck,
  Trash2,
  Wrench,
} from 'lucide-react';
import {
  closeBrowserProcesses,
  emptyRecycleBin,
  executeHealthCheckClean,
  formatCoreError,
  inspectRecycleBin,
  openInExplorer,
  runHealthCheck,
} from '../api/client';
import type {
  CleanExecutionReport,
  HealthCategory,
  HealthCheckItem,
  HealthCheckReport,
} from '../api/types';
import { ConfirmModal } from '../components/ConfirmModal';
import {
  formatBrowserName,
  formatBytes,
  formatStageLabel,
  formatUnixTimestamp,
} from '../components/EmptyState';
import { OutcomeBadge, RiskBadge } from '../components/RiskBadge';
import { HEALTH_CATEGORY_LABELS } from '../i18n/labels';
import {
  invalidatePageCache,
  navigateTo,
  pushToast,
  runTrackedTask,
  setHealthAdminGuideDismissed,
  triggerRelaunchAsAdmin,
  updatePageCache,
  useAppStore,
  useHasLaneTask,
  useLaneOwner,
  useLaneTask,
} from '../store/useAppStore';

type WizardStep = 1 | 2 | 3 | 4;
type ReviewTab = 'sys_browser' | 'social_ai' | 'startup_maint';

/** Isolated leaf subscriber for Step 1 so 60ms ticks never re-render the wizard page. */
function HealthScanLiveProgress() {
  const diskTask = useLaneTask('disk_io');
  if (!diskTask || diskTask.owner !== 'health') {
    return null;
  }
  const ratio =
    diskTask.totalEstimate && diskTask.totalEstimate > 0
      ? Math.min(1, Math.max(0, diskTask.processed / diskTask.totalEstimate))
      : null;

  return (
    <div className="mt-6 w-full max-w-md space-y-2">
      <div className="text-xs text-[var(--text-secondary)]">
        {formatStageLabel(diskTask.stage)}
      </div>
      <div className="rc-bar-track h-1.5 w-full">
        {ratio !== null ? (
          <div
            className="rc-bar-fill bg-[var(--accent)]"
            style={{ transform: `scaleX(${ratio})` }}
          />
        ) : (
          <div className="rc-progress-indeterminate rounded-full bg-[var(--accent)]" />
        )}
      </div>
      <div className="rc-num text-[11px] text-[var(--text-muted)]">
        已扫描 {formatBytes(diskTask.scannedBytes)}
      </div>
    </div>
  );
}

function buildInitialSelection(report: HealthCheckReport): Set<string> {
  const next = new Set<string>();
  for (const item of report.items) {
    if (item.selectable && item.default_selected && item.risk_tier !== 'caution') {
      next.add(item.id);
    }
  }
  return next;
}

function getReviewTabForCategory(category: HealthCategory): ReviewTab {
  if (category === 'junk_cleanup' || category === 'browser_extension') {
    return 'sys_browser';
  }
  if (category === 'social_cleanup' || category === 'ai_cache_cleanup') {
    return 'social_ai';
  }
  return 'startup_maint';
}

export function HealthCheckPage() {
  const diskBusy = useHasLaneTask('disk_io');
  const diskOwner = useLaneOwner('disk_io');
  const isHealthRunning = diskBusy && diskOwner === 'health';
  const report = useAppStore((s) => s.pageCache.healthReport);
  const execReport = useAppStore((s) => s.pageCache.healthExecReport);
  const cleanedSinceScan = useAppStore((s) => s.pageCache.healthCleanedSinceScan);
  const recycleBin = useAppStore((s) => s.pageCache.recycleBinSummary);
  const isTauri = useAppStore((s) => s.isTauri);
  const privilegeStatus = useAppStore((s) => s.privilegeStatus);
  const healthAdminGuideDismissed = useAppStore((s) => s.healthAdminGuideDismissed);
  const isElevated = Boolean(privilegeStatus?.is_elevated);

  const [step, setStep] = useState<WizardStep>(() =>
    isHealthRunning ? 1 : execReport ? 4 : report ? 2 : 1,
  );
  const [stepDir, setStepDir] = useState<1 | -1>(1);
  const [reviewTab, setReviewTab] = useState<ReviewTab>('sys_browser');
  const [selectedIds, setSelectedIds] = useState<Set<string>>(() =>
    report ? buildInitialSelection(report) : new Set(),
  );
  const [confirmClean, setConfirmClean] = useState<{ open: boolean; mode: 'safe' | 'selected' }>({
    open: false,
    mode: 'safe',
  });
  const [cautionAck, setCautionAck] = useState(false);
  const [expandedItemIds, setExpandedItemIds] = useState<Set<string>>(() => new Set());
  const [adminGuideOpen, setAdminGuideOpen] = useState(false);

  const [closingBrowsers, setClosingBrowsers] = useState(false);
  const [forceCloseTargets, setForceCloseTargets] = useState<string[] | null>(null);
  const [confirmEmptyRecycleOpen, setConfirmEmptyRecycleOpen] = useState(false);
  const [emptyingRecycle, setEmptyingRecycle] = useState(false);
  const autoEnteredOverviewRef = useRef(Boolean(report || execReport));
  const wasHealthRunningRef = useRef(isHealthRunning);
  const prevExecReportRef = useRef<CleanExecutionReport | null>(execReport);
  const recycleCheckedForReportRef = useRef<CleanExecutionReport | null>(null);
  const mountedRef = useRef(true);

  useEffect(() => {
    mountedRef.current = true;
    return () => {
      mountedRef.current = false;
    };
  }, []);

  const busy = diskBusy || closingBrowsers;

  // Handle background task completion while viewing Step 1, or cached report on return.
  useEffect(() => {
    const justFinished = wasHealthRunningRef.current && !isHealthRunning;
    wasHealthRunningRef.current = isHealthRunning;
    if (justFinished && step === 1) {
      if (execReport && execReport !== prevExecReportRef.current) {
        setStep(4);
      } else if (report) {
        setSelectedIds(buildInitialSelection(report));
        setStep(2);
      }
      prevExecReportRef.current = execReport;
      return;
    }
    prevExecReportRef.current = execReport;
    if (report && !autoEnteredOverviewRef.current && step === 1 && !isHealthRunning) {
      autoEnteredOverviewRef.current = true;
      setStep(2);
      setSelectedIds((prev) => (prev.size > 0 ? prev : buildInitialSelection(report)));
    }
  }, [report, execReport, step, isHealthRunning]);

  useEffect(() => {
    if (
      step === 4 &&
      execReport &&
      execReport.strategy === 'recycle_bin' &&
      execReport.deleted_files > 0 &&
      recycleCheckedForReportRef.current !== execReport
    ) {
      recycleCheckedForReportRef.current = execReport;
      void inspectRecycleBin()
        .then((summary) => updatePageCache({ recycleBinSummary: summary }))
        .catch(() => undefined);
    }
  }, [step, execReport]);

  const goStep = (next: WizardStep) => {
    setStepDir(next >= step ? 1 : -1);
    setStep(next);
  };

  const runningBrowserNames = useMemo(() => {
    if (!report) return [];
    const seen = new Set<string>();
    const names: string[] = [];
    for (const s of report.running_browsers ?? []) {
      if (!s.is_running) continue;
      const label = formatBrowserName(s.browser);
      if (!seen.has(label)) {
        seen.add(label);
        names.push(label);
      }
    }
    return names;
  }, [report]);

  const isFileCleanableCategory = (cat: HealthCategory): boolean =>
    cat === 'junk_cleanup' || cat === 'social_cleanup' || cat === 'ai_cache_cleanup';

  const getNavigateTargetForCategory = (cat: HealthCategory) => {
    if (cat === 'startup_optimization') return 'optimizer' as const;
    if (cat === 'software_update') return 'updater' as const;
    if (cat === 'system_maintenance') return 'system_tools' as const;
    if (cat === 'browser_extension') return 'custom_clean' as const;
    return null;
  };

  const safeCleanItems = useMemo<HealthCheckItem[]>(() => {
    if (!report) return [];
    return report.items.filter(
      (i) =>
        isFileCleanableCategory(i.category) &&
        i.selectable &&
        i.risk_tier === 'safe' &&
        i.default_selected &&
        i.reclaimable_bytes > 0,
    );
  }, [report]);

  const safeCleanBytes = useMemo(
    () => safeCleanItems.reduce((sum, i) => sum + i.reclaimable_bytes, 0),
    [safeCleanItems],
  );

  const selectedItems = useMemo<HealthCheckItem[]>(() => {
    if (!report) return [];
    return report.items.filter(
      (i) => isFileCleanableCategory(i.category) && i.selectable && selectedIds.has(i.id),
    );
  }, [report, selectedIds]);

  const selectedBytes = useMemo(
    () => selectedItems.reduce((sum, i) => sum + i.reclaimable_bytes, 0),
    [selectedItems],
  );

  const hasCautionSelected = useMemo(
    () => selectedItems.some((i) => i.risk_tier === 'caution'),
    [selectedItems],
  );

  const selectedCautionDetails = useMemo(
    () =>
      selectedItems
        .filter((i) => i.risk_tier === 'caution')
        .map((i) => `${i.title}（${formatBytes(i.reclaimable_bytes)}）`),
    [selectedItems],
  );

  const toggleItemExpand = (id: string) => {
    setExpandedItemIds((prev) => {
      const next = new Set(prev);
      if (next.has(id)) next.delete(id);
      else next.add(id);
      return next;
    });
  };

  const handleOpenSamplePath = async (rawPath: string) => {
    try {
      await openInExplorer(rawPath);
    } catch (err) {
      const formatted = formatCoreError(err);
      pushToast('warning', formatted.title, formatted.detail);
    }
  };

  const cardStats = useMemo(() => {
    const items = report?.items ?? [];
    const junkBytes = items
      .filter((i) => i.category === 'junk_cleanup')
      .reduce((s, i) => s + i.reclaimable_bytes, 0);
    const socialAiBytes = items
      .filter((i) => i.category === 'social_cleanup' || i.category === 'ai_cache_cleanup')
      .reduce((s, i) => s + i.reclaimable_bytes, 0);
    const startupCount = items.filter((i) => i.category === 'startup_optimization').length;
    const driverCount = report?.outdated_driver_count ?? 0;
    const searchBytes = report?.windows_search_db_bytes ?? null;
    const extCount = report?.total_extensions ?? 0;
    return { junkBytes, socialAiBytes, startupCount, driverCount, searchBytes, extCount };
  }, [report]);

  const reviewItems = useMemo(() => {
    if (!report) return [];
    return report.items.filter((i) => getReviewTabForCategory(i.category) === reviewTab);
  }, [report, reviewTab]);

  const handleStartScanClick = () => {
    if (isTauri && !isElevated && !healthAdminGuideDismissed) {
      setAdminGuideOpen(true);
      return;
    }
    void handleScan();
  };

  const handleScan = async () => {
    const prevStep = step;
    goStep(1);
    const result = await runTrackedTask(
      '一键体检扫描',
      'health_check',
      (taskId) => runHealthCheck(taskId, false),
      { lane: 'disk_io', owner: 'health' },
    );
    if (!result) {
      if (!mountedRef.current) return;
      // Preserve previous Step 4 / Step 2 results if re-scan was cancelled or failed.
      if (prevStep === 4 && execReport) goStep(4);
      else if (report) goStep(2);
      return;
    }
    updatePageCache({
      healthReport: result,
      healthExecReport: null,
      healthCleanedSinceScan: false,
    });
    if (mountedRef.current) {
      setSelectedIds(buildInitialSelection(result));
      goStep(2);
    }
    pushToast(
      'success',
      '体检完成',
      `可释放 ${formatBytes(result.total_reclaimable_bytes)}，安全建议 ${formatBytes(result.safe_reclaimable_bytes)}。`,
    );
  };

  const handleCloseBrowsersAndRescan = async (force: boolean, targetNames?: string[]) => {
    const names = targetNames ?? runningBrowserNames;
    if (names.length === 0) return;
    setForceCloseTargets(null);
    setClosingBrowsers(true);
    let closedCleanly = false;
    try {
      const res = await closeBrowserProcesses(names, force);
      if (!mountedRef.current) return;
      const denied = res.access_denied_browsers ?? [];
      if (res.still_running.length > 0 && !force) {
        setForceCloseTargets(res.still_running);
        pushToast(
          'warning',
          '部分浏览器尚未退出',
          denied.length > 0
            ? `${res.still_running.join('、')} 仍有后台进程（${denied.join('、')} 权限不足，可开启管理员运行后关闭）。`
            : `${res.still_running.join('、')} 仍有后台进程。`,
        );
        return;
      }
      if (res.still_running.length > 0 || denied.length > 0) {
        pushToast(
          'warning',
          '部分浏览器未能完全关闭',
          denied.length > 0
            ? `${denied.join('、')} 权限不足，请开启管理员运行后再试。`
            : `${res.still_running.join('、')} 仍在运行，请先关闭后再试。`,
        );
        return;
      }
      closedCleanly = true;
      pushToast('success', '浏览器已关闭', '正在重新扫描可释放空间…');
    } catch (err) {
      if (!mountedRef.current) return;
      const formatted = formatCoreError(err);
      pushToast('error', formatted.title, formatted.detail);
      return;
    } finally {
      if (mountedRef.current) {
        setClosingBrowsers(false);
      }
    }
    if (!closedCleanly || !mountedRef.current) return;
    await handleScan();
  };

  const toggleItem = (item: HealthCheckItem) => {
    if (!item.selectable || !isFileCleanableCategory(item.category)) return;
    setSelectedIds((prev) => {
      const next = new Set(prev);
      if (next.has(item.id)) next.delete(item.id);
      else next.add(item.id);
      return next;
    });
  };

  const handleSelectAllSafeInCurrentTab = () => {
    setSelectedIds((prev) => {
      const next = new Set(prev);
      for (const item of reviewItems) {
        if (
          isFileCleanableCategory(item.category) &&
          item.selectable &&
          item.allow_select_all &&
          item.risk_tier === 'safe'
        ) {
          next.add(item.id);
        }
      }
      return next;
    });
  };

  const handleConfirmClean = async () => {
    const isSafeMode = confirmClean.mode === 'safe';
    const itemsToClean = isSafeMode ? safeCleanItems : selectedItems;
    const ids = itemsToClean.map((i) => i.id);
    const allowCaution = !isSafeMode && hasCautionSelected && cautionAck;
    setConfirmClean({ open: false, mode: 'safe' });
    setCautionAck(false);
    if (ids.length === 0) return;

    const res = await runTrackedTask(
      '执行体检清理',
      'cleaner_execute',
      (taskId) => executeHealthCheckClean(taskId, ids, 'recycle_bin', allowCaution),
      { lane: 'disk_io', owner: 'health' },
    );
    if (!res) return;
    if (res.strategy === 'recycle_bin' && res.deleted_files > 0) {
      recycleCheckedForReportRef.current = res;
      void inspectRecycleBin()
        .then((summary) => updatePageCache({ recycleBinSummary: summary }))
        .catch(() => undefined);
    }
    updatePageCache((prev) => {
      const baseReport = prev.healthReport;
      if (!baseReport) {
        return {
          healthExecReport: res,
          healthCleanedSinceScan: true,
        };
      }
      // Single-pass O(N) aggregation by `outcome.rule_id` (zero cleanable_rule_files IPC overhead).
      const removedByRule = new Map<string, number>();
      for (const o of res.outcomes) {
        if (o.kind !== 'deleted') continue;
        const key = o.rule_id;
        if (!key) continue;
        removedByRule.set(key, (removedByRule.get(key) ?? 0) + o.size_bytes);
      }
      const cleanedIdSet = new Set(ids);
      const nextItems = baseReport.items
        .map((item) => {
          if (!isFileCleanableCategory(item.category) || !item.selectable) {
            return item;
          }
          const removedBytes = removedByRule.get(item.id);
          if (removedBytes !== undefined) {
            const remaining = Math.max(0, item.reclaimable_bytes - removedBytes);
            return remaining === 0
              ? { ...item, reclaimable_bytes: 0, selectable: false }
              : {
                  ...item,
                  reclaimable_bytes: remaining,
                  detail: `部分文件已清理，仍有 ${formatBytes(remaining)} 可能被占用或未处理。`,
                };
          }
          if (removedByRule.size === 0 && cleanedIdSet.has(item.id) && res.deleted_files > 0) {
            return { ...item, reclaimable_bytes: 0, selectable: false };
          }
          return item;
        })
        .filter((item) => !isFileCleanableCategory(item.category) || item.reclaimable_bytes > 0);

      const cleanableItems = nextItems.filter((i) => isFileCleanableCategory(i.category));
      return {
        healthExecReport: res,
        healthCleanedSinceScan: true,
        healthReport: {
          ...baseReport,
          items: nextItems,
          total_reclaimable_bytes: cleanableItems.reduce((s, i) => s + i.reclaimable_bytes, 0),
          safe_reclaimable_bytes: cleanableItems
            .filter((i) => i.selectable && i.risk_tier === 'safe' && i.default_selected)
            .reduce((s, i) => s + i.reclaimable_bytes, 0),
          social_reclaimable_bytes: cleanableItems
            .filter((i) => i.category === 'social_cleanup')
            .reduce((s, i) => s + i.reclaimable_bytes, 0),
          ai_cache_reclaimable_bytes: cleanableItems
            .filter((i) => i.category === 'ai_cache_cleanup')
            .reduce((s, i) => s + i.reclaimable_bytes, 0),
        },
      };
    });
    if (mountedRef.current) {
      setSelectedIds((prev) => {
        const next = new Set(prev);
        for (const id of ids) next.delete(id);
        return next;
      });
      goStep(4);
    }
    pushToast(
      res.failed_files > 0 ? 'warning' : 'success',
      '清理完成',
      `已移入回收站 ${res.deleted_files} 个文件，释放 ${formatBytes(res.freed_bytes)}。`,
    );
  };

  const handleConfirmEmptyRecycle = async () => {
    if (emptyingRecycle) return;
    setEmptyingRecycle(true);
    try {
      const res = await emptyRecycleBin();
      if (mountedRef.current) setConfirmEmptyRecycleOpen(false);
      invalidatePageCache(['diskResult', 'localDrives']);
      const fresh = await inspectRecycleBin().catch(() => null);
      if (fresh) {
        updatePageCache({ recycleBinSummary: fresh });
      } else {
        updatePageCache({
          recycleBinSummary: { total_items: 0, total_bytes: 0, drives: [] },
        });
      }
      if (res.already_empty) {
        pushToast('info', '系统回收站已为空');
      } else {
        pushToast(
          'success',
          '已清空系统回收站',
          `永久移除 ${res.emptied_items} 项，释放 ${formatBytes(res.freed_bytes)}。`,
        );
      }
    } catch (err) {
      if (mountedRef.current) setConfirmEmptyRecycleOpen(false);
      const formatted = formatCoreError(err);
      pushToast('error', formatted.title, formatted.detail);
    } finally {
      if (mountedRef.current) setEmptyingRecycle(false);
    }
  };

  const steps: Array<{ id: WizardStep; label: string }> = [
    { id: 1, label: '1. 扫描' },
    { id: 2, label: '2. 体检总览' },
    { id: 3, label: '3. 分类核查' },
    { id: 4, label: '4. 清理结果' },
  ];

  const reviewTabs: Array<{ id: ReviewTab; label: string }> = [
    { id: 'sys_browser', label: '系统与浏览器' },
    { id: 'social_ai', label: '社交与 AI 缓存' },
    { id: 'startup_maint', label: '后台与维护' },
  ];

  const tabIndex = reviewTabs.findIndex((t) => t.id === reviewTab);

  return (
    <div className="space-y-5">
      {/* Open page header */}
      <div className="rc-divider flex flex-wrap items-end justify-between gap-3 border-b pb-4">
        <div>
          <h1 className="text-[18px] font-semibold tracking-tight text-[var(--text-primary)]">
            一键体检
          </h1>
          <p className="mt-0.5 text-xs text-[var(--text-muted)]">全面检测空间垃圾与维护项</p>
        </div>

        <div className="flex flex-wrap items-center gap-1">
          {steps.map((s, idx) => {
            const active = step === s.id;
            const clickable =
              (s.id === 1 && !busy) ||
              ((s.id === 2 || s.id === 3) && Boolean(report) && !busy) ||
              (s.id === 4 && Boolean(execReport) && !busy);
            return (
              <div key={s.id} className="flex items-center gap-1">
                {idx > 0 ? (
                  <span className="px-0.5 text-[11px] text-[var(--text-muted)]">/</span>
                ) : null}
                <button
                  type="button"
                  disabled={!clickable}
                  onClick={() => goStep(s.id)}
                  className={`rounded-md px-2 py-1 text-xs font-medium transition-colors ${
                    active
                      ? 'bg-[var(--accent-soft)] text-[var(--accent-text)]'
                      : clickable
                        ? 'text-[var(--text-secondary)] hover:bg-[var(--bg-hover)] hover:text-[var(--text-primary)]'
                        : 'cursor-default text-[var(--text-muted)] opacity-55'
                  }`}
                >
                  {s.label}
                </button>
              </div>
            );
          })}
        </div>
      </div>

      {/* Directional 4-step wizard transition */}
      <AnimatePresence mode="wait" initial={false}>
        {step === 1 ? (
          <m.div
            key="hc-step-1"
            initial={{ opacity: 0, x: stepDir * 10 }}
            animate={{ opacity: 1, x: 0 }}
            exit={{ opacity: 0, x: stepDir * -10 }}
            transition={{ duration: 0.17, ease: [0.22, 1, 0.36, 1] }}
            className="rc-card mx-auto flex max-w-xl flex-col items-center px-8 py-14 text-center"
          >
            <div className="mb-4 flex h-12 w-12 items-center justify-center rounded-xl bg-[var(--accent-soft)] text-[var(--accent)]">
              {isHealthRunning ? (
                <RefreshCw className="h-6 w-6 animate-spin" strokeWidth={1.65} />
              ) : (
                <Activity className="h-6 w-6" strokeWidth={1.65} />
              )}
            </div>
            <h2 className="text-base font-semibold text-[var(--text-primary)]">
              {isHealthRunning ? '正在全面体检您的电脑' : '开始系统健康检查'}
            </h2>
            <p className="mt-1.5 text-xs text-[var(--text-muted)]">
              全程只读扫描，清理默认移入回收站。
            </p>

            {isHealthRunning ? (
              <HealthScanLiveProgress />
            ) : (
              <div className="mt-7 flex flex-col items-center gap-3">
                <button
                  type="button"
                  disabled={busy}
                  onClick={handleStartScanClick}
                  className="rc-btn-primary px-7 py-2.5 text-xs"
                >
                  开始一键体检
                </button>
                {diskBusy && !isHealthRunning ? (
                  <p className="text-[11.5px] text-[var(--text-muted)]">
                    当前有其他磁盘扫描或清理任务正在运行，完成后即可开始体检
                  </p>
                ) : isTauri && !isElevated ? (
                  <p className="text-[11.5px] text-[var(--text-muted)]">
                    建议开启管理员运行以完整检测系统缓存与索引
                  </p>
                ) : null}
              </div>
            )}
          </m.div>
        ) : step === 2 && report ? (
          <m.div
            key="hc-step-2"
            initial={{ opacity: 0, x: stepDir * 10 }}
            animate={{ opacity: 1, x: 0 }}
            exit={{ opacity: 0, x: stepDir * -10 }}
            transition={{ duration: 0.17, ease: [0.22, 1, 0.36, 1] }}
            className="space-y-5"
          >
            {/* Unified summary strip */}
            <div className="flex flex-wrap items-end justify-between gap-4 py-1">
              <div>
                <div className="flex flex-wrap items-center gap-2 text-[11.5px] text-[var(--text-muted)]">
                  <span>体检时间 {formatUnixTimestamp(report.generated_at_unix_secs)}</span>
                  {cleanedSinceScan ? (
                    <span className="inline-flex items-center gap-1 text-[var(--badge-safe-fg)]">
                      <span className="h-1.5 w-1.5 rounded-full bg-[var(--dot-safe)]" />
                      已于本次清理（可重新体检刷新）
                    </span>
                  ) : null}
                </div>
                <div className="mt-1 flex flex-wrap items-baseline gap-3">
                  <span className="rc-num text-3xl font-semibold tracking-tight text-[var(--text-primary)]">
                    {formatBytes(report.total_reclaimable_bytes)}
                  </span>
                  <span className="text-xs text-[var(--text-secondary)]">
                    总可释放 · 安全建议{' '}
                    <strong className="rc-num font-semibold text-[var(--badge-safe-fg)]">
                      {formatBytes(safeCleanBytes)}
                    </strong>
                  </span>
                </div>
              </div>
              <div className="flex flex-wrap items-center gap-2">
                <button
                  type="button"
                  disabled={busy}
                  onClick={() => void handleScan()}
                  className="rc-ghost-btn inline-flex items-center gap-1.5 px-3 py-2 text-xs"
                >
                  <RefreshCw className={`h-3.5 w-3.5 ${busy ? 'animate-spin' : ''}`} strokeWidth={1.65} />
                  重新体检
                </button>
                <button
                  type="button"
                  onClick={() => {
                    setReviewTab('sys_browser');
                    goStep(3);
                  }}
                  className="rc-btn-secondary inline-flex items-center gap-1 px-3.5 py-2 text-xs"
                >
                  逐步核查
                  <ArrowRight className="h-3.5 w-3.5" strokeWidth={1.65} />
                </button>
                <button
                  type="button"
                  disabled={busy || safeCleanItems.length === 0}
                  onClick={() => {
                    setCautionAck(false);
                    setConfirmClean({ open: true, mode: 'safe' });
                  }}
                  className="rc-btn-primary inline-flex items-center gap-1.5 px-5 py-2 text-xs"
                >
                  <Trash2 className="h-3.5 w-3.5" strokeWidth={1.65} />
                  <span className="rc-num">
                    一键清理安全项（{formatBytes(safeCleanBytes)}）
                  </span>
                </button>
              </div>
            </div>

            {runningBrowserNames.length > 0 ? (
              <div className="rc-banner-warn flex flex-wrap items-center justify-between gap-3 px-4 py-2.5 text-xs">
                <div className="flex items-center gap-2">
                  <Globe className="h-4 w-4 shrink-0" strokeWidth={1.65} />
                  <span>
                    <strong>{runningBrowserNames.join('、')}</strong> 正在运行，部分缓存被占用。
                  </span>
                </div>
                <button
                  type="button"
                  disabled={busy}
                  onClick={() => void handleCloseBrowsersAndRescan(false)}
                  className="rc-btn-secondary shrink-0 px-3 py-1 text-xs"
                >
                  {closingBrowsers ? '正在关闭…' : '关闭浏览器并重新扫描'}
                </button>
              </div>
            ) : null}

            {/* 2x2 metric tiles */}
            <div className="grid grid-cols-1 gap-3.5 md:grid-cols-2">
              <div className="rc-card flex flex-col justify-between gap-3 p-5">
                <div className="flex items-start justify-between gap-3">
                  <div className="flex items-center gap-3">
                    <Eraser className="h-5 w-5 text-[var(--accent)]" strokeWidth={1.65} />
                    <div>
                      <div className="text-xs text-[var(--text-muted)]">系统与浏览器垃圾</div>
                      <div className="rc-num text-xl font-semibold text-[var(--text-primary)]">
                        {formatBytes(cardStats.junkBytes)}
                      </div>
                    </div>
                  </div>
                  <button
                    type="button"
                    onClick={() => {
                      setReviewTab('sys_browser');
                      goStep(3);
                    }}
                    className="rc-ghost-btn px-2.5 py-1 text-xs"
                  >
                    查看
                  </button>
                </div>
                <p className="rc-num text-xs text-[var(--text-muted)]">
                  已扫描 {cardStats.extCount} 个浏览器扩展（仅查看，不修改）
                </p>
              </div>

              <div className="rc-card flex flex-col justify-between gap-3 p-5">
                <div className="flex items-start justify-between gap-3">
                  <div className="flex items-center gap-3">
                    <MessageSquare className="h-5 w-5 text-[var(--dot-safe)]" strokeWidth={1.65} />
                    <div>
                      <div className="text-xs text-[var(--text-muted)]">社交与 AI 缓存</div>
                      <div className="rc-num text-xl font-semibold text-[var(--text-primary)]">
                        {formatBytes(cardStats.socialAiBytes)}
                      </div>
                    </div>
                  </div>
                  <button
                    type="button"
                    onClick={() => {
                      setReviewTab('social_ai');
                      goStep(3);
                    }}
                    className="rc-ghost-btn px-2.5 py-1 text-xs"
                  >
                    查看
                  </button>
                </div>
                <p className="text-xs text-[var(--text-muted)]">聊天库与模型权重已锁定保护</p>
              </div>

              <div className="rc-card flex flex-col justify-between gap-3 p-5">
                <div className="flex items-start justify-between gap-3">
                  <div className="flex items-center gap-3">
                    <Cpu className="h-5 w-5 text-[var(--dot-warn)]" strokeWidth={1.65} />
                    <div>
                      <div className="text-xs text-[var(--text-muted)]">后台自启加速</div>
                      <div className="rc-num text-xl font-semibold text-[var(--text-primary)]">
                        {cardStats.startupCount} 个应用
                      </div>
                    </div>
                  </div>
                  <button
                    type="button"
                    onClick={() => navigateTo('optimizer')}
                    className="rc-ghost-btn px-2.5 py-1 text-xs"
                  >
                    优化
                  </button>
                </div>
                <p className="text-xs text-[var(--text-muted)]">可一键暂停后台并在需要时恢复</p>
              </div>

              <div className="rc-card flex flex-col justify-between gap-3 p-5">
                <div className="flex items-start justify-between gap-3">
                  <div className="flex items-center gap-3">
                    <Wrench className="h-5 w-5 text-[var(--text-secondary)]" strokeWidth={1.65} />
                    <div>
                      <div className="text-xs text-[var(--text-muted)]">系统维护与驱动</div>
                      <div className="rc-num text-xl font-semibold text-[var(--text-primary)]">
                        {cardStats.driverCount} 项旧驱动
                      </div>
                    </div>
                  </div>
                  <button
                    type="button"
                    onClick={() => navigateTo('system_tools')}
                    className="rc-ghost-btn px-2.5 py-1 text-xs"
                  >
                    维护
                  </button>
                </div>
                <p className="rc-num text-xs text-[var(--text-muted)]">
                  {cardStats.searchBytes !== null
                    ? `搜索索引 ${formatBytes(cardStats.searchBytes)}`
                    : '开启管理员运行后可检测索引库与驱动'}
                </p>
              </div>
            </div>
          </m.div>
        ) : step === 3 && report ? (
          <m.div
            key="hc-step-3"
            initial={{ opacity: 0, x: stepDir * 10 }}
            animate={{ opacity: 1, x: 0 }}
            exit={{ opacity: 0, x: stepDir * -10 }}
            transition={{ duration: 0.17, ease: [0.22, 1, 0.36, 1] }}
            className="space-y-4"
          >
            <div className="rc-divider flex flex-wrap items-center justify-between gap-3 border-b">
              <div className="flex items-center gap-5">
                {reviewTabs.map((t) => {
                  const active = reviewTab === t.id;
                  return (
                    <button
                      key={t.id}
                      type="button"
                      onClick={() => setReviewTab(t.id)}
                      className={`relative pb-2.5 text-xs font-medium transition-colors ${
                        active
                          ? 'text-[var(--text-primary)]'
                          : 'text-[var(--text-muted)] hover:text-[var(--text-primary)]'
                      }`}
                    >
                      {t.label}
                      {active ? (
                        <m.div
                          layoutId="health-review-tab"
                          transition={{ duration: 0.18, ease: [0.22, 1, 0.36, 1] }}
                          className="absolute right-0 bottom-0 left-0 h-[2px] rounded-full bg-[var(--accent)]"
                        />
                      ) : null}
                    </button>
                  );
                })}
              </div>
              <button
                type="button"
                onClick={handleSelectAllSafeInCurrentTab}
                className="rc-ghost-btn mb-1.5 px-2.5 py-1 text-xs"
              >
                全选本页安全项
              </button>
            </div>

            <div className="rc-divider divide-y">
              {reviewItems.length === 0 ? (
                <div className="py-12 text-center text-xs text-[var(--text-muted)]">
                  当前分类暂无需要处理的项目
                </div>
              ) : (
                reviewItems.map((item, idx) => {
                  const canCleanCheckbox =
                    isFileCleanableCategory(item.category) && item.selectable;
                  const navTarget = getNavigateTargetForCategory(item.category);
                  const checked = selectedIds.has(item.id);
                  const rowKey = `${item.id}-${idx}`;
                  const breakdownList = item.breakdown ?? [];
                  const hasBreakdown = breakdownList.length > 0;
                  const expanded = expandedItemIds.has(item.id);
                  const primaryNote = item.impact_note?.trim() || item.detail;
                  const showSecondaryDetail = Boolean(
                    item.impact_note?.trim() && item.detail && item.impact_note.trim() !== item.detail.trim(),
                  );
                  return (
                    <div
                      key={rowKey}
                      className={`px-2 py-3.5 ${canCleanCheckbox ? 'rc-row-hover' : ''}`}
                    >
                      <div className="flex items-start justify-between gap-4">
                        <label
                          className={`flex min-w-0 flex-1 items-start gap-3 ${
                            canCleanCheckbox ? 'cursor-pointer' : 'cursor-default opacity-85'
                          }`}
                        >
                          {canCleanCheckbox ? (
                            <input
                              type="checkbox"
                              checked={checked}
                              disabled={busy}
                              onChange={() => toggleItem(item)}
                              className="mt-0.5 h-4 w-4 shrink-0"
                            />
                          ) : (
                            <HardDrive
                              className="mt-0.5 h-4 w-4 shrink-0 text-[var(--text-muted)]"
                              strokeWidth={1.65}
                            />
                          )}
                          <div className="min-w-0 flex-1">
                            <div className="flex flex-wrap items-center gap-2.5">
                              <span className="text-[13px] font-medium text-[var(--text-primary)]">
                                {item.title}
                              </span>
                              <span className="text-[11px] text-[var(--text-muted)]">
                                {HEALTH_CATEGORY_LABELS[item.category]}
                              </span>
                              {canCleanCheckbox ? (
                                <RiskBadge tier={item.risk_tier} />
                              ) : (
                                <span className="text-[11px] text-[var(--text-muted)]">仅提示</span>
                              )}
                            </div>
                            <p className="mt-0.5 text-xs text-[var(--text-secondary)]">
                              {primaryNote}
                            </p>
                            {showSecondaryDetail ? (
                              <p className="mt-0.5 text-[11px] text-[var(--text-muted)]">
                                {item.detail}
                              </p>
                            ) : null}
                          </div>
                        </label>
                        <div className="flex shrink-0 items-center gap-2.5">
                          {canCleanCheckbox && item.risk_tier === 'caution' ? (
                            <button
                              type="button"
                              onClick={() => navigateTo('custom_clean', 'social')}
                              className="rc-ghost-btn px-2 py-1 text-[11px] text-[var(--text-secondary)]"
                            >
                              去社交专清逐项挑选 →
                            </button>
                          ) : null}
                          {!canCleanCheckbox && navTarget ? (
                            <button
                              type="button"
                              onClick={() =>
                                navTarget === 'custom_clean'
                                  ? navigateTo('custom_clean', 'browser')
                                  : navigateTo(navTarget)
                              }
                              className="rc-ghost-btn px-2.5 py-1 text-xs"
                            >
                              前往处理
                            </button>
                          ) : null}
                          {hasBreakdown ? (
                            <button
                              type="button"
                              onClick={() => toggleItemExpand(item.id)}
                              className="rc-ghost-btn inline-flex items-center gap-1 px-2 py-1 text-[11px]"
                            >
                              {expanded ? (
                                <ChevronDown className="h-3 w-3" strokeWidth={1.65} />
                              ) : (
                                <ChevronRight className="h-3 w-3" strokeWidth={1.65} />
                              )}
                              <span className="rc-num">查看明细 ({breakdownList.length})</span>
                            </button>
                          ) : null}
                          <div className="rc-num min-w-[68px] text-right text-xs font-medium text-[var(--text-primary)]">
                            {item.reclaimable_bytes > 0 ? formatBytes(item.reclaimable_bytes) : '—'}
                          </div>
                        </div>
                      </div>

                      {expanded && hasBreakdown ? (
                        <m.div
                          initial={{ opacity: 0 }}
                          animate={{ opacity: 1 }}
                          transition={{ duration: 0.12 }}
                          className="rc-divider mt-2.5 ml-7 divide-y border-l border-[var(--border-subtle)] pl-3.5"
                        >
                          {breakdownList.map((entry, bIdx) => (
                            <div key={`${entry.label}-${bIdx}`} className="py-2 text-[11px]">
                              <div className="flex flex-wrap items-center justify-between gap-2">
                                <span className="font-medium text-[var(--text-primary)]">
                                  {entry.label}
                                </span>
                                <div className="rc-num flex items-center gap-3 text-[var(--text-muted)]">
                                  {entry.file_count > 0 ? <span>{entry.file_count} 项</span> : null}
                                  {entry.bytes > 0 ? (
                                    <span className="font-medium text-[var(--text-secondary)]">
                                      {formatBytes(entry.bytes)}
                                    </span>
                                  ) : null}
                                </div>
                              </div>
                              {entry.sample_paths.length > 0 ? (
                                <div className="mt-1 space-y-1">
                                  {entry.sample_paths.map((sp, sIdx) => {
                                    const isLocalPath = /^[A-Za-z]:[\\/]/.test(sp);
                                    return (
                                      <div
                                        key={`${sIdx}-${sp}`}
                                        className="flex items-center justify-between gap-2"
                                      >
                                        <span
                                          className="min-w-0 flex-1 truncate font-mono text-[10.5px] text-[var(--text-muted)]"
                                          title={sp}
                                        >
                                          {sp}
                                        </span>
                                        {isLocalPath ? (
                                          <button
                                            type="button"
                                            onClick={() => void handleOpenSamplePath(sp)}
                                            className="rc-ghost-btn inline-flex shrink-0 items-center gap-1 px-1.5 py-0.5 text-[10.5px]"
                                          >
                                            <ExternalLink className="h-3 w-3" strokeWidth={1.65} />
                                            打开位置
                                          </button>
                                        ) : null}
                                      </div>
                                    );
                                  })}
                                </div>
                              ) : null}
                            </div>
                          ))}
                        </m.div>
                      ) : null}
                    </div>
                  );
                })
              )}
            </div>

            {report.warnings.length > 0 ? (
              <div className="rc-banner-warn flex items-start gap-2 px-3.5 py-2.5 text-[11.5px]">
                <AlertTriangle className="mt-0.5 h-3.5 w-3.5 shrink-0" strokeWidth={1.65} />
                <ul className="space-y-0.5">
                  {report.warnings.map((w, idx) => (
                    <li key={`${idx}-${w}`}>{w}</li>
                  ))}
                </ul>
              </div>
            ) : null}

            <div className="rc-divider flex flex-wrap items-center justify-between gap-3 border-t pt-4">
              <div className="flex items-center gap-1.5">
                <button
                  type="button"
                  onClick={() => goStep(2)}
                  className="rc-ghost-btn px-3 py-1.5 text-xs"
                >
                  返回总览
                </button>
                <button
                  type="button"
                  disabled={tabIndex <= 0}
                  onClick={() => setReviewTab(reviewTabs[tabIndex - 1].id)}
                  className="rc-btn-secondary inline-flex items-center gap-1 px-3 py-1.5 text-xs"
                >
                  <ArrowLeft className="h-3 w-3" strokeWidth={1.65} />
                  上一步
                </button>
                <button
                  type="button"
                  disabled={tabIndex >= reviewTabs.length - 1}
                  onClick={() => setReviewTab(reviewTabs[tabIndex + 1].id)}
                  className="rc-btn-secondary inline-flex items-center gap-1 px-3 py-1.5 text-xs"
                >
                  下一步
                  <ArrowRight className="h-3 w-3" strokeWidth={1.65} />
                </button>
              </div>

              <div className="flex items-center gap-3">
                <span className="rc-num text-xs text-[var(--text-secondary)]">
                  已选 {selectedItems.length} 项 ·{' '}
                  <strong className="font-semibold text-[var(--text-primary)]">
                    {formatBytes(selectedBytes)}
                  </strong>
                </span>
                <button
                  type="button"
                  disabled={busy || selectedItems.length === 0}
                  onClick={() => {
                    setCautionAck(false);
                    setConfirmClean({ open: true, mode: 'selected' });
                  }}
                  className="rc-btn-primary inline-flex items-center gap-1.5 px-4 py-1.5 text-xs"
                >
                  <Trash2 className="h-3.5 w-3.5" strokeWidth={1.65} />
                  清理已选项
                </button>
              </div>
            </div>
          </m.div>
        ) : step === 4 && execReport ? (
          <m.div
            key="hc-step-4"
            initial={{ opacity: 0, x: stepDir * 10 }}
            animate={{ opacity: 1, x: 0 }}
            exit={{ opacity: 0, x: stepDir * -10 }}
            transition={{ duration: 0.17, ease: [0.22, 1, 0.36, 1] }}
            className="space-y-5"
          >
            <div className="flex flex-wrap items-center justify-between gap-4">
              <div className="flex items-center gap-3">
                <CheckCircle2 className="h-9 w-9 text-[var(--dot-safe)]" strokeWidth={1.65} />
                <div>
                  <div className="rc-num text-xl font-semibold text-[var(--text-primary)]">
                    已释放 {formatBytes(execReport.freed_bytes)}
                  </div>
                  <div className="rc-num text-xs text-[var(--text-secondary)]">
                    共移入回收站 {execReport.deleted_files} 个文件
                  </div>
                </div>
              </div>
              <button
                type="button"
                disabled={busy}
                onClick={() => void handleScan()}
                className="rc-btn-primary inline-flex items-center gap-1.5 px-4 py-2 text-xs"
              >
                <RefreshCw className="h-3.5 w-3.5" strokeWidth={1.65} />
                重新体检
              </button>
            </div>

            {execReport.strategy === 'recycle_bin' &&
            execReport.deleted_files > 0 &&
            recycleBin &&
            recycleBin.total_bytes > 0 ? (
              <div className="rc-banner-info flex flex-wrap items-center justify-between gap-3 px-4 py-3 text-xs">
                <span className="rc-num">
                  已将清理文件移入系统回收站（当前共 <strong>{recycleBin.total_items}</strong>{' '}
                  项，占用 <strong>{formatBytes(recycleBin.total_bytes)}</strong>
                  ），清空回收站后可立即释放磁盘空间
                </span>
                <button
                  type="button"
                  disabled={emptyingRecycle || busy}
                  onClick={() => setConfirmEmptyRecycleOpen(true)}
                  className="rc-btn-danger inline-flex shrink-0 items-center gap-1.5 px-3.5 py-1.5 text-xs"
                >
                  <Trash2 className="h-3.5 w-3.5" strokeWidth={1.65} />
                  {emptyingRecycle ? '清空中…' : '清空回收站'}
                </button>
              </div>
            ) : null}

            <div className="grid grid-cols-2 gap-3 sm:grid-cols-4">
              <div className="rc-card p-4">
                <div className="text-[11px] text-[var(--text-muted)]">已清理</div>
                <div className="rc-num mt-1 text-lg font-semibold text-[var(--badge-safe-fg)]">
                  {execReport.deleted_files}
                </div>
              </div>
              <div className="rc-card p-4">
                <div className="text-[11px] text-[var(--text-muted)]">占用暂未清理</div>
                <div className="rc-num mt-1 text-lg font-semibold text-[var(--badge-warn-fg)]">
                  {execReport.not_immediately_completed_files}
                </div>
              </div>
              <div className="rc-card p-4">
                <div className="text-[11px] text-[var(--text-muted)]">已保护跳过</div>
                <div className="rc-num mt-1 text-lg font-semibold text-[var(--text-primary)]">
                  {execReport.skipped_protected_files}
                </div>
              </div>
              <div className="rc-card p-4">
                <div className="text-[11px] text-[var(--text-muted)]">失败数量</div>
                <div className="rc-num mt-1 text-lg font-semibold text-[var(--badge-danger-fg)]">
                  {execReport.failed_files}
                </div>
              </div>
            </div>

            {execReport.outcomes.length > 0 ? (
              <details className="rc-divider border-t pt-3">
                <summary className="rc-num cursor-pointer text-xs font-medium text-[var(--text-secondary)] hover:text-[var(--text-primary)]">
                  {execReport.outcomes.length > 150
                    ? `查看清理明细（仅展示前 150 条 / 共 ${execReport.outcomes.length} 条）`
                    : `查看清理明细（${execReport.outcomes.length}）`}
                </summary>
                <div className="rc-divider mt-2 max-h-60 divide-y overflow-y-auto">
                  {execReport.outcomes.slice(0, 150).map((o, idx) => (
                    <div
                      key={`${idx}-${o.path}`}
                      className="flex items-center justify-between gap-2 py-1.5 text-[11px]"
                    >
                      <span
                        className="min-w-0 flex-1 truncate font-mono text-[var(--text-secondary)]"
                        title={o.path}
                      >
                        {o.path}
                      </span>
                      <OutcomeBadge kind={o.kind} />
                    </div>
                  ))}
                </div>
              </details>
            ) : null}

            <div className="flex items-center gap-2 text-[11px] text-[var(--text-muted)]">
              <ShieldCheck className="h-3.5 w-3.5 text-[var(--dot-safe)]" strokeWidth={1.65} />
              <span>正在使用的文件已自动跳过。</span>
            </div>
          </m.div>
        ) : null}
      </AnimatePresence>

      <ConfirmModal
        open={confirmClean.open}
        title={
          confirmClean.mode === 'safe'
            ? '确认一键清理安全项'
            : hasCautionSelected
              ? '请二次确认「谨慎清理」条目'
              : '确认清理已选项目'
        }
        description={
          confirmClean.mode === 'safe'
            ? `将把 ${safeCleanItems.length} 项安全推荐内容（预计 ${formatBytes(safeCleanBytes)}）移入回收站。`
            : hasCautionSelected
              ? `本次已选 ${selectedItems.length} 项（合计 ${formatBytes(selectedBytes)}），其中包含「谨慎清理」条目，可能包含聊天原图、视频或文档，将先移入回收站。`
              : `将把所选 ${selectedItems.length} 项内容（预计 ${formatBytes(selectedBytes)}）移入回收站。`
        }
        tone={confirmClean.mode === 'selected' && hasCautionSelected ? 'warning' : 'primary'}
        showLockedFileNotice
        details={
          confirmClean.mode === 'selected' && hasCautionSelected
            ? selectedCautionDetails
            : undefined
        }
        requireAckText={
          confirmClean.mode === 'selected' && hasCautionSelected
            ? '我已确认包含「谨慎清理」条目，了解可能涉及聊天原图、视频或文档并先移入回收站'
            : undefined
        }
        ackChecked={cautionAck}
        onAckChange={setCautionAck}
        confirmLabel="移入回收站"
        onConfirm={() => void handleConfirmClean()}
        onCancel={() => {
          setConfirmClean({ open: false, mode: 'safe' });
          setCautionAck(false);
        }}
      />

      <ConfirmModal
        open={Boolean(forceCloseTargets)}
        title="是否强制关闭残留浏览器进程？"
        description={
          forceCloseTargets
            ? `温和关闭后，${forceCloseTargets.join('、')} 仍有后台进程运行，强制关闭可能导致未保存网页丢失。`
            : ''
        }
        tone="danger"
        confirmLabel="强制关闭并重新扫描"
        onConfirm={() => {
          if (forceCloseTargets) void handleCloseBrowsersAndRescan(true, forceCloseTargets);
        }}
        onCancel={() => setForceCloseTargets(null)}
      />

      <ConfirmModal
        open={adminGuideOpen}
        title="建议开启管理员运行"
        description="开启管理员运行后可完整检测系统级缓存、搜索索引与驱动状态，并记住设置免去后续重复确认。"
        tone="primary"
        confirmLabel="开启管理员运行（推荐）"
        cancelLabel="仅本次继续扫描"
        onConfirm={() => {
          setAdminGuideOpen(false);
          void triggerRelaunchAsAdmin('enable-skip-uac');
        }}
        onCancel={() => {
          setAdminGuideOpen(false);
          setHealthAdminGuideDismissed(true);
          void handleScan();
        }}
        onDismiss={() => setAdminGuideOpen(false)}
      />

      <ConfirmModal
        open={confirmEmptyRecycleOpen}
        title="确认永久清空系统回收站"
        description={
          recycleBin
            ? `即将永久清空系统回收站中的 ${recycleBin.total_items} 项内容（约 ${formatBytes(recycleBin.total_bytes)}），清空后无法恢复。`
            : '即将永久清空系统回收站，清空后无法恢复。'
        }
        tone="danger"
        busy={emptyingRecycle}
        confirmLabel={emptyingRecycle ? '清空中…' : '永久清空'}
        onConfirm={() => void handleConfirmEmptyRecycle()}
        onCancel={() => {
          if (!emptyingRecycle) setConfirmEmptyRecycleOpen(false);
        }}
      />
    </div>
  );
}
