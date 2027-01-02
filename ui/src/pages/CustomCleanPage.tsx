import { memo, useCallback, useEffect, useMemo, useRef, useState } from 'react';
import { m } from 'motion/react';
import {
  AlertTriangle,
  CheckCircle2,
  ChevronDown,
  ChevronRight,
  Chrome,
  Database,
  Eraser,
  ExternalLink,
  Globe,
  MessageSquare,
  RefreshCw,
  ShieldCheck,
  Trash2,
} from 'lucide-react';
import {
  cleanRegistryOrphansWithBackup,
  closeBrowserProcesses,
  emptyRecycleBin,
  executeCustomClean,
  formatCoreError,
  inspectRecycleBin,
  openInExplorer,
  parseCoreError,
  scanBrowserCaches,
  scanRegistryOrphans,
  scanSocialData,
  scanSystemAndAi,
} from '../api/client';
import type {
  AiCacheEntry,
  CleanExecutionReport,
  CustomCleanTab,
  DeleteStrategy,
  RegistryBackupValue,
  RegistryCleanReport,
  RegistryOrphanEntry,
  RegistryScanScope,
  RiskTier,
  RuleScanReport,
  SocialAppKind,
  SocialItemCategory,
  SocialScanEntry,
} from '../api/types';
import { ConfirmModal } from '../components/ConfirmModal';
import { CustomSelect } from '../components/CustomSelect';
import {
  EmptyState,
  formatAiToolName,
  formatBrowserExtensionUrl,
  formatBrowserName,
  formatBytes,
  formatSocialAppName,
  formatSocialCategory,
} from '../components/EmptyState';
import { OutcomeBadge, ProtectedLockBadge, RiskBadge } from '../components/RiskBadge';
import {
  DELETE_STRATEGY_LABELS,
  REGISTRY_SCOPE_OPTIONS,
  sanitizeUserDetail,
} from '../i18n/labels';
import {
  clearCustomCleanInFlightTab,
  invalidatePageCache,
  markCustomCleanTabManualOnly,
  pushToast,
  runTrackedTask,
  setCustomCleanConsumedCancelSeq,
  setCustomCleanInFlightTab,
  setCustomCleanTab,
  triggerRelaunchAsAdmin,
  updatePageCache,
  useAppStore,
  useHasLaneTask,
} from '../store/useAppStore';

const DELETE_STRATEGY_OPTIONS: ReadonlyArray<{ value: DeleteStrategy; label: string }> = [
  { value: 'recycle_bin', label: DELETE_STRATEGY_LABELS.recycle_bin },
  { value: 'dry_run', label: DELETE_STRATEGY_LABELS.dry_run },
  { value: 'permanent', label: DELETE_STRATEGY_LABELS.permanent },
];

const FILE_PAGE_SIZE = 200;
const SOCIAL_GROUP_PAGE_SIZE = 50;

type SocialTierFilter = 'all' | 'safe' | 'moderate' | 'caution';

interface SocialGroupBucket {
  key: string;
  app: SocialAppKind;
  category: SocialItemCategory;
  entries: SocialScanEntry[];
  totalBytes: number;
  highestRisk: RiskTier;
}

interface SocialExpandedGroupListProps {
  entries: SocialScanEntry[];
  selectedPaths: Set<string>;
  limit: number;
  onToggleFile: (path: string) => void;
  onReveal: (path: string) => void;
  onLoadMore: () => void;
}

const SocialExpandedGroupList = memo(function SocialExpandedGroupList({
  entries,
  selectedPaths,
  limit,
  onToggleFile,
  onReveal,
  onLoadMore,
}: SocialExpandedGroupListProps) {
  // Entries arrive pre-sorted DESC by size from `allSocialBuckets`.
  const visibleEntries = entries.slice(0, limit);

  return (
    <m.div
      initial={{ opacity: 0 }}
      animate={{ opacity: 1 }}
      transition={{ duration: 0.12 }}
      className="mt-2 ml-7 space-y-1 border-l border-[var(--border-subtle)] pl-3"
    >
      <div className="max-h-72 space-y-0.5 overflow-y-auto pr-1">
        {visibleEntries.map((f) => {
          const tier = f.disposition.kind === 'cleanable' ? f.disposition.risk_tier : 'caution';
          return (
            <div
              key={f.path}
              className="rc-row-hover flex items-center justify-between gap-2 rounded px-1.5 py-1.5 text-[11px]"
            >
              <div className="flex min-w-0 flex-1 items-center gap-2">
                <input
                  type="checkbox"
                  aria-label={`选择 ${f.path}`}
                  checked={selectedPaths.has(f.path)}
                  onChange={() => onToggleFile(f.path)}
                  className="h-3.5 w-3.5 shrink-0"
                />
                <span
                  className="min-w-0 flex-1 truncate font-mono text-[var(--text-secondary)]"
                  title={f.path}
                >
                  {f.path}
                </span>
                <RiskBadge tier={tier} note={f.risk_note} />
              </div>
              <div className="flex shrink-0 items-center gap-2">
                <span className="rc-num font-medium text-[var(--text-primary)]">
                  {formatBytes(f.size_bytes)}
                </span>
                <button
                  type="button"
                  onClick={() => onReveal(f.path)}
                  className="rc-ghost-btn inline-flex items-center gap-1 px-1.5 py-0.5 text-[10.5px]"
                  title="打开位置"
                >
                  <ExternalLink className="h-3 w-3" strokeWidth={1.65} />
                  打开位置
                </button>
              </div>
            </div>
          );
        })}
      </div>
      {entries.length > limit ? (
        <div className="pt-1">
          <button
            type="button"
            onClick={onLoadMore}
            className="rc-ghost-btn rc-num px-2.5 py-1 text-[11px]"
          >
            加载更多（已显示 {visibleEntries.length} / {entries.length}）
          </button>
        </div>
      ) : null}
    </m.div>
  );
});

function registryKey(entry: RegistryOrphanEntry): string {
  return `${entry.hive}|${entry.view}|${entry.subkey}|${entry.value_name ?? ''}`;
}

function extractOrphanHeadline(entry: RegistryOrphanEntry): string {
  const fromPath = entry.referenced_path
    .trim()
    .replace(/^"+|"+$/g, '')
    .split(/[\\/]/)
    .filter(Boolean)
    .pop();
  if (fromPath) return fromPath;
  if (entry.value_name && entry.value_name.trim()) {
    return entry.value_name.trim().split(/[\\/]/).filter(Boolean).pop() ?? entry.value_name.trim();
  }
  return entry.subkey.split('\\').filter(Boolean).pop() ?? (entry.source_label_zh || '失效记录');
}

function formatBackupValue(val: RegistryBackupValue): string {
  switch (val.type) {
    case 'string':
    case 'expand_string':
      return val.value;
    case 'multi_string':
      return val.value.join('；');
    case 'dword':
    case 'qword':
      return `${val.value}`;
    case 'binary':
      return `[二进制 ${val.value.length} 字节]`;
  }
}

interface AiClientGroup {
  clientName: string;
  entries: AiCacheEntry[];
  totalBytes: number;
  highestRisk: RiskTier;
}

const RISK_ORDER: Record<RiskTier, number> = {
  safe: 0,
  moderate: 1,
  caution: 2,
};

export function CustomCleanPage() {
  const diskBusy = useHasLaneTask('disk_io');
  const lastCancelOwner = useAppStore((s) => s.lastCancelOwner);
  const consumedCancelSeq = useAppStore((s) => s.customCleanConsumedCancelSeq);
  const manualOnlyTabs = useAppStore((s) => s.customCleanManualOnlyTabs);
  const inFlightTab = useAppStore((s) => s.customCleanInFlightTab);
  const appPaths = useAppStore((s) => s.appPaths);
  const customCleanTab = useAppStore((s) => s.customCleanTab);
  const sysCleanSummary = useAppStore((s) => s.pageCache.sysCleanSummary);
  const aiCacheReport = useAppStore((s) => s.pageCache.aiCacheReport);
  const browserCleanSummary = useAppStore((s) => s.pageCache.browserCleanSummary);
  const browserReport = useAppStore((s) => s.pageCache.browserReport);
  const socialReport = useAppStore((s) => s.pageCache.socialReport);
  const registryEntries = useAppStore((s) => s.pageCache.registryEntries);
  const recycleBin = useAppStore((s) => s.pageCache.recycleBinSummary);

  const [includeDisabled, setIncludeDisabled] = useState(false);
  const [strategy, setStrategy] = useState<DeleteStrategy>('recycle_bin');
  const [expandedRuleIds, setExpandedRuleIds] = useState<Set<string>>(() => new Set());
  const [expandedAiGroups, setExpandedAiGroups] = useState<Set<string>>(() => new Set());
  const [aiGroupLimits, setAiGroupLimits] = useState<Record<string, number>>({});
  const [ruleDisplayLimits, setRuleDisplayLimits] = useState<Record<string, number>>({});
  const [socialTierFilter, setSocialTierFilter] = useState<SocialTierFilter>('all');
  const [socialAppFilter, setSocialAppFilter] = useState<SocialAppKind | 'all'>('all');
  const [expandedSocialGroups, setExpandedSocialGroups] = useState<Set<string>>(() => new Set());
  const [socialGroupLimits, setSocialGroupLimits] = useState<Record<string, number>>({});
  const [frozenRegTimestamp, setFrozenRegTimestamp] = useState(() => Math.floor(Date.now() / 1000));
  const [pendingTab, setPendingTab] = useState<CustomCleanTab | null>(null);
  const [adminPromptOpen, setAdminPromptOpen] = useState(false);
  const autoScannedTabsRef = useRef<Set<CustomCleanTab>>(new Set());
  const defaultSelectedTabsRef = useRef<Set<CustomCleanTab>>(new Set());
  const mountedRef = useRef(true);
  const lockedSocialSectionRef = useRef<HTMLElement | null>(null);
  const recycleAttemptedRef = useRef(false);

  const [recycleLoading, setRecycleLoading] = useState(false);
  const [confirmEmptyRecycleOpen, setConfirmEmptyRecycleOpen] = useState(false);
  const [emptyingRecycle, setEmptyingRecycle] = useState(false);

  useEffect(() => {
    mountedRef.current = true;
    return () => {
      mountedRef.current = false;
    };
  }, []);

  const [selectedSysPaths, setSelectedSysPaths] = useState<Set<string>>(() => new Set());
  const [selectedAiPaths, setSelectedAiPaths] = useState<Set<string>>(() => new Set());
  const [selectedBrowserPaths, setSelectedBrowserPaths] = useState<Set<string>>(() => new Set());
  const [selectedSocialPaths, setSelectedSocialPaths] = useState<Set<string>>(() => new Set());

  const [selectedScopes, setSelectedScopes] = useState<Set<RegistryScanScope>>(
    () => new Set<RegistryScanScope>(['mui_cache', 'app_paths', 'shared_dlls']),
  );
  const [selectedRegKeys, setSelectedRegKeys] = useState<Set<string>>(() => new Set());

  const [execReport, setExecReport] = useState<CleanExecutionReport | null>(null);
  const [regCleanReport, setRegCleanReport] = useState<RegistryCleanReport | null>(null);

  const [closingBrowsers, setClosingBrowsers] = useState(false);
  const [forceCloseTargets, setForceCloseTargets] = useState<string[] | null>(null);

  const [confirmState, setConfirmState] = useState<{
    open: boolean;
    kind: 'sys_ai' | 'browser' | 'social' | 'registry';
    hasCaution: boolean;
  }>({ open: false, kind: 'sys_ai', hasCaution: false });
  const [cautionAck, setCautionAck] = useState(false);

  const busy = diskBusy || closingBrowsers;

  const refreshRecycleBin = useCallback(async () => {
    if (mountedRef.current) setRecycleLoading(true);
    try {
      const summary = await inspectRecycleBin();
      updatePageCache({ recycleBinSummary: summary });
    } catch {
      // Keep previous recycle bin summary silently on transient failure.
    } finally {
      if (mountedRef.current) setRecycleLoading(false);
    }
  }, []);

  useEffect(() => {
    if (customCleanTab !== 'system_ai' || recycleBin || recycleAttemptedRef.current) return;
    recycleAttemptedRef.current = true;
    void refreshRecycleBin();
  }, [customCleanTab, recycleBin, refreshRecycleBin]);

  const handleConfirmEmptyRecycle = async () => {
    if (emptyingRecycle) return;
    setEmptyingRecycle(true);
    try {
      const res = await emptyRecycleBin();
      if (mountedRef.current) setConfirmEmptyRecycleOpen(false);
      invalidatePageCache(['diskResult', 'localDrives']);
      const fresh = await inspectRecycleBin().catch(() => null);
      updatePageCache({
        recycleBinSummary: fresh ?? { total_items: 0, total_bytes: 0, drives: [] },
      });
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

  const runningBrowserNames = useMemo(() => {
    const seen = new Set<string>();
    const names: string[] = [];
    for (const s of browserReport?.running_statuses ?? []) {
      if (!s.is_running) continue;
      const label = formatBrowserName(s.browser);
      if (!seen.has(label)) {
        seen.add(label);
        names.push(label);
      }
    }
    return names;
  }, [browserReport]);

  const toggleRuleExpand = (ruleId: string) => {
    setExpandedRuleIds((prev) => {
      const next = new Set(prev);
      if (next.has(ruleId)) next.delete(ruleId);
      else next.add(ruleId);
      return next;
    });
  };

  const applyDefaultRuleSelection = (reports: RuleScanReport[]): Set<string> => {
    const next = new Set<string>();
    for (const r of reports) {
      if (r.default_selected && r.risk_tier !== 'caution') {
        for (const f of r.matched_files) next.add(f.path);
      }
    }
    return next;
  };

  const handleScanSystemAndAi = async (quiet = false) => {
    setExecReport(null);
    setCustomCleanInFlightTab('system_ai');
    try {
      const result = await runTrackedTask(
        '扫描系统与 AI 缓存',
        'cleaner_scan',
        (taskId) => scanSystemAndAi(taskId, includeDisabled),
        {
          lane: 'disk_io',
          owner: 'custom_clean',
          onSuccess: (res) => {
            autoScannedTabsRef.current.add('system_ai');
            markCustomCleanTabManualOnly('system_ai', false);
            updatePageCache({
              sysCleanSummary: res.clean_summary,
              aiCacheReport: res.ai_cache_report,
            });
          },
        },
      );
      if (!result) {
        markCustomCleanTabManualOnly('system_ai', true);
        return;
      }
      if (mountedRef.current) {
        setSelectedSysPaths(applyDefaultRuleSelection(result.clean_summary.reports));
        const aiSet = new Set<string>();
        for (const entry of result.ai_cache_report.entries) {
          if (entry.default_selected && entry.risk_tier !== 'caution') aiSet.add(entry.path);
        }
        setSelectedAiPaths(aiSet);
      }
      if (!quiet) {
        pushToast(
          'success',
          '扫描完成',
          `发现可清理 ${formatBytes(result.clean_summary.total_bytes + result.ai_cache_report.total_bytes)}。`,
        );
      }
    } finally {
      clearCustomCleanInFlightTab('system_ai');
    }
  };

  const handleScanBrowser = async (quiet = false) => {
    setExecReport(null);
    setCustomCleanInFlightTab('browser');
    try {
      const result = await runTrackedTask(
        '扫描浏览器缓存与扩展',
        'cleaner_scan',
        (taskId) => scanBrowserCaches(taskId, includeDisabled),
        {
          lane: 'disk_io',
          owner: 'custom_clean',
          onSuccess: (res) => {
            autoScannedTabsRef.current.add('browser');
            markCustomCleanTabManualOnly('browser', false);
            updatePageCache({
              browserCleanSummary: res.clean_summary,
              browserReport: res.browser_report,
            });
          },
        },
      );
      if (!result) {
        markCustomCleanTabManualOnly('browser', true);
        return;
      }
      if (mountedRef.current) {
        setSelectedBrowserPaths(applyDefaultRuleSelection(result.clean_summary.reports));
      }
      if (!quiet) {
        pushToast(
          'success',
          '浏览器扫描完成',
          `发现缓存 ${formatBytes(result.clean_summary.total_bytes)}，扩展 ${result.browser_report.extensions.length} 个（只读）。`,
        );
      }
    } finally {
      clearCustomCleanInFlightTab('browser');
    }
  };

  const handleCloseBrowsersAndRescan = async (force: boolean, targetNames?: string[]) => {
    const names = targetNames ?? runningBrowserNames;
    if (names.length === 0) return;
    setForceCloseTargets(null);
    setClosingBrowsers(true);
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
            : `${res.still_running.join('、')} 仍在运行，请手动关闭后再扫描。`,
        );
        return;
      }
      pushToast('success', '浏览器已关闭', '正在重新扫描缓存…');
    } catch (err) {
      if (!mountedRef.current) return;
      const f = formatCoreError(err);
      pushToast('error', f.title, f.detail);
      return;
    } finally {
      if (mountedRef.current) setClosingBrowsers(false);
    }
    await handleScanBrowser();
  };

  const handleScanSocial = async (quiet = false) => {
    setExecReport(null);
    setCustomCleanInFlightTab('social');
    try {
      const result = await runTrackedTask(
        '扫描社交软件缓存',
        'social_scan',
        (taskId) => scanSocialData(taskId),
        {
          lane: 'disk_io',
          owner: 'custom_clean',
          onSuccess: (res) => {
            autoScannedTabsRef.current.add('social');
            markCustomCleanTabManualOnly('social', false);
            updatePageCache({ socialReport: res });
          },
        },
      );
      if (!result) {
        markCustomCleanTabManualOnly('social', true);
        return;
      }
      if (mountedRef.current) {
        setSocialTierFilter('all');
        setSocialAppFilter('all');
        setExpandedSocialGroups(new Set());
        setSocialGroupLimits({});
        const next = new Set<string>();
        for (const f of result.cleanable_files) {
          if (
            f.disposition.kind === 'cleanable' &&
            f.default_selected &&
            f.disposition.risk_tier !== 'caution'
          ) {
            next.add(f.path);
          }
        }
        setSelectedSocialPaths(next);
      }
      if (!quiet) {
        pushToast('success', '社交扫描完成', `可清理 ${formatBytes(result.total_cleanable_bytes)}。`);
      }
    } finally {
      clearCustomCleanInFlightTab('social');
    }
  };

  const handleScanRegistry = async (quiet = false, preserveReport = false) => {
    if (!preserveReport && mountedRef.current) setRegCleanReport(null);
    const scopes = Array.from(selectedScopes);
    if (scopes.length === 0) {
      if (!quiet) pushToast('warning', '请至少选择一个扫描范围');
      return;
    }
    setCustomCleanInFlightTab('registry');
    try {
      const entries = await runTrackedTask(
        '扫描失效注册表记录',
        'registry_orphan_scan',
        (taskId) => scanRegistryOrphans(taskId, scopes),
        {
          lane: 'disk_io',
          owner: 'custom_clean',
          onSuccess: (res) => {
            autoScannedTabsRef.current.add('registry');
            markCustomCleanTabManualOnly('registry', false);
            updatePageCache({ registryEntries: res });
          },
        },
      );
      if (!entries) {
        markCustomCleanTabManualOnly('registry', true);
        return;
      }
      if (mountedRef.current) {
        const next = new Set<string>();
        for (const e of entries) {
          if (e.risk_tier === 'safe') next.add(registryKey(e));
        }
        setSelectedRegKeys(next);
      }
      if (!quiet) {
        pushToast('success', '注册表扫描完成', `发现 ${entries.length} 条可检查记录。`);
      }
    } finally {
      clearCustomCleanInFlightTab('registry');
    }
  };

  const handleRevealPath = useCallback(async (target: string) => {
    try {
      await openInExplorer(target);
    } catch (err) {
      const formatted = formatCoreError(err);
      pushToast('warning', formatted.title, formatted.detail);
    }
  }, []);

  const handleToggleSocialFile = useCallback((path: string) => {
    setSelectedSocialPaths((prev) => {
      const next = new Set(prev);
      if (next.has(path)) next.delete(path);
      else next.add(path);
      return next;
    });
  }, []);

  const handleLoadMoreSocial = useCallback((bucketKey: string) => {
    setSocialGroupLimits((prev) => ({
      ...prev,
      [bucketKey]: (prev[bucketKey] ?? SOCIAL_GROUP_PAGE_SIZE) + SOCIAL_GROUP_PAGE_SIZE,
    }));
  }, []);

  const aiGroups = useMemo<AiClientGroup[]>(() => {
    if (!aiCacheReport || aiCacheReport.entries.length === 0) return [];
    const byName = new Map<string, AiClientGroup>();
    for (const entry of aiCacheReport.entries) {
      const clientName = formatAiToolName(entry.tool);
      const existing = byName.get(clientName);
      if (existing) {
        existing.entries.push(entry);
        existing.totalBytes += entry.size_bytes;
        if (RISK_ORDER[entry.risk_tier] > RISK_ORDER[existing.highestRisk]) {
          existing.highestRisk = entry.risk_tier;
        }
      } else {
        byName.set(clientName, {
          clientName,
          entries: [entry],
          totalBytes: entry.size_bytes,
          highestRisk: entry.risk_tier,
        });
      }
    }
    return Array.from(byName.values()).sort((a, b) => b.totalBytes - a.totalBytes);
  }, [aiCacheReport]);

  const toggleAiGroupExpand = (clientName: string) => {
    setExpandedAiGroups((prev) => {
      const next = new Set(prev);
      if (next.has(clientName)) next.delete(clientName);
      else next.add(clientName);
      return next;
    });
  };

  const handleToggleAiGroupSelection = (group: AiClientGroup) => {
    const paths = group.entries.map((e) => e.path);
    setSelectedAiPaths((prev) => {
      const allOn = paths.length > 0 && paths.every((p) => prev.has(p));
      const next = new Set(prev);
      for (const p of paths) {
        if (allOn) next.delete(p);
        else next.add(p);
      }
      return next;
    });
  };

  const autoScanHandlersRef = useRef({
    system_ai: handleScanSystemAndAi,
    browser: handleScanBrowser,
    social: handleScanSocial,
    registry: handleScanRegistry,
  });
  autoScanHandlersRef.current = {
    system_ai: handleScanSystemAndAi,
    browser: handleScanBrowser,
    social: handleScanSocial,
    registry: handleScanRegistry,
  };

  // Clear queued pendingTab and persist consumed cancelSeq so returning never auto-rescans.
  useEffect(() => {
    if (lastCancelOwner && lastCancelOwner.seq !== consumedCancelSeq) {
      setCustomCleanConsumedCancelSeq(lastCancelOwner.seq);
      if (lastCancelOwner.lane === 'disk_io' && lastCancelOwner.owner === 'custom_clean') {
        setPendingTab(null);
        if (inFlightTab) {
          markCustomCleanTabManualOnly(inFlightTab, true);
        }
      }
    }
  }, [lastCancelOwner, consumedCancelSeq, inFlightTab]);

  // Single-pass O(N) pre-aggregation + per-bucket descending sort keyed strictly on `[socialReport]`.
  const allSocialBuckets = useMemo<SocialGroupBucket[]>(() => {
    if (!socialReport || socialReport.cleanable_files.length === 0) return [];
    const map = new Map<string, SocialGroupBucket>();
    for (const f of socialReport.cleanable_files) {
      const key = `${f.app}|${f.category}`;
      const tier: RiskTier =
        f.disposition.kind === 'cleanable' ? f.disposition.risk_tier : 'caution';
      const existing = map.get(key);
      if (existing) {
        existing.entries.push(f);
        existing.totalBytes += f.size_bytes;
        if (RISK_ORDER[tier] > RISK_ORDER[existing.highestRisk]) {
          existing.highestRisk = tier;
        }
      } else {
        map.set(key, {
          key,
          app: f.app,
          category: f.category,
          entries: [f],
          totalBytes: f.size_bytes,
          highestRisk: tier,
        });
      }
    }
    const buckets = Array.from(map.values());
    for (const b of buckets) {
      b.entries.sort((a, bItem) => bItem.size_bytes - a.size_bytes);
    }
    return buckets.sort((a, b) => b.totalBytes - a.totalBytes);
  }, [socialReport]);

  const filteredSocialBuckets = useMemo<SocialGroupBucket[]>(() => {
    if (allSocialBuckets.length === 0) return [];
    if (socialAppFilter === 'all' && socialTierFilter === 'all') return allSocialBuckets;
    const out: SocialGroupBucket[] = [];
    for (const bucket of allSocialBuckets) {
      if (socialAppFilter !== 'all' && bucket.app !== socialAppFilter) continue;
      if (socialTierFilter === 'all') {
        out.push(bucket);
        continue;
      }
      const matching = bucket.entries.filter(
        (f) => f.disposition.kind === 'cleanable' && f.disposition.risk_tier === socialTierFilter,
      );
      if (matching.length === 0) continue;
      let totalBytes = 0;
      let highestRisk: RiskTier = 'safe';
      for (const f of matching) {
        totalBytes += f.size_bytes;
        const tier: RiskTier =
          f.disposition.kind === 'cleanable' ? f.disposition.risk_tier : 'caution';
        if (RISK_ORDER[tier] > RISK_ORDER[highestRisk]) highestRisk = tier;
      }
      out.push({ ...bucket, entries: matching, totalBytes, highestRisk });
    }
    return out.sort((a, b) => b.totalBytes - a.totalBytes);
  }, [allSocialBuckets, socialAppFilter, socialTierFilter]);

  // Apply default selections once when cached scan data arrives from another route.
  useEffect(() => {
    if ((sysCleanSummary || aiCacheReport) && !defaultSelectedTabsRef.current.has('system_ai')) {
      defaultSelectedTabsRef.current.add('system_ai');
      if (sysCleanSummary && selectedSysPaths.size === 0) {
        setSelectedSysPaths(applyDefaultRuleSelection(sysCleanSummary.reports));
      }
      if (aiCacheReport && selectedAiPaths.size === 0) {
        const aiSet = new Set<string>();
        for (const entry of aiCacheReport.entries) {
          if (entry.default_selected && entry.risk_tier !== 'caution') aiSet.add(entry.path);
        }
        setSelectedAiPaths(aiSet);
      }
    }
    if (browserCleanSummary && !defaultSelectedTabsRef.current.has('browser')) {
      defaultSelectedTabsRef.current.add('browser');
      if (selectedBrowserPaths.size === 0) {
        setSelectedBrowserPaths(applyDefaultRuleSelection(browserCleanSummary.reports));
      }
    }
    if (socialReport && !defaultSelectedTabsRef.current.has('social')) {
      defaultSelectedTabsRef.current.add('social');
      if (selectedSocialPaths.size === 0) {
        const next = new Set<string>();
        for (const f of socialReport.cleanable_files) {
          if (
            f.disposition.kind === 'cleanable' &&
            f.default_selected &&
            f.disposition.risk_tier !== 'caution'
          ) {
            next.add(f.path);
          }
        }
        setSelectedSocialPaths(next);
      }
    }
    if (registryEntries && !defaultSelectedTabsRef.current.has('registry')) {
      defaultSelectedTabsRef.current.add('registry');
      if (selectedRegKeys.size === 0) {
        const next = new Set<string>();
        for (const e of registryEntries) {
          if (e.risk_tier === 'safe') next.add(registryKey(e));
        }
        setSelectedRegKeys(next);
      }
    }
  }, [
    sysCleanSummary,
    aiCacheReport,
    browserCleanSummary,
    socialReport,
    registryEntries,
    selectedSysPaths.size,
    selectedAiPaths.size,
    selectedBrowserPaths.size,
    selectedSocialPaths.size,
    selectedRegKeys.size,
  ]);

  // Auto-scan the active tab once quietly when uncached; defer only on external busy task.
  useEffect(() => {
    const hasCache =
      customCleanTab === 'system_ai'
        ? Boolean(sysCleanSummary || aiCacheReport)
        : customCleanTab === 'browser'
          ? Boolean(browserCleanSummary || browserReport)
          : customCleanTab === 'social'
            ? Boolean(socialReport)
            : Boolean(registryEntries);
    if (hasCache) {
      autoScannedTabsRef.current.add(customCleanTab);
      if (pendingTab === customCleanTab) setPendingTab(null);
      return;
    }
    if (
      autoScannedTabsRef.current.has(customCleanTab) ||
      manualOnlyTabs.includes(customCleanTab) ||
      inFlightTab === customCleanTab
    ) {
      if (pendingTab === customCleanTab) setPendingTab(null);
      return;
    }
    if (busy) {
      if (inFlightTab !== customCleanTab && pendingTab !== customCleanTab) {
        setPendingTab(customCleanTab);
      }
      return;
    }
    if (pendingTab === customCleanTab) {
      setPendingTab(null);
    }
    // Synchronously mark before firing to eliminate StrictMode / re-render double scans & toasts.
    autoScannedTabsRef.current.add(customCleanTab);
    setCustomCleanInFlightTab(customCleanTab);
    void autoScanHandlersRef.current[customCleanTab](true);
  }, [
    customCleanTab,
    busy,
    pendingTab,
    manualOnlyTabs,
    inFlightTab,
    sysCleanSummary,
    aiCacheReport,
    browserCleanSummary,
    browserReport,
    socialReport,
    registryEntries,
  ]);

  const sysAiStats = useMemo(() => {
    const sysFiles = new Map<string, { bytes: number; tier: string }>();
    for (const r of sysCleanSummary?.reports ?? []) {
      for (const f of r.matched_files) sysFiles.set(f.path, { bytes: f.size_bytes, tier: r.risk_tier });
    }
    const aiFiles = new Map<string, { bytes: number; tier: string }>();
    for (const e of aiCacheReport?.entries ?? []) {
      aiFiles.set(e.path, { bytes: e.size_bytes, tier: e.risk_tier });
    }
    let bytes = 0;
    let count = 0;
    let hasCaution = false;
    for (const p of selectedSysPaths) {
      const info = sysFiles.get(p);
      if (info) {
        bytes += info.bytes;
        count += 1;
        if (info.tier === 'caution') hasCaution = true;
      }
    }
    for (const p of selectedAiPaths) {
      const info = aiFiles.get(p);
      if (info) {
        bytes += info.bytes;
        count += 1;
        if (info.tier === 'caution') hasCaution = true;
      }
    }
    return { bytes, count, hasCaution };
  }, [sysCleanSummary, aiCacheReport, selectedSysPaths, selectedAiPaths]);

  const browserStats = useMemo(() => {
    let bytes = 0;
    let count = 0;
    let hasCaution = false;
    for (const r of browserCleanSummary?.reports ?? []) {
      for (const f of r.matched_files) {
        if (selectedBrowserPaths.has(f.path)) {
          bytes += f.size_bytes;
          count += 1;
          if (r.risk_tier === 'caution') hasCaution = true;
        }
      }
    }
    return { bytes, count, hasCaution };
  }, [browserCleanSummary, selectedBrowserPaths]);

  const socialStats = useMemo(() => {
    let bytes = 0;
    let count = 0;
    let hasCaution = false;
    for (const f of socialReport?.cleanable_files ?? []) {
      if (selectedSocialPaths.has(f.path)) {
        bytes += f.size_bytes;
        count += 1;
        if (f.disposition.kind === 'cleanable' && f.disposition.risk_tier === 'caution') {
          hasCaution = true;
        }
      }
    }
    return { bytes, count, hasCaution };
  }, [socialReport, selectedSocialPaths]);

  const selectedRegEntries = useMemo(
    () => (registryEntries ?? []).filter((e) => selectedRegKeys.has(registryKey(e))),
    [registryEntries, selectedRegKeys],
  );

  const regHasCaution = useMemo(
    () => selectedRegEntries.some((e) => e.risk_tier === 'caution'),
    [selectedRegEntries],
  );

  useEffect(() => {
    if (confirmState.open && confirmState.kind === 'registry') {
      setFrozenRegTimestamp(Math.floor(Date.now() / 1000));
    }
  }, [confirmState.open, confirmState.kind]);

  const defaultBackupPath = useMemo(() => {
    if (!appPaths?.reg_backups_dir) return '';
    return `${appPaths.reg_backups_dir}\\reg-backup-${frozenRegTimestamp}.reg`;
  }, [appPaths, frozenRegTimestamp]);

  const handleToggleRuleFiles = (
    rule: RuleScanReport,
    setter: React.Dispatch<React.SetStateAction<Set<string>>>,
  ) => {
    const paths = rule.matched_files.map((f) => f.path);
    setter((prev) => {
      const allOn = paths.length > 0 && paths.every((p) => prev.has(p));
      const next = new Set(prev);
      for (const p of paths) {
        if (allOn) next.delete(p);
        else next.add(p);
      }
      return next;
    });
  };

  const handleSelectAllSafeSysAi = () => {
    const nextSys = new Set<string>();
    for (const r of sysCleanSummary?.reports ?? []) {
      if (r.allow_select_all && r.risk_tier === 'safe') {
        for (const f of r.matched_files) nextSys.add(f.path);
      }
    }
    const nextAi = new Set<string>();
    for (const e of aiCacheReport?.entries ?? []) {
      if (e.allow_select_all && e.risk_tier === 'safe') nextAi.add(e.path);
    }
    setSelectedSysPaths(nextSys);
    setSelectedAiPaths(nextAi);
  };

  const handleSelectAllSafeBrowser = () => {
    const next = new Set<string>();
    for (const r of browserCleanSummary?.reports ?? []) {
      if (r.allow_select_all && r.risk_tier === 'safe') {
        for (const f of r.matched_files) next.add(f.path);
      }
    }
    setSelectedBrowserPaths(next);
  };

  const handleSelectAllSafeSocial = () => {
    const next = new Set<string>();
    for (const f of socialReport?.cleanable_files ?? []) {
      if (
        f.disposition.kind === 'cleanable' &&
        f.allow_select_all &&
        f.disposition.risk_tier === 'safe'
      ) {
        next.add(f.path);
      }
    }
    setSelectedSocialPaths(next);
  };

  const handleSelectAllSafeRegistry = () => {
    const next = new Set<string>();
    for (const e of registryEntries ?? []) {
      if (e.risk_tier === 'safe') next.add(registryKey(e));
    }
    setSelectedRegKeys(next);
  };

  const handleExecuteConfirm = async () => {
    const { kind, hasCaution } = confirmState;
    const allowCaution = hasCaution && cautionAck;
    setConfirmState((prev) => ({ ...prev, open: false }));
    setCautionAck(false);

    if (kind === 'registry') {
      if (!appPaths || selectedRegEntries.length === 0) return;
      let permDenied = false;
      const res = await runTrackedTask(
        '备份并清理注册表',
        'registry_orphan_clean',
        async () => {
          try {
            return await cleanRegistryOrphansWithBackup(selectedRegEntries, defaultBackupPath);
          } catch (err) {
            if (parseCoreError(err)?.code === 'PERMISSION_DENIED') {
              permDenied = true;
              if (mountedRef.current) {
                setAdminPromptOpen(true);
              } else {
                pushToast('warning', '需要管理员权限', '清理部分系统级注册表记录需要开启管理员运行。');
              }
            }
            throw err;
          }
        },
        { lane: 'disk_io', owner: 'custom_clean' },
      );
      if (permDenied) return;
      if (res) {
        updatePageCache({ backupSummary: null });
        if (mountedRef.current) setRegCleanReport(res);
        if (res.failed_count > 0) {
          pushToast(
            'warning',
            '部分注册表记录未能清理',
            `成功 ${res.deleted_count} 条，失败 ${res.failed_count} 条，正在刷新列表…`,
          );
          void handleScanRegistry(true, true);
        } else {
          const removedKeys = new Set(selectedRegEntries.map(registryKey));
          updatePageCache((prev) => ({
            registryEntries: (prev.registryEntries ?? []).filter(
              (e) => !removedKeys.has(registryKey(e)),
            ),
          }));
          if (mountedRef.current) setSelectedRegKeys(new Set());
          pushToast(
            'success',
            '注册表清理完成',
            `已自动备份并清理 ${res.deleted_count} 条记录。`,
          );
        }
      }
      return;
    }

    const paths =
      kind === 'sys_ai'
        ? [...Array.from(selectedSysPaths), ...Array.from(selectedAiPaths)]
        : kind === 'browser'
          ? Array.from(selectedBrowserPaths)
          : Array.from(selectedSocialPaths);
    if (paths.length === 0) return;

    const res = await runTrackedTask(
      '执行安全清理',
      'cleaner_execute',
      (taskId) => executeCustomClean(taskId, paths, strategy, allowCaution),
      { lane: 'disk_io', owner: 'custom_clean' },
    );
    if (!res) return;
    if (mountedRef.current) setExecReport(res);
    if (strategy === 'recycle_bin' && res.deleted_files > 0) {
      void refreshRecycleBin();
    }

    if (strategy !== 'dry_run') {
      const deletedSet = new Set(
        res.outcomes.filter((o) => o.kind === 'deleted').map((o) => o.path.toLowerCase()),
      );
      if (deletedSet.size > 0) {
        const pruneSet = (prev: Set<string>) =>
          new Set(Array.from(prev).filter((p) => !deletedSet.has(p.toLowerCase())));
        if (kind === 'sys_ai') {
          if (mountedRef.current) {
            setSelectedSysPaths(pruneSet);
            setSelectedAiPaths(pruneSet);
          }
          updatePageCache((prev) => {
            const patch: Partial<typeof prev> = {};
            if (prev.sysCleanSummary) {
              const reports = prev.sysCleanSummary.reports
                .map((r) => {
                  const matched_files = r.matched_files.filter(
                    (f) => !deletedSet.has(f.path.toLowerCase()),
                  );
                  return {
                    ...r,
                    matched_files,
                    total_bytes: matched_files.reduce((s, f) => s + f.size_bytes, 0),
                  };
                })
                .filter((r) => r.matched_files.length > 0);
              patch.sysCleanSummary = {
                ...prev.sysCleanSummary,
                reports,
                total_files: reports.reduce((s, r) => s + r.matched_files.length, 0),
                total_bytes: reports.reduce((s, r) => s + r.total_bytes, 0),
              };
            }
            if (prev.aiCacheReport) {
              const entries = prev.aiCacheReport.entries.filter(
                (e) => !deletedSet.has(e.path.toLowerCase()),
              );
              patch.aiCacheReport = {
                ...prev.aiCacheReport,
                entries,
                total_bytes: entries.reduce((s, e) => s + e.size_bytes, 0),
              };
            }
            return patch;
          });
        } else if (kind === 'browser') {
          if (mountedRef.current) setSelectedBrowserPaths(pruneSet);
          updatePageCache((prev) => {
            if (!prev.browserCleanSummary) return {};
            const reports = prev.browserCleanSummary.reports
              .map((r) => {
                const matched_files = r.matched_files.filter(
                  (f) => !deletedSet.has(f.path.toLowerCase()),
                );
                return {
                  ...r,
                  matched_files,
                  total_bytes: matched_files.reduce((s, f) => s + f.size_bytes, 0),
                };
              })
              .filter((r) => r.matched_files.length > 0);
            return {
              browserCleanSummary: {
                ...prev.browserCleanSummary,
                reports,
                total_files: reports.reduce((s, r) => s + r.matched_files.length, 0),
                total_bytes: reports.reduce((s, r) => s + r.total_bytes, 0),
              },
            };
          });
        } else if (kind === 'social') {
          if (mountedRef.current) setSelectedSocialPaths(pruneSet);
          updatePageCache((prev) => {
            if (!prev.socialReport) return {};
            const cleanable_files = prev.socialReport.cleanable_files.filter(
              (f) => !deletedSet.has(f.path.toLowerCase()),
            );
            let total_safe_bytes = 0;
            let total_moderate_bytes = 0;
            let total_caution_bytes = 0;
            const perApp = new Map<
              SocialAppKind,
              { cleanable: number; caution: number; count: number }
            >();
            for (const f of cleanable_files) {
              const tier =
                f.disposition.kind === 'cleanable' ? f.disposition.risk_tier : 'caution';
              if (tier === 'safe') total_safe_bytes += f.size_bytes;
              else if (tier === 'moderate') total_moderate_bytes += f.size_bytes;
              else total_caution_bytes += f.size_bytes;
              const stat = perApp.get(f.app) ?? { cleanable: 0, caution: 0, count: 0 };
              stat.cleanable += f.size_bytes;
              if (tier === 'caution') stat.caution += f.size_bytes;
              stat.count += 1;
              perApp.set(f.app, stat);
            }
            const nextApps = prev.socialReport.apps.map((app) => {
              const st = perApp.get(app.app);
              return {
                ...app,
                cleanable_bytes: st?.cleanable ?? 0,
                caution_bytes: st?.caution ?? 0,
                cleanable_file_count: st?.count ?? 0,
              };
            });
            return {
              socialReport: {
                ...prev.socialReport,
                apps: nextApps,
                cleanable_files,
                total_cleanable_bytes: total_safe_bytes + total_moderate_bytes + total_caution_bytes,
                total_safe_bytes,
                total_moderate_bytes,
                total_caution_bytes,
              },
            };
          });
        }
      }
    }

    pushToast(
      res.failed_files > 0 ? 'warning' : 'success',
      '清理完成',
      strategy === 'dry_run'
        ? `预览计划 ${res.planned_files} 个文件。`
        : `已清理 ${res.deleted_files} 个文件，释放 ${formatBytes(res.freed_bytes)}。`,
    );
  };

  const sysRuleSections = useMemo(() => {
    const reports = sysCleanSummary?.reports ?? [];
    const defs: Array<{ id: string; title: string; items: RuleScanReport[] }> = [
      {
        id: 'temp',
        title: '系统临时与缓存',
        items: reports.filter((r) => r.category === 'system_temp'),
      },
      {
        id: 'logs',
        title: '系统日志与崩溃转储',
        items: reports.filter(
          (r) => r.category === 'system_logs' || r.category === 'memory_dumps',
        ),
      },
      {
        id: 'apps',
        title: '常用桌面软件缓存',
        items: reports.filter((r) => r.category === 'custom'),
      },
      {
        id: 'dev_ai',
        title: '开发与 AI 工具缓存',
        items: reports.filter((r) => r.category === 'ai_tool_cache'),
      },
    ];
    return defs
      .filter((s) => s.items.length > 0)
      .map((s) => ({
        ...s,
        bytes: s.items.reduce((sum, r) => sum + r.total_bytes, 0),
      }));
  }, [sysCleanSummary]);

  const renderRuleList = (
    reports: RuleScanReport[],
    selectedSet: Set<string>,
    setter: React.Dispatch<React.SetStateAction<Set<string>>>,
  ) => (
    <div className="rc-divider divide-y">
      {reports.map((rule) => {
        const selectedCount = rule.matched_files.reduce(
          (acc, f) => acc + (selectedSet.has(f.path) ? 1 : 0),
          0,
        );
        const allChecked =
          rule.matched_files.length > 0 && selectedCount === rule.matched_files.length;
        const indeterminate = selectedCount > 0 && !allChecked;
        const expanded = expandedRuleIds.has(rule.rule_id);
        const limit = ruleDisplayLimits[rule.rule_id] ?? FILE_PAGE_SIZE;
        const visibleFiles = expanded ? rule.matched_files.slice(0, limit) : [];
        const wuSkip = rule.skipped.find((s) => s.detail.includes('Windows 更新'));
        const hasExpandable = rule.matched_files.length > 0 || rule.skipped.length > 0;

        return (
          <div key={rule.rule_id} className="px-2 py-3">
            <div className="flex flex-wrap items-center justify-between gap-3">
              <div className="flex min-w-0 flex-1 items-center gap-2.5">
                <input
                  type="checkbox"
                  checked={allChecked}
                  ref={(el) => {
                    if (el) el.indeterminate = indeterminate;
                  }}
                  disabled={busy || rule.matched_files.length === 0}
                  onChange={() => handleToggleRuleFiles(rule, setter)}
                  className="h-4 w-4 shrink-0"
                />
                <button
                  type="button"
                  disabled={!hasExpandable}
                  onClick={() => toggleRuleExpand(rule.rule_id)}
                  className="flex min-w-0 flex-1 items-center gap-1.5 text-left disabled:cursor-default"
                >
                  {expanded ? (
                    <ChevronDown className="h-3.5 w-3.5 shrink-0 text-[var(--text-muted)]" strokeWidth={1.65} />
                  ) : (
                    <ChevronRight className="h-3.5 w-3.5 shrink-0 text-[var(--text-muted)]" strokeWidth={1.65} />
                  )}
                  <span
                    className="min-w-0 truncate text-[13px] font-medium text-[var(--text-primary)]"
                    title={rule.rule_name}
                  >
                    {rule.rule_name}
                  </span>
                  <RiskBadge tier={rule.risk_tier} note={rule.risk_note} />
                  {wuSkip ? (
                    <span
                      title={wuSkip.detail}
                      className="rc-badge-warn shrink-0 rounded px-1.5 py-0.5 text-[10.5px] font-medium"
                    >
                      更新进行中，已自动跳过
                    </span>
                  ) : null}
                </button>
              </div>
              <div className="rc-num shrink-0 text-right text-xs">
                <span className="font-medium text-[var(--text-primary)]">
                  {formatBytes(rule.total_bytes)}
                </span>
                <span className="ml-2 text-[11px] text-[var(--text-muted)]">
                  {selectedCount}/{rule.matched_files.length}
                </span>
              </div>
            </div>

            {expanded && hasExpandable ? (
              <m.div
                initial={{ opacity: 0 }}
                animate={{ opacity: 1 }}
                transition={{ duration: 0.12 }}
                className="mt-2 ml-7 space-y-1.5 border-l border-[var(--border-subtle)] pl-3"
              >
                {rule.risk_note ? (
                  <p className="text-[11px] text-[var(--text-muted)]">{rule.risk_note}</p>
                ) : null}
                {wuSkip ? (
                  <div className="rc-banner-warn px-2.5 py-1.5 text-[11px]">
                    {sanitizeUserDetail(wuSkip.detail, '系统更新正在进行中，已安全跳过')}
                  </div>
                ) : null}
                {rule.matched_files.length > 0 ? (
                  <div className="max-h-60 space-y-0.5 overflow-y-auto pr-1">
                    {visibleFiles.map((file) => (
                      <label
                        key={file.path}
                        className="rc-row-hover flex cursor-pointer items-center justify-between gap-2 rounded px-1.5 py-1 text-[11px]"
                      >
                        <div className="flex min-w-0 flex-1 items-center gap-2">
                          <input
                            type="checkbox"
                            checked={selectedSet.has(file.path)}
                            onChange={() => {
                              setter((prev) => {
                                const next = new Set(prev);
                                if (next.has(file.path)) next.delete(file.path);
                                else next.add(file.path);
                                return next;
                              });
                            }}
                            className="h-3.5 w-3.5 shrink-0"
                          />
                          <span
                            className="min-w-0 flex-1 truncate font-mono text-[var(--text-secondary)]"
                            title={file.path}
                          >
                            {file.path}
                          </span>
                        </div>
                        <span className="rc-num shrink-0 text-[var(--text-muted)]">
                          {formatBytes(file.size_bytes)}
                        </span>
                      </label>
                    ))}
                  </div>
                ) : !wuSkip && rule.skipped.length > 0 ? (
                  <div className="text-[11px] text-[var(--text-muted)]">
                    本次跳过 {rule.skipped.length} 项（{sanitizeUserDetail(rule.skipped[0]?.detail, '已安全跳过') || '已安全跳过'}）
                  </div>
                ) : null}
                {rule.matched_files.length > limit ? (
                  <div className="pt-1">
                    <button
                      type="button"
                      onClick={() =>
                        setRuleDisplayLimits((prev) => ({
                          ...prev,
                          [rule.rule_id]: limit + FILE_PAGE_SIZE,
                        }))
                      }
                      className="rc-ghost-btn rc-num px-2.5 py-1 text-[11px]"
                    >
                      加载更多（{visibleFiles.length} / {rule.matched_files.length}）
                    </button>
                  </div>
                ) : null}
              </m.div>
            ) : null}
          </div>
        );
      })}
    </div>
  );

  const tabs: Array<{ id: CustomCleanTab; label: string; icon: typeof Eraser }> = [
    { id: 'system_ai', label: '系统与 AI 缓存', icon: Eraser },
    { id: 'browser', label: '浏览器缓存与扩展', icon: Globe },
    { id: 'social', label: '社交专清', icon: MessageSquare },
    { id: 'registry', label: '注册表清理', icon: Database },
  ];

  return (
    <div className="space-y-4">
      <div className="flex flex-wrap items-end justify-between gap-3">
        <div>
          <h1 className="text-[18px] font-semibold tracking-tight text-[var(--text-primary)]">
            自定义清理
          </h1>
          <p className="mt-0.5 text-xs text-[var(--text-muted)]">分类自主勾选清理与备份</p>
        </div>

        {customCleanTab === 'system_ai' || customCleanTab === 'browser' || customCleanTab === 'social' ? (
          <div className="flex flex-wrap items-center gap-3">
            {customCleanTab !== 'social' ? (
              <label className="flex cursor-pointer items-center gap-1.5 text-xs text-[var(--text-secondary)]">
                <input
                  type="checkbox"
                  disabled={busy}
                  checked={includeDisabled}
                  onChange={(e) => setIncludeDisabled(e.target.checked)}
                  className="h-3.5 w-3.5"
                />
                <span>包含扩展规则</span>
              </label>
            ) : null}
            <CustomSelect
              disabled={busy}
              value={strategy}
              onChange={setStrategy}
              options={DELETE_STRATEGY_OPTIONS}
              size="sm"
              className="w-36"
              ariaLabel="选择清理方式"
            />
          </div>
        ) : null}
      </div>

      {/* Hairline sliding tab bar */}
      <div className="rc-divider flex flex-wrap gap-5 border-b">
        {tabs.map((t) => {
          const Icon = t.icon;
          const active = customCleanTab === t.id;
          return (
            <button
              key={t.id}
              type="button"
              onClick={() => setCustomCleanTab(t.id)}
              className={`relative inline-flex items-center gap-1.5 pb-2.5 text-xs font-medium transition-colors ${
                active
                  ? 'text-[var(--text-primary)]'
                  : 'text-[var(--text-muted)] hover:text-[var(--text-primary)]'
              }`}
            >
              <Icon className="h-3.5 w-3.5" strokeWidth={1.65} />
              <span>{t.label}</span>
              {active ? (
                <m.div
                  layoutId="custom-clean-tab"
                  transition={{ duration: 0.18, ease: [0.22, 1, 0.36, 1] }}
                  className="absolute right-0 bottom-0 left-0 h-[2px] rounded-full bg-[var(--accent)]"
                />
              ) : null}
            </button>
          );
        })}
      </div>

      {pendingTab === customCleanTab && busy ? (
        <div className="rc-banner-info px-3.5 py-2 text-xs">
          当前扫描完成后将自动扫描此页
        </div>
      ) : null}

      {execReport ? (
        <div className="rc-banner-safe px-4 py-3">
          <div className="flex flex-wrap items-center justify-between gap-2 text-xs">
            <span className="rc-num inline-flex items-center gap-1.5 font-semibold">
              <CheckCircle2 className="h-4 w-4" strokeWidth={1.65} />
              {execReport.strategy === 'dry_run'
                ? `预览完成：计划 ${execReport.planned_files} 个文件`
                : `已清理 ${execReport.deleted_files} 个文件，释放 ${formatBytes(execReport.freed_bytes)}`}
            </span>
            <div className="flex flex-wrap items-center gap-3 text-[11px] opacity-85">
              <span className="rc-num">
                占用 {execReport.not_immediately_completed_files} · 跳过{' '}
                {execReport.skipped_protected_files} · 失败 {execReport.failed_files}
              </span>
              {execReport.strategy === 'recycle_bin' &&
              execReport.deleted_files > 0 &&
              recycleBin &&
              recycleBin.total_bytes > 0 ? (
                <button
                  type="button"
                  disabled={emptyingRecycle || busy}
                  onClick={() => setConfirmEmptyRecycleOpen(true)}
                  className="rc-btn-danger inline-flex items-center gap-1 px-2.5 py-1 text-[11px]"
                >
                  <Trash2 className="h-3 w-3" strokeWidth={1.65} />
                  清空回收站（{formatBytes(recycleBin.total_bytes)}）
                </button>
              ) : null}
            </div>
          </div>
          {execReport.outcomes.length > 0 ? (
            <details className="mt-2">
              <summary className="rc-num cursor-pointer text-[11px] opacity-85">
                {execReport.outcomes.length > 150
                  ? `查看明细（仅展示前 150 条 / 共 ${execReport.outcomes.length} 条）`
                  : `查看明细（${execReport.outcomes.length}）`}
              </summary>
              <div className="rc-divider mt-2 max-h-40 divide-y overflow-y-auto">
                {execReport.outcomes.slice(0, 150).map((o, idx) => (
                  <div
                    key={`${idx}-${o.path}`}
                    className="flex items-center justify-between gap-2 py-1 text-[11px]"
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
        </div>
      ) : null}

      {customCleanTab === 'system_ai' ? (
        <div className="space-y-4">
          <section className="rc-card flex flex-wrap items-center justify-between gap-3 px-4 py-3">
            <div className="flex min-w-0 items-center gap-3">
              <Trash2 className="h-4 w-4 shrink-0 text-[var(--text-secondary)]" strokeWidth={1.65} />
              <div className="min-w-0">
                <div className="text-xs font-semibold text-[var(--text-primary)]">系统回收站</div>
                <div className="rc-num mt-0.5 text-[11px] text-[var(--text-muted)]">
                  {recycleBin
                    ? recycleBin.total_items > 0 || recycleBin.total_bytes > 0
                      ? `当前共 ${recycleBin.total_items} 项，占用 ${formatBytes(recycleBin.total_bytes)}`
                      : '回收站已为空'
                    : recycleLoading
                      ? '正在统计回收站占用…'
                      : '点击刷新查看当前回收站占用'}
                </div>
              </div>
            </div>
            <div className="flex shrink-0 items-center gap-2">
              <button
                type="button"
                disabled={recycleLoading || emptyingRecycle}
                onClick={() => void refreshRecycleBin()}
                className="rc-ghost-btn inline-flex items-center gap-1 px-2.5 py-1.5 text-xs"
              >
                <RefreshCw
                  className={`h-3.5 w-3.5 ${recycleLoading ? 'animate-spin' : ''}`}
                  strokeWidth={1.65}
                />
                刷新
              </button>
              <button
                type="button"
                disabled={
                  busy ||
                  emptyingRecycle ||
                  !recycleBin ||
                  (recycleBin.total_items === 0 && recycleBin.total_bytes === 0)
                }
                onClick={() => setConfirmEmptyRecycleOpen(true)}
                className="rc-btn-secondary inline-flex items-center gap-1.5 px-3 py-1.5 text-xs"
              >
                <Trash2 className="h-3.5 w-3.5" strokeWidth={1.65} />
                {emptyingRecycle ? '清空中…' : '清空回收站'}
              </button>
            </div>
          </section>

          <div className="flex flex-wrap items-center justify-between gap-3">
            <div className="flex items-center gap-1.5">
              <button
                type="button"
                disabled={busy}
                onClick={() => void handleScanSystemAndAi()}
                className="rc-btn-secondary inline-flex items-center gap-1.5 px-3 py-1.5 text-xs"
              >
                <RefreshCw className={`h-3.5 w-3.5 ${busy ? 'animate-spin' : ''}`} strokeWidth={1.65} />
                {sysCleanSummary ? '重新扫描' : '扫描系统与 AI 缓存'}
              </button>
              <button
                type="button"
                disabled={busy || (!sysCleanSummary && !aiCacheReport)}
                onClick={handleSelectAllSafeSysAi}
                className="rc-ghost-btn px-2.5 py-1.5 text-xs"
              >
                全选安全项
              </button>
            </div>
            <div className="flex items-center gap-3">
              <span className="rc-num text-xs text-[var(--text-secondary)]">
                已选 {sysAiStats.count} 个 ·{' '}
                <strong className="text-[var(--text-primary)]">
                  {formatBytes(sysAiStats.bytes)}
                </strong>
              </span>
              <button
                type="button"
                disabled={busy || sysAiStats.count === 0}
                onClick={() => {
                  setCautionAck(false);
                  setConfirmState({ open: true, kind: 'sys_ai', hasCaution: sysAiStats.hasCaution });
                }}
                className="rc-btn-primary inline-flex items-center gap-1.5 px-4 py-1.5 text-xs"
              >
                <Trash2 className="h-3.5 w-3.5" strokeWidth={1.65} />
                执行清理
              </button>
            </div>
          </div>

          {!sysCleanSummary && !aiCacheReport ? (
            <EmptyState
              icon={<Eraser className="h-5 w-5" strokeWidth={1.65} />}
              title="点击扫描系统与 AI 工具缓存"
              description="本地大模型权重文件仅作只读保护，不会被清理。"
            />
          ) : (
            <div className="space-y-6">
              {sysRuleSections.map((sec) => (
                <section key={sec.id}>
                  <div className="rc-divider rc-num border-b pb-2 text-xs font-semibold text-[var(--text-secondary)]">
                    {sec.title}（{formatBytes(sec.bytes)}）
                  </div>
                  {renderRuleList(sec.items, selectedSysPaths, setSelectedSysPaths)}
                </section>
              ))}

              {aiCacheReport ? (
                <section>
                  <div className="rc-divider rc-num border-b pb-2 text-xs font-semibold text-[var(--text-secondary)]">
                    AI 客户端临时缓存（{formatBytes(aiCacheReport.total_bytes)}）
                  </div>
                  {aiGroups.length === 0 ? (
                    <div className="py-6 text-center text-xs text-[var(--text-muted)]">
                      未发现可清理的 AI 客户端临时缓存。
                    </div>
                  ) : (
                    <div className="rc-divider divide-y">
                      {aiGroups.map((group) => {
                        const selectedCount = group.entries.reduce(
                          (acc, e) => acc + (selectedAiPaths.has(e.path) ? 1 : 0),
                          0,
                        );
                        const allChecked =
                          group.entries.length > 0 && selectedCount === group.entries.length;
                        const indeterminate = selectedCount > 0 && !allChecked;
                        const expanded = expandedAiGroups.has(group.clientName);
                        const limit = aiGroupLimits[group.clientName] ?? FILE_PAGE_SIZE;
                        const visibleEntries = expanded ? group.entries.slice(0, limit) : [];

                        return (
                          <div key={group.clientName} className="px-2 py-3">
                            <div className="flex flex-wrap items-center justify-between gap-3">
                              <div className="flex min-w-0 flex-1 items-center gap-2.5">
                                <input
                                  type="checkbox"
                                  checked={allChecked}
                                  ref={(el) => {
                                    if (el) el.indeterminate = indeterminate;
                                  }}
                                  disabled={busy || group.entries.length === 0}
                                  onChange={() => handleToggleAiGroupSelection(group)}
                                  className="h-4 w-4 shrink-0"
                                />
                                <button
                                  type="button"
                                  onClick={() => toggleAiGroupExpand(group.clientName)}
                                  className="flex min-w-0 flex-1 items-center gap-1.5 text-left"
                                >
                                  {expanded ? (
                                    <ChevronDown
                                      className="h-3.5 w-3.5 shrink-0 text-[var(--text-muted)]"
                                      strokeWidth={1.65}
                                    />
                                  ) : (
                                    <ChevronRight
                                      className="h-3.5 w-3.5 shrink-0 text-[var(--text-muted)]"
                                      strokeWidth={1.65}
                                    />
                                  )}
                                  <span className="truncate text-[13px] font-medium text-[var(--text-primary)]">
                                    {group.clientName} 临时缓存
                                  </span>
                                  <RiskBadge tier={group.highestRisk} />
                                </button>
                              </div>
                              <div className="rc-num shrink-0 text-right text-xs">
                                <span className="font-medium text-[var(--text-primary)]">
                                  {formatBytes(group.totalBytes)}
                                </span>
                                <span className="ml-2 text-[11px] text-[var(--text-muted)]">
                                  {selectedCount}/{group.entries.length} 个文件
                                </span>
                              </div>
                            </div>

                            {expanded ? (
                              <m.div
                                initial={{ opacity: 0 }}
                                animate={{ opacity: 1 }}
                                transition={{ duration: 0.12 }}
                                className="mt-2 ml-7 space-y-1 border-l border-[var(--border-subtle)] pl-3"
                              >
                                <div className="max-h-60 space-y-0.5 overflow-y-auto pr-1">
                                  {visibleEntries.map((entry) => (
                                    <label
                                      key={entry.path}
                                      className="rc-row-hover flex cursor-pointer items-center justify-between gap-2 rounded px-1.5 py-1 text-[11px]"
                                    >
                                      <div className="flex min-w-0 flex-1 items-center gap-2">
                                        <input
                                          type="checkbox"
                                          checked={selectedAiPaths.has(entry.path)}
                                          onChange={() => {
                                            setSelectedAiPaths((prev) => {
                                              const next = new Set(prev);
                                              if (next.has(entry.path)) next.delete(entry.path);
                                              else next.add(entry.path);
                                              return next;
                                            });
                                          }}
                                          className="h-3.5 w-3.5 shrink-0"
                                        />
                                        <span
                                          className="truncate font-mono text-[var(--text-secondary)]"
                                          title={entry.path}
                                        >
                                          {entry.path}
                                        </span>
                                      </div>
                                      <span className="rc-num shrink-0 text-[var(--text-muted)]">
                                        {formatBytes(entry.size_bytes)}
                                      </span>
                                    </label>
                                  ))}
                                </div>
                                {group.entries.length > limit ? (
                                  <div className="pt-1">
                                    <button
                                      type="button"
                                      onClick={() =>
                                        setAiGroupLimits((prev) => ({
                                          ...prev,
                                          [group.clientName]: limit + FILE_PAGE_SIZE,
                                        }))
                                      }
                                      className="rc-ghost-btn rc-num px-2.5 py-1 text-[11px]"
                                    >
                                      加载更多（{visibleEntries.length} / {group.entries.length}）
                                    </button>
                                  </div>
                                ) : null}
                              </m.div>
                            ) : null}
                          </div>
                        );
                      })}
                    </div>
                  )}
                </section>
              ) : null}
            </div>
          )}
        </div>
      ) : null}

      {customCleanTab === 'browser' ? (
        <div className="space-y-4">
          <div className="flex flex-wrap items-center justify-between gap-3">
            <div className="flex items-center gap-1.5">
              <button
                type="button"
                disabled={busy}
                onClick={() => void handleScanBrowser()}
                className="rc-btn-secondary inline-flex items-center gap-1.5 px-3 py-1.5 text-xs"
              >
                <RefreshCw className={`h-3.5 w-3.5 ${busy ? 'animate-spin' : ''}`} strokeWidth={1.65} />
                {browserCleanSummary ? '重新扫描' : '扫描浏览器缓存'}
              </button>
              <button
                type="button"
                disabled={busy || !browserCleanSummary}
                onClick={handleSelectAllSafeBrowser}
                className="rc-ghost-btn px-2.5 py-1.5 text-xs"
              >
                全选安全项
              </button>
            </div>
            <div className="flex items-center gap-3">
              <span className="rc-num text-xs text-[var(--text-secondary)]">
                已选 {browserStats.count} 个 ·{' '}
                <strong className="text-[var(--text-primary)]">
                  {formatBytes(browserStats.bytes)}
                </strong>
              </span>
              <button
                type="button"
                disabled={busy || browserStats.count === 0}
                onClick={() => {
                  setCautionAck(false);
                  setConfirmState({ open: true, kind: 'browser', hasCaution: browserStats.hasCaution });
                }}
                className="rc-btn-primary inline-flex items-center gap-1.5 px-4 py-1.5 text-xs"
              >
                <Trash2 className="h-3.5 w-3.5" strokeWidth={1.65} />
                清理缓存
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

          {!browserCleanSummary && !browserReport ? (
            <EmptyState
              icon={<Globe className="h-5 w-5" strokeWidth={1.65} />}
              title="点击扫描浏览器网页缓存"
              description="已安装的浏览器扩展仅作只读展示。"
            />
          ) : (
            <div className="space-y-6">
              {browserCleanSummary ? (
                <section>
                  <div className="rc-divider rc-num border-b pb-2 text-xs font-semibold text-[var(--text-secondary)]">
                    浏览器网页缓存（{formatBytes(browserCleanSummary.total_bytes)}）
                  </div>
                  {browserCleanSummary.reports.length === 0 ? (
                    <div className="py-6 text-center text-xs text-[var(--text-muted)]">
                      未发现可清理的浏览器缓存。
                    </div>
                  ) : (
                    renderRuleList(
                      browserCleanSummary.reports,
                      selectedBrowserPaths,
                      setSelectedBrowserPaths,
                    )
                  )}
                </section>
              ) : null}

              {browserReport ? (
                <section>
                  <div className="rc-divider flex flex-wrap items-center justify-between gap-2 border-b pb-2">
                    <div className="flex items-center gap-2 text-xs font-semibold text-[var(--text-secondary)]">
                      <Chrome className="h-3.5 w-3.5" strokeWidth={1.65} />
                      <span className="rc-num">
                        已安装浏览器扩展（{browserReport.extensions.length}）
                      </span>
                      <ProtectedLockBadge label="只读展示" />
                    </div>
                  </div>
                  {browserReport.extensions.length === 0 ? (
                    <div className="py-6 text-center text-xs text-[var(--text-muted)]">
                      未检测到已安装的浏览器扩展。
                    </div>
                  ) : (
                    <div className="rc-divider divide-y">
                      {browserReport.extensions.map((ext) => (
                        <div
                          key={`${ext.id}-${ext.path}`}
                          className="flex flex-wrap items-center justify-between gap-3 px-2 py-2.5 text-xs"
                        >
                          <div className="min-w-0 flex-1">
                            <div className="flex flex-wrap items-center gap-2">
                              <span className="font-medium text-[var(--text-primary)]">
                                {ext.name}
                              </span>
                              <span className="text-[11px] text-[var(--text-muted)]">
                                {formatBrowserName(ext.browser)} · v{ext.version}
                              </span>
                            </div>
                            <div className="mt-0.5 truncate text-[11px] text-[var(--text-muted)]">
                              管理路径：{formatBrowserExtensionUrl(ext.browser)}
                            </div>
                          </div>
                          <span
                            className={`inline-flex items-center gap-1.5 text-[11px] font-medium ${
                              ext.enabled ? 'text-[var(--badge-safe-fg)]' : 'text-[var(--text-muted)]'
                            }`}
                          >
                            <span
                              className="h-1.5 w-1.5 rounded-full"
                              style={{
                                backgroundColor: ext.enabled ? 'var(--dot-safe)' : 'var(--dot-neutral)',
                              }}
                            />
                            {ext.enabled ? '已启用' : '已停用'}
                          </span>
                        </div>
                      ))}
                    </div>
                  )}
                </section>
              ) : null}
            </div>
          )}
        </div>
      ) : null}

      {customCleanTab === 'social' ? (
        <div className="space-y-4">
          <div className="flex flex-wrap items-center justify-between gap-3">
            <div className="flex items-center gap-1.5">
              <button
                type="button"
                disabled={busy}
                onClick={() => void handleScanSocial()}
                className="rc-btn-secondary inline-flex items-center gap-1.5 px-3 py-1.5 text-xs"
              >
                <RefreshCw className={`h-3.5 w-3.5 ${busy ? 'animate-spin' : ''}`} strokeWidth={1.65} />
                {socialReport ? '重新扫描' : '扫描社交软件'}
              </button>
              <button
                type="button"
                disabled={busy || !socialReport}
                onClick={handleSelectAllSafeSocial}
                className="rc-ghost-btn px-2.5 py-1.5 text-xs"
              >
                全选安全项
              </button>
            </div>
            <div className="flex items-center gap-3">
              <span className="rc-num text-xs text-[var(--text-secondary)]">
                已选 {socialStats.count} 个 ·{' '}
                <strong className="text-[var(--text-primary)]">
                  {formatBytes(socialStats.bytes)}
                </strong>
              </span>
              <button
                type="button"
                disabled={busy || socialStats.count === 0}
                onClick={() => {
                  setCautionAck(false);
                  setConfirmState({ open: true, kind: 'social', hasCaution: socialStats.hasCaution });
                }}
                className="rc-btn-primary inline-flex items-center gap-1.5 px-4 py-1.5 text-xs"
              >
                <Trash2 className="h-3.5 w-3.5" strokeWidth={1.65} />
                清理所选
              </button>
            </div>
          </div>

          {!socialReport ? (
            <EmptyState
              icon={<MessageSquare className="h-5 w-5" strokeWidth={1.65} />}
              title="扫描微信、QQ 等社交缓存"
              description="聊天数据库受保护，不参与清理。"
            />
          ) : (
            <div className="space-y-5">
              <div className="grid grid-cols-2 gap-3 sm:grid-cols-4">
                <button
                  type="button"
                  onClick={() => setSocialTierFilter((prev) => (prev === 'safe' ? 'all' : 'safe'))}
                  className={`rc-card p-3.5 text-left transition-colors ${
                    socialTierFilter === 'safe' ? 'border-[var(--dot-safe)] bg-[var(--accent-soft)]' : ''
                  }`}
                >
                  <div className="text-[11px] font-medium text-[var(--badge-safe-fg)]">低风险</div>
                  <div className="rc-num mt-1 text-base font-semibold text-[var(--text-primary)]">
                    {formatBytes(socialReport.total_safe_bytes)}
                  </div>
                </button>
                <button
                  type="button"
                  onClick={() =>
                    setSocialTierFilter((prev) => (prev === 'moderate' ? 'all' : 'moderate'))
                  }
                  className={`rc-card p-3.5 text-left transition-colors ${
                    socialTierFilter === 'moderate'
                      ? 'border-[var(--accent)] bg-[var(--accent-soft)]'
                      : ''
                  }`}
                >
                  <div className="text-[11px] font-medium text-[var(--badge-info-fg)]">可清理</div>
                  <div className="rc-num mt-1 text-base font-semibold text-[var(--text-primary)]">
                    {formatBytes(socialReport.total_moderate_bytes)}
                  </div>
                </button>
                <button
                  type="button"
                  onClick={() =>
                    setSocialTierFilter((prev) => (prev === 'caution' ? 'all' : 'caution'))
                  }
                  className={`rc-card p-3.5 text-left transition-colors ${
                    socialTierFilter === 'caution'
                      ? 'border-[var(--dot-warn)] bg-[var(--accent-soft)]'
                      : ''
                  }`}
                >
                  <div className="text-[11px] font-medium text-[var(--badge-warn-fg)]">谨慎清理</div>
                  <div className="rc-num mt-1 text-base font-semibold text-[var(--text-primary)]">
                    {formatBytes(socialReport.total_caution_bytes)}
                  </div>
                </button>
                <button
                  type="button"
                  onClick={() => {
                    lockedSocialSectionRef.current?.scrollIntoView({ behavior: 'smooth', block: 'start' });
                  }}
                  className="rc-card p-3.5 text-left transition-colors hover:bg-[var(--bg-hover)]"
                >
                  <div className="text-[11px] font-medium text-[var(--text-muted)]">已保护 · 不可清理</div>
                  <div className="rc-num mt-1 text-base font-semibold text-[var(--text-primary)]">
                    {formatBytes(socialReport.total_locked_bytes)}
                  </div>
                </button>
              </div>

              {socialReport.apps.length > 0 ? (
                <div className="flex flex-wrap items-center gap-1.5">
                  <button
                    type="button"
                    onClick={() => setSocialAppFilter('all')}
                    className={`rounded-full px-3 py-1 text-xs font-medium transition-colors ${
                      socialAppFilter === 'all'
                        ? 'bg-[var(--btn-primary-bg)] text-[var(--btn-primary-fg)]'
                        : 'bg-[var(--bg-subtle)] text-[var(--text-secondary)] hover:bg-[var(--bg-hover)]'
                    }`}
                  >
                    全部
                  </button>
                  {socialReport.apps.map((appItem) => (
                    <button
                      key={appItem.app}
                      type="button"
                      onClick={() => setSocialAppFilter(appItem.app)}
                      className={`rc-num rounded-full px-3 py-1 text-xs font-medium transition-colors ${
                        socialAppFilter === appItem.app
                          ? 'bg-[var(--btn-primary-bg)] text-[var(--btn-primary-fg)]'
                          : 'bg-[var(--bg-subtle)] text-[var(--text-secondary)] hover:bg-[var(--bg-hover)]'
                      }`}
                    >
                      {formatSocialAppName(appItem.app)} · {formatBytes(appItem.cleanable_bytes)}
                    </button>
                  ))}
                  {socialTierFilter !== 'all' ? (
                    <button
                      type="button"
                      onClick={() => setSocialTierFilter('all')}
                      className="rc-ghost-btn ml-1 px-2 py-1 text-[11px]"
                    >
                      清除等级筛选
                    </button>
                  ) : null}
                </div>
              ) : null}

              <section>
                <div className="rc-divider rc-num flex items-center justify-between border-b pb-2 text-xs font-semibold text-[var(--text-secondary)]">
                  <span>
                    可清理缓存与接收文件（{filteredSocialBuckets.length} 组 · 共{' '}
                    {filteredSocialBuckets.reduce((s, g) => s + g.entries.length, 0)} 条）
                  </span>
                </div>
                {filteredSocialBuckets.length === 0 ? (
                  <div className="py-8 text-center text-xs text-[var(--text-muted)]">
                    当前筛选条件下暂无可清理条目
                  </div>
                ) : (
                  <div className="rc-divider divide-y">
                    {filteredSocialBuckets.map((bucket) => {
                      const selectedCount = bucket.entries.reduce(
                        (acc, f) => acc + (selectedSocialPaths.has(f.path) ? 1 : 0),
                        0,
                      );
                      const allChecked =
                        bucket.entries.length > 0 && selectedCount === bucket.entries.length;
                      const indeterminate = selectedCount > 0 && !allChecked;
                      const expanded = expandedSocialGroups.has(bucket.key);
                      const limit = socialGroupLimits[bucket.key] ?? SOCIAL_GROUP_PAGE_SIZE;

                      return (
                        <div key={bucket.key} className="px-2 py-3">
                          <div className="flex flex-wrap items-center justify-between gap-3">
                            <div className="flex min-w-0 flex-1 items-center gap-2.5">
                              <input
                                type="checkbox"
                                checked={allChecked}
                                ref={(el) => {
                                  if (el) el.indeterminate = indeterminate;
                                }}
                                disabled={busy || bucket.entries.length === 0}
                                onChange={() => {
                                  const paths = bucket.entries.map((f) => f.path);
                                  setSelectedSocialPaths((prev) => {
                                    const isAllOn = paths.length > 0 && paths.every((p) => prev.has(p));
                                    const next = new Set(prev);
                                    for (const p of paths) {
                                      if (isAllOn) next.delete(p);
                                      else next.add(p);
                                    }
                                    return next;
                                  });
                                }}
                                className="h-4 w-4 shrink-0"
                              />
                              <button
                                type="button"
                                onClick={() => {
                                  setExpandedSocialGroups((prev) => {
                                    const next = new Set(prev);
                                    if (next.has(bucket.key)) next.delete(bucket.key);
                                    else next.add(bucket.key);
                                    return next;
                                  });
                                }}
                                className="flex min-w-0 flex-1 items-center gap-1.5 text-left"
                              >
                                {expanded ? (
                                  <ChevronDown
                                    className="h-3.5 w-3.5 shrink-0 text-[var(--text-muted)]"
                                    strokeWidth={1.65}
                                  />
                                ) : (
                                  <ChevronRight
                                    className="h-3.5 w-3.5 shrink-0 text-[var(--text-muted)]"
                                    strokeWidth={1.65}
                                  />
                                )}
                                <span className="truncate text-[13px] font-medium text-[var(--text-primary)]">
                                  {formatSocialAppName(bucket.app)} · {formatSocialCategory(bucket.category)}
                                </span>
                                <RiskBadge tier={bucket.highestRisk} />
                              </button>
                            </div>
                            <div className="rc-num shrink-0 text-right text-xs">
                              <span className="font-medium text-[var(--text-primary)]">
                                {formatBytes(bucket.totalBytes)}
                              </span>
                              <span className="ml-2 text-[11px] text-[var(--text-muted)]">
                                {selectedCount}/{bucket.entries.length}
                              </span>
                            </div>
                          </div>

                          {expanded ? (
                            <SocialExpandedGroupList
                              entries={bucket.entries}
                              selectedPaths={selectedSocialPaths}
                              limit={limit}
                              onToggleFile={handleToggleSocialFile}
                              onReveal={handleRevealPath}
                              onLoadMore={() => handleLoadMoreSocial(bucket.key)}
                            />
                          ) : null}
                        </div>
                      );
                    })}
                  </div>
                )}
              </section>

              {socialReport.locked_entries.length > 0 ? (
                <section ref={lockedSocialSectionRef}>
                  <div className="rc-divider flex items-center justify-between border-b pb-2">
                    <span className="rc-num text-xs font-semibold text-[var(--text-secondary)]">
                      聊天记录数据库（{socialReport.locked_entries.length}）
                    </span>
                    <ProtectedLockBadge label="已保护 · 不可清理" />
                  </div>
                  <div className="rc-divider divide-y">
                    {socialReport.locked_entries.map((entry) => (
                      <div
                        key={entry.path}
                        className="flex items-center justify-between gap-3 px-2 py-2.5 text-xs opacity-80"
                      >
                        <div className="min-w-0 flex-1">
                          <div className="font-medium text-[var(--text-secondary)]">
                            {formatSocialAppName(entry.app)} · {formatSocialCategory(entry.category)}
                          </div>
                          <div
                            className="truncate font-mono text-[11px] text-[var(--text-muted)]"
                            title={entry.path}
                          >
                            {entry.path}
                          </div>
                        </div>
                        <span className="rc-num shrink-0 text-[var(--text-muted)]">
                          {formatBytes(entry.size_bytes)}
                        </span>
                      </div>
                    ))}
                  </div>
                </section>
              ) : null}
            </div>
          )}
        </div>
      ) : null}

      {customCleanTab === 'registry' ? (
        <div className="space-y-4">
          <div className="rc-divider flex flex-wrap items-center justify-between gap-4 border-b pb-4">
            <div className="flex flex-wrap items-center gap-4">
              {REGISTRY_SCOPE_OPTIONS.map((scope) => (
                <label
                  key={scope.id}
                  className="flex cursor-pointer items-center gap-2 text-xs text-[var(--text-secondary)]"
                  title={scope.desc}
                >
                  <input
                    type="checkbox"
                    checked={selectedScopes.has(scope.id)}
                    onChange={() => {
                      setSelectedScopes((prev) => {
                        const next = new Set(prev);
                        if (next.has(scope.id)) next.delete(scope.id);
                        else next.add(scope.id);
                        return next;
                      });
                    }}
                    className="h-3.5 w-3.5"
                  />
                  <span>{scope.label}</span>
                </label>
              ))}
            </div>

            <div className="flex items-center gap-2">
              <button
                type="button"
                disabled={busy}
                onClick={() => void handleScanRegistry()}
                className="rc-btn-secondary inline-flex items-center gap-1.5 px-3 py-1.5 text-xs"
              >
                <RefreshCw className={`h-3.5 w-3.5 ${busy ? 'animate-spin' : ''}`} strokeWidth={1.65} />
                开始扫描
              </button>
              <button
                type="button"
                disabled={busy || !registryEntries || registryEntries.length === 0}
                onClick={handleSelectAllSafeRegistry}
                className="rc-ghost-btn px-2.5 py-1.5 text-xs"
              >
                全选安全项
              </button>
              <button
                type="button"
                disabled={busy || !appPaths || selectedRegEntries.length === 0}
                onClick={() => {
                  setCautionAck(false);
                  setConfirmState({ open: true, kind: 'registry', hasCaution: regHasCaution });
                }}
                className="rc-btn-primary rc-num px-3.5 py-1.5 text-xs"
              >
                备份并清理（{selectedRegEntries.length}）
              </button>
            </div>
          </div>

          <div className="flex items-center gap-2 text-[11px] text-[var(--badge-safe-fg)]">
            <ShieldCheck className="h-3.5 w-3.5 shrink-0" strokeWidth={1.65} />
            <span>清理前自动导出注册表备份文件（.reg）</span>
          </div>

          {regCleanReport ? (
            <div className="space-y-2">
              <div
                className={`px-4 py-2.5 text-xs ${
                  regCleanReport.failed_count > 0 ? 'rc-banner-warn' : 'rc-banner-safe'
                }`}
              >
                <span className="rc-num">
                  已清理 {regCleanReport.deleted_count} 条
                  {regCleanReport.failed_count > 0 ? `，失败 ${regCleanReport.failed_count} 条` : ''}
                  ，备份：
                </span>
                <span className="ml-1 break-all font-mono">{regCleanReport.backup_path}</span>
              </div>
              {regCleanReport.errors.length > 0 ? (
                <div className="rc-banner-warn space-y-1 px-4 py-2 text-[11px]">
                  <div className="font-semibold">失败明细：</div>
                  <ul className="rc-num max-h-24 list-inside list-disc space-y-0.5 overflow-y-auto">
                    {regCleanReport.errors.map((line, idx) => (
                      <li key={`${idx}-${line}`} className="break-all">
                        {sanitizeUserDetail(line, '该记录未能清理，请确认权限后重试')}
                      </li>
                    ))}
                  </ul>
                </div>
              ) : null}
            </div>
          ) : null}

          {!registryEntries ? (
            <EmptyState
              icon={<Database className="h-5 w-5" strokeWidth={1.65} />}
              title="检查失效注册表记录"
              description="仅扫描已卸载软件留下的无效记录，清理前强制备份。"
            />
          ) : registryEntries.length === 0 ? (
            <EmptyState
              icon={<CheckCircle2 className="h-5 w-5 text-[var(--dot-safe)]" strokeWidth={1.65} />}
              title="未发现失效注册表记录"
              description="当前范围状态良好。"
            />
          ) : (
            <div className="rc-divider divide-y">
              {registryEntries.map((entry) => {
                const key = registryKey(entry);
                const headline = extractOrphanHeadline(entry);
                return (
                  <div key={key} className="rc-row-hover px-2 py-3 text-xs">
                    <div className="flex items-start gap-2.5">
                      <input
                        type="checkbox"
                        checked={selectedRegKeys.has(key)}
                        onChange={() => {
                          setSelectedRegKeys((prev) => {
                            const next = new Set(prev);
                            if (next.has(key)) next.delete(key);
                            else next.add(key);
                            return next;
                          });
                        }}
                        className="mt-0.5 h-4 w-4 shrink-0"
                      />
                      <div className="min-w-0 flex-1 space-y-1">
                        <div className="flex flex-wrap items-center gap-2">
                          <span className="font-semibold text-[var(--text-primary)]">
                            {headline}
                          </span>
                          <span className="rc-badge-info rounded px-1.5 py-0.5 text-[10.5px] font-medium">
                            {entry.source_label_zh || '失效记录'}
                          </span>
                          <RiskBadge tier={entry.risk_tier} />
                        </div>
                        <p
                          className="truncate font-mono text-[11px] text-[var(--text-secondary)]"
                          title={entry.referenced_path}
                        >
                          缺失目标：{entry.referenced_path}
                        </p>
                        <details className="text-[11px] text-[var(--text-muted)]">
                          <summary className="cursor-pointer hover:text-[var(--text-primary)]">
                            查看技术详情
                          </summary>
                          <div className="mt-1 space-y-0.5 border-l border-[var(--border-subtle)] pl-2.5 font-mono text-[10.5px]">
                            <div>原因：{entry.reason_zh || '引用的目标程序或文件已不存在。'}</div>
                            <div className="break-all">
                              位置：{entry.hive.toUpperCase()} /{' '}
                              {entry.view === 'wow64_64' ? '64 位' : '32 位'} / {entry.subkey}
                            </div>
                            {entry.value_name ? (
                              <div className="break-all">值名称：{entry.value_name}</div>
                            ) : null}
                            <div className="break-all">
                              备份值：{formatBackupValue(entry.backup_value)}
                            </div>
                          </div>
                        </details>
                      </div>
                    </div>
                  </div>
                );
              })}
            </div>
          )}
        </div>
      ) : null}

      <ConfirmModal
        open={confirmState.open}
        title={
          confirmState.kind === 'registry'
            ? '确认备份并清理注册表'
            : strategy === 'dry_run'
              ? '确认执行预览'
              : '确认清理所选文件'
        }
        description={
          confirmState.kind === 'registry'
            ? `将先导出备份文件，再移除选中的 ${selectedRegEntries.length} 条记录。`
            : `当前方式：${DELETE_STRATEGY_LABELS[strategy]}。`
        }
        tone={
          confirmState.kind === 'registry' || strategy === 'permanent' || confirmState.hasCaution
            ? 'warning'
            : 'primary'
        }
        backupPath={
          confirmState.kind === 'registry'
            ? defaultBackupPath || '应用数据备份目录（自动创建）'
            : undefined
        }
        showLockedFileNotice={confirmState.kind !== 'registry'}
        requireAckText={
          confirmState.hasCaution ? '我已确认包含「谨慎清理」条目，确认继续执行' : undefined
        }
        ackChecked={cautionAck}
        onAckChange={setCautionAck}
        confirmLabel={confirmState.kind === 'registry' ? '自动备份并清理' : '确认执行'}
        onConfirm={() => void handleExecuteConfirm()}
        onCancel={() => {
          setConfirmState((prev) => ({ ...prev, open: false }));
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
        open={adminPromptOpen}
        title="需要管理员权限"
        description="清理部分系统级注册表记录需要管理员权限，是否开启管理员运行？"
        tone="primary"
        confirmLabel="开启管理员运行"
        onConfirm={() => {
          setAdminPromptOpen(false);
          void triggerRelaunchAsAdmin('enable-skip-uac');
        }}
        onCancel={() => setAdminPromptOpen(false)}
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

      {strategy === 'permanent' && customCleanTab !== 'registry' ? (
        <div className="rc-banner-warn flex items-center gap-2 px-3 py-2 text-[11px]">
          <AlertTriangle className="h-3.5 w-3.5 shrink-0" strokeWidth={1.65} />
          当前为彻底删除模式，删除后无法从回收站找回。
        </div>
      ) : null}
    </div>
  );
}
