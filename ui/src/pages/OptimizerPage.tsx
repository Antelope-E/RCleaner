import { useCallback, useEffect, useRef, useState } from 'react';
import { m } from 'motion/react';
import { AlertTriangle, Eye, EyeOff, Moon, RefreshCw, Sun } from 'lucide-react';
import {
  formatCoreError,
  listOptimizerApps,
  parseCoreError,
  setOptimizerAppExcluded,
  sleepOptimizerApp,
  wakeAllOptimizerApps,
  wakeOptimizerApp,
} from '../api/client';
import type { ImpactLevel, OptimizerAppViewCard } from '../api/types';
import { ConfirmModal } from '../components/ConfirmModal';
import { EmptyState, formatBytes } from '../components/EmptyState';
import {
  formatFriendlyAppName,
  IMPACT_LEVEL_LABELS,
  sanitizeUserDetail,
  SLEEPING_SOURCE_LABELS,
  STARTUP_SOURCE_LABELS,
} from '../i18n/labels';
import {
  invalidatePageCache,
  pushToast,
  triggerRelaunchAsAdmin,
  updatePageCache,
  useAppStore,
} from '../store/useAppStore';

type OptimizerTab = 'active' | 'sleeping' | 'excluded';

function ImpactDots({
  level,
  score,
  reasons,
  isSleeping = false,
}: {
  level: ImpactLevel;
  score?: number;
  reasons?: string[];
  isSleeping?: boolean;
}) {
  if (isSleeping) {
    return (
      <span
        className="inline-flex items-center gap-1.5 text-[11px] font-medium text-[var(--text-muted)]"
        title={reasons && reasons.length > 0 ? reasons.join(' · ') : '已暂停后台运行'}
      >
        <span className="h-1.5 w-1.5 rounded-full bg-[var(--dot-neutral)]" />
        <span>已暂停</span>
      </span>
    );
  }
  const filled = level === 'high' ? 3 : level === 'medium' ? 2 : 1;
  const dotColor =
    level === 'high' ? 'var(--dot-danger)' : level === 'medium' ? 'var(--dot-warn)' : 'var(--dot-safe)';
  const tooltipParts = [
    `影响等级：${IMPACT_LEVEL_LABELS[level]}${typeof score === 'number' ? `（${score} 分）` : ''}`,
    ...(reasons ?? []),
  ];
  return (
    <span
      className="inline-flex items-center gap-1.5 text-[11px] font-medium text-[var(--text-secondary)]"
      title={tooltipParts.join(' · ')}
    >
      <span className="flex items-center gap-1">
        {[0, 1, 2].map((idx) => (
          <span
            key={idx}
            className="h-1.5 w-1.5 rounded-full"
            style={{ backgroundColor: idx < filled ? dotColor : 'var(--bg-hover)' }}
          />
        ))}
      </span>
      <span>{IMPACT_LEVEL_LABELS[level]}</span>
    </span>
  );
}

function AppIcon({ card }: { card: OptimizerAppViewCard }) {
  const [broken, setBroken] = useState(false);
  const initial = (card.display_name.trim().charAt(0) || '?').toUpperCase();

  if (card.icon_data_url && !broken) {
    return (
      <img
        src={card.icon_data_url}
        alt={card.display_name}
        onError={() => setBroken(true)}
        className="h-8 w-8 shrink-0 rounded-lg border border-[var(--border-subtle)] bg-[var(--bg-subtle)] object-contain p-0.5"
      />
    );
  }
  return (
    <div className="rc-badge-info flex h-8 w-8 shrink-0 items-center justify-center rounded-lg text-xs font-semibold">
      {initial}
    </div>
  );
}

function extractErrorDetails(err: unknown): string[] {
  const payload = parseCoreError(err);
  if (!payload?.details) return [];
  const raw = payload.details.details;
  if (Array.isArray(raw)) {
    return raw
      .map((item) => sanitizeUserDetail(String(item), '部分项目操作未能完成，请重试'))
      .filter(Boolean);
  }
  if (typeof raw === 'string' && raw.trim()) {
    const clean = sanitizeUserDetail(raw, '部分项目操作未能完成，请重试');
    return clean ? [clean] : [];
  }
  if (typeof payload.details.reason === 'string' && payload.details.reason.trim()) {
    const clean = sanitizeUserDetail(payload.details.reason, '部分项目操作未能完成，请重试');
    return clean ? [clean] : [];
  }
  return [];
}

export function OptimizerPage() {
  const view = useAppStore((s) => s.pageCache.optimizerView);
  const [tab, setTab] = useState<OptimizerTab>('active');
  const [loading, setLoading] = useState(false);
  const [busyAppId, setBusyAppId] = useState<string | null>(null);
  const [wakingAll, setWakingAll] = useState(false);
  const [failureDetails, setFailureDetails] = useState<string[]>([]);
  const [adminPromptApp, setAdminPromptApp] = useState<string | null>(null);
  const attemptedRef = useRef(false);
  const mountedRef = useRef(true);

  useEffect(() => {
    mountedRef.current = true;
    return () => {
      mountedRef.current = false;
    };
  }, []);

  const loadView = useCallback(async (sampleProcesses = true) => {
    if (mountedRef.current) setLoading(true);
    try {
      const next = await listOptimizerApps(undefined, sampleProcesses);
      updatePageCache({ optimizerView: next });
    } catch (err) {
      const formatted = formatCoreError(err);
      pushToast('error', formatted.title, formatted.detail);
    } finally {
      if (mountedRef.current) setLoading(false);
    }
  }, []);

  useEffect(() => {
    if (view || attemptedRef.current) return;
    attemptedRef.current = true;
    void loadView(true);
  }, [view, loadView]);

  const handleSleep = async (card: OptimizerAppViewCard) => {
    if (busyAppId !== null || wakingAll) return;
    setBusyAppId(card.app_id);
    setFailureDetails([]);
    try {
      const report = await sleepOptimizerApp(card.app_id);
      if (report.failed_items.length > 0) {
        if (mountedRef.current) {
          setFailureDetails(
            report.failed_items.map(([id, msg]) => {
              const name = formatFriendlyAppName(id.split(':').pop() ?? id);
              return `${name}：${sanitizeUserDetail(msg, '未能暂停，请重试')}`;
            }),
          );
        }
        pushToast(
          'warning',
          `${card.display_name} 部分未能暂停`,
          `成功 ${report.slept_count} 项，失败 ${report.failed_items.length} 项。`,
        );
      } else {
        pushToast('success', `已暂停「${card.display_name}」`, `暂停 ${report.slept_count} 项。`);
      }
      invalidatePageCache(['startupItems']);
      await loadView(true);
    } catch (err) {
      if (parseCoreError(err)?.code === 'PERMISSION_DENIED') {
        if (mountedRef.current) {
          setAdminPromptApp(card.display_name);
        } else {
          pushToast('warning', '需要管理员权限', `操作「${card.display_name}」需要开启管理员运行。`);
        }
        return;
      }
      const details = extractErrorDetails(err);
      if (mountedRef.current && details.length > 0) setFailureDetails(details);
      const formatted = formatCoreError(err);
      pushToast('error', formatted.title, formatted.detail);
    } finally {
      if (mountedRef.current) setBusyAppId(null);
    }
  };

  const handleWake = async (card: OptimizerAppViewCard) => {
    if (busyAppId !== null || wakingAll) return;
    setBusyAppId(card.app_id);
    setFailureDetails([]);
    try {
      const report = await wakeOptimizerApp({
        appId: card.app_id,
        snapshotId: card.active_snapshot_id ?? undefined,
      });
      if (report.failed_count > 0) {
        if (mountedRef.current) {
          setFailureDetails(
            report.outcomes
              .filter((o) => !o.succeeded)
              .map((o) => {
                const name = formatFriendlyAppName(o.item_id.split(':').pop() ?? o.item_id);
                return `${name}：${sanitizeUserDetail(o.error ?? '恢复失败', '恢复失败，请重试')}`;
              }),
          );
        }
        pushToast(
          'error',
          `${card.display_name} 部分恢复失败`,
          `已恢复 ${report.restored_count} 项，失败 ${report.failed_count} 项。`,
        );
      } else {
        pushToast('success', `已恢复「${card.display_name}」`, `恢复 ${report.restored_count} 项。`);
      }
      invalidatePageCache(['startupItems']);
      await loadView(true);
    } catch (err) {
      if (parseCoreError(err)?.code === 'PERMISSION_DENIED') {
        if (mountedRef.current) {
          setAdminPromptApp(card.display_name);
        } else {
          pushToast('warning', '需要管理员权限', `操作「${card.display_name}」需要开启管理员运行。`);
        }
        return;
      }
      const details = extractErrorDetails(err);
      if (mountedRef.current && details.length > 0) setFailureDetails(details);
      const formatted = formatCoreError(err);
      pushToast('error', formatted.title, formatted.detail);
    } finally {
      if (mountedRef.current) setBusyAppId(null);
    }
  };

  const handleWakeAll = async () => {
    if (busyAppId !== null || wakingAll) return;
    setWakingAll(true);
    setFailureDetails([]);
    try {
      const reports = await wakeAllOptimizerApps();
      const restoredTotal = reports.reduce((s, r) => s + r.restored_count, 0);
      const failedTotal = reports.reduce((s, r) => s + r.failed_count, 0);
      if (failedTotal > 0) {
        if (mountedRef.current) {
          const lines: string[] = [];
          for (const r of reports) {
            for (const o of r.outcomes) {
              if (!o.succeeded) {
                const name = formatFriendlyAppName(o.item_id.split(':').pop() ?? o.item_id);
                lines.push(`${name}：${sanitizeUserDetail(o.error ?? '恢复失败', '恢复失败，请重试')}`);
              }
            }
          }
          setFailureDetails(lines);
        }
        pushToast('warning', '部分应用未完全恢复', `成功 ${restoredTotal} 项，失败 ${failedTotal} 项。`);
      } else {
        pushToast('success', '已全部恢复', `恢复 ${restoredTotal} 项。`);
      }
      invalidatePageCache(['startupItems']);
      await loadView(true);
    } catch (err) {
      if (parseCoreError(err)?.code === 'PERMISSION_DENIED') {
        if (mountedRef.current) {
          setAdminPromptApp('全部已暂停应用');
        } else {
          pushToast('warning', '需要管理员权限', '全部恢复需要开启管理员运行。');
        }
        return;
      }
      const details = extractErrorDetails(err);
      if (mountedRef.current && details.length > 0) setFailureDetails(details);
      const formatted = formatCoreError(err);
      pushToast('error', formatted.title, formatted.detail);
    } finally {
      if (mountedRef.current) setWakingAll(false);
    }
  };

  const handleToggleExcluded = async (card: OptimizerAppViewCard, excluded: boolean) => {
    if (busyAppId !== null || wakingAll) return;
    setBusyAppId(card.app_id);
    try {
      await setOptimizerAppExcluded(card.app_id, excluded);
      pushToast('info', excluded ? `已排除「${card.display_name}」` : `已恢复显示「${card.display_name}」`);
      invalidatePageCache(['startupItems']);
      await loadView(false);
    } catch (err) {
      const formatted = formatCoreError(err);
      pushToast('error', formatted.title, formatted.detail);
    } finally {
      if (mountedRef.current) setBusyAppId(null);
    }
  };

  const activeList = view?.active ?? [];
  const sleepingList = view?.sleeping ?? [];
  const excludedList = view?.excluded ?? [];
  const currentList =
    tab === 'active' ? activeList : tab === 'sleeping' ? sleepingList : excludedList;

  return (
    <div className="mx-auto max-w-[980px] space-y-4">
      <div className="flex flex-wrap items-end justify-between gap-3">
        <div>
          <h1 className="text-[18px] font-semibold tracking-tight text-[var(--text-primary)]">
            性能优化
          </h1>
          <p className="mt-0.5 text-xs text-[var(--text-muted)]">暂停非必要后台自启并随时恢复</p>
        </div>

        <div className="flex items-center gap-2">
          <button
            type="button"
            disabled={loading || wakingAll}
            onClick={() => void loadView(true)}
            className="rc-ghost-btn inline-flex items-center gap-1.5 px-3 py-1.5 text-xs"
          >
            <RefreshCw className={`h-3.5 w-3.5 ${loading ? 'animate-spin' : ''}`} strokeWidth={1.65} />
            刷新
          </button>
          <button
            type="button"
            disabled={loading || wakingAll || busyAppId !== null || sleepingList.length === 0}
            onClick={() => void handleWakeAll()}
            className="rc-btn-primary inline-flex items-center gap-1.5 px-3.5 py-1.5 text-xs"
          >
            <Sun className="h-3.5 w-3.5" strokeWidth={1.65} />
            全部恢复
          </button>
        </div>
      </div>

      {/* Sliding tab underline */}
      <div className="rc-divider flex flex-wrap gap-5 border-b">
        {(
          [
            { id: 'active', label: `活跃应用 (${activeList.length})` },
            { id: 'sleeping', label: `已暂停 (${sleepingList.length})` },
            { id: 'excluded', label: `已排除 (${excludedList.length})` },
          ] as const
        ).map((item) => {
          const active = tab === item.id;
          return (
            <button
              key={item.id}
              type="button"
              onClick={() => setTab(item.id)}
              className={`rc-num relative pb-2.5 text-xs font-medium transition-colors ${
                active
                  ? 'text-[var(--text-primary)]'
                  : 'text-[var(--text-muted)] hover:text-[var(--text-primary)]'
              }`}
            >
              {item.label}
              {active ? (
                <m.div
                  layoutId="optimizer-tab"
                  transition={{ duration: 0.18, ease: [0.22, 1, 0.36, 1] }}
                  className="absolute right-0 bottom-0 left-0 h-[2px] rounded-full bg-[var(--accent)]"
                />
              ) : null}
            </button>
          );
        })}
      </div>

      {failureDetails.length > 0 ? (
        <div className="rc-banner-danger px-4 py-3 text-xs">
          <div className="flex items-center gap-1.5 font-semibold">
            <AlertTriangle className="h-4 w-4 shrink-0" strokeWidth={1.65} />
            部分项目操作未完成
          </div>
          <ul className="mt-1 max-h-28 list-inside list-disc space-y-0.5 overflow-y-auto text-[11px]">
            {failureDetails.map((line, idx) => (
              <li key={`${idx}-${line}`} className="break-all">
                {sanitizeUserDetail(line, '部分项目操作未能完成，请重试')}
              </li>
            ))}
          </ul>
        </div>
      ) : null}

      {loading && !view ? (
        <div className="py-12 text-center text-xs text-[var(--text-muted)]">
          正在识别可控后台应用…
        </div>
      ) : currentList.length === 0 ? (
        <EmptyState
          icon={
            tab === 'sleeping' ? (
              <Moon className="h-5 w-5" strokeWidth={1.65} />
            ) : (
              <EyeOff className="h-5 w-5" strokeWidth={1.65} />
            )
          }
          title={
            tab === 'active'
              ? '暂无待优化的后台应用'
              : tab === 'sleeping'
                ? '当前没有已暂停应用'
                : '暂无已排除应用'
          }
          description={
            tab === 'active'
              ? '系统核心组件已自动排除。'
              : tab === 'sleeping'
                ? '本工具暂停及外部停用的应用将显示于此。'
                : '可在此恢复不想被暂停管理的应用。'
          }
        />
      ) : (
        <m.div
          key={tab}
          initial={{ opacity: 0, y: 4 }}
          animate={{ opacity: 1, y: 0 }}
          transition={{ duration: 0.14, ease: [0.22, 1, 0.36, 1] }}
          className="space-y-1"
        >
          {currentList.map((card) => {
            const isRowBusy = busyAppId === card.app_id;
            const anyRowBusy = busyAppId !== null || wakingAll;
            const isManualOnly = tab === 'active' && Boolean(card.manual_only_services);
            const statusLine =
              tab === 'sleeping'
                ? `${card.total_item_count} 项已停用后台项`
                : isManualOnly
                  ? `${card.total_item_count} 项按需后台服务（手动）`
                  : card.running_process_count > 0
                    ? `${card.total_item_count} 项运行中后台项 · 占用 ${formatBytes(card.working_set_bytes)}`
                    : `${card.total_item_count} 项已启用后台项`;
            const sleepSource = card.sleeping_source ?? 'r_cleaner';
            return (
              <div key={card.app_id} className="rc-row-hover rounded-lg px-3 py-3">
                <div className="flex flex-wrap items-center justify-between gap-3">
                  <div className="flex min-w-0 flex-1 items-center gap-3">
                    <AppIcon card={card} />
                    <div className="min-w-0 flex-1">
                      <div className="flex flex-wrap items-center gap-2.5">
                        <span
                          className="truncate text-[13.5px] font-medium text-[var(--text-primary)]"
                          title={card.display_name}
                        >
                          {card.display_name}
                        </span>
                        <ImpactDots
                          level={card.impact_level}
                          score={card.impact_score}
                          reasons={card.impact_reasons}
                          isSleeping={tab === 'sleeping'}
                        />
                        {tab === 'sleeping' ? (
                          <span
                            className={`inline-flex items-center gap-1.5 text-[11px] font-medium ${
                              sleepSource === 'r_cleaner'
                                ? 'text-[var(--badge-info-fg)]'
                                : 'text-[var(--text-muted)]'
                            }`}
                          >
                            <span
                              className="h-1.5 w-1.5 rounded-full"
                              style={{
                                backgroundColor:
                                  sleepSource === 'r_cleaner' ? 'var(--dot-info)' : 'var(--dot-neutral)',
                              }}
                            />
                            {SLEEPING_SOURCE_LABELS[sleepSource]}
                          </span>
                        ) : null}
                      </div>
                      <div
                        className="rc-num mt-0.5 text-[11.5px] text-[var(--text-muted)]"
                        title={
                          isManualOnly
                            ? '暂停后将暂禁该服务，恢复后自动还原为手动'
                            : undefined
                        }
                      >
                        {statusLine}
                        {tab !== 'sleeping' && card.impact_reasons && card.impact_reasons.length > 0
                          ? ` · ${card.impact_reasons.slice(0, 3).join(' · ')}`
                          : ''}
                      </div>
                    </div>
                  </div>

                  <div className="flex shrink-0 items-center gap-1.5">
                    {tab === 'active' ? (
                      <>
                        <button
                          type="button"
                          disabled={anyRowBusy}
                          onClick={() => void handleToggleExcluded(card, true)}
                          className="rc-ghost-btn inline-flex items-center gap-1 px-2.5 py-1.5 text-xs"
                        >
                          <EyeOff className="h-3.5 w-3.5" strokeWidth={1.65} />
                          排除
                        </button>
                        <button
                          type="button"
                          disabled={anyRowBusy}
                          onClick={() => void handleSleep(card)}
                          className="rc-btn-secondary inline-flex items-center gap-1.5 px-3 py-1.5 text-xs"
                        >
                          <Moon className="h-3.5 w-3.5" strokeWidth={1.65} />
                          {isRowBusy ? '处理中…' : '暂停后台'}
                        </button>
                      </>
                    ) : tab === 'sleeping' ? (
                      <button
                        type="button"
                        disabled={anyRowBusy}
                        onClick={() => void handleWake(card)}
                        className="rc-btn-secondary inline-flex items-center gap-1.5 px-3 py-1.5 text-xs"
                      >
                        <Sun className="h-3.5 w-3.5" strokeWidth={1.65} />
                        {isRowBusy ? '恢复中…' : '恢复'}
                      </button>
                    ) : (
                      <button
                        type="button"
                        disabled={anyRowBusy}
                        onClick={() => void handleToggleExcluded(card, false)}
                        className="rc-btn-secondary inline-flex items-center gap-1.5 px-3 py-1.5 text-xs"
                      >
                        <Eye className="h-3.5 w-3.5" strokeWidth={1.65} />
                        恢复显示
                      </button>
                    )}
                  </div>
                </div>

                {card.background_items.length > 0 ? (
                  <details className="mt-2 ml-11">
                    <summary className="rc-num cursor-pointer text-[11px] text-[var(--text-muted)] hover:text-[var(--text-primary)]">
                      关联后台项（{card.background_items.length}）
                    </summary>
                    <div className="mt-1.5 space-y-1 border-l border-[var(--border-subtle)] pl-3">
                      {card.background_items.map((bg) => (
                        <div
                          key={bg.id}
                          className="flex items-center justify-between gap-3 text-[11px]"
                        >
                          <div className="min-w-0 flex-1">
                            <span className="font-medium text-[var(--text-secondary)]">
                              {formatFriendlyAppName(bg.name)}
                            </span>
                            <span className="ml-2 text-[var(--text-muted)]">
                              {STARTUP_SOURCE_LABELS[bg.source]}
                            </span>
                          </div>
                          <span
                            className={`shrink-0 text-[11px] ${
                              bg.enabled ? 'text-[var(--badge-safe-fg)]' : 'text-[var(--text-muted)]'
                            }`}
                          >
                            {bg.enabled ? '已启用' : '已停用'}
                          </span>
                        </div>
                      ))}
                    </div>
                  </details>
                ) : null}
              </div>
            );
          })}
        </m.div>
      )}

      <ConfirmModal
        open={Boolean(adminPromptApp)}
        title="需要管理员权限"
        description={
          adminPromptApp
            ? `操作「${adminPromptApp}」需要修改系统服务或计划任务，是否立即开启管理员运行？`
            : ''
        }
        tone="primary"
        confirmLabel="开启管理员运行"
        onConfirm={() => {
          setAdminPromptApp(null);
          void triggerRelaunchAsAdmin('enable-skip-uac');
        }}
        onCancel={() => setAdminPromptApp(null)}
      />
    </div>
  );
}
