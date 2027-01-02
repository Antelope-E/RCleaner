import { useCallback, useEffect, useRef, useState } from 'react';
import { ChevronDown, ChevronRight, Download, Loader2, RefreshCw, StopCircle } from 'lucide-react';
import {
  formatCoreError,
  listWingetUpgrades,
  runWingetBatchUpgrades,
} from '../api/client';
import type { BatchUpgradeReport, WinGetUpgradeItem, WinGetUpgradeReport } from '../api/types';
import { ConfirmModal } from '../components/ConfirmModal';
import { EmptyState, formatElapsedMmSs, formatStageLabel } from '../components/EmptyState';
import { UpgradeStatusBadge } from '../components/RiskBadge';
import { sanitizeUserDetail } from '../i18n/labels';
import {
  cancelLaneTask,
  invalidatePageCache,
  pushToast,
  runTrackedTask,
  setUpdaterSilent,
  updatePageCache,
  useAppStore,
  useHasLaneTask,
  useLaneTask,
} from '../store/useAppStore';

let activeCheckPromise: Promise<WinGetUpgradeReport> | null = null;
let checkReqSeq = 0;

function UpdateAppIcon({ item }: { item: WinGetUpgradeItem }) {
  const [broken, setBroken] = useState(false);
  const initial = (item.name.trim().charAt(0) || '?').toUpperCase();

  if (item.icon_data_url && !broken) {
    return (
      <img
        src={item.icon_data_url}
        alt={item.name}
        onError={() => setBroken(true)}
        className="h-6 w-6 shrink-0 rounded-md border border-[var(--border-subtle)] bg-[var(--bg-subtle)] object-contain p-0.5"
      />
    );
  }
  return (
    <div className="rc-badge-info flex h-6 w-6 shrink-0 items-center justify-center rounded-md text-[10.5px] font-semibold">
      {initial}
    </div>
  );
}

/** Isolated leaf subscriber so live streaming upgrade output never re-renders the table. */
function UpdaterLiveProgress() {
  const pkgTask = useLaneTask('pkg_ops');
  const silent = useAppStore((s) => s.updaterSilent);
  const [logsOpen, setLogsOpen] = useState(false);
  const [nowMs, setNowMs] = useState(() => Date.now());
  const logContainerRef = useRef<HTMLDivElement | null>(null);
  const autoScrollRef = useRef(true);
  const isUpdaterTask = Boolean(pkgTask && pkgTask.owner === 'updater');
  const startedAt = isUpdaterTask && pkgTask ? pkgTask.startedAt : null;
  const logSeq = isUpdaterTask && pkgTask ? pkgTask.logSeq : 0;

  useEffect(() => {
    if (startedAt === null) return;
    setNowMs(Date.now());
    const timer = window.setInterval(() => setNowMs(Date.now()), 1000);
    return () => window.clearInterval(timer);
  }, [startedAt]);

  useEffect(() => {
    if (logsOpen) {
      autoScrollRef.current = true;
    }
  }, [logsOpen]);

  useEffect(() => {
    if (!logsOpen || !autoScrollRef.current || logSeq === 0) return;
    const el = logContainerRef.current;
    if (el) {
      el.scrollTop = el.scrollHeight;
    }
  }, [logsOpen, logSeq]);

  const handleLogScroll = () => {
    const el = logContainerRef.current;
    if (!el) return;
    const distanceFromBottom = el.scrollHeight - el.scrollTop - el.clientHeight;
    autoScrollRef.current = distanceFromBottom <= 24;
  };

  if (!pkgTask || pkgTask.owner !== 'updater' || startedAt === null) {
    return null;
  }

  const ratio =
    pkgTask.totalEstimate && pkgTask.totalEstimate > 0
      ? Math.min(1, Math.max(0, pkgTask.processed / pkgTask.totalEstimate))
      : null;
  const percent = ratio !== null ? Math.round(ratio * 100) : null;
  const statusLine = pkgTask.currentItem || pkgTask.message || formatStageLabel(pkgTask.stage);

  return (
    <section className="rc-card space-y-2.5 p-4">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div className="flex min-w-0 flex-1 items-center gap-2 text-xs">
          <Loader2
            className="h-4 w-4 shrink-0 animate-spin text-[var(--accent)]"
            strokeWidth={1.75}
          />
          <span className="truncate font-medium text-[var(--text-primary)]" title={statusLine}>
            {statusLine}
          </span>
        </div>

        <div className="flex shrink-0 items-center gap-2.5">
          <span className="rc-num text-[11px] text-[var(--text-muted)]">
            已耗时 {formatElapsedMmSs(startedAt, nowMs)}
          </span>
          <span className="rc-num text-[11px] text-[var(--text-secondary)]">
            {pkgTask.totalEstimate
              ? `${pkgTask.processed} / ${pkgTask.totalEstimate}`
              : `已处理 ${pkgTask.processed}`}
            {percent !== null ? ` (${percent}%)` : ''}
          </span>
          <button
            type="button"
            disabled={pkgTask.cancelling}
            onClick={() => void cancelLaneTask('pkg_ops')}
            className="rc-ghost-btn inline-flex items-center gap-1 px-2 py-1 text-[11px] text-[var(--badge-danger-fg)]"
          >
            <StopCircle className="h-3.5 w-3.5" strokeWidth={1.65} />
            {pkgTask.cancelling ? '正在取消…' : '取消'}
          </button>
        </div>
      </div>

      {!silent ? (
        <div className="rc-banner-info px-3 py-1.5 text-[11px]">
          如弹出官方安装窗口或系统权限确认提示，请按提示完成
        </div>
      ) : null}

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

      <div className="flex items-center justify-between pt-0.5">
        <button
          type="button"
          onClick={() => setLogsOpen((prev) => !prev)}
          className="rc-ghost-btn inline-flex items-center gap-1 px-2 py-0.5 text-[11px] text-[var(--text-secondary)]"
        >
          {logsOpen ? (
            <ChevronDown className="h-3 w-3" strokeWidth={1.65} />
          ) : (
            <ChevronRight className="h-3 w-3" strokeWidth={1.65} />
          )}
          <span className="rc-num">
            查看实时输出{pkgTask.logs.length > 0 ? ` (${pkgTask.logs.length})` : ''}
          </span>
        </button>
      </div>

      {logsOpen ? (
        <div
          ref={logContainerRef}
          onScroll={handleLogScroll}
          className="rc-card-subtle rc-num max-h-44 overflow-y-auto px-3 py-2 text-[11px] text-[var(--text-secondary)]"
        >
          {pkgTask.logs.length === 0 ? (
            <div className="text-[var(--text-muted)]">正在等待安装程序输出…</div>
          ) : (
            pkgTask.logs.map((line, idx) => (
              <div key={`${idx}-${line}`} className="break-all py-0.5 leading-snug">
                {line}
              </div>
            ))
          )}
        </div>
      ) : null}
    </section>
  );
}

export function UpdaterPage() {
  const pkgBusy = useHasLaneTask('pkg_ops');
  const report = useAppStore((s) => s.pageCache.wingetReport);
  const silent = useAppStore((s) => s.updaterSilent);
  const [loading, setLoading] = useState(() => Boolean(activeCheckPromise));
  const [selectedIds, setSelectedIds] = useState<Set<string>>(
    () => new Set(report?.items.map((i) => i.id) ?? []),
  );
  const [confirmOpen, setConfirmOpen] = useState(false);
  const [upgradeReport, setUpgradeReport] = useState<BatchUpgradeReport | null>(null);
  const attemptedRef = useRef(false);
  const mountedRef = useRef(true);
  const recheckTimerRef = useRef<number | null>(null);

  const clearRecheckTimer = useCallback(() => {
    if (recheckTimerRef.current !== null) {
      window.clearTimeout(recheckTimerRef.current);
      recheckTimerRef.current = null;
    }
  }, []);

  useEffect(() => {
    mountedRef.current = true;
    return () => {
      mountedRef.current = false;
      clearRecheckTimer();
    };
  }, [clearRecheckTimer]);

  const handleCheck = useCallback(async (quiet = false) => {
    clearRecheckTimer();
    const seq = ++checkReqSeq;
    const localTaskId = `winget-list-${Date.now()}-${seq}`;
    if (mountedRef.current) {
      setLoading(true);
      setUpgradeReport(null);
    }
    const promise = listWingetUpgrades(localTaskId);
    activeCheckPromise = promise;
    try {
      const res = await promise;
      if (seq !== checkReqSeq) return;
      updatePageCache({ wingetReport: res });
      if (mountedRef.current) {
        setSelectedIds(new Set(res.items.map((i) => i.id)));
      }
      if (!quiet) {
        pushToast('success', '检查完成', `发现 ${res.items.length} 款可升级软件。`);
      }
    } catch (err) {
      if (seq !== checkReqSeq) return;
      const formatted = formatCoreError(err);
      if (formatted.code !== 'CANCELLED') {
        pushToast('error', formatted.title, formatted.detail);
      }
    } finally {
      if (activeCheckPromise === promise) {
        activeCheckPromise = null;
      }
      if (mountedRef.current && seq === checkReqSeq) {
        setLoading(false);
      }
    }
  }, [clearRecheckTimer]);

  useEffect(() => {
    if (report || pkgBusy || activeCheckPromise || attemptedRef.current) return;
    attemptedRef.current = true;
    void handleCheck(true);
  }, [report, pkgBusy, handleCheck]);

  const handleUpgrade = async () => {
    clearRecheckTimer();
    const ids = Array.from(selectedIds);
    if (ids.length === 0) return;
    setConfirmOpen(false);
    const res = await runTrackedTask(
      '批量升级软件',
      'win_get_batch_upgrade',
      (taskId) => runWingetBatchUpgrades(taskId, ids, silent),
      { lane: 'pkg_ops', owner: 'updater' },
    );
    if (!res) return;
    if (mountedRef.current) setUpgradeReport(res);

    const succeededIds = new Set(
      res.outcomes.filter((o) => o.status === 'succeeded').map((o) => o.package_id),
    );
    if (succeededIds.size > 0) {
      updatePageCache((prev) =>
        prev.wingetReport
          ? {
              wingetReport: {
                ...prev.wingetReport,
                items: prev.wingetReport.items.filter((item) => !succeededIds.has(item.id)),
              },
            }
          : {},
      );
      if (mountedRef.current) {
        setSelectedIds((prev) => {
          const next = new Set(prev);
          for (const sid of succeededIds) next.delete(sid);
          return next;
        });
      }
      invalidatePageCache(['installedApps', 'startupItems', 'optimizerView']);

      clearRecheckTimer();
      const recheckSeq = ++checkReqSeq;
      recheckTimerRef.current = window.setTimeout(() => {
        recheckTimerRef.current = null;
        const recheckTid = `winget-recheck-${Date.now()}-${recheckSeq}`;
        const promise = listWingetUpgrades(recheckTid);
        activeCheckPromise = promise;
        void promise
          .then((fresh) => {
            if (recheckSeq !== checkReqSeq) return;
            updatePageCache({ wingetReport: fresh });
            if (mountedRef.current) {
              const freshIds = new Set(fresh.items.map((i) => i.id));
              setSelectedIds((prev) => {
                const next = new Set<string>();
                for (const id of prev) {
                  if (freshIds.has(id)) next.add(id);
                }
                return next;
              });
            }
          })
          .catch(() => {
            // Keep immediately deducted list intact on silent recheck failure.
          })
          .finally(() => {
            if (activeCheckPromise === promise) {
              activeCheckPromise = null;
            }
          });
      }, 1500);
    }

    pushToast(
      res.failed_count > 0 ? 'warning' : 'success',
      '升级已结束',
      `成功 ${res.succeeded_count}，失败 ${res.failed_count}，跳过 ${res.skipped_count}，取消 ${res.cancelled_count}。`,
    );
  };

  const busy = pkgBusy || loading;
  const suppressedCount = report?.suppressed_up_to_date_count ?? 0;

  return (
    <div className="mx-auto max-w-[980px] space-y-4">
      <div className="rc-divider flex flex-wrap items-end justify-between gap-3 border-b pb-4">
        <div>
          <h1 className="text-[18px] font-semibold tracking-tight text-[var(--text-primary)]">
            软件更新
          </h1>
          <p className="mt-0.5 text-xs text-[var(--text-muted)]">检测并批量升级桌面软件</p>
        </div>

        <div className="flex flex-wrap items-center gap-3">
          <div
            title="关闭时显示软件官方安装向导，开启后尝试后台自动安装"
            className="inline-flex items-center gap-2 text-xs text-[var(--text-secondary)]"
          >
            <span>静默安装</span>
            <button
              type="button"
              role="switch"
              aria-checked={silent}
              aria-label="静默安装"
              disabled={busy}
              onClick={() => setUpdaterSilent(!silent)}
              className={`relative inline-flex h-[18px] w-8 shrink-0 items-center rounded-full transition-colors disabled:opacity-50 ${
                silent
                  ? 'bg-[var(--toggle-on)]'
                  : 'bg-[var(--bg-hover)] ring-1 ring-[var(--border-strong)]'
              }`}
            >
              <span
                className={`inline-block h-3 w-3 transform rounded-full bg-[var(--switch-thumb)] shadow transition-transform ${
                  silent ? 'translate-x-4' : 'translate-x-0.5'
                }`}
              />
            </button>
          </div>
          <button
            type="button"
            disabled={busy}
            onClick={() => void handleCheck()}
            className="rc-btn-secondary inline-flex items-center gap-1.5 px-3 py-1.5 text-xs"
          >
            <RefreshCw className={`h-3.5 w-3.5 ${loading ? 'animate-spin' : ''}`} strokeWidth={1.65} />
            {report ? '重新检查' : '检查更新'}
          </button>
          <button
            type="button"
            disabled={busy || selectedIds.size === 0}
            onClick={() => setConfirmOpen(true)}
            className="rc-btn-primary rc-num px-4 py-1.5 text-xs"
          >
            升级所选（{selectedIds.size}）
          </button>
        </div>
      </div>

      <UpdaterLiveProgress />

      {report && suppressedCount > 0 ? (
        <div className="rc-banner-info rc-num px-4 py-2 text-xs">
          已自动过滤 {suppressedCount} 款本机已是最新版的软件
        </div>
      ) : null}

      {upgradeReport ? (
        <section className="rc-divider space-y-2 border-b pb-4">
          <div className="rc-num text-xs font-semibold text-[var(--text-primary)]">
            成功 {upgradeReport.succeeded_count} · 失败 {upgradeReport.failed_count} · 跳过{' '}
            {upgradeReport.skipped_count} · 取消 {upgradeReport.cancelled_count}
          </div>
          <div className="rc-divider divide-y">
            {upgradeReport.outcomes.map((o) => (
              <div key={o.package_id} className="flex items-center justify-between gap-2 py-1.5 text-[11px]">
                <span className="truncate font-mono text-[var(--text-secondary)]">{o.package_id}</span>
                <div className="flex shrink-0 items-center gap-3">
                  <span className="text-[var(--text-muted)]">
                    {o.detail ? sanitizeUserDetail(o.detail, '升级未完成，请检查网络或手动安装') : ''}
                  </span>
                  <UpgradeStatusBadge status={o.status} />
                </div>
              </div>
            ))}
          </div>
        </section>
      ) : null}

      {!report ? (
        <EmptyState
          icon={<Download className="h-5 w-5" strokeWidth={1.65} />}
          title="尚未检查可用软件更新"
          description="点击检查更新获取最新版本列表。"
        />
      ) : report.items.length === 0 ? (
        <EmptyState
          icon={<Download className="h-5 w-5 text-[var(--dot-safe)]" strokeWidth={1.65} />}
          title="软件均已是最新版本"
          description="暂未发现可用更新。"
        />
      ) : (
        <table className="w-full table-fixed border-collapse text-left text-xs">
          <thead className="rc-divider border-b text-[11px] font-medium text-[var(--text-muted)]">
            <tr>
              <th className="w-10 px-2 py-2">
                <input
                  type="checkbox"
                  disabled={busy}
                  checked={report.items.length > 0 && selectedIds.size === report.items.length}
                  onChange={() => {
                    if (selectedIds.size === report.items.length) setSelectedIds(new Set());
                    else setSelectedIds(new Set(report.items.map((i) => i.id)));
                  }}
                  className="h-3.5 w-3.5"
                />
              </th>
              <th className="w-[46%] px-2 py-2">软件名称</th>
              <th
                className="w-[27%] px-2 py-2"
                title="优先以系统安装记录为准，并结合主程序版本复核"
              >
                当前版本
              </th>
              <th className="w-[21%] px-2 py-2">最新版本</th>
            </tr>
          </thead>
          <tbody className="rc-divider divide-y">
            {report.items.map((item) => (
              <tr key={item.id} className="rc-row-hover">
                <td className="px-2 py-2.5">
                  <input
                    type="checkbox"
                    disabled={busy}
                    checked={selectedIds.has(item.id)}
                    onChange={() => {
                      setSelectedIds((prev) => {
                        const next = new Set(prev);
                        if (next.has(item.id)) next.delete(item.id);
                        else next.add(item.id);
                        return next;
                      });
                    }}
                    className="h-3.5 w-3.5"
                  />
                </td>
                <td className="min-w-0 px-2 py-2.5">
                  <div className="flex min-w-0 items-center gap-2.5">
                    <UpdateAppIcon item={item} />
                    <span className="truncate font-medium text-[var(--text-primary)]" title={item.name}>
                      {item.name}
                    </span>
                  </div>
                </td>
                <td className="rc-num min-w-0 px-2 py-2.5 font-mono text-[11px] text-[var(--text-muted)]">
                  {item.detected_real_version ? (
                    <div
                      className="min-w-0"
                      title={
                        item.version_mismatch_note ??
                        `主程序实际版本为 ${item.detected_real_version}（系统登记为 ${item.current_version}）`
                      }
                    >
                      <div className="truncate font-medium text-[var(--text-primary)]">
                        {item.detected_real_version}
                      </div>
                      <div className="truncate font-sans text-[10px] text-[var(--text-muted)]">
                        系统登记 {item.current_version}
                      </div>
                    </div>
                  ) : (
                    <span className="block truncate">{item.current_version}</span>
                  )}
                </td>
                <td className="rc-num truncate px-2 py-2.5 font-mono text-[11px] font-medium text-[var(--badge-safe-fg)]">
                  {item.available_version}
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      )}

      <ConfirmModal
        open={confirmOpen}
        title="确认批量升级软件"
        description={`将逐个升级选中的 ${selectedIds.size} 款软件（当前模式：${
          silent ? '静默安装' : '显示官方安装向导'
        }）。`}
        tone="primary"
        confirmLabel="开始升级"
        onConfirm={() => void handleUpgrade()}
        onCancel={() => setConfirmOpen(false)}
      />
    </div>
  );
}
