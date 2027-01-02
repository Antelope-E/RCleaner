import { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import {
  AlertTriangle,
  Camera,
  Copy,
  HardDrive,
  Info,
  Loader2,
  RefreshCw,
  ShieldAlert,
} from 'lucide-react';
import {
  formatCoreError,
  formatDiskHealthTextReport,
  recordDiskHealthSnapshot,
  setDiskTbwBudget,
} from '../api/client';
import type {
  DiskBusKind,
  DiskHealthLevel,
  DiskHealthTelemetryStatus,
  NvmeCriticalWarnings,
  PhysicalDiskHealth,
  SmartAttributeStatus,
} from '../api/types';
import {
  copyToClipboard,
  EmptyState,
  formatBytes,
  formatUnixTimestamp,
} from '../components/EmptyState';
import {
  pushToast,
  triggerRelaunchAsAdmin,
  updatePageCache,
  useAppStore,
} from '../store/useAppStore';

type BusyAction = 'refresh' | 'snapshot' | 'copy' | 'note' | null;
type BadgeTone = 'safe' | 'warn' | 'danger' | 'neutral';

interface BadgeMeta {
  label: string;
  bg: string;
  fg: string;
  border: string;
  dot: string;
}

const BADGE_TONES: Record<BadgeTone, Omit<BadgeMeta, 'label'>> = {
  safe: {
    bg: 'var(--badge-safe-bg)',
    fg: 'var(--badge-safe-fg)',
    border: 'var(--badge-safe-border)',
    dot: 'var(--dot-safe)',
  },
  warn: {
    bg: 'var(--badge-warn-bg)',
    fg: 'var(--badge-warn-fg)',
    border: 'var(--badge-warn-border)',
    dot: 'var(--dot-warn)',
  },
  danger: {
    bg: 'var(--badge-danger-bg)',
    fg: 'var(--badge-danger-fg)',
    border: 'var(--badge-danger-border)',
    dot: 'var(--dot-danger)',
  },
  neutral: {
    bg: 'var(--bg-subtle)',
    fg: 'var(--text-secondary)',
    border: 'var(--border-subtle)',
    dot: 'var(--dot-neutral)',
  },
};

const HEALTH_LEVEL_META: Record<DiskHealthLevel, BadgeMeta> = {
  healthy: { label: '健康', ...BADGE_TONES.safe },
  warning: { label: '注意', ...BADGE_TONES.warn },
  critical: { label: '严重', ...BADGE_TONES.danger },
  unknown: { label: '未知', ...BADGE_TONES.neutral },
};

const SMART_STATUS_META: Record<SmartAttributeStatus, BadgeMeta> = {
  ok: { label: '正常', ...BADGE_TONES.safe },
  warning: { label: '注意', ...BADGE_TONES.warn },
  critical: { label: '严重', ...BADGE_TONES.danger },
  unknown: { label: '未知', ...BADGE_TONES.neutral },
};

const BUS_LABELS: Record<DiskBusKind, string> = {
  nvme: 'NVMe',
  sata: 'SATA',
  sas: 'SAS',
  usb: 'USB',
  raid: 'RAID',
  unknown: '未知',
};

const TELEMETRY_STATUS_LABELS: Record<DiskHealthTelemetryStatus, string> = {
  ok: '正常',
  permission_denied: '权限不足',
  unsupported_controller: '控制器不支持',
  read_error: '读取失败',
};

const TELEMETRY_DEFAULT_NOTES: Record<DiskHealthTelemetryStatus, string> = {
  ok: '',
  permission_denied: '读取底层健康信息需要管理员权限。',
  unsupported_controller: '当前磁盘控制器或接口不支持读取底层健康信息。',
  read_error: '读取底层健康信息时发生错误。',
};

const CRITICAL_WARNING_ITEMS: Array<{ key: keyof NvmeCriticalWarnings; label: string }> = [
  { key: 'available_spare_below_threshold', label: '可用备用块低于告警阈值' },
  { key: 'temperature_exceeded', label: '温度超出安全范围' },
  { key: 'reliability_degraded', label: '健康状态下降' },
  { key: 'media_read_only', label: '介质已进入只读保护状态' },
  { key: 'volatile_backup_failed', label: '易失性备份失败' },
  { key: 'persistent_memory_read_only', label: '持久化内存已进入只读状态' },
];

const WARN_NONE_META: BadgeMeta = {
  label: '—',
  ...BADGE_TONES.neutral,
  fg: 'var(--text-muted)',
};
const WARN_ALERT_META: BadgeMeta = { label: '告警', ...BADGE_TONES.danger };
const WARN_OK_META: BadgeMeta = { label: '正常', ...BADGE_TONES.safe };

function StatusPill({ meta, className = '' }: { meta: BadgeMeta; className?: string }) {
  return (
    <span
      className={`inline-flex shrink-0 items-center gap-1 rounded-full border px-1.5 py-0.5 text-[10.5px] font-medium ${className}`}
      style={{ backgroundColor: meta.bg, color: meta.fg, borderColor: meta.border }}
    >
      <span className="h-1.5 w-1.5 rounded-full" style={{ backgroundColor: meta.dot }} />
      {meta.label}
    </span>
  );
}

function temperatureColor(temp: number | null): string {
  if (temp === null) return 'var(--text-muted)';
  if (temp >= 75) return 'var(--badge-danger-fg)';
  if (temp >= 65) return 'var(--badge-warn-fg)';
  return 'var(--text-primary)';
}

function formatNullableBytes(value: number | null): string {
  return value === null ? '—' : formatBytes(value);
}

function formatDecimalBytes(bytes: number): string {
  if (!Number.isFinite(bytes) || bytes <= 0) {
    return '0 B';
  }
  const units = ['B', 'KB', 'MB', 'GB', 'TB'];
  let value = bytes;
  let idx = 0;
  while (value >= 1000 && idx < units.length - 1) {
    value /= 1000;
    idx += 1;
  }
  const digits = idx === 0 ? 0 : value >= 100 ? 0 : value >= 10 ? 1 : 2;
  return `${value.toFixed(digits)} ${units[idx]}`;
}

function formatNullableDecimalBytes(value: number | null): string {
  return value === null ? '—' : formatDecimalBytes(value);
}

function formatNullableNumber(value: number | null): string {
  return value === null ? '—' : value.toLocaleString('zh-CN');
}

function formatNullableCount(value: number | null, unit: string): string {
  return value === null ? '—' : `${value.toLocaleString('zh-CN')} ${unit}`;
}

function formatHourly(value: number | null): string {
  return value === null ? '—' : `${formatBytes(value)}/小时`;
}

function formatElapsed(secs: number): string {
  if (!Number.isFinite(secs) || secs < 0) return '—';
  const total = Math.round(secs);
  if (total < 60) return `${total} 秒`;
  const days = Math.floor(total / 86400);
  const hours = Math.floor((total % 86400) / 3600);
  const minutes = Math.floor((total % 3600) / 60);
  const seconds = total % 60;
  if (days > 0) return `${days} 天 ${hours} 小时`;
  if (hours > 0) return `${hours} 小时 ${minutes} 分`;
  return `${minutes} 分 ${seconds} 秒`;
}

function formatTbwValue(budgetGb: number): string {
  const tb = budgetGb / 1000;
  return Number.isInteger(tb) ? String(tb) : tb.toFixed(3).replace(/0+$/, '').replace(/\.$/, '');
}

function formatTbwGb(budgetGb: number): string {
  const tb = budgetGb / 1000;
  const formatted = Number.isInteger(tb)
    ? tb.toLocaleString('en-US')
    : tb.toLocaleString('en-US', { minimumFractionDigits: 0, maximumFractionDigits: 3 });
  return `${formatted} TB`;
}

function SnapshotModeBadge({ manual }: { manual: boolean }) {
  return (
    <span
      className="inline-flex shrink-0 items-center rounded border px-1.5 py-0.5 text-[10px] leading-none font-medium"
      style={
        manual
          ? {
              backgroundColor: 'var(--accent-soft)',
              color: 'var(--accent-text)',
              borderColor: 'var(--accent-soft-border)',
            }
          : {
              backgroundColor: 'var(--surface-muted, var(--bg-subtle))',
              color: 'var(--text-muted)',
              borderColor: 'var(--border-subtle)',
            }
      }
    >
      {manual ? '手动' : '自动'}
    </span>
  );
}

/** Input-isolated TBW budget editor so typing never re-renders the main health tables. */
function TbwBudgetCard({
  disk,
  tbwBudgetGb,
}: {
  disk: PhysicalDiskHealth;
  tbwBudgetGb: number | null;
}) {
  const [editing, setEditing] = useState(false);
  const [input, setInput] = useState('');
  const [error, setError] = useState<string | null>(null);
  const [saving, setSaving] = useState(false);
  const mountedRef = useRef(true);

  useEffect(() => {
    mountedRef.current = true;
    return () => {
      mountedRef.current = false;
    };
  }, []);

  const tbwBudgetBytes = tbwBudgetGb !== null ? tbwBudgetGb * 1_000_000_000 : null;
  const tbwWrittenBytes = disk.total_bytes_written;
  const tbwRatio =
    tbwBudgetBytes !== null && tbwBudgetBytes > 0 && tbwWrittenBytes !== null
      ? Math.min(1, Math.max(0, tbwWrittenBytes / tbwBudgetBytes))
      : 0;
  const tbwPercent =
    tbwBudgetBytes !== null && tbwBudgetBytes > 0 && tbwWrittenBytes !== null
      ? Math.round((tbwWrittenBytes / tbwBudgetBytes) * 1000) / 10
      : null;

  const handleOpen = () => {
    setInput(tbwBudgetGb !== null ? formatTbwValue(tbwBudgetGb) : '');
    setError(null);
    setEditing(true);
  };

  const handleSave = async () => {
    if (saving) return;
    const raw = input.trim();
    if (!/^\d+(?:\.\d+)?$/.test(raw)) {
      setError('请输入 1–100000 TB 的正整数或小数，例如 600 或 1200');
      return;
    }
    const tb = Number(raw);
    if (!Number.isFinite(tb) || tb < 1 || tb > 100_000) {
      setError('TBW 预算需在 1–100000 TB 之间');
      return;
    }
    const budgetGb = Math.round(tb * 1000);
    setSaving(true);
    setError(null);
    try {
      const nextLedger = await setDiskTbwBudget(disk.disk_uid, disk.model, budgetGb);
      updatePageCache({ diskHealthLedger: nextLedger });
      if (mountedRef.current) setEditing(false);
      pushToast('success', '已保存 TBW 预算', `${disk.model}：${formatTbwGb(budgetGb)}`);
    } catch (err) {
      const formatted = formatCoreError(err);
      if (mountedRef.current) setError(formatted.detail || formatted.title);
      pushToast('error', formatted.title, formatted.detail);
    } finally {
      if (mountedRef.current) setSaving(false);
    }
  };

  const handleClear = async () => {
    if (saving) return;
    setSaving(true);
    setError(null);
    try {
      const nextLedger = await setDiskTbwBudget(disk.disk_uid, disk.model, null);
      updatePageCache({ diskHealthLedger: nextLedger });
      if (mountedRef.current) {
        setEditing(false);
        setInput('');
      }
      pushToast('success', '已清除 TBW 预算');
    } catch (err) {
      const formatted = formatCoreError(err);
      if (mountedRef.current) setError(formatted.detail || formatted.title);
      pushToast('error', formatted.title, formatted.detail);
    } finally {
      if (mountedRef.current) setSaving(false);
    }
  };

  return (
    <div className="rc-card-subtle px-3 py-2.5">
      <div className="flex items-center justify-between gap-2">
        <div className="min-w-0">
          <div className="text-[11px] font-medium text-[var(--text-muted)]">TBW 预算</div>
          <div className="rc-num mt-0.5 text-xs font-medium text-[var(--text-primary)]">
            {tbwBudgetGb !== null ? formatTbwGb(tbwBudgetGb) : '未设置'}
          </div>
        </div>
        <button
          type="button"
          disabled={saving}
          onClick={handleOpen}
          className="rc-btn-secondary shrink-0 px-2.5 py-1 text-[11px] transition-colors disabled:cursor-not-allowed"
        >
          {tbwBudgetGb !== null ? '修改 TBW' : '设 TBW'}
        </button>
      </div>

      {editing ? (
        <div className="mt-2.5 space-y-1.5">
          <div className="flex flex-wrap items-center gap-1.5">
            <input
              type="text"
              inputMode="decimal"
              autoFocus
              value={input}
              disabled={saving}
              onChange={(event) => {
                setInput(event.target.value);
                if (error) setError(null);
              }}
              onKeyDown={(event) => {
                if (event.key === 'Enter') {
                  event.preventDefault();
                  void handleSave();
                } else if (event.key === 'Escape') {
                  setEditing(false);
                  setError(null);
                }
              }}
              placeholder="1–100000"
              aria-label="TBW 预算（TB）"
              className="rc-input w-28 px-2 py-1 text-xs"
            />
            <span className="text-[11px] text-[var(--text-muted)]">TB</span>
            <button
              type="button"
              disabled={saving}
              onClick={() => void handleSave()}
              className="rc-btn-primary px-2.5 py-1 text-[11px] transition-colors disabled:cursor-not-allowed"
            >
              {saving ? '保存中…' : '保存'}
            </button>
            {tbwBudgetGb !== null ? (
              <button
                type="button"
                disabled={saving}
                onClick={() => void handleClear()}
                className="rc-ghost-btn px-2 py-1 text-[11px] text-[var(--badge-danger-fg)] transition-colors disabled:cursor-not-allowed"
              >
                一键清除
              </button>
            ) : null}
            <button
              type="button"
              disabled={saving}
              onClick={() => {
                setEditing(false);
                setError(null);
              }}
              className="rc-ghost-btn px-2 py-1 text-[11px] transition-colors disabled:cursor-not-allowed"
            >
              取消
            </button>
          </div>
          <div className="text-[10.5px] text-[var(--text-muted)]">
            请输入 1–100000 TB 的正整数或小数，例如 600 或 1200
          </div>
          {error ? <div className="text-[11px] text-[var(--badge-danger-fg)]">{error}</div> : null}
        </div>
      ) : null}

      {tbwBudgetGb !== null ? (
        <div className="mt-3 space-y-1.5">
          <div className="flex items-center justify-between gap-2 text-[11px] text-[var(--text-secondary)]">
            <span className="rc-num">
              已写入 {formatNullableDecimalBytes(tbwWrittenBytes)} / 预算 {formatTbwGb(tbwBudgetGb)}
            </span>
            {tbwPercent !== null ? (
              <span className="rc-num shrink-0 text-[var(--text-muted)]">
                {tbwPercent.toFixed(1)}%
              </span>
            ) : null}
          </div>
          <div className="rc-bar-track h-1.5 w-full">
            <div
              className="rc-bar-fill"
              style={{
                transform: `scaleX(${tbwRatio})`,
                backgroundColor:
                  tbwRatio >= 0.9
                    ? 'var(--dot-danger)'
                    : tbwRatio >= 0.75
                      ? 'var(--dot-warn)'
                      : 'var(--accent)',
              }}
            />
          </div>
        </div>
      ) : null}
    </div>
  );
}

/** Input-isolated snapshot note bar so typing never re-renders the main health tables. */
function SnapshotNoteBar({
  disabled,
  submitting,
  onSubmit,
}: {
  disabled: boolean;
  submitting: boolean;
  onSubmit: (note: string | null) => Promise<boolean>;
}) {
  const [noteInput, setNoteInput] = useState('');

  const triggerSubmit = async () => {
    if (disabled) return;
    const cleaned = noteInput.trim() || null;
    const ok = await onSubmit(cleaned);
    if (ok) setNoteInput('');
  };

  return (
    <div className="flex flex-wrap items-center gap-2">
      <input
        type="text"
        value={noteInput}
        maxLength={40}
        disabled={disabled}
        onChange={(event) => setNoteInput(event.target.value)}
        onKeyDown={(event) => {
          if (event.key === 'Enter') {
            event.preventDefault();
            void triggerSubmit();
          }
        }}
        placeholder="可选备注（最多 40 字）"
        aria-label="快照备注"
        className="rc-input min-w-[200px] flex-1 px-3 py-1.5 text-xs"
      />
      <span className="rc-num shrink-0 text-[10.5px] text-[var(--text-muted)]">
        {noteInput.length}/40
      </span>
      <button
        type="button"
        disabled={disabled}
        onClick={() => void triggerSubmit()}
        className="rc-btn-primary inline-flex items-center gap-1.5 px-3 py-1.5 text-xs transition-colors disabled:cursor-not-allowed"
      >
        {submitting ? (
          <Loader2 className="h-3.5 w-3.5 animate-spin" strokeWidth={1.65} />
        ) : (
          <Camera className="h-3.5 w-3.5" strokeWidth={1.65} />
        )}
        记录当前快照
      </button>
    </div>
  );
}

export function DiskHealthPage() {
  const diskHealthReport = useAppStore((s) => s.pageCache.diskHealthReport);
  const diskHealthLedger = useAppStore((s) => s.pageCache.diskHealthLedger);
  const selectedDiskUid = useAppStore((s) => s.pageCache.selectedDiskUid);
  const privilegeStatus = useAppStore((s) => s.privilegeStatus);
  const isTauri = useAppStore((s) => s.isTauri);
  const isElevated = Boolean(privilegeStatus?.is_elevated);

  const [bootLoading, setBootLoading] = useState(() => !diskHealthReport);
  const [bootError, setBootError] = useState<string | null>(null);
  const [actionBusy, setActionBusy] = useState<BusyAction>(null);
  const [showAllDeltas, setShowAllDeltas] = useState(false);

  const mountedRef = useRef(true);
  const reportRef = useRef(diskHealthReport);
  reportRef.current = diskHealthReport;

  const disks = useMemo(() => diskHealthReport?.disks ?? [], [diskHealthReport]);
  const selectedDisk = useMemo(() => {
    if (selectedDiskUid) {
      const kept = disks.find((disk) => disk.disk_uid === selectedDiskUid);
      if (kept) return kept;
    }
    return disks.find((disk) => disk.drive_letters.includes('C:')) ?? disks[0] ?? null;
  }, [disks, selectedDiskUid]);
  const resolvedSelectedUid = selectedDisk?.disk_uid ?? null;

  const selectedLedgerRecord = useMemo(
    () =>
      (diskHealthLedger?.disks ?? []).find((record) => record.disk_uid === resolvedSelectedUid) ??
      null,
    [diskHealthLedger, resolvedSelectedUid],
  );

  const sortedDeltas = useMemo(() => {
    const raw = selectedLedgerRecord?.deltas ?? [];
    return [...raw].sort((a, b) => b.to_unix_secs - a.to_unix_secs);
  }, [selectedLedgerRecord]);

  useEffect(() => {
    setShowAllDeltas(false);
  }, [resolvedSelectedUid]);

  useEffect(() => {
    mountedRef.current = true;
    return () => {
      mountedRef.current = false;
    };
  }, []);

  useEffect(() => {
    if (reportRef.current) {
      setBootLoading(false);
      return;
    }
    let cancelled = false;
    setBootLoading(true);
    setBootError(null);
    void recordDiskHealthSnapshot(false, null)
      .then((syncResult) => {
        updatePageCache({
          diskHealthReport: syncResult.report,
          diskHealthLedger: syncResult.ledger,
        });
      })
      .catch((err) => {
        if (cancelled) return;
        const formatted = formatCoreError(err);
        setBootError(formatted.detail || formatted.title);
      })
      .finally(() => {
        if (!cancelled) setBootLoading(false);
      });
    return () => {
      cancelled = true;
    };
  }, []);

  useEffect(() => {
    if (resolvedSelectedUid && selectedDiskUid !== resolvedSelectedUid) {
      updatePageCache({ selectedDiskUid: resolvedSelectedUid });
    }
  }, [resolvedSelectedUid, selectedDiskUid]);

  const handleRetryBootstrap = useCallback(async () => {
    if (bootLoading || actionBusy !== null) return;
    setBootLoading(true);
    setBootError(null);
    try {
      const syncResult = await recordDiskHealthSnapshot(false, null);
      updatePageCache({
        diskHealthReport: syncResult.report,
        diskHealthLedger: syncResult.ledger,
      });
    } catch (err) {
      if (mountedRef.current) {
        const formatted = formatCoreError(err);
        setBootError(formatted.detail || formatted.title);
      }
    } finally {
      if (mountedRef.current) setBootLoading(false);
    }
  }, [bootLoading, actionBusy]);

  const runSnapshotAction = useCallback(
    async (
      kind: Exclude<BusyAction, null | 'copy'>,
      manual: boolean,
      note: string | null,
      successTitle: string,
    ): Promise<boolean> => {
      if (bootLoading || actionBusy !== null) return false;
      setActionBusy(kind);
      try {
        const syncResult = await recordDiskHealthSnapshot(manual, note);
        updatePageCache({
          diskHealthReport: syncResult.report,
          diskHealthLedger: syncResult.ledger,
        });
        pushToast('success', successTitle, note ? `备注：${note}` : undefined);
        return true;
      } catch (err) {
        const formatted = formatCoreError(err);
        pushToast('error', formatted.title, formatted.detail);
        return false;
      } finally {
        if (mountedRef.current) setActionBusy(null);
      }
    },
    [bootLoading, actionBusy],
  );

  const handleCopyReport = async () => {
    if (bootLoading || actionBusy !== null || !selectedDisk) return;
    setActionBusy('copy');
    try {
      const text = await formatDiskHealthTextReport(
        selectedDisk,
        selectedLedgerRecord?.tbw_budget_gb ?? null,
      );
      if (!mountedRef.current) return;
      const copied = await copyToClipboard(text);
      if (!mountedRef.current) return;
      if (copied) {
        pushToast('success', '已复制详细健康报告');
      } else {
        pushToast('error', '未能复制健康报告', '请检查剪贴板权限后重试。');
      }
    } catch (err) {
      if (!mountedRef.current) return;
      const formatted = formatCoreError(err);
      pushToast('error', formatted.title, formatted.detail);
    } finally {
      if (mountedRef.current) setActionBusy(null);
    }
  };

  const handleAdminRun = async () => {
    try {
      await triggerRelaunchAsAdmin('enable-skip-uac');
    } catch (err) {
      const formatted = formatCoreError(err);
      pushToast('error', formatted.title, formatted.detail);
    }
  };

  const controlsDisabled = bootLoading || actionBusy !== null;

  const header = (
    <div className="flex flex-wrap items-end justify-between gap-3">
      <div className="min-w-0">
        <h1 className="text-[18px] font-semibold tracking-tight text-[var(--text-primary)]">
          磁盘健康
        </h1>
        <p className="mt-0.5 text-xs text-[var(--text-muted)]">
          物理硬盘 S.M.A.R.T. 详表、实时温度与本地读写增量记录
        </p>
      </div>
      <div className="flex flex-wrap items-center gap-2">
        <button
          type="button"
          disabled={controlsDisabled}
          onClick={() => void runSnapshotAction('refresh', false, null, '已刷新磁盘健康信息')}
          className="rc-btn-secondary inline-flex items-center gap-1.5 px-3 py-1.5 text-xs transition-colors disabled:cursor-not-allowed"
        >
          <RefreshCw
            className={`h-3.5 w-3.5 ${actionBusy === 'refresh' ? 'animate-spin' : ''}`}
            strokeWidth={1.65}
          />
          刷新
        </button>
        <button
          type="button"
          disabled={controlsDisabled}
          onClick={() => void runSnapshotAction('snapshot', true, null, '已记录当前磁盘快照')}
          className="rc-btn-secondary inline-flex items-center gap-1.5 px-3 py-1.5 text-xs transition-colors disabled:cursor-not-allowed"
        >
          {actionBusy === 'snapshot' ? (
            <Loader2 className="h-3.5 w-3.5 animate-spin" strokeWidth={1.65} />
          ) : (
            <Camera className="h-3.5 w-3.5" strokeWidth={1.65} />
          )}
          记录快照
        </button>
        <button
          type="button"
          disabled={controlsDisabled || !selectedDisk}
          onClick={() => void handleCopyReport()}
          className="rc-btn-primary inline-flex items-center gap-1.5 px-3 py-1.5 text-xs transition-colors disabled:cursor-not-allowed"
        >
          {actionBusy === 'copy' ? (
            <Loader2 className="h-3.5 w-3.5 animate-spin" strokeWidth={1.65} />
          ) : (
            <Copy className="h-3.5 w-3.5" strokeWidth={1.65} />
          )}
          复制报告
        </button>
      </div>
    </div>
  );

  if (bootLoading && !diskHealthReport) {
    return (
      <div className="space-y-4">
        {header}
        <div className="rc-card flex items-center justify-center gap-2 px-4 py-12 text-xs text-[var(--text-secondary)]">
          <Loader2 className="h-4 w-4 animate-spin text-[var(--accent)]" strokeWidth={1.65} />
          正在读取磁盘健康信息…
        </div>
      </div>
    );
  }

  if (!diskHealthReport) {
    return (
      <div className="space-y-4">
        {header}
        <EmptyState
          icon={<HardDrive className="h-5 w-5" strokeWidth={1.65} />}
          title="暂时无法读取磁盘健康信息"
          description={bootError ?? '请稍后重试，或检查系统权限后再次刷新。'}
          action={
            <button
              type="button"
              disabled={controlsDisabled}
              onClick={() => void handleRetryBootstrap()}
              className="rc-btn-primary px-4 py-1.5 text-xs transition-colors"
            >
              重新加载
            </button>
          }
        />
      </div>
    );
  }

  if (disks.length === 0 || !selectedDisk) {
    return (
      <div className="space-y-4">
        {header}
        <EmptyState
          icon={<HardDrive className="h-5 w-5" strokeWidth={1.65} />}
          title="未检测到物理硬盘"
          description="当前系统未返回可用的物理磁盘信息，可点击刷新重试。"
          action={
            <button
              type="button"
              disabled={controlsDisabled}
              onClick={() => void runSnapshotAction('refresh', false, null, '已刷新磁盘健康信息')}
              className="rc-btn-primary px-4 py-1.5 text-xs transition-colors disabled:cursor-not-allowed"
            >
              刷新
            </button>
          }
        />
      </div>
    );
  }

  const selectedLevelMeta = HEALTH_LEVEL_META[selectedDisk.health_level];
  const activeCriticalWarnings = selectedDisk.critical_warnings
    ? CRITICAL_WARNING_ITEMS.filter((item) => Boolean(selectedDisk.critical_warnings?.[item.key]))
    : [];
  const telemetryNoteText =
    selectedDisk.telemetry_note?.trim() || TELEMETRY_DEFAULT_NOTES[selectedDisk.telemetry_status];
  const snaps = selectedLedgerRecord?.snapshots ?? [];
  const latestDelta = sortedDeltas[0] ?? null;

  const specRows: Array<{ label: string; value: string; mono?: boolean }> = [
    { label: '型号', value: selectedDisk.model },
    { label: '固件版本', value: selectedDisk.firmware_revision || '—', mono: true },
    { label: '序列号', value: selectedDisk.serial_number || '—', mono: true },
    { label: '接口总线', value: BUS_LABELS[selectedDisk.bus_type] },
    { label: '容量', value: formatBytes(selectedDisk.capacity_bytes) },
    {
      label: '关联盘符',
      value: selectedDisk.drive_letters.length > 0 ? selectedDisk.drive_letters.join(' / ') : '—',
    },
    { label: '通电小时', value: formatNullableCount(selectedDisk.power_on_hours, '小时') },
    { label: '通电次数', value: formatNullableCount(selectedDisk.power_cycles, '次') },
    { label: '异常断电', value: formatNullableCount(selectedDisk.unsafe_shutdowns, '次') },
    { label: '媒体错误数', value: formatNullableNumber(selectedDisk.media_errors) },
  ];

  const showSmartTable =
    selectedDisk.bus_type === 'sata' || selectedDisk.smart_attributes.length > 0;
  const showNvmeDetails =
    selectedDisk.bus_type === 'nvme' && selectedDisk.telemetry_status === 'ok';
  const nvmeExtended = selectedDisk.nvme_extended;
  const fmtMinutes = (v: number | undefined) =>
    v !== undefined ? `${v.toLocaleString('zh-CN')} 分钟` : '—';
  const fmtTimes = (v: number | undefined) =>
    v !== undefined ? `${v.toLocaleString('zh-CN')} 次` : '—';
  const fmtSeconds = (v: number | undefined) =>
    v !== undefined ? `${v.toLocaleString('zh-CN')} 秒` : '—';

  const nvmeRows: Array<{ label: string; value: string }> = [
    {
      label: '复合温度',
      value:
        selectedDisk.temperature_celsius !== null ? `${selectedDisk.temperature_celsius} °C` : '—',
    },
    {
      label: '扩展温度传感器',
      value:
        nvmeExtended && nvmeExtended.temperature_sensors_celsius.length > 0
          ? nvmeExtended.temperature_sensors_celsius.map((sensor) => `${sensor} °C`).join(' / ')
          : '—',
    },
    {
      label: '可用备用块与阈值',
      value:
        selectedDisk.available_spare_percent !== null
          ? `${selectedDisk.available_spare_percent}%${
              selectedDisk.available_spare_threshold_percent !== null
                ? `（阈值 ${selectedDisk.available_spare_threshold_percent}%）`
                : ''
            }`
          : '—',
    },
    {
      label: '已用寿命百分比',
      value: selectedDisk.percentage_used !== null ? `${selectedDisk.percentage_used}%` : '—',
    },
    { label: '累计读取量', value: formatNullableDecimalBytes(selectedDisk.total_bytes_read) },
    { label: '累计写入量', value: formatNullableDecimalBytes(selectedDisk.total_bytes_written) },
    { label: '主机读命令数', value: formatNullableNumber(nvmeExtended?.host_read_commands ?? null) },
    {
      label: '主机写命令数',
      value: formatNullableNumber(nvmeExtended?.host_write_commands ?? null),
    },
    { label: '控制器繁忙分钟', value: fmtMinutes(nvmeExtended?.controller_busy_minutes) },
    { label: '通电次数', value: formatNullableCount(selectedDisk.power_cycles, '次') },
    { label: '通电小时', value: formatNullableCount(selectedDisk.power_on_hours, '小时') },
    { label: '异常断电', value: formatNullableCount(selectedDisk.unsafe_shutdowns, '次') },
    { label: '媒体错误', value: formatNullableNumber(selectedDisk.media_errors) },
    { label: '错误日志条数', value: formatNullableCount(selectedDisk.error_log_entries, '条') },
    { label: '高温警告累计分钟', value: fmtMinutes(nvmeExtended?.warning_temp_time_minutes) },
    { label: '临界高温累计分钟', value: fmtMinutes(nvmeExtended?.critical_temp_time_minutes) },
    { label: '热管理 T1 次数', value: fmtTimes(nvmeExtended?.thermal_mgmt_t1_count) },
    { label: '热管理 T1 时长', value: fmtSeconds(nvmeExtended?.thermal_mgmt_t1_seconds) },
    { label: '热管理 T2 次数', value: fmtTimes(nvmeExtended?.thermal_mgmt_t2_count) },
    { label: '热管理 T2 时长', value: fmtSeconds(nvmeExtended?.thermal_mgmt_t2_seconds) },
  ];

  return (
    <div className="space-y-4">
      {header}

      {diskHealthReport.elevated_required_any ? (
        <div className="rc-banner-warn flex flex-wrap items-center justify-between gap-2.5 px-4 py-2.5 text-xs">
          <div className="flex min-w-0 items-start gap-2">
            <ShieldAlert className="mt-0.5 h-4 w-4 shrink-0" strokeWidth={1.65} />
            <div className="min-w-0">
              <span className="font-medium">权限提示</span>
              <span className="ml-1.5 opacity-90">
                {isElevated
                  ? '当前已是管理员身份，仍有磁盘提示权限受限，可刷新后重试。'
                  : '部分磁盘需要管理员权限才能读取完整的底层健康信息。'}
              </span>
            </div>
          </div>
          {isElevated ? (
            <button
              type="button"
              disabled={controlsDisabled}
              onClick={() =>
                void runSnapshotAction('refresh', false, null, '已刷新磁盘健康信息')
              }
              className="rc-btn-warn inline-flex shrink-0 items-center gap-1.5 px-3 py-1.5 text-xs transition-colors disabled:cursor-not-allowed"
            >
              <RefreshCw
                className={`h-3.5 w-3.5 ${actionBusy === 'refresh' ? 'animate-spin' : ''}`}
                strokeWidth={1.65}
              />
              刷新重试
            </button>
          ) : (
            <button
              type="button"
              title={isTauri ? '开启管理员运行后可读取更完整的底层磁盘信息' : '开启管理员运行'}
              onClick={() => void handleAdminRun()}
              className="rc-btn-warn shrink-0 px-3 py-1.5 text-xs transition-colors"
            >
              开启管理员运行
            </button>
          )}
        </div>
      ) : null}

      {/* Physical disk switcher */}
      <div className="grid grid-cols-1 gap-3 sm:grid-cols-2 lg:grid-cols-3 xl:grid-cols-4">
        {disks.map((disk) => {
          const isSelected = disk.disk_uid === selectedDisk.disk_uid;
          const levelMeta = HEALTH_LEVEL_META[disk.health_level];
          return (
            <button
              key={disk.disk_uid}
              type="button"
              onClick={() => updatePageCache({ selectedDiskUid: disk.disk_uid })}
              className={`min-w-0 rounded-xl border p-3.5 text-left transition-colors ${
                isSelected
                  ? 'border-[var(--accent)] bg-[var(--accent-soft)]'
                  : 'border-[var(--border-subtle)] bg-[var(--bg-card)] hover:bg-[var(--bg-hover)]'
              }`}
            >
              <div className="flex flex-wrap items-center gap-1.5">
                {disk.drive_letters.length > 0 ? (
                  disk.drive_letters.map((letter) => (
                    <span
                      key={letter}
                      className="rounded border px-1.5 py-0.5 font-mono text-[10.5px] font-semibold"
                      style={{
                        backgroundColor: 'var(--accent-soft)',
                        color: 'var(--accent-text)',
                        borderColor: 'var(--accent-soft-border)',
                      }}
                    >
                      {letter}
                    </span>
                  ))
                ) : (
                  <span className="rounded border border-[var(--border-subtle)] bg-[var(--bg-subtle)] px-1.5 py-0.5 text-[10.5px] text-[var(--text-muted)]">
                    无盘符
                  </span>
                )}
                <span className="rounded border border-[var(--border-subtle)] bg-[var(--bg-subtle)] px-1.5 py-0.5 text-[10.5px] text-[var(--text-secondary)]">
                  {BUS_LABELS[disk.bus_type]}
                </span>
                <StatusPill meta={levelMeta} className="ml-auto" />
              </div>

              <div
                className="mt-2 truncate text-xs font-semibold text-[var(--text-primary)]"
                title={disk.model}
              >
                {disk.model}
              </div>

              <div className="rc-num mt-1.5 flex items-center justify-between gap-2 text-[11px] text-[var(--text-muted)]">
                <span className="shrink-0">{formatBytes(disk.capacity_bytes)}</span>
                <span className="flex min-w-0 items-center gap-2">
                  {disk.health_percent !== null ? (
                    <span className="whitespace-nowrap">
                      健康度{' '}
                      <span className="font-medium text-[var(--text-secondary)]">
                        {disk.health_percent}%
                      </span>
                    </span>
                  ) : null}
                  {disk.temperature_celsius !== null ? (
                    <span
                      className="whitespace-nowrap"
                      style={{ color: temperatureColor(disk.temperature_celsius) }}
                    >
                      {disk.temperature_celsius} °C
                    </span>
                  ) : null}
                </span>
              </div>
            </button>
          );
        })}
      </div>

      {/* Selected disk summary */}
      <section className="rc-card space-y-3 p-4">
        {activeCriticalWarnings.length > 0 ? (
          <div className="rc-banner-danger space-y-1 px-3.5 py-2.5 text-xs">
            <div className="flex items-center gap-1.5 font-semibold">
              <AlertTriangle className="h-4 w-4 shrink-0" strokeWidth={1.65} />
              <span>关键健康告警</span>
            </div>
            <ul className="list-disc space-y-0.5 pl-5">
              {activeCriticalWarnings.map((warning) => (
                <li key={warning.key}>{warning.label}</li>
              ))}
            </ul>
          </div>
        ) : null}

        {selectedDisk.telemetry_status !== 'ok' ? (
          <div className="rc-banner-warn flex items-start gap-2 px-3.5 py-2.5 text-xs">
            <Info className="mt-0.5 h-3.5 w-3.5 shrink-0" strokeWidth={1.65} />
            <div className="min-w-0">
              <div className="font-medium">
                硬件健康数据受限（{TELEMETRY_STATUS_LABELS[selectedDisk.telemetry_status]}）
              </div>
              <div className="mt-0.5 opacity-90">
                {telemetryNoteText || '当前无法读取该磁盘的底层健康信息。'}
              </div>
            </div>
          </div>
        ) : null}

        <div className="grid grid-cols-1 gap-4 lg:grid-cols-3">
          <div className="space-y-3">
            <div>
              <div className="text-[11px] text-[var(--text-muted)]">健康评级</div>
              <div className="mt-1 flex items-center gap-2">
                <span
                  className="h-2.5 w-2.5 rounded-full"
                  style={{ backgroundColor: selectedLevelMeta.dot }}
                />
                <span
                  className="text-2xl font-semibold tracking-tight"
                  style={{ color: selectedLevelMeta.fg }}
                >
                  {selectedLevelMeta.label}
                </span>
              </div>
            </div>

            <div className="rc-card-subtle px-3 py-2.5">
              <div className="text-[11px] text-[var(--text-muted)]">剩余健康度</div>
              <div className="rc-num mt-0.5 text-xl font-semibold text-[var(--text-primary)]">
                {selectedDisk.health_percent !== null ? `${selectedDisk.health_percent}%` : '—'}
              </div>
              <div className="rc-num mt-1.5 space-y-0.5 text-[11px] text-[var(--text-secondary)]">
                {selectedDisk.percentage_used !== null ? (
                  <div>已用寿命 {selectedDisk.percentage_used}%</div>
                ) : null}
                {selectedDisk.available_spare_percent !== null ? (
                  <div>
                    可用备用块 {selectedDisk.available_spare_percent}%
                    {selectedDisk.available_spare_threshold_percent !== null
                      ? `（阈值 ${selectedDisk.available_spare_threshold_percent}%）`
                      : ''}
                  </div>
                ) : null}
                {selectedDisk.percentage_used === null &&
                selectedDisk.available_spare_percent === null ? (
                  <div className="text-[var(--text-muted)]">该磁盘未提供寿命与备用块读数</div>
                ) : null}
              </div>
            </div>

            <div className="rc-card-subtle px-3 py-2.5">
              <div className="text-[11px] text-[var(--text-muted)]">实时温度</div>
              <div
                className="rc-num mt-0.5 text-xl font-semibold"
                style={{ color: temperatureColor(selectedDisk.temperature_celsius) }}
              >
                {selectedDisk.temperature_celsius !== null
                  ? `${selectedDisk.temperature_celsius} °C`
                  : '—'}
              </div>
              {selectedDisk.temperature_celsius !== null &&
              selectedDisk.temperature_celsius >= 65 ? (
                <div
                  className="mt-0.5 text-[11px]"
                  style={{ color: temperatureColor(selectedDisk.temperature_celsius) }}
                >
                  {selectedDisk.temperature_celsius >= 75
                    ? '温度偏高，已达 75 °C 以上'
                    : '温度偏高，已达 65 °C 以上'}
                </div>
              ) : null}
            </div>
          </div>

          <div className="space-y-2">
            <div className="text-[11px] font-medium text-[var(--text-muted)]">硬件规格明细</div>
            <dl className="rc-divider divide-y text-xs">
              {specRows.map((row) => (
                <div key={row.label} className="flex items-center justify-between gap-3 py-1.5">
                  <dt className="shrink-0 text-[var(--text-muted)]">{row.label}</dt>
                  <dd
                    className={`min-w-0 truncate text-right text-[var(--text-primary)] ${
                      row.mono ? 'font-mono text-[11px]' : 'rc-num'
                    }`}
                    title={row.value}
                  >
                    {row.value}
                  </dd>
                </div>
              ))}
            </dl>
          </div>

          <div className="space-y-3">
            <div className="rc-card-subtle px-3 py-2.5">
              <div className="text-[11px] font-medium text-[var(--text-muted)]">累计读写量</div>
              <div className="mt-1.5 space-y-1.5 text-xs">
                <div className="flex items-center justify-between gap-3">
                  <span className="text-[var(--text-secondary)]">累计读取量</span>
                  <span className="rc-num font-medium text-[var(--text-primary)]">
                    {formatNullableDecimalBytes(selectedDisk.total_bytes_read)}
                  </span>
                </div>
                <div className="flex items-center justify-between gap-3">
                  <span className="text-[var(--text-secondary)]">累计写入量</span>
                  <span className="rc-num font-medium text-[var(--text-primary)]">
                    {formatNullableDecimalBytes(selectedDisk.total_bytes_written)}
                  </span>
                </div>
              </div>
            </div>

            <TbwBudgetCard
              key={selectedDisk.disk_uid}
              disk={selectedDisk}
              tbwBudgetGb={selectedLedgerRecord?.tbw_budget_gb ?? null}
            />
          </div>
        </div>
      </section>

      {/* Local read/write delta ledger */}
      <section className="rc-card space-y-3 p-4">
        <div className="flex flex-wrap items-start justify-between gap-2">
          <div>
            <h2 className="text-sm font-semibold text-[var(--text-primary)]">读写增量记录</h2>
            <p className="mt-0.5 text-[11px] text-[var(--text-muted)]">
              打开页面自动记录（最短间隔 30 分钟），也可随时手动记录一次，无后台常驻服务。
            </p>
          </div>
          <span
            className="max-w-full truncate text-[11px] text-[var(--text-muted)]"
            title={selectedDisk.model}
          >
            {selectedDisk.model}
          </span>
        </div>

        <SnapshotNoteBar
          disabled={controlsDisabled}
          submitting={actionBusy === 'note'}
          onSubmit={(note) => runSnapshotAction('note', true, note, '已记录当前磁盘快照')}
        />

        {snaps.length < 2 ? (
          <div className="rc-card-subtle px-3.5 py-3 text-xs text-[var(--text-secondary)]">
            {snaps.length === 1 ? (
              <>
                <div className="flex flex-wrap items-center gap-x-2 gap-y-0.5">
                  <span className="font-medium text-[var(--text-primary)]">基准快照已记录</span>
                  <SnapshotModeBadge manual={Boolean(snaps[0].manual)} />
                  <span className="rc-num text-[11px] text-[var(--text-muted)]">
                    {formatUnixTimestamp(snaps[0].recorded_unix_secs)}
                  </span>
                  {snaps[0].note ? (
                    <span className="min-w-0 break-words text-[11px] text-[var(--text-muted)]">
                      · {snaps[0].note}
                    </span>
                  ) : null}
                </div>
                <p className="mt-1 text-[11px] text-[var(--text-muted)]">
                  再次点击「记录当前快照」即可生成两条快照之间的读写增量对比。
                </p>
              </>
            ) : (
              <>
                <div className="font-medium text-[var(--text-primary)]">尚无快照基准</div>
                <p className="mt-1 text-[11px] text-[var(--text-muted)]">
                  点击「记录当前快照」保存第一条基准快照，之后再记录即可查看读写增量对比。
                </p>
              </>
            )}
          </div>
        ) : null}

        {latestDelta ? (
          <div className="rc-card-subtle grid grid-cols-1 gap-2.5 px-3.5 py-2.5 text-xs sm:grid-cols-3">
            <div>
              <div className="text-[10.5px] text-[var(--text-muted)]">最近一次增量 · 新增读取</div>
              <div className="rc-num mt-0.5 font-semibold text-[var(--text-primary)]">
                {formatNullableBytes(latestDelta.delta_read_bytes)}
              </div>
            </div>
            <div>
              <div className="text-[10.5px] text-[var(--text-muted)]">最近一次增量 · 新增写入</div>
              <div className="rc-num mt-0.5 font-semibold text-[var(--text-primary)]">
                {formatNullableBytes(latestDelta.delta_written_bytes)}
              </div>
            </div>
            <div>
              <div className="text-[10.5px] text-[var(--text-muted)]">统计区间耗时</div>
              <div className="rc-num mt-0.5 font-semibold text-[var(--text-primary)]">
                {formatElapsed(latestDelta.elapsed_secs)}
              </div>
              <div className="rc-num mt-0.5 text-[10.5px] text-[var(--text-muted)]">
                {formatUnixTimestamp(latestDelta.from_unix_secs)} →{' '}
                {formatUnixTimestamp(latestDelta.to_unix_secs)}
              </div>
            </div>
          </div>
        ) : null}

        {sortedDeltas.length > 0 ? (
          <div className="space-y-2">
            <div className="rc-divider divide-y overflow-x-auto">
              <table className="w-full min-w-[660px] border-collapse text-left text-xs">
                <thead className="rc-divider border-b text-[11px] font-medium text-[var(--text-muted)]">
                  <tr>
                    <th className="px-1.5 py-2">时间区间</th>
                    <th className="px-1.5 py-2">耗时</th>
                    <th className="px-1.5 py-2 text-right">新增读取</th>
                    <th className="px-1.5 py-2 text-right">新增写入</th>
                    <th className="px-1.5 py-2 text-right">时均读取</th>
                    <th className="px-1.5 py-2 text-right">时均写入</th>
                    <th className="px-1.5 py-2 text-right">末态温度</th>
                    <th className="px-1.5 py-2">备注</th>
                  </tr>
                </thead>
                <tbody className="rc-divider divide-y">
                  {(showAllDeltas ? sortedDeltas : sortedDeltas.slice(0, 20)).map((delta, index) => (
                    <tr
                      key={`${delta.from_unix_secs}-${delta.to_unix_secs}-${index}`}
                      className="rc-row-hover"
                    >
                      <td className="rc-num whitespace-nowrap px-1.5 py-2 text-[11px] text-[var(--text-secondary)]">
                        <span className="inline-flex items-center gap-1.5">
                          <SnapshotModeBadge manual={Boolean(delta.manual)} />
                          <span>
                            {formatUnixTimestamp(delta.from_unix_secs)} →{' '}
                            {formatUnixTimestamp(delta.to_unix_secs)}
                          </span>
                        </span>
                      </td>
                      <td className="rc-num whitespace-nowrap px-1.5 py-2 text-[var(--text-secondary)]">
                        {formatElapsed(delta.elapsed_secs)}
                      </td>
                      <td className="rc-num whitespace-nowrap px-1.5 py-2 text-right font-medium text-[var(--text-primary)]">
                        {formatNullableBytes(delta.delta_read_bytes)}
                      </td>
                      <td className="rc-num whitespace-nowrap px-1.5 py-2 text-right font-medium text-[var(--text-primary)]">
                        {formatNullableBytes(delta.delta_written_bytes)}
                      </td>
                      <td className="rc-num whitespace-nowrap px-1.5 py-2 text-right text-[var(--text-secondary)]">
                        {formatHourly(delta.avg_read_bytes_per_hour)}
                      </td>
                      <td className="rc-num whitespace-nowrap px-1.5 py-2 text-right text-[var(--text-secondary)]">
                        {formatHourly(delta.avg_written_bytes_per_hour)}
                      </td>
                      <td
                        className="rc-num whitespace-nowrap px-1.5 py-2 text-right"
                        style={{ color: temperatureColor(delta.end_temperature_celsius) }}
                      >
                        {delta.end_temperature_celsius !== null
                          ? `${delta.end_temperature_celsius} °C`
                          : '—'}
                      </td>
                      <td
                        className="max-w-[120px] truncate px-1.5 py-2 text-[var(--text-secondary)]"
                        title={delta.note ?? undefined}
                      >
                        {delta.note?.trim() ? delta.note : '—'}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
            {sortedDeltas.length > 20 ? (
              <div className="text-center">
                <button
                  type="button"
                  onClick={() => setShowAllDeltas((prev) => !prev)}
                  className="rc-ghost-btn rc-num px-3 py-1 text-xs"
                >
                  {showAllDeltas ? '收起至最近 20 条' : `展开全部 (${sortedDeltas.length} 条)`}
                </button>
              </div>
            ) : null}
          </div>
        ) : snaps.length >= 2 ? (
          <div className="text-[11px] text-[var(--text-muted)]">
            已保存 {snaps.length} 条快照，暂无可用的增量区间记录。
          </div>
        ) : null}
      </section>

      {/* Full SMART / NVMe health details */}
      <section className="rc-card space-y-4 p-4">
        <div>
          <h2 className="text-sm font-semibold text-[var(--text-primary)]">
            S.M.A.R.T. 与 NVMe 健康日志
          </h2>
          <p className="mt-0.5 text-[11px] text-[var(--text-muted)]">
            完整硬件健康明细，仅展示设备实际返回的字段
          </p>
        </div>

        {showSmartTable ? (
          <div className="space-y-2">
            <h3 className="text-xs font-medium text-[var(--text-secondary)]">S.M.A.R.T. 属性表</h3>
            {selectedDisk.smart_attributes.length > 0 ? (
              <div className="rc-divider divide-y overflow-x-auto">
                <table className="w-full min-w-[600px] border-collapse text-left text-xs">
                  <thead className="rc-divider border-b text-[11px] font-medium text-[var(--text-muted)]">
                    <tr>
                      <th className="px-1.5 py-2">ID</th>
                      <th className="px-1.5 py-2">属性名称</th>
                      <th className="px-1.5 py-2 text-right">当前值</th>
                      <th className="px-1.5 py-2 text-right">最差值</th>
                      <th className="px-1.5 py-2 text-right">临界值</th>
                      <th className="px-1.5 py-2">原始值（十进制 + Hex）</th>
                      <th className="px-1.5 py-2">状态</th>
                    </tr>
                  </thead>
                  <tbody className="rc-divider divide-y">
                    {selectedDisk.smart_attributes.map((attribute) => {
                      const statusMeta = SMART_STATUS_META[attribute.status];
                      const highlightBg =
                        attribute.status === 'warning'
                          ? 'var(--badge-warn-bg)'
                          : attribute.status === 'critical'
                            ? 'var(--badge-danger-bg)'
                            : undefined;
                      return (
                        <tr
                          key={`${attribute.id}-${attribute.id_hex}`}
                          className={highlightBg ? undefined : 'rc-row-hover'}
                          style={highlightBg ? { backgroundColor: highlightBg } : undefined}
                        >
                          <td className="rc-num whitespace-nowrap px-2 py-2 font-mono text-[11px] text-[var(--text-secondary)]">
                            <span>{attribute.id}</span>
                            {attribute.id_hex ? (
                              <span className="ml-1 text-[10px] text-[var(--text-muted)]">
                                {attribute.id_hex}
                              </span>
                            ) : null}
                          </td>
                          <td
                            className="max-w-[220px] truncate px-2 py-2 font-medium text-[var(--text-primary)]"
                            title={attribute.name}
                          >
                            {attribute.name}
                          </td>
                          <td className="rc-num px-2 py-2 text-right text-[var(--text-secondary)]">
                            {attribute.current}
                          </td>
                          <td className="rc-num px-2 py-2 text-right text-[var(--text-secondary)]">
                            {attribute.worst}
                          </td>
                          <td className="rc-num px-2 py-2 text-right text-[var(--text-secondary)]">
                            {attribute.threshold !== null ? attribute.threshold : '—'}
                          </td>
                          <td
                            className="rc-num whitespace-nowrap px-2 py-2 font-mono text-[11px] text-[var(--text-primary)]"
                            title={`${attribute.raw_value} / ${attribute.raw_hex}`}
                          >
                            {attribute.raw_value}
                            <span className="ml-1.5 text-[var(--text-muted)]">
                              / {attribute.raw_hex || '—'}
                            </span>
                          </td>
                          <td className="px-2 py-2">
                            <StatusPill meta={statusMeta} />
                          </td>
                        </tr>
                      );
                    })}
                  </tbody>
                </table>
              </div>
            ) : (
              <div className="rc-card-subtle px-3 py-2 text-[11px] text-[var(--text-muted)]">
                当前设备未返回具体的 S.M.A.R.T. 属性行。
              </div>
            )}
          </div>
        ) : null}

        {showNvmeDetails ? (
          <div className="space-y-2.5">
            <h3 className="text-xs font-medium text-[var(--text-secondary)]">
              NVMe 健康日志（0x02）
            </h3>

            <div className="rc-card-subtle space-y-2 px-3 py-2.5">
              <div className="text-[11px] font-medium text-[var(--text-muted)]">关键警告汇总</div>
              <div className="grid grid-cols-1 gap-x-4 gap-y-1.5 text-xs sm:grid-cols-2 lg:grid-cols-3">
                {CRITICAL_WARNING_ITEMS.map((item) => {
                  const warningValue = selectedDisk.critical_warnings
                    ? selectedDisk.critical_warnings[item.key]
                    : null;
                  const meta =
                    warningValue === null
                      ? WARN_NONE_META
                      : warningValue
                        ? WARN_ALERT_META
                        : WARN_OK_META;
                  return (
                    <div key={item.key} className="flex items-center justify-between gap-2">
                      <span className="min-w-0 truncate text-[var(--text-secondary)]">
                        {item.label}
                      </span>
                      <StatusPill meta={meta} />
                    </div>
                  );
                })}
              </div>
            </div>

            <dl className="rc-card-subtle grid grid-cols-1 gap-x-6 gap-y-2 px-3 py-2.5 sm:grid-cols-2">
              {nvmeRows.map((row) => (
                <div key={row.label} className="flex items-center justify-between gap-3 text-xs">
                  <dt className="shrink-0 text-[var(--text-muted)]">{row.label}</dt>
                  <dd
                    className="rc-num min-w-0 truncate text-right font-medium text-[var(--text-primary)]"
                    title={row.value}
                  >
                    {row.value}
                  </dd>
                </div>
              ))}
            </dl>
          </div>
        ) : null}

        {!showSmartTable && !showNvmeDetails ? (
          <div className="rc-card-subtle px-3.5 py-3 text-xs text-[var(--text-secondary)]">
            <div className="font-medium text-[var(--text-primary)]">
              当前控制器未返回 S.M.A.R.T. 详表
            </div>
            <p className="mt-1 text-[11px] text-[var(--text-muted)]">
              {selectedDisk.telemetry_note?.trim() ||
                '该磁盘控制器、接口类型或当前权限暂不支持读取底层健康日志，核心摘要仅展示系统可确认的信息。'}
            </p>
          </div>
        ) : null}
      </section>
    </div>
  );
}
