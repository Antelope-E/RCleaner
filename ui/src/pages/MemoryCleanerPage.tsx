import { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import { Keyboard, Loader2, MemoryStick, RotateCcw } from 'lucide-react';
import {
  cleanMemoryNow,
  formatCoreError,
  getMemoryCleanerSettings,
  getMemorySnapshot,
  saveMemoryCleanerSettings,
} from '../api/client';
import type {
  MemoryCleanerSettings,
  MemoryCleanOptions,
  MemorySnapshot,
} from '../api/types';
import { ConfirmModal } from '../components/ConfirmModal';
import { formatBytes } from '../components/EmptyState';
import { MEMORY_REGION_LABELS, sanitizeUserDetail } from '../i18n/labels';
import { pushToast, triggerRelaunchAsAdmin, updatePageCache, useAppStore } from '../store/useAppStore';

const DEFAULT_MEMORY_OPTIONS: MemoryCleanOptions = {
  working_set: false,
  system_file_cache: true,
  modified_page_list: false,
  standby_list: true,
  standby_list_low: true,
  modified_file_cache: true,
  registry_cache: true,
  combine_memory_lists: true,
};

const DEFAULT_SETTINGS: MemoryCleanerSettings = {
  options: { ...DEFAULT_MEMORY_OPTIONS },
  auto_clean_on_threshold: false,
  threshold_percent: 80,
  auto_clean_on_interval: false,
  interval_minutes: 30,
  hotkey_enabled: false,
  hotkey: 'Ctrl+F1',
};

interface RegionMeta {
  key: keyof MemoryCleanOptions;
  label: string;
  desc: string;
  caution?: boolean;
}

const REGION_ITEMS: RegionMeta[] = [
  { key: 'working_set', label: '工作集', desc: '回收前台与后台空闲驻留页（默认关）', caution: true },
  { key: 'system_file_cache', label: '系统文件缓存', desc: '释放闲置的文件系统缓存' },
  { key: 'modified_page_list', label: '已修改页面列表', desc: '将待写入的内存数据保存至磁盘后再释放（默认关闭）', caution: true },
  { key: 'standby_list', label: '待机列表', desc: '清理常规待机缓存页面' },
  { key: 'standby_list_low', label: '低优先级待机列表', desc: '优先释放低优先级待机页' },
  { key: 'modified_file_cache', label: '已修改文件缓存', desc: '同步并回收文件系统元数据缓存' },
  { key: 'registry_cache', label: '注册表缓存', desc: '释放已提交的注册表缓冲空间' },
  { key: 'combine_memory_lists', label: '合并内存列表', desc: '合并相同内容的物理内存页' },
];

function normalizeKeyFromEvent(e: KeyboardEvent): string | null {
  const code = e.code;
  if (/^F([1-9]|1[0-2])$/.test(code)) {
    return code;
  }
  if (/^Key([A-Z])$/.test(code)) {
    return code.slice(3);
  }
  if (/^Digit([0-9])$/.test(code)) {
    return code.slice(5);
  }
  return null;
}

function ToggleSwitch({
  checked,
  disabled,
  label,
  onToggle,
}: {
  checked: boolean;
  disabled?: boolean;
  label: string;
  onToggle: () => void;
}) {
  return (
    <button
      type="button"
      role="switch"
      aria-checked={checked}
      aria-label={label}
      disabled={disabled}
      onClick={onToggle}
      className={`relative inline-flex h-5 w-9 shrink-0 items-center rounded-full transition-colors disabled:cursor-not-allowed disabled:opacity-50 ${
        checked
          ? 'bg-[var(--toggle-on)]'
          : 'bg-[var(--bg-hover)] ring-1 ring-[var(--border-strong)]'
      }`}
    >
      <span
        className={`inline-block h-3.5 w-3.5 transform rounded-full bg-[var(--switch-thumb)] shadow transition-transform ${
          checked ? 'translate-x-4.5' : 'translate-x-1'
        }`}
      />
    </button>
  );
}

export function MemoryCleanerPage() {
  const privilegeStatus = useAppStore((s) => s.privilegeStatus);
  const cachedSnapshot = useAppStore((s) => s.pageCache.memorySnapshot);
  const cachedSettings = useAppStore((s) => s.pageCache.memorySettings);
  const lastReport = useAppStore((s) => s.pageCache.lastMemoryCleanReport);

  const [snapshot, setSnapshot] = useState<MemorySnapshot | null>(cachedSnapshot);
  const [settings, setSettings] = useState<MemoryCleanerSettings>(
    cachedSettings ?? DEFAULT_SETTINGS,
  );
  const [thresholdDraft, setThresholdDraft] = useState<string>(
    String((cachedSettings ?? DEFAULT_SETTINGS).threshold_percent),
  );
  const [intervalDraft, setIntervalDraft] = useState<string>(
    String((cachedSettings ?? DEFAULT_SETTINGS).interval_minutes),
  );

  const [cleaning, setCleaning] = useState(false);
  const [saving, setSaving] = useState(false);
  const [capturingHotkey, setCapturingHotkey] = useState(false);
  const [hotkeyHint, setHotkeyHint] = useState<string | null>(null);
  const [adminPrompt, setAdminPrompt] = useState<{
    open: boolean;
    title: string;
    description: string;
  }>({ open: false, title: '', description: '' });

  const saveTimerRef = useRef<number | null>(null);
  const pendingSaveRef = useRef<MemoryCleanerSettings | null>(null);
  const saveSeqRef = useRef(0);
  const mountedRef = useRef(true);
  const snapInFlightRef = useRef(false);
  const latestSettingsRef = useRef<MemoryCleanerSettings>(settings);
  const thresholdDraftRef = useRef<string>(thresholdDraft);
  const intervalDraftRef = useRef<string>(intervalDraft);
  latestSettingsRef.current = settings;
  thresholdDraftRef.current = thresholdDraft;
  intervalDraftRef.current = intervalDraft;

  const isElevated = Boolean(privilegeStatus?.is_elevated);

  useEffect(() => {
    if (cachedSnapshot) {
      setSnapshot(cachedSnapshot);
    }
  }, [cachedSnapshot]);

  const refreshSnapshot = useCallback(async () => {
    if (snapInFlightRef.current) return;
    snapInFlightRef.current = true;
    try {
      const next = await getMemorySnapshot();
      if (!mountedRef.current) return;
      setSnapshot(next);
      updatePageCache({ memorySnapshot: next });
    } catch {
      // Keep previous snapshot silently during periodic polling.
    } finally {
      snapInFlightRef.current = false;
    }
  }, []);

  useEffect(() => {
    mountedRef.current = true;
    let alive = true;
    void (async () => {
      try {
        const [snap, cfg] = await Promise.all([
          getMemorySnapshot().catch(() => null),
          getMemoryCleanerSettings().catch(() => null),
        ]);
        if (!alive) return;
        if (snap) {
          setSnapshot(snap);
          updatePageCache({ memorySnapshot: snap });
        }
        if (cfg) {
          setSettings(cfg);
          setThresholdDraft(String(cfg.threshold_percent));
          setIntervalDraft(String(cfg.interval_minutes));
          updatePageCache({ memorySettings: cfg });
        }
      } catch {
        // Handled per call above.
      }
    })();

    const pollTimer = window.setInterval(() => {
      if (alive && !document.hidden) void refreshSnapshot();
    }, 2000);

    const onVisibilityChange = () => {
      if (alive && !document.hidden) {
        void refreshSnapshot();
      }
    };
    document.addEventListener('visibilitychange', onVisibilityChange);

    return () => {
      alive = false;
      mountedRef.current = false;
      window.clearInterval(pollTimer);
      document.removeEventListener('visibilitychange', onVisibilityChange);
      if (saveTimerRef.current !== null) {
        window.clearTimeout(saveTimerRef.current);
        saveTimerRef.current = null;
        const pending = pendingSaveRef.current;
        pendingSaveRef.current = null;
        if (pending) {
          void saveMemoryCleanerSettings(pending)
            .then((saved) => updatePageCache({ memorySettings: saved }))
            .catch(() => undefined);
        }
      }
    };
  }, [refreshSnapshot]);

  const persistSettings = useCallback(
    async (next: MemoryCleanerSettings, silentOnSuccess = true): Promise<boolean> => {
      if (saveTimerRef.current !== null) {
        window.clearTimeout(saveTimerRef.current);
        saveTimerRef.current = null;
      }
      pendingSaveRef.current = null;
      const seq = ++saveSeqRef.current;
      setSaving(true);
      try {
        const saved = await saveMemoryCleanerSettings(next);
        if (seq === saveSeqRef.current) {
          latestSettingsRef.current = saved;
          thresholdDraftRef.current = String(saved.threshold_percent);
          intervalDraftRef.current = String(saved.interval_minutes);
          updatePageCache({ memorySettings: saved });
          if (mountedRef.current) {
            setSettings(saved);
            setThresholdDraft(String(saved.threshold_percent));
            setIntervalDraft(String(saved.interval_minutes));
          }
        }
        if (!silentOnSuccess) {
          pushToast('success', '已保存设置');
        }
        return true;
      } catch (err) {
        if (seq === saveSeqRef.current) {
          const formatted = formatCoreError(err);
          pushToast('error', formatted.title, formatted.detail);
        }
        return false;
      } finally {
        if (mountedRef.current && seq === saveSeqRef.current) {
          setSaving(false);
        }
      }
    },
    [],
  );

  const scheduleSettingsSave = useCallback(
    (next: MemoryCleanerSettings) => {
      pendingSaveRef.current = next;
      if (saveTimerRef.current !== null) {
        window.clearTimeout(saveTimerRef.current);
      }
      saveTimerRef.current = window.setTimeout(() => {
        saveTimerRef.current = null;
        const payload = pendingSaveRef.current ?? next;
        pendingSaveRef.current = null;
        void persistSettings(payload);
      }, 300);
    },
    [persistSettings],
  );

  useEffect(() => {
    if (!capturingHotkey) return;
    const onKeyDown = (e: KeyboardEvent) => {
      e.preventDefault();
      e.stopPropagation();

      if (e.key === 'Escape') {
        setCapturingHotkey(false);
        setHotkeyHint(null);
        return;
      }

      if (e.key === 'Control' || e.key === 'Alt' || e.key === 'Shift' || e.key === 'Meta') {
        return;
      }

      const mods: string[] = [];
      if (e.ctrlKey) mods.push('Ctrl');
      if (e.altKey) mods.push('Alt');
      if (e.shiftKey) mods.push('Shift');

      if (mods.length === 0) {
        setHotkeyHint('请至少按住 Ctrl、Alt 或 Shift 之一');
        return;
      }

      const baseKey = normalizeKeyFromEvent(e);
      if (!baseKey) {
        setHotkeyHint('仅支持 F1–F12、字母或数字键');
        return;
      }

      const nextSpec = `${mods.join('+')}+${baseKey}`;
      setCapturingHotkey(false);
      setHotkeyHint(null);

      const prev = latestSettingsRef.current;
      const next: MemoryCleanerSettings = { ...prev, hotkey: nextSpec };
      latestSettingsRef.current = next;
      setSettings(next);
      void persistSettings(next, false).then((ok) => {
        if (!ok) {
          latestSettingsRef.current = prev;
          if (mountedRef.current) setSettings(prev);
        }
      });
    };

    window.addEventListener('keydown', onKeyDown, true);
    return () => window.removeEventListener('keydown', onKeyDown, true);
  }, [capturingHotkey, persistSettings]);

  const handleToggleRegion = (key: keyof MemoryCleanOptions) => {
    const cur = latestSettingsRef.current;
    const next: MemoryCleanerSettings = {
      ...cur,
      options: {
        ...cur.options,
        [key]: !cur.options[key],
      },
    };
    latestSettingsRef.current = next;
    setSettings(next);
    scheduleSettingsSave(next);
  };

  const handleResetDefaults = () => {
    const cur = latestSettingsRef.current;
    const next: MemoryCleanerSettings = {
      ...cur,
      options: { ...DEFAULT_MEMORY_OPTIONS },
    };
    latestSettingsRef.current = next;
    setSettings(next);
    void persistSettings(next, false);
  };

  const handleCleanNow = async () => {
    if (!isElevated) {
      setAdminPrompt({
        open: true,
        title: '需要管理员运行',
        description: '回收系统内存缓存需要管理员权限，是否开启管理员运行并重新启动？',
      });
      return;
    }

    const options = latestSettingsRef.current.options;
    const anySelected = Object.values(options).some(Boolean);
    if (!anySelected) {
      pushToast('warning', '请至少选择一项清理区域');
      return;
    }

    setCleaning(true);
    try {
      const report = await cleanMemoryNow(options);
      updatePageCache({
        memorySnapshot: report.after,
        lastMemoryCleanReport: { triggerLabel: '手动清理', report },
      });
      if (mountedRef.current) setSnapshot(report.after);
      if (report.failed_regions.length > 0 && report.executed_regions.length === 0) {
        const [k, reason] = report.failed_regions[0] ?? ['', ''];
        const label = MEMORY_REGION_LABELS[k] ?? k;
        const safeReason = sanitizeUserDetail(reason, '未能释放该内存区域，请以管理员身份运行后重试');
        pushToast('warning', `未能释放「${label}」`, safeReason);
      } else if (report.failed_regions.length > 0) {
        const failedNames = report.failed_regions
          .map(([k, reason]) => {
            const label = MEMORY_REGION_LABELS[k] ?? k;
            const safeReason = sanitizeUserDetail(reason, '');
            return safeReason ? `${label}（${safeReason}）` : label;
          })
          .join('、');
        pushToast(
          'warning',
          '部分区域未完成清理',
          `已释放 ${formatBytes(report.reclaimed_physical_bytes)}，未完成：${failedNames}`,
        );
      } else {
        pushToast(
          'success',
          '内存清理完成',
          `释放 ${formatBytes(report.reclaimed_physical_bytes)} · 待机缓存释放 ${formatBytes(report.reclaimed_standby_bytes)}`,
        );
      }
    } catch (err) {
      const formatted = formatCoreError(err);
      if (formatted.code === 'PERMISSION_DENIED' && mountedRef.current) {
        setAdminPrompt({
          open: true,
          title: '需要管理员运行',
          description: '当前权限不足以清理系统内存缓存，是否开启管理员运行并重新启动？',
        });
      } else {
        pushToast('error', formatted.title, formatted.detail);
      }
    } finally {
      if (mountedRef.current) setCleaning(false);
    }
  };

  const parseClampedInt = (raw: string, min: number, max: number, fallback: number): number => {
    const trimmed = raw.trim();
    if (!/^\d+$/.test(trimmed)) return fallback;
    const parsed = Number.parseInt(trimmed, 10);
    if (!Number.isFinite(parsed)) return fallback;
    return Math.min(max, Math.max(min, parsed));
  };

  const handleToggleThreshold = () => {
    const cur = latestSettingsRef.current;
    const threshold = parseClampedInt(thresholdDraftRef.current, 60, 95, cur.threshold_percent);
    const next: MemoryCleanerSettings = {
      ...cur,
      threshold_percent: threshold,
      auto_clean_on_threshold: !cur.auto_clean_on_threshold,
    };
    latestSettingsRef.current = next;
    thresholdDraftRef.current = String(threshold);
    setThresholdDraft(String(threshold));
    setSettings(next);
    void persistSettings(next);
  };

  const handleThresholdCommit = (raw: string) => {
    const cur = latestSettingsRef.current;
    const clamped = parseClampedInt(raw, 60, 95, cur.threshold_percent);
    thresholdDraftRef.current = String(clamped);
    setThresholdDraft(String(clamped));
    if (clamped === cur.threshold_percent) return;
    const next: MemoryCleanerSettings = { ...cur, threshold_percent: clamped };
    latestSettingsRef.current = next;
    setSettings(next);
    void persistSettings(next);
  };

  const handleToggleInterval = () => {
    const cur = latestSettingsRef.current;
    const interval = parseClampedInt(intervalDraftRef.current, 5, 1440, cur.interval_minutes);
    const next: MemoryCleanerSettings = {
      ...cur,
      interval_minutes: interval,
      auto_clean_on_interval: !cur.auto_clean_on_interval,
    };
    latestSettingsRef.current = next;
    intervalDraftRef.current = String(interval);
    setIntervalDraft(String(interval));
    setSettings(next);
    void persistSettings(next);
  };

  const handleIntervalCommit = (raw: string) => {
    const cur = latestSettingsRef.current;
    const clamped = parseClampedInt(raw, 5, 1440, cur.interval_minutes);
    intervalDraftRef.current = String(clamped);
    setIntervalDraft(String(clamped));
    if (clamped === cur.interval_minutes) return;
    const next: MemoryCleanerSettings = { ...cur, interval_minutes: clamped };
    latestSettingsRef.current = next;
    setSettings(next);
    void persistSettings(next);
  };

  const handleToggleHotkey = () => {
    const prev = latestSettingsRef.current;
    const next: MemoryCleanerSettings = { ...prev, hotkey_enabled: !prev.hotkey_enabled };
    latestSettingsRef.current = next;
    setSettings(next);
    void persistSettings(next).then((ok) => {
      if (!ok) {
        latestSettingsRef.current = prev;
        if (mountedRef.current) setSettings(prev);
      }
    });
  };

  const selectedCount = useMemo(
    () => Object.values(settings.options).filter(Boolean).length,
    [settings.options],
  );

  const usedRatio =
    snapshot && snapshot.total_physical_bytes > 0
      ? Math.min(1, Math.max(0, snapshot.used_physical_bytes / snapshot.total_physical_bytes))
      : 0;
  const usedPlusStandbyRatio =
    snapshot && snapshot.total_physical_bytes > 0
      ? Math.min(
          1,
          Math.max(
            usedRatio,
            (snapshot.used_physical_bytes + snapshot.standby_cache_bytes) /
              snapshot.total_physical_bytes,
          ),
        )
      : 0;

  return (
    <div className="mx-auto max-w-[980px] space-y-5">
      <div className="flex flex-wrap items-end justify-between gap-3">
        <div>
          <h1 className="text-[18px] font-semibold tracking-tight text-[var(--text-primary)]">
            内存清理
          </h1>
          <p className="mt-0.5 text-xs text-[var(--text-muted)]">释放闲置物理内存与缓存</p>
        </div>

        <button
          type="button"
          disabled={cleaning}
          onClick={() => void handleCleanNow()}
          className="rc-btn-primary inline-flex items-center gap-1.5 px-4 py-2 text-xs"
        >
          {cleaning ? (
            <Loader2 className="h-3.5 w-3.5 animate-spin" strokeWidth={1.65} />
          ) : (
            <MemoryStick className="h-3.5 w-3.5" strokeWidth={1.65} />
          )}
          {cleaning ? '正在清理…' : '立即清理内存'}
        </button>
      </div>

      {/* Card 1: Real-time Monitor & Dual-Segment GPU scaleX Bar */}
      <section className="rc-card space-y-4 p-5">
        <div className="flex flex-wrap items-baseline justify-between gap-4">
          <div className="flex items-baseline gap-2.5">
            <span className="rc-num text-3xl font-semibold tracking-tight text-[var(--text-primary)]">
              {snapshot ? `${snapshot.memory_load_percent}%` : '—'}
            </span>
            <span className="text-xs text-[var(--text-muted)]">物理内存占用</span>
          </div>

          <div className="rc-num flex flex-wrap items-center gap-x-5 gap-y-1 text-xs">
            <span className="text-[var(--text-secondary)]">
              已用{' '}
              <strong className="font-semibold text-[var(--text-primary)]">
                {snapshot ? formatBytes(snapshot.used_physical_bytes) : '—'}
              </strong>
            </span>
            <span className="text-[var(--text-secondary)]">
              待机缓存{' '}
              <strong className="font-semibold text-[var(--dot-warn)]">
                {snapshot ? formatBytes(snapshot.standby_cache_bytes) : '—'}
              </strong>
            </span>
            <span className="text-[var(--text-secondary)]">
              可用{' '}
              <strong className="font-semibold text-[var(--text-primary)]">
                {snapshot ? formatBytes(snapshot.available_physical_bytes) : '—'}
              </strong>
            </span>
            <span className="text-[var(--text-muted)]">
              总量 {snapshot ? formatBytes(snapshot.total_physical_bytes) : '—'}
            </span>
            {snapshot ? (
              <span
                className="text-[var(--text-muted)]"
                title={`系统总提交：已提交 ${formatBytes(snapshot.commit_used_bytes)} / 上限 ${formatBytes(snapshot.commit_total_bytes)}（含物理内存与分页文件）`}
              >
                {!snapshot.pagefile_configured || snapshot.pagefile_total_bytes === 0
                  ? '虚拟内存 未开启'
                  : `虚拟内存 ${formatBytes(snapshot.pagefile_used_bytes)} / ${formatBytes(snapshot.pagefile_total_bytes)}`}
              </span>
            ) : null}
          </div>
        </div>

        {/* GPU-only scaleX dual-segment bar */}
        <div className="relative h-2.5 w-full overflow-hidden rounded-full bg-[var(--bg-subtle)]">
          <div
            className="absolute inset-0 origin-left bg-[var(--bar-standby)] transition-transform duration-300 ease-out"
            style={{ transform: `scaleX(${usedPlusStandbyRatio})` }}
          />
          <div
            className="absolute inset-0 origin-left bg-[var(--accent)] transition-transform duration-300 ease-out"
            style={{ transform: `scaleX(${usedRatio})` }}
          />
        </div>

        <div className="flex flex-wrap items-center justify-between gap-2 text-[11px] text-[var(--text-muted)]">
          <div className="flex items-center gap-4">
            <span className="inline-flex items-center gap-1.5">
              <span className="h-2 w-2 rounded-full bg-[var(--accent)]" />
              已用内存
            </span>
            <span className="inline-flex items-center gap-1.5">
              <span className="h-2 w-2 rounded-full bg-[var(--bar-standby)]" />
              待机缓存（可回收）
            </span>
            <span className="inline-flex items-center gap-1.5">
              <span className="h-2 w-2 rounded-full bg-[var(--bg-subtle)] ring-1 ring-[var(--border-strong)]" />
              空闲可用
            </span>
          </div>

          {lastReport ? (
            <span className="rc-num text-[var(--dot-safe)]">
              {lastReport.triggerLabel}：释放 {formatBytes(lastReport.report.reclaimed_physical_bytes)}
              （待机 {formatBytes(lastReport.report.reclaimed_standby_bytes)} ·{' '}
              {lastReport.report.elapsed_ms} ms）
              {lastReport.report.failed_regions.length > 0 ? (
                <span className="ml-2 text-[var(--dot-warn)]">
                  · 未完成 {lastReport.report.failed_regions.length} 项（
                  {lastReport.report.failed_regions
                    .map(([k, reason]) => {
                      const label = MEMORY_REGION_LABELS[k] ?? k;
                      const safeReason = sanitizeUserDetail(reason, '');
                      return safeReason ? `${label}：${safeReason}` : label;
                    })
                    .join('、')}
                  ）
                </span>
              ) : null}
            </span>
          ) : !isElevated ? (
            <span className="text-[var(--text-muted)]">需要管理员运行</span>
          ) : null}
        </div>
      </section>

      {/* Card 2: 2x4 Cleanup Region Grid */}
      <section className="rc-card space-y-4 p-5">
        <div className="flex items-center justify-between gap-2">
          <div>
            <h2 className="text-sm font-semibold text-[var(--text-primary)]">清理区域</h2>
            <p className="rc-num mt-0.5 text-[11px] text-[var(--text-muted)]">
              已选 {selectedCount} / {REGION_ITEMS.length} 项（默认勾选 6 项低影响缓存）
            </p>
          </div>
          <button
            type="button"
            disabled={saving}
            onClick={handleResetDefaults}
            className="rc-ghost-btn inline-flex items-center gap-1.5 px-2.5 py-1 text-xs"
          >
            <RotateCcw className="h-3.5 w-3.5" strokeWidth={1.65} />
            恢复默认
          </button>
        </div>

        <div className="grid grid-cols-1 gap-x-6 gap-y-2.5 sm:grid-cols-2 lg:grid-cols-4">
          {REGION_ITEMS.map((item) => {
            const checked = settings.options[item.key];
            return (
              <label
                key={item.key}
                className="rc-row-hover flex cursor-pointer items-start gap-2.5 rounded-lg px-2 py-2"
              >
                <input
                  type="checkbox"
                  checked={checked}
                  onChange={() => handleToggleRegion(item.key)}
                  className="mt-0.5 h-4 w-4 shrink-0"
                />
                <div className="min-w-0">
                  <div className="flex items-center gap-1.5">
                    <span className="text-xs font-medium text-[var(--text-primary)]">
                      {item.label}
                    </span>
                    {item.caution ? (
                      <span
                        className="h-1.5 w-1.5 shrink-0 rounded-full bg-[var(--dot-warn)]"
                        title="高影响项，默认不勾选"
                      />
                    ) : null}
                  </div>
                  <p className="mt-0.5 text-[11px] leading-snug text-[var(--text-muted)]">
                    {item.desc}
                  </p>
                </div>
              </label>
            );
          })}
        </div>
      </section>

      {/* Card 3: 3 Automation & Hotkey Rows */}
      <section className="rc-card overflow-hidden">
        <div className="rc-divider border-b px-5 py-3.5">
          <h2 className="text-sm font-semibold text-[var(--text-primary)]">自动化与快捷键</h2>
        </div>

        <div className="rc-divider divide-y px-5">
          {/* Row 1: Threshold auto clean */}
          <div className="flex flex-wrap items-center justify-between gap-4 py-3.5">
            <div className="min-w-0">
              <div className="text-[13px] font-medium text-[var(--text-primary)]">
                内存占用达到阈值时自动清理
              </div>
              <p className="mt-0.5 text-[11px] text-[var(--text-muted)]">
                仅在本程序运行期间生效，范围 60–95%，间隔不少于 180 秒
              </p>
            </div>
            <div className="flex items-center gap-3">
              <div className="flex items-center gap-1.5 text-xs text-[var(--text-secondary)]">
                <input
                  type="text"
                  inputMode="numeric"
                  aria-label="内存清理阈值百分比"
                  value={thresholdDraft}
                  onChange={(e) => {
                    thresholdDraftRef.current = e.target.value;
                    setThresholdDraft(e.target.value);
                  }}
                  onBlur={() => handleThresholdCommit(thresholdDraftRef.current)}
                  onKeyDown={(e) => {
                    if (e.key === 'Enter') {
                      handleThresholdCommit(thresholdDraftRef.current);
                      e.currentTarget.blur();
                    }
                  }}
                  className="rc-input rc-num w-16 px-2 py-1 text-center text-xs"
                />
                <span>%</span>
              </div>
              <ToggleSwitch
                checked={settings.auto_clean_on_threshold}
                label="切换阈值自动清理"
                onToggle={handleToggleThreshold}
              />
            </div>
          </div>

          {/* Row 3: Interval auto clean */}
          <div className="flex flex-wrap items-center justify-between gap-4 py-3.5">
            <div className="min-w-0">
              <div className="text-[13px] font-medium text-[var(--text-primary)]">
                定时自动清理
              </div>
              <p className="mt-0.5 text-[11px] text-[var(--text-muted)]">
                按固定间隔执行清理，范围 5–1440 分钟
              </p>
            </div>
            <div className="flex items-center gap-3">
              <div className="flex items-center gap-1.5 text-xs text-[var(--text-secondary)]">
                <input
                  type="text"
                  inputMode="numeric"
                  aria-label="定时自动清理间隔分钟"
                  value={intervalDraft}
                  onChange={(e) => {
                    intervalDraftRef.current = e.target.value;
                    setIntervalDraft(e.target.value);
                  }}
                  onBlur={() => handleIntervalCommit(intervalDraftRef.current)}
                  onKeyDown={(e) => {
                    if (e.key === 'Enter') {
                      handleIntervalCommit(intervalDraftRef.current);
                      e.currentTarget.blur();
                    }
                  }}
                  className="rc-input rc-num w-20 px-2 py-1 text-center text-xs"
                />
                <span>分钟</span>
              </div>
              <ToggleSwitch
                checked={settings.auto_clean_on_interval}
                label="切换定时自动清理"
                onToggle={handleToggleInterval}
              />
            </div>
          </div>

          {/* Row 4: Global hotkey */}
          <div className="flex flex-wrap items-center justify-between gap-4 py-3.5">
            <div className="min-w-0">
              <div className="flex items-center gap-2">
                <Keyboard className="h-3.5 w-3.5 text-[var(--text-secondary)]" strokeWidth={1.65} />
                <span className="text-[13px] font-medium text-[var(--text-primary)]">
                  全局快捷键清理
                </span>
              </div>
              <p className="mt-0.5 pl-5 text-[11px] text-[var(--text-muted)]">
                {hotkeyHint ? (
                  <span className="text-[var(--dot-warn)]">{hotkeyHint}</span>
                ) : capturingHotkey ? (
                  '请按下新的组合键（按 Esc 取消）'
                ) : (
                  '点击右侧按键框可重新录制，退出程序后自动注销'
                )}
              </p>
            </div>
            <div className="flex items-center gap-3">
              <button
                type="button"
                onClick={() => {
                  setHotkeyHint(null);
                  setCapturingHotkey((v) => !v);
                }}
                className={`rc-num min-w-[108px] rounded-md border px-2.5 py-1 text-center font-mono text-xs transition-colors ${
                  capturingHotkey
                    ? 'border-[var(--accent)] bg-[var(--bg-active)] text-[var(--text-primary)]'
                    : 'border-[var(--border-strong)] bg-[var(--bg-subtle)] text-[var(--text-primary)] hover:bg-[var(--bg-hover)]'
                }`}
              >
                {capturingHotkey ? '按键录制中…' : settings.hotkey}
              </button>
              <ToggleSwitch
                checked={settings.hotkey_enabled}
                label="切换全局快捷键清理"
                onToggle={handleToggleHotkey}
              />
            </div>
          </div>
        </div>
      </section>

      <ConfirmModal
        open={adminPrompt.open}
        title={adminPrompt.title}
        description={adminPrompt.description}
        tone="primary"
        confirmLabel="开启管理员运行"
        onConfirm={() => {
          setAdminPrompt((prev) => ({ ...prev, open: false }));
          void triggerRelaunchAsAdmin('enable-skip-uac');
        }}
        onCancel={() => setAdminPrompt((prev) => ({ ...prev, open: false }))}
      />
    </div>
  );
}
