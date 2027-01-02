import { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import {
  FolderOpen,
  Loader2,
  PackageMinus,
  RefreshCw,
  ScanSearch,
  Search,
  Trash2,
} from 'lucide-react';
import {
  formatCoreError,
  listInstalledApps,
  openInExplorer,
  previewAppLeftovers,
  removeBrokenUninstallEntry,
} from '../api/client';
import type { InstalledApp, LeftoverCandidate } from '../api/types';
import { ConfirmModal } from '../components/ConfirmModal';
import { CustomSelect } from '../components/CustomSelect';
import { EmptyState, formatBytes, formatElapsedMmSs } from '../components/EmptyState';
import { PostUninstallLeftoverModal } from '../components/PostUninstallLeftoverModal';
import { INSTALLER_TYPE_LABELS, LEFTOVER_KIND_LABELS } from '../i18n/labels';
import {
  cancelUninstallWait,
  finishUninstallWaitManually,
  invalidatePageCache,
  pushToast,
  setPendingLeftoverReport,
  startUninstallAndWait,
  triggerPostUninstallDeepScan,
  UNINSTALL_INVALIDATE_KEYS,
  updatePageCache,
  useAppStore,
  useHasLaneTask,
} from '../store/useAppStore';

type AppSortKey = 'name' | 'size' | 'date';
type AppFilterKey = 'all' | 'broken' | 'quiet';

const SORT_OPTIONS: ReadonlyArray<{ value: AppSortKey; label: string }> = [
  { value: 'name', label: '按名称' },
  { value: 'size', label: '按占用大小' },
  { value: 'date', label: '按安装日期' },
];

function canAppQuietUninstall(app: InstalledApp): boolean {
  return app.installer_type !== 'unknown' || Boolean(app.quiet_uninstall_string);
}

function AppListIcon({ app, size = 'sm' }: { app: InstalledApp; size?: 'sm' | 'md' }) {
  const [broken, setBroken] = useState(false);
  const initial = (app.display_name.trim().charAt(0) || '?').toUpperCase();
  const dim = size === 'md' ? 'h-8 w-8 text-xs' : 'h-6 w-6 text-[10.5px]';

  if (app.icon_data_url && !broken) {
    return (
      <img
        src={app.icon_data_url}
        alt={app.display_name}
        onError={() => setBroken(true)}
        className={`${dim} shrink-0 rounded-md border border-[var(--border-subtle)] bg-[var(--bg-subtle)] object-contain p-0.5`}
      />
    );
  }
  return (
    <div
      className={`${dim} rc-badge-info flex shrink-0 items-center justify-center rounded-md font-semibold`}
    >
      {initial}
    </div>
  );
}

export function UninstallerPage() {
  const pkgBusy = useHasLaneTask('pkg_ops');
  const apps = useAppStore((s) => s.pageCache.installedApps);
  const waitingApp = useAppStore((s) => s.waitingUninstallApp);
  const waitingStartedAt = useAppStore((s) => s.waitingUninstallStartedAt);
  const pendingLeftoverReport = useAppStore((s) => s.pendingLeftoverReport);
  const [loading, setLoading] = useState(false);
  const [query, setQuery] = useState('');
  const [sortBy, setSortBy] = useState<AppSortKey>('name');
  const [filterBy, setFilterBy] = useState<AppFilterKey>('all');
  const [selectedId, setSelectedId] = useState<string | null>(null);
  const [leftovers, setLeftovers] = useState<LeftoverCandidate[]>([]);
  const [leftoversLoading, setLeftoversLoading] = useState(false);
  const [confirmMode, setConfirmMode] = useState<{ open: boolean; quiet: boolean }>({
    open: false,
    quiet: false,
  });
  const [confirmManualScanApp, setConfirmManualScanApp] = useState<InstalledApp | null>(null);
  const [confirmRemoveBrokenApp, setConfirmRemoveBrokenApp] = useState<InstalledApp | null>(null);
  const [confirmCancelWaitOpen, setConfirmCancelWaitOpen] = useState(false);
  const [removingBroken, setRemovingBroken] = useState(false);
  const [lastBrokenBackup, setLastBrokenBackup] = useState<string | null>(null);
  const [nowMs, setNowMs] = useState(() => Date.now());

  const reqSeqRef = useRef(0);
  const attemptedRef = useRef(false);
  const mountedRef = useRef(true);
  const cleanedReportRef = useRef<object | null>(null);
  const pendingLeftoverRef = useRef(pendingLeftoverReport);
  pendingLeftoverRef.current = pendingLeftoverReport;

  useEffect(() => {
    mountedRef.current = true;
    return () => {
      mountedRef.current = false;
      const cur = pendingLeftoverRef.current;
      if (cur && cleanedReportRef.current === cur.report) {
        setPendingLeftoverReport(null);
      }
    };
  }, []);

  useEffect(() => {
    if (!waitingApp) {
      setConfirmCancelWaitOpen(false);
      return;
    }
    setNowMs(Date.now());
    const timer = window.setInterval(() => setNowMs(Date.now()), 1000);
    return () => window.clearInterval(timer);
  }, [waitingApp, waitingStartedAt]);

  const loadApps = useCallback(async (): Promise<InstalledApp[] | null> => {
    if (mountedRef.current) setLoading(true);
    try {
      const list = await listInstalledApps();
      updatePageCache({ installedApps: list });
      return list;
    } catch (err) {
      const formatted = formatCoreError(err);
      pushToast('error', formatted.title, formatted.detail);
      return null;
    } finally {
      if (mountedRef.current) setLoading(false);
    }
  }, []);

  useEffect(() => {
    if (apps || attemptedRef.current) return;
    attemptedRef.current = true;
    void loadApps();
  }, [apps, loadApps]);

  const brokenCount = useMemo(
    () => (apps ?? []).filter((a) => a.is_broken).length,
    [apps],
  );
  const quietCount = useMemo(
    () => (apps ?? []).filter(canAppQuietUninstall).length,
    [apps],
  );

  const filteredApps = useMemo(() => {
    const kw = query.trim().toLowerCase();
    const list = (apps ?? []).filter((app) => {
      if (filterBy === 'broken' && !app.is_broken) return false;
      if (filterBy === 'quiet' && !canAppQuietUninstall(app)) return false;
      if (!kw) return true;
      return (
        app.display_name.toLowerCase().includes(kw) ||
        (app.publisher ?? '').toLowerCase().includes(kw)
      );
    });
    const sorted = [...list];
    if (sortBy === 'size') {
      sorted.sort((a, b) => (b.estimated_size_kb ?? 0) - (a.estimated_size_kb ?? 0));
    } else if (sortBy === 'date') {
      sorted.sort((a, b) => (b.install_date_unix ?? 0) - (a.install_date_unix ?? 0));
    } else {
      sorted.sort((a, b) => a.display_name.localeCompare(b.display_name, 'zh-CN'));
    }
    return sorted;
  }, [apps, query, filterBy, sortBy]);

  const selectedApp = useMemo<InstalledApp | null>(() => {
    if (!selectedId) return null;
    return filteredApps.find((a) => a.id === selectedId) ?? null;
  }, [filteredApps, selectedId]);

  const supportsQuietUninstall = Boolean(selectedApp && canAppQuietUninstall(selectedApp));

  const loadLeftoverPreview = useCallback(async (app: InstalledApp) => {
    const seq = ++reqSeqRef.current;
    setSelectedId(app.id);
    setLeftoversLoading(true);
    try {
      const list = await previewAppLeftovers(app.id);
      if (!mountedRef.current || seq !== reqSeqRef.current) return;
      setLeftovers(list);
    } catch (err) {
      if (!mountedRef.current || seq !== reqSeqRef.current) return;
      const formatted = formatCoreError(err);
      pushToast('warning', '预览关联目录失败', formatted.detail);
      setLeftovers([]);
    } finally {
      if (mountedRef.current && seq === reqSeqRef.current) {
        setLeftoversLoading(false);
      }
    }
  }, []);

  const handleSelectApp = (app: InstalledApp) => {
    void loadLeftoverPreview(app);
  };

  useEffect(() => {
    if (filteredApps.length === 0) {
      if (selectedId !== null) {
        reqSeqRef.current += 1;
        setSelectedId(null);
        setLeftovers([]);
        setLeftoversLoading(false);
      }
      return;
    }
    const stillVisible = selectedId ? filteredApps.some((a) => a.id === selectedId) : false;
    if (!stillVisible) {
      void loadLeftoverPreview(filteredApps[0]);
    }
  }, [filteredApps, selectedId, loadLeftoverPreview]);

  const triggerDeepScan = async (app: InstalledApp, stillInstalled: boolean) => {
    await triggerPostUninstallDeepScan(app, stillInstalled);
  };

  const handleOpenInstallDir = async (dir: string) => {
    try {
      await openInExplorer(dir);
    } catch (err) {
      const formatted = formatCoreError(err);
      pushToast('warning', formatted.title, formatted.detail);
    }
  };

  const handleConfirmRemoveBroken = async () => {
    const target = confirmRemoveBrokenApp;
    if (!target || removingBroken) return;
    setRemovingBroken(true);
    try {
      const backupPath = await removeBrokenUninstallEntry(target.id);
      invalidatePageCache([...UNINSTALL_INVALIDATE_KEYS]);
      pushToast('success', `已移除「${target.display_name}」无效条目`, `注册表备份：${backupPath}`);
      if (mountedRef.current) {
        setConfirmRemoveBrokenApp(null);
        setLastBrokenBackup(backupPath);
      }
      await loadApps();
    } catch (err) {
      if (mountedRef.current) setConfirmRemoveBrokenApp(null);
      const formatted = formatCoreError(err);
      pushToast('error', formatted.title, formatted.detail);
    } finally {
      if (mountedRef.current) setRemovingBroken(false);
    }
  };

  const handleExecuteUninstall = async () => {
    if (!selectedApp || waitingApp) return;
    const targetApp = selectedApp;
    const quiet = confirmMode.quiet;
    setConfirmMode({ open: false, quiet: false });
    await startUninstallAndWait(targetApp, quiet);
  };

  const handleManualFinishScan = async () => {
    const res = await finishUninstallWaitManually();
    if (res?.stillInstalled && mountedRef.current) {
      setConfirmManualScanApp(res.app);
    }
  };

  const handleRequestManualScan = (app: InstalledApp) => {
    const stillInstalled = (apps ?? []).some((a) => a.id === app.id);
    if (stillInstalled) {
      setConfirmManualScanApp(app);
      return;
    }
    void triggerDeepScan(app, false);
  };

  const busy = pkgBusy || Boolean(waitingApp);

  return (
    <div className="space-y-4">
      <div className="rc-divider flex flex-wrap items-end justify-between gap-3 border-b pb-3.5">
        <div>
          <h1 className="text-[18px] font-semibold tracking-tight text-[var(--text-primary)]">
            卸载程序
          </h1>
          <p className="mt-0.5 text-xs text-[var(--text-muted)]">卸载软件并扫描残留文件与注册表</p>
        </div>
      </div>

      {lastBrokenBackup ? (
        <div className="rc-banner-safe flex flex-wrap items-center justify-between gap-2 px-4 py-2 text-xs">
          <span className="min-w-0 flex-1 break-all font-mono text-[11px]">
            已移除无效卸载条目，备份：{lastBrokenBackup}
          </span>
          <button
            type="button"
            onClick={() => void handleOpenInstallDir(lastBrokenBackup)}
            className="rc-btn-secondary inline-flex shrink-0 items-center gap-1 px-2.5 py-1 text-[11px]"
          >
            <FolderOpen className="h-3 w-3" strokeWidth={1.65} />
            打开备份位置
          </button>
        </div>
      ) : null}

      {waitingApp ? (
        <div className="rc-banner-info flex flex-wrap items-center justify-between gap-3 px-4 py-2.5 text-xs">
          <div className="flex min-w-0 items-start gap-2">
            <Loader2 className="mt-0.5 h-4 w-4 shrink-0 animate-spin" strokeWidth={1.65} />
            <div className="min-w-0">
              <div className="flex flex-wrap items-center gap-2">
                <span>
                  正在等待「<strong>{waitingApp.display_name}</strong>」卸载完成…
                </span>
                <span className="rc-num text-[11px] opacity-80">
                  已耗时 {formatElapsedMmSs(waitingStartedAt ?? nowMs, nowMs)}
                </span>
              </div>
              <div className="mt-0.5 text-[11px] opacity-80">
                请留意任务栏的官方卸载窗口或系统权限确认提示
              </div>
            </div>
          </div>
          <div className="flex items-center gap-2">
            <button
              type="button"
              onClick={() => void handleManualFinishScan()}
              className="rc-btn-primary px-3 py-1 text-xs"
            >
              我已手动完成，立即扫描残留
            </button>
            <button
              type="button"
              onClick={() => setConfirmCancelWaitOpen(true)}
              className="rc-ghost-btn px-2.5 py-1 text-xs"
            >
              取消等待
            </button>
          </div>
        </div>
      ) : null}

      <div className="flex flex-col gap-5 lg:h-[calc(100vh-175px)] lg:min-h-[480px] lg:flex-row lg:items-stretch">
        {/* Master pane: fixed width, sticky search/count/refresh, independent scroll */}
        <section className="rc-divider flex min-h-0 w-full flex-col lg:w-[376px] lg:shrink-0 lg:border-r lg:pr-4">
          <div className="shrink-0 space-y-2 pb-3">
            <div className="flex items-center gap-2">
              <div className="relative min-w-0 flex-1">
                <Search
                  className="pointer-events-none absolute left-2.5 top-2 h-3.5 w-3.5 text-[var(--text-muted)]"
                  strokeWidth={1.65}
                />
                <input
                  type="text"
                  value={query}
                  onChange={(e) => setQuery(e.target.value)}
                  placeholder="搜索已安装程序…"
                  className="rc-input w-full py-1.5 pl-8 pr-3 text-xs"
                />
              </div>
              <button
                type="button"
                disabled={loading || Boolean(waitingApp)}
                onClick={() => void loadApps()}
                className="rc-btn-secondary inline-flex shrink-0 items-center gap-1.5 px-2.5 py-1.5 text-xs"
              >
                <RefreshCw
                  className={`h-3.5 w-3.5 ${loading ? 'animate-spin' : ''}`}
                  strokeWidth={1.65}
                />
                刷新
              </button>
            </div>
            <div className="flex flex-wrap items-center justify-between gap-2">
              <div className="flex items-center gap-1">
                {(
                  [
                    { id: 'all', label: `全部` },
                    { id: 'broken', label: brokenCount > 0 ? `失效条目 ${brokenCount}` : '失效条目' },
                    { id: 'quiet', label: quietCount > 0 ? `可静默 ${quietCount}` : '可静默' },
                  ] as const
                ).map((pill) => {
                  const active = filterBy === pill.id;
                  return (
                    <button
                      key={pill.id}
                      type="button"
                      onClick={() => setFilterBy(pill.id)}
                      className={`rc-num rounded-full border px-2 py-0.5 text-[10.5px] font-medium transition-colors ${
                        active
                          ? 'border-[var(--accent-soft-border)] bg-[var(--accent-soft)] text-[var(--accent)]'
                          : 'border-[var(--border-subtle)] text-[var(--text-secondary)] hover:bg-[var(--bg-hover)]'
                      }`}
                    >
                      {pill.label}
                    </button>
                  );
                })}
              </div>
              <CustomSelect
                value={sortBy}
                onChange={setSortBy}
                options={SORT_OPTIONS}
                size="sm"
                className="h-7 w-28 text-[11px]"
                ariaLabel="程序排序方式"
              />
            </div>
            <div className="rc-num flex items-center justify-between text-[11px] text-[var(--text-muted)]">
              <span>
                共 {apps ? apps.length : 0} 款程序
                {query.trim() || filterBy !== 'all' ? ` · 当前筛选 ${filteredApps.length} 款` : ''}
              </span>
            </div>
          </div>

          <div className="min-h-0 flex-1 overflow-y-auto pr-1">
            {loading && !apps ? (
              <div className="py-10 text-center text-xs text-[var(--text-muted)]">
                正在读取已安装程序与图标…
              </div>
            ) : filteredApps.length === 0 ? (
              <div className="py-10 text-center text-xs text-[var(--text-muted)]">
                未找到匹配的程序。
              </div>
            ) : (
              <div className="space-y-0.5 pb-2">
                {filteredApps.map((app) => {
                  const selected = app.id === selectedId;
                  return (
                    <button
                      key={app.id}
                      type="button"
                      onClick={() => handleSelectApp(app)}
                      className={`flex w-full items-center justify-between gap-3 rounded-lg px-2.5 py-2.5 text-left transition-colors ${
                        selected ? 'bg-[var(--bg-active)]' : 'rc-row-hover'
                      }`}
                    >
                      <div className="flex min-w-0 flex-1 items-center gap-2.5">
                        <AppListIcon app={app} size="sm" />
                        <div className="min-w-0 flex-1">
                          <div className="flex items-center gap-1.5">
                            <span className="truncate text-[12.5px] font-medium text-[var(--text-primary)]">
                              {app.display_name}
                            </span>
                            {app.is_broken ? (
                              <span className="shrink-0 rounded bg-[var(--badge-warn-bg)] px-1 py-0.5 text-[9.5px] font-medium text-[var(--badge-warn-fg)]">
                                失效
                              </span>
                            ) : null}
                          </div>
                          <div className="rc-num truncate text-[11px] text-[var(--text-muted)]">
                            {app.display_version ? `v${app.display_version}` : app.publisher ?? '—'}
                            {app.install_date ? ` · ${app.install_date}` : ''}
                          </div>
                        </div>
                      </div>
                      <div className="rc-num shrink-0 text-right text-[11px] text-[var(--text-secondary)]">
                        {app.estimated_size_kb ? formatBytes(app.estimated_size_kb * 1024) : '—'}
                      </div>
                    </button>
                  );
                })}
              </div>
            )}
          </div>
        </section>

        {/* Detail pane: flexible width, independent scroll */}
        <section className="min-h-0 flex-1 overflow-y-auto pr-1">
          {!selectedApp ? (
            <EmptyState
              icon={<PackageMinus className="h-5 w-5" strokeWidth={1.65} />}
              title="选择左侧程序查看详情"
              description="卸载完成后自动扫描残留文件与注册表。"
            />
          ) : (
            <div className="space-y-5 py-1">
              <div className="flex items-start gap-3">
                <AppListIcon app={selectedApp} size="md" />
                <div className="min-w-0">
                  <h2 className="text-[15px] font-semibold text-[var(--text-primary)]">
                    {selectedApp.display_name}
                  </h2>
                  <p className="rc-num mt-0.5 text-xs text-[var(--text-secondary)]">
                    {selectedApp.publisher ?? '未知发行方'} · {selectedApp.display_version ?? '—'} ·{' '}
                    {INSTALLER_TYPE_LABELS[selectedApp.installer_type]}
                  </p>
                </div>
              </div>

              <div className="flex flex-wrap items-center gap-2">
                <button
                  type="button"
                  disabled={busy}
                  onClick={() => setConfirmMode({ open: true, quiet: false })}
                  className="rc-btn-primary inline-flex items-center gap-1.5 px-4 py-2 text-xs"
                >
                  <Trash2 className="h-3.5 w-3.5" strokeWidth={1.65} />
                  卸载程序
                </button>
                {supportsQuietUninstall ? (
                  <button
                    type="button"
                    disabled={busy}
                    onClick={() => setConfirmMode({ open: true, quiet: true })}
                    className="rc-btn-secondary px-3.5 py-2 text-xs"
                  >
                    静默卸载
                  </button>
                ) : null}
                {selectedApp.install_location ? (
                  <button
                    type="button"
                    onClick={() => void handleOpenInstallDir(selectedApp.install_location ?? '')}
                    className="rc-btn-secondary inline-flex items-center gap-1.5 px-3 py-2 text-xs"
                  >
                    <FolderOpen className="h-3.5 w-3.5" strokeWidth={1.65} />
                    打开安装目录
                  </button>
                ) : null}
                <button
                  type="button"
                  disabled={busy}
                  onClick={() => handleRequestManualScan(selectedApp)}
                  className="rc-ghost-btn inline-flex items-center gap-1.5 px-3 py-2 text-xs"
                >
                  <ScanSearch className="h-3.5 w-3.5" strokeWidth={1.65} />
                  扫描残留
                </button>
                {selectedApp.is_broken ? (
                  <button
                    type="button"
                    disabled={busy || removingBroken}
                    onClick={() => setConfirmRemoveBrokenApp(selectedApp)}
                    className="rc-btn-warn inline-flex items-center gap-1.5 px-3 py-2 text-xs"
                  >
                    移除无效条目
                  </button>
                ) : null}
              </div>

              {selectedApp.is_broken ? (
                <div className="rc-banner-warn px-3.5 py-2.5 text-xs">
                  未找到该软件的卸载程序或安装目录可能已被手动删除，可点击「移除无效条目」备份并清理列表记录。
                </div>
              ) : null}

              <div className="rc-divider space-y-2 border-t pt-4">
                <div className="text-xs font-semibold text-[var(--text-secondary)]">
                  关联目录预览（只读）
                </div>
                {leftoversLoading ? (
                  <div className="text-xs text-[var(--text-muted)]">正在检查关联目录…</div>
                ) : leftovers.length === 0 ? (
                  <div className="text-xs text-[var(--text-muted)]">暂未发现关联目录。</div>
                ) : (
                  <div className="rc-divider divide-y">
                    {leftovers.map((item) => (
                      <div key={`${item.kind}|${item.path}`} className="py-2 text-[11px]">
                        <div className="flex items-center justify-between gap-2">
                          <span className="font-medium text-[var(--text-primary)]">
                            {LEFTOVER_KIND_LABELS[item.kind]}
                          </span>
                          <span className="text-[10.5px] text-[var(--text-muted)]">
                            {item.recommended_delete ? '卸载后可留意' : '建议保留'}
                          </span>
                        </div>
                        <div className="mt-0.5 break-all font-mono text-[var(--text-secondary)]">
                          {item.path}
                        </div>
                      </div>
                    ))}
                  </div>
                )}
              </div>

              <details className="rc-divider border-t pt-3 text-[11px] text-[var(--text-muted)]">
                <summary className="cursor-pointer hover:text-[var(--text-primary)]">
                  查看高级信息
                </summary>
                <div className="mt-2 space-y-1 border-l border-[var(--border-subtle)] pl-3 font-mono text-[var(--text-secondary)]">
                  <div className="break-all">
                    安装位置：{selectedApp.install_location ?? '—'}
                    {selectedApp.install_location_inferred ? '（推断）' : ''}
                  </div>
                  {selectedApp.install_date ? <div>安装日期：{selectedApp.install_date}</div> : null}
                  <div className="break-all">卸载命令：{selectedApp.uninstall_string ?? '—'}</div>
                  {selectedApp.quiet_uninstall_string ? (
                    <div className="break-all">静默命令：{selectedApp.quiet_uninstall_string}</div>
                  ) : null}
                  <div className="font-sans">
                    安装范围：{selectedApp.hive === 'hklm' ? '所有用户' : '当前用户'}（
                    {selectedApp.view === 'wow64_64' ? '64 位' : '32 位'}）
                  </div>
                </div>
              </details>
            </div>
          )}
        </section>
      </div>

      <ConfirmModal
        open={confirmMode.open}
        title={confirmMode.quiet ? '确认静默卸载' : '确认卸载程序'}
        description={
          selectedApp
            ? confirmMode.quiet
              ? `即将对「${selectedApp.display_name}」执行静默卸载。`
              : `即将启动「${selectedApp.display_name}」的软件自带卸载程序。`
            : ''
        }
        tone="warning"
        confirmLabel={confirmMode.quiet ? '开始静默卸载' : '启动卸载向导'}
        onConfirm={() => void handleExecuteUninstall()}
        onCancel={() => setConfirmMode({ open: false, quiet: false })}
      />

      <ConfirmModal
        open={Boolean(confirmRemoveBrokenApp)}
        title="确认移除无效卸载条目"
        description={
          confirmRemoveBrokenApp
            ? `将先导出注册表备份文件（.reg），再从已安装列表中移除「${confirmRemoveBrokenApp.display_name}」。`
            : ''
        }
        tone="warning"
        busy={removingBroken}
        confirmLabel={removingBroken ? '移除中…' : '备份并移除'}
        onConfirm={() => void handleConfirmRemoveBroken()}
        onCancel={() => {
          if (!removingBroken) setConfirmRemoveBrokenApp(null);
        }}
      />

      <ConfirmModal
        open={Boolean(confirmManualScanApp)}
        title="程序仍处于已安装状态"
        description={
          confirmManualScanApp
            ? `「${confirmManualScanApp.display_name}」仍在已安装列表中。扫描结果将不会默认勾选主安装目录，清理前请逐项核对避免误删。`
            : ''
        }
        tone="warning"
        confirmLabel="仍然只读扫描"
        onConfirm={() => {
          const target = confirmManualScanApp;
          setConfirmManualScanApp(null);
          if (target) void triggerDeepScan(target, true);
        }}
        onCancel={() => setConfirmManualScanApp(null)}
      />

      <ConfirmModal
        open={confirmCancelWaitOpen}
        title="确认取消等待卸载"
        description={
          waitingApp
            ? `取消后将停止追踪「${waitingApp.display_name}」的卸载进度，也不会自动扫描残留；已在运行的官方卸载向导仍会继续执行。`
            : '取消后将停止追踪当前卸载进度。'
        }
        tone="warning"
        confirmLabel="确认取消等待"
        cancelLabel="继续等待"
        onConfirm={() => {
          setConfirmCancelWaitOpen(false);
          void cancelUninstallWait();
        }}
        onCancel={() => setConfirmCancelWaitOpen(false)}
      />

      <PostUninstallLeftoverModal
        open={Boolean(pendingLeftoverReport)}
        report={pendingLeftoverReport?.report ?? null}
        appStillInstalled={pendingLeftoverReport?.stillInstalled ?? false}
        onCleaned={() => {
          if (pendingLeftoverRef.current) {
            cleanedReportRef.current = pendingLeftoverRef.current.report;
          }
          invalidatePageCache([...UNINSTALL_INVALIDATE_KEYS]);
          if (mountedRef.current && selectedApp) {
            void loadLeftoverPreview(selectedApp);
          }
        }}
        onClose={() => {
          cleanedReportRef.current = null;
          setPendingLeftoverReport(null);
        }}
      />
    </div>
  );
}
