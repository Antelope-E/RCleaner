import { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import { m } from 'motion/react';
import {
  ChevronDown,
  ChevronRight,
  ExternalLink,
  Loader2,
  Lock,
  Power,
  RefreshCw,
  Search,
} from 'lucide-react';
import {
  formatCoreError,
  listStartupItems,
  openInExplorer,
  parseCoreError,
  setStartupItemEnabled,
} from '../api/client';
import type { ServiceStartType, StartupItem } from '../api/types';
import { ConfirmModal } from '../components/ConfirmModal';
import {
  EmptyState,
  formatServiceStartType,
  formatStartupSourceLabel,
} from '../components/EmptyState';
import { ProtectedLockBadge } from '../components/RiskBadge';
import { formatFriendlyAppName } from '../i18n/labels';
import {
  invalidatePageCache,
  pushToast,
  setBadgeCount,
  triggerRelaunchAsAdmin,
  updatePageCache,
  useAppStore,
} from '../store/useAppStore';

type StartupTab = 'all' | 'boot' | 'tasks' | 'services';

function matchTab(item: StartupItem, tab: StartupTab): boolean {
  if (tab === 'all') return true;
  if (tab === 'boot') {
    return (
      item.source === 'registry_run' ||
      item.source === 'registry_run_once' ||
      item.source === 'startup_folder'
    );
  }
  if (tab === 'tasks') return item.source === 'scheduled_task';
  return item.source === 'service';
}

function updateSidebarStartupBadge(items: StartupItem[]): void {
  const thirdParty = items.filter(
    (item) => !item.protected && item.source !== 'shell_context_menu',
  );
  const controllableEnabled = thirdParty.filter((item) => item.enabled).length;
  setBadgeCount(
    'startup',
    controllableEnabled,
    `已启用第三方项 ${controllableEnabled} / 总第三方项 ${thirdParty.length}`,
  );
}

function SmallAppIcon({ item }: { item: StartupItem }) {
  const [broken, setBroken] = useState(false);
  const label = formatFriendlyAppName(item.friendly_name || item.name);
  const initial = (label.trim().charAt(0) || '?').toUpperCase();

  if (item.icon_data_url && !broken) {
    return (
      <img
        src={item.icon_data_url}
        alt={label}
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

function getServiceStateLabel(st: ServiceStartType | null, enabled: boolean): {
  text: string;
  toneClass: string;
} {
  if (!st || typeof st === 'object') {
    return enabled
      ? { text: '自启中', toneClass: 'text-[var(--badge-safe-fg)]' }
      : { text: '已停用', toneClass: 'text-[var(--text-muted)]' };
  }
  if (st === 'manual') {
    return { text: '手动', toneClass: 'text-[var(--text-secondary)]' };
  }
  if (st === 'disabled') {
    return { text: '已停用', toneClass: 'text-[var(--text-muted)]' };
  }
  return { text: '自启中', toneClass: 'text-[var(--badge-safe-fg)]' };
}

function itemRequiresAdmin(item: StartupItem): boolean {
  return (
    item.source === 'service' ||
    item.hive === 'hklm' ||
    item.source === 'scheduled_task'
  );
}

export function StartupManagerPage() {
  const items = useAppStore((s) => s.pageCache.startupItems);
  const privilegeStatus = useAppStore((s) => s.privilegeStatus);
  const isTauri = useAppStore((s) => s.isTauri);
  const [loading, setLoading] = useState(false);
  const [tab, setTab] = useState<StartupTab>('all');
  const [showProtected, setShowProtected] = useState(false);
  const [query, setQuery] = useState('');
  const [expandedIds, setExpandedIds] = useState<Set<string>>(() => new Set());
  const [togglingIds, setTogglingIds] = useState<Set<string>>(() => new Set());
  const [adminPromptItem, setAdminPromptItem] = useState<StartupItem | null>(null);
  const attemptedRef = useRef(false);
  const mountedRef = useRef(true);

  useEffect(() => {
    mountedRef.current = true;
    return () => {
      mountedRef.current = false;
    };
  }, []);

  const loadItems = useCallback(async () => {
    if (mountedRef.current) setLoading(true);
    try {
      const data = await listStartupItems();
      updatePageCache({ startupItems: data });
      updateSidebarStartupBadge(data);
    } catch (err) {
      const formatted = formatCoreError(err);
      pushToast('error', formatted.title, formatted.detail);
    } finally {
      if (mountedRef.current) setLoading(false);
    }
  }, []);

  useEffect(() => {
    if (items) {
      updateSidebarStartupBadge(items);
      return;
    }
    if (attemptedRef.current) return;
    attemptedRef.current = true;
    void loadItems();
  }, [items, loadItems]);

  const scopedBase = useMemo(() => {
    const list = (items ?? []).filter((i) => i.source !== 'shell_context_menu');
    return showProtected ? list : list.filter((i) => !i.protected);
  }, [items, showProtected]);

  const tabCounts = useMemo(
    () => ({
      all: scopedBase.length,
      boot: scopedBase.filter((i) => matchTab(i, 'boot')).length,
      tasks: scopedBase.filter((i) => matchTab(i, 'tasks')).length,
      services: scopedBase.filter((i) => matchTab(i, 'services')).length,
    }),
    [scopedBase],
  );

  const filteredItems = useMemo(() => {
    const kw = query.trim().toLowerCase();
    return scopedBase.filter((item) => {
      if (!matchTab(item, tab)) return false;
      if (!kw) return true;
      const friendly = (item.friendly_name ?? '').toLowerCase();
      return (
        friendly.includes(kw) ||
        item.name.toLowerCase().includes(kw) ||
        (item.publisher ?? '').toLowerCase().includes(kw) ||
        (item.command ?? '').toLowerCase().includes(kw) ||
        item.location.toLowerCase().includes(kw)
      );
    });
  }, [scopedBase, tab, query]);

  const toggleExpand = (id: string) => {
    setExpandedIds((prev) => {
      const next = new Set(prev);
      if (next.has(id)) next.delete(id);
      else next.add(id);
      return next;
    });
  };

  const handleRowToggleExpand = (id: string) => {
    if (window.getSelection()?.toString()) return;
    toggleExpand(id);
  };

  const handleToggle = async (item: StartupItem) => {
    if (item.protected || togglingIds.has(item.id)) return;
    if (isTauri && !privilegeStatus?.is_elevated && itemRequiresAdmin(item)) {
      setAdminPromptItem(item);
      return;
    }
    const nextEnabled = !item.enabled;
    setTogglingIds((prev) => new Set(prev).add(item.id));
    try {
      const updated = await setStartupItemEnabled(item.id, nextEnabled);
      let badgeItems: StartupItem[] | null = null;
      updatePageCache((prev) => {
        const nextList = (prev.startupItems ?? []).map((existing) =>
          existing.id === updated.id ? updated : existing,
        );
        badgeItems = nextList;
        return { startupItems: nextList };
      });
      invalidatePageCache(['optimizerView']);
      if (badgeItems) {
        updateSidebarStartupBadge(badgeItems);
      }
      const label = updated.friendly_name || updated.name;
      pushToast('success', nextEnabled ? `已启用「${label}」` : `已停用「${label}」`);
    } catch (err) {
      if (parseCoreError(err)?.code === 'PERMISSION_DENIED') {
        if (mountedRef.current) {
          setAdminPromptItem(item);
        } else {
          pushToast('warning', '需要管理员权限', '修改此系统级启动项需要开启管理员运行。');
        }
        return;
      }
      const formatted = formatCoreError(err);
      pushToast('error', formatted.title, formatted.detail);
    } finally {
      if (mountedRef.current) {
        setTogglingIds((prev) => {
          const next = new Set(prev);
          next.delete(item.id);
          return next;
        });
      }
    }
  };

  const handleReveal = async (target: string | null) => {
    if (!target) return;
    try {
      await openInExplorer(target);
    } catch (err) {
      const f = formatCoreError(err);
      pushToast('warning', f.title, f.detail);
    }
  };

  return (
    <div className="mx-auto max-w-[980px] space-y-4">
      <div className="flex flex-wrap items-end justify-between gap-3">
        <div>
          <h1 className="text-[18px] font-semibold tracking-tight text-[var(--text-primary)]">
            启动项管理
          </h1>
          <p className="mt-0.5 text-xs text-[var(--text-muted)]">管理第三方开机自启与服务</p>
        </div>

        <div className="flex flex-wrap items-center gap-3">
          <label className="flex cursor-pointer items-center gap-1.5 text-xs text-[var(--text-secondary)]">
            <input
              type="checkbox"
              checked={showProtected}
              onChange={(e) => setShowProtected(e.target.checked)}
              className="h-3.5 w-3.5"
            />
            <span>显示系统受保护项</span>
          </label>
          <button
            type="button"
            disabled={loading}
            onClick={() => void loadItems()}
            className="rc-btn-secondary inline-flex items-center gap-1.5 px-3 py-1.5 text-xs"
          >
            <RefreshCw className={`h-3.5 w-3.5 ${loading ? 'animate-spin' : ''}`} strokeWidth={1.65} />
            刷新
          </button>
        </div>
      </div>

      {/* Sliding tab bar + search */}
      <div className="rc-divider flex flex-wrap items-center justify-between gap-3 border-b">
        <div className="flex flex-wrap gap-5">
          {(
            [
              { id: 'all', label: `全部 (${tabCounts.all})` },
              { id: 'boot', label: `开机启动 (${tabCounts.boot})` },
              { id: 'tasks', label: `计划任务 (${tabCounts.tasks})` },
              { id: 'services', label: `后台服务 (${tabCounts.services})` },
            ] as const
          ).map((t) => {
            const active = tab === t.id;
            return (
              <button
                key={t.id}
                type="button"
                onClick={() => setTab(t.id)}
                className={`rc-num relative pb-2.5 text-xs font-medium transition-colors ${
                  active
                    ? 'text-[var(--text-primary)]'
                    : 'text-[var(--text-muted)] hover:text-[var(--text-primary)]'
                }`}
              >
                {t.label}
                {active ? (
                  <m.div
                    layoutId="startup-tab"
                    transition={{ duration: 0.18, ease: [0.22, 1, 0.36, 1] }}
                    className="absolute right-0 bottom-0 left-0 h-[2px] rounded-full bg-[var(--accent)]"
                  />
                ) : null}
              </button>
            );
          })}
        </div>

        <div className="relative mb-2 w-52 max-w-full">
          <Search
            className="pointer-events-none absolute left-2.5 top-2 h-3.5 w-3.5 text-[var(--text-muted)]"
            strokeWidth={1.65}
          />
          <input
            type="text"
            value={query}
            onChange={(e) => setQuery(e.target.value)}
            placeholder="搜索应用名称…"
            className="rc-input w-full py-1.5 pl-8 pr-3 text-xs"
          />
        </div>
      </div>

      {loading && !items ? (
        <div className="py-12 text-center text-xs text-[var(--text-muted)]">
          正在读取启动项与图标…
        </div>
      ) : filteredItems.length === 0 ? (
        <EmptyState
          icon={<Power className="h-5 w-5" strokeWidth={1.65} />}
          title="没有匹配的启动项"
          description="可清空搜索词或切换筛选页签。"
        />
      ) : (
        <div className="space-y-0.5">
          {filteredItems.map((item) => {
            const isToggling = togglingIds.has(item.id);
            const expanded = expandedIds.has(item.id);
            const displayName = formatFriendlyAppName(item.friendly_name || item.name);
            return (
              <div key={item.id}>
                <div
                  onClick={() => handleRowToggleExpand(item.id)}
                  className="rc-row-hover flex cursor-pointer items-center justify-between gap-4 rounded-lg px-2.5 py-2.5"
                >
                  <div className="flex min-w-0 flex-1 items-center gap-2.5 text-left">
                    <button
                      type="button"
                      aria-expanded={expanded}
                      aria-label={`${expanded ? '收起' : '展开'} ${displayName} 详情`}
                      onClick={(e) => {
                        e.stopPropagation();
                        toggleExpand(item.id);
                      }}
                      className="inline-flex h-5 w-5 shrink-0 items-center justify-center rounded text-[var(--text-muted)] hover:bg-[var(--bg-hover)] hover:text-[var(--text-primary)]"
                    >
                      {expanded ? (
                        <ChevronDown className="h-3.5 w-3.5 shrink-0" strokeWidth={1.65} />
                      ) : (
                        <ChevronRight className="h-3.5 w-3.5 shrink-0" strokeWidth={1.65} />
                      )}
                    </button>
                    <SmallAppIcon item={item} />
                    <span
                      className="min-w-0 flex-1 truncate text-[13px] font-medium text-[var(--text-primary)]"
                      title={displayName}
                    >
                      {displayName}
                    </span>
                  </div>

                  <span className="hidden w-24 shrink-0 text-right text-[11px] text-[var(--text-muted)] sm:inline-block">
                    {item.id.startsWith('uwp_startup:')
                      ? '应用自启'
                      : formatStartupSourceLabel(item.source)}
                  </span>

                  <div className="flex w-32 shrink-0 items-center justify-end">
                    {item.protected ? (
                      <span onClick={(e) => e.stopPropagation()}>
                        <ProtectedLockBadge label="系统保护" />
                      </span>
                    ) : (
                      (() => {
                        const needsAdmin =
                          isTauri && !privilegeStatus?.is_elevated && itemRequiresAdmin(item);
                        const stateMeta =
                          item.source === 'service'
                            ? getServiceStateLabel(item.service_start_type, item.enabled)
                            : {
                                text: item.enabled ? '已启用' : '已停用',
                                toneClass: item.enabled
                                  ? 'text-[var(--badge-safe-fg)]'
                                  : 'text-[var(--text-muted)]',
                              };
                        return (
                          <span onClick={(e) => e.stopPropagation()}>
                            <button
                              type="button"
                              role="switch"
                              aria-checked={item.enabled}
                              aria-label={`${item.enabled ? '停用' : '启用'} ${displayName}`}
                              title={needsAdmin ? '修改此系统级启动项需要管理员权限' : undefined}
                              disabled={isToggling}
                              onClick={(e) => {
                                e.stopPropagation();
                                void handleToggle(item);
                              }}
                              className="inline-flex items-center justify-end gap-1.5 disabled:opacity-60"
                            >
                              {needsAdmin ? (
                                <Lock
                                  className="h-3 w-3 shrink-0 text-[var(--text-muted)]"
                                  strokeWidth={1.65}
                                />
                              ) : null}
                              {isToggling ? (
                                <Loader2
                                  className="h-3.5 w-3.5 animate-spin text-[var(--text-primary)]"
                                  strokeWidth={1.65}
                                />
                              ) : (
                                <span className={`text-[11px] font-medium ${stateMeta.toneClass}`}>
                                  {stateMeta.text}
                                </span>
                              )}
                              <span
                                className={`relative inline-flex h-5 w-9 shrink-0 items-center rounded-full transition-colors ${
                                  item.enabled
                                    ? 'bg-[var(--toggle-on)]'
                                    : 'bg-[var(--bg-hover)] ring-1 ring-[var(--border-strong)]'
                                }`}
                              >
                                <span
                                  className={`inline-block h-3.5 w-3.5 transform rounded-full bg-[var(--switch-thumb)] shadow transition-transform ${
                                    item.enabled ? 'translate-x-4.5' : 'translate-x-1'
                                  }`}
                                />
                              </span>
                            </button>
                          </span>
                        );
                      })()
                    )}
                  </div>
                </div>

                {/* Fast conditional mount + opacity fade (avoids reflowing 70+ sibling rows) */}
                {expanded ? (
                  <m.div
                    initial={{ opacity: 0 }}
                    animate={{ opacity: 1 }}
                    transition={{ duration: 0.12 }}
                    className="mb-2.5 ml-10 flex flex-wrap items-start justify-between gap-3 border-l border-[var(--border-subtle)] pl-3 text-[11px]"
                  >
                    <div className="min-w-0 flex-1 space-y-1 text-[var(--text-secondary)]">
                      <div>
                        <span className="text-[var(--text-muted)]">原始名称：</span>
                        {item.name}
                      </div>
                      {item.publisher ? (
                        <div>
                          <span className="text-[var(--text-muted)]">发行方：</span>
                          {item.publisher}
                        </div>
                      ) : null}
                      {item.source === 'service' ? (
                        <div>
                          <span className="text-[var(--text-muted)]">启动模式：</span>
                          {formatServiceStartType(item.service_start_type)}
                        </div>
                      ) : null}
                      <div className="break-all font-mono">
                        <span className="font-sans text-[var(--text-muted)]">启动命令：</span>
                        {item.command ?? '—'}
                      </div>
                      <div className="break-all font-mono">
                        <span className="font-sans text-[var(--text-muted)]">记录位置：</span>
                        {item.location}
                      </div>
                    </div>
                    {item.executable_path ? (
                      <button
                        type="button"
                        onClick={(e) => {
                          e.stopPropagation();
                          void handleReveal(item.executable_path);
                        }}
                        className="rc-ghost-btn inline-flex shrink-0 items-center gap-1 px-2.5 py-1 text-[11px]"
                      >
                        <ExternalLink className="h-3 w-3" strokeWidth={1.65} />
                        打开位置
                      </button>
                    ) : null}
                  </m.div>
                ) : null}
              </div>
            );
          })}
        </div>
      )}

      <ConfirmModal
        open={Boolean(adminPromptItem)}
        title="需要管理员权限"
        description="修改此系统级启动项需要管理员权限，是否立即开启管理员运行？"
        tone="primary"
        confirmLabel="开启管理员运行"
        onConfirm={() => {
          setAdminPromptItem(null);
          void triggerRelaunchAsAdmin('enable-skip-uac');
        }}
        onCancel={() => setAdminPromptItem(null)}
      />
    </div>
  );
}
