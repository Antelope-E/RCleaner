import { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import { m } from 'motion/react';
import {
  AlertTriangle,
  ChevronDown,
  ChevronRight,
  ExternalLink,
  Loader2,
  Lock,
  MousePointerClick,
  RefreshCw,
  Search,
  ShieldBan,
} from 'lucide-react';
import {
  formatCoreError,
  listContextMenuItems,
  openInExplorer,
  parseCoreError,
  restartExplorer,
  setContextMenuClassicEnabled,
  setContextMenuClsidBlocked,
  setContextMenuShellNewEnabled,
  setWin11ClassicMenuEnabled,
} from '../api/client';
import type {
  BlockedClsidEntry,
  ContextMenuClassicItem,
  ContextMenuScope,
  ShellNewItem,
} from '../api/types';
import { ConfirmModal } from '../components/ConfirmModal';
import { EmptyState } from '../components/EmptyState';
import { ProtectedLockBadge } from '../components/RiskBadge';
import {
  CONTEXT_MENU_HIVE_LABELS,
  CONTEXT_MENU_SCOPE_LABELS,
  DISABLE_REASON_LABELS,
  TRIGGER_KIND_LABELS,
} from '../i18n/labels';
import {
  pushToast,
  triggerRelaunchAsAdmin,
  updatePageCache,
  useAppStore,
} from '../store/useAppStore';

type ContextMenuTab = 'classic' | 'shell_new' | 'blocked';

const SCOPE_ORDER: ContextMenuScope[] = [
  'file',
  'directory',
  'folder',
  'directory_background',
  'desktop_background',
  'drive',
  'all_filesystem_objects',
];

function MenuItemIcon({
  src,
  label,
}: {
  src?: string | null;
  label: string;
}) {
  const [broken, setBroken] = useState(false);
  const initial = (label.trim().charAt(0) || '?').toUpperCase();

  if (src && !broken) {
    return (
      <img
        src={src}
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

export function ContextMenuPage() {
  const inventory = useAppStore((s) => s.pageCache.contextMenuInventory);
  const privilegeStatus = useAppStore((s) => s.privilegeStatus);
  const isTauri = useAppStore((s) => s.isTauri);
  const isElevated = Boolean(privilegeStatus?.is_elevated);

  const [tab, setTab] = useState<ContextMenuTab>('classic');
  const [loading, setLoading] = useState(false);
  const [query, setQuery] = useState('');
  const [showProtected, setShowProtected] = useState(false);
  const [expandedIds, setExpandedIds] = useState<Set<string>>(() => new Set());
  const [togglingIds, setTogglingIds] = useState<Set<string>>(() => new Set());
  const [win11Busy, setWin11Busy] = useState(false);
  const [showRestartBanner, setShowRestartBanner] = useState(false);
  const [confirmRestartOpen, setConfirmRestartOpen] = useState(false);
  const [restartingExplorer, setRestartingExplorer] = useState(false);
  const [confirmUnblock, setConfirmUnblock] = useState<BlockedClsidEntry | null>(null);
  const [unblocking, setUnblocking] = useState(false);
  const [confirmBlockItem, setConfirmBlockItem] = useState<ContextMenuClassicItem | null>(null);
  const [blockTargetHive, setBlockTargetHive] = useState<'hkcu' | 'hklm'>('hkcu');
  const [blockingClsid, setBlockingClsid] = useState(false);
  const [adminPromptDesc, setAdminPromptDesc] = useState<string | null>(null);

  const mountedRef = useRef(true);
  const attemptedRef = useRef(false);

  useEffect(() => {
    mountedRef.current = true;
    return () => {
      mountedRef.current = false;
    };
  }, []);

  const loadInventory = useCallback(async (quiet = false) => {
    if (mountedRef.current) setLoading(true);
    try {
      const data = await listContextMenuItems();
      updatePageCache({ contextMenuInventory: data });
      if (!quiet) {
        pushToast(
          'success',
          '右键菜单已刷新',
          `传统 ${data.classic_items.length} 项 · 新建 ${data.shell_new_items.length} 项 · 阻止 ${data.blocked_clsids.length} 项`,
        );
      }
    } catch (err) {
      const formatted = formatCoreError(err);
      pushToast('error', formatted.title, formatted.detail);
    } finally {
      if (mountedRef.current) setLoading(false);
    }
  }, []);

  useEffect(() => {
    if (inventory || attemptedRef.current) return;
    attemptedRef.current = true;
    void loadInventory(true);
  }, [inventory, loadInventory]);

  const kw = query.trim().toLowerCase();

  const filteredClassic = useMemo(() => {
    const base = (inventory?.classic_items ?? []).filter(
      (i) => showProtected || !i.protected,
    );
    if (!kw) return base;
    return base.filter(
      (i) =>
        i.display_name.toLowerCase().includes(kw) ||
        i.key_name.toLowerCase().includes(kw) ||
        (i.publisher ?? '').toLowerCase().includes(kw) ||
        (i.clsid ?? '').toLowerCase().includes(kw) ||
        (i.command ?? '').toLowerCase().includes(kw),
    );
  }, [inventory?.classic_items, showProtected, kw]);

  const groupedClassic = useMemo(() => {
    const map = new Map<ContextMenuScope, ContextMenuClassicItem[]>();
    for (const item of filteredClassic) {
      const list = map.get(item.scope);
      if (list) list.push(item);
      else map.set(item.scope, [item]);
    }
    return SCOPE_ORDER.filter((s) => (map.get(s)?.length ?? 0) > 0).map((scope) => ({
      scope,
      label: CONTEXT_MENU_SCOPE_LABELS[scope],
      items: map.get(scope) ?? [],
    }));
  }, [filteredClassic]);

  const filteredShellNew = useMemo(() => {
    const base = (inventory?.shell_new_items ?? []).filter(
      (i) => showProtected || !i.protected,
    );
    if (!kw) return base;
    return base.filter(
      (i) =>
        i.display_name.toLowerCase().includes(kw) ||
        i.extension.toLowerCase().includes(kw) ||
        (i.prog_id ?? '').toLowerCase().includes(kw) ||
        i.trigger_kind.toLowerCase().includes(kw),
    );
  }, [inventory?.shell_new_items, showProtected, kw]);

  const filteredBlocked = useMemo(() => {
    const base = (inventory?.blocked_clsids ?? []).filter(
      (i) => showProtected || !i.protected,
    );
    if (!kw) return base;
    return base.filter(
      (i) =>
        i.display_name.toLowerCase().includes(kw) ||
        i.clsid.toLowerCase().includes(kw) ||
        (i.dll_path ?? '').toLowerCase().includes(kw) ||
        i.affected_items.some((a) => a.toLowerCase().includes(kw)),
    );
  }, [inventory?.blocked_clsids, showProtected, kw]);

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

  const handleReveal = async (target: string | null) => {
    if (!target) return;
    try {
      await openInExplorer(target);
    } catch (err) {
      const formatted = formatCoreError(err);
      pushToast('warning', formatted.title, formatted.detail);
    }
  };

  const handleToggleClassic = async (item: ContextMenuClassicItem) => {
    if (item.protected || togglingIds.has(item.id)) return;
    if (isTauri && !isElevated && item.requires_admin) {
      setAdminPromptDesc(`修改系统级右键菜单「${item.display_name}」需要管理员权限，是否开启管理员运行？`);
      return;
    }
    const nextEnabled = !item.enabled;
    setTogglingIds((prev) => new Set(prev).add(item.id));
    try {
      const updated = await setContextMenuClassicEnabled(item.id, nextEnabled);
      updatePageCache((prev) =>
        prev.contextMenuInventory
          ? {
              contextMenuInventory: {
                ...prev.contextMenuInventory,
                classic_items: prev.contextMenuInventory.classic_items.map((c) =>
                  c.id === updated.id ? updated : c,
                ),
              },
            }
          : {},
      );
      pushToast('success', nextEnabled ? `已启用「${item.display_name}」` : `已停用「${item.display_name}」`);
    } catch (err) {
      if (parseCoreError(err)?.code === 'PERMISSION_DENIED') {
        setAdminPromptDesc(`修改「${item.display_name}」需要管理员权限，是否开启管理员运行？`);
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

  const handleToggleShellNew = async (item: ShellNewItem) => {
    if (item.protected || togglingIds.has(item.id)) return;
    if (isTauri && !isElevated && item.requires_admin) {
      setAdminPromptDesc(`修改系统级新建菜单「${item.display_name}」需要管理员权限，是否开启管理员运行？`);
      return;
    }
    const nextEnabled = !item.enabled;
    setTogglingIds((prev) => new Set(prev).add(item.id));
    try {
      const updated = await setContextMenuShellNewEnabled(item.id, nextEnabled);
      updatePageCache((prev) =>
        prev.contextMenuInventory
          ? {
              contextMenuInventory: {
                ...prev.contextMenuInventory,
                shell_new_items: prev.contextMenuInventory.shell_new_items.map((c) =>
                  c.id === updated.id ? updated : c,
                ),
              },
            }
          : {},
      );
      pushToast('success', nextEnabled ? `已启用新建「${item.display_name}」` : `已停用新建「${item.display_name}」`);
    } catch (err) {
      if (parseCoreError(err)?.code === 'PERMISSION_DENIED') {
        setAdminPromptDesc(`修改新建菜单「${item.display_name}」需要管理员权限，是否开启管理员运行？`);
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

  const handleConfirmUnblock = async () => {
    const target = confirmUnblock;
    if (!target || unblocking) return;
    if (isTauri && !isElevated && target.requires_admin) {
      setConfirmUnblock(null);
      setAdminPromptDesc(`解除系统级「全局阻止」项「${target.display_name}」需要管理员权限，是否开启管理员运行？`);
      return;
    }
    setUnblocking(true);
    try {
      await setContextMenuClsidBlocked(target.hive, target.clsid, false, target.display_name);
      if (mountedRef.current) setConfirmUnblock(null);
      pushToast('success', `已解除阻止「${target.display_name}」`);
      await loadInventory(true);
    } catch (err) {
      if (mountedRef.current) setConfirmUnblock(null);
      if (parseCoreError(err)?.code === 'PERMISSION_DENIED') {
        if (mountedRef.current) {
          setAdminPromptDesc(`解除「全局阻止」项「${target.display_name}」需要管理员权限，是否开启管理员运行？`);
        } else {
          pushToast('warning', '需要管理员权限', `解除「${target.display_name}」需要开启管理员运行。`);
        }
        return;
      }
      const formatted = formatCoreError(err);
      pushToast('error', formatted.title, formatted.detail);
    } finally {
      if (mountedRef.current) setUnblocking(false);
    }
  };

  const handleConfirmBlock = async () => {
    const target = confirmBlockItem;
    if (!target || !target.clsid || blockingClsid) return;
    const targetHive: 'hkcu' | 'hklm' =
      target.hive_scope === 'both'
        ? blockTargetHive
        : target.hive_scope === 'machine'
          ? 'hklm'
          : 'hkcu';
    if (isTauri && !isElevated && targetHive === 'hklm') {
      setConfirmBlockItem(null);
      setAdminPromptDesc(`将「${target.display_name}」加入所有用户「全局阻止」列表需要管理员权限，是否开启管理员运行？`);
      return;
    }
    setBlockingClsid(true);
    try {
      await setContextMenuClsidBlocked(targetHive, target.clsid, true, target.display_name);
      if (mountedRef.current) setConfirmBlockItem(null);
      pushToast('success', '已加入全局阻止列表', target.display_name);
      await loadInventory(true);
    } catch (err) {
      if (mountedRef.current) setConfirmBlockItem(null);
      if (parseCoreError(err)?.code === 'PERMISSION_DENIED') {
        if (mountedRef.current) {
          setAdminPromptDesc(`将「${target.display_name}」加入「全局阻止」列表需要管理员权限，是否开启管理员运行？`);
        } else {
          pushToast('warning', '需要管理员权限', `阻止「${target.display_name}」需要开启管理员运行。`);
        }
        return;
      }
      const formatted = formatCoreError(err);
      pushToast('error', formatted.title, formatted.detail);
    } finally {
      if (mountedRef.current) setBlockingClsid(false);
    }
  };

  const handleToggleWin11Classic = async () => {
    if (!inventory || win11Busy) return;
    const nextEnabled = !inventory.win11_classic_status.classic_enabled;
    setWin11Busy(true);
    try {
      const updated = await setWin11ClassicMenuEnabled(nextEnabled);
      updatePageCache((prev) =>
        prev.contextMenuInventory
          ? {
              contextMenuInventory: {
                ...prev.contextMenuInventory,
                win11_classic_status: updated,
              },
            }
          : {},
      );
      if (mountedRef.current) setShowRestartBanner(true);
      pushToast('success', '菜单风格已切换', '重启资源管理器后立即生效。');
    } catch (err) {
      const formatted = formatCoreError(err);
      pushToast('error', formatted.title, formatted.detail);
    } finally {
      if (mountedRef.current) setWin11Busy(false);
    }
  };

  const handleConfirmRestartExplorer = async () => {
    if (restartingExplorer) return;
    setRestartingExplorer(true);
    try {
      await restartExplorer();
      if (mountedRef.current) {
        setConfirmRestartOpen(false);
        setShowRestartBanner(false);
      }
      pushToast('success', '资源管理器已重启', '新的右键菜单风格已生效。');
    } catch (err) {
      if (mountedRef.current) setConfirmRestartOpen(false);
      const formatted = formatCoreError(err);
      pushToast('error', formatted.title, formatted.detail);
    } finally {
      if (mountedRef.current) setRestartingExplorer(false);
    }
  };

  const win11Status = inventory?.win11_classic_status;

  return (
    <div className="mx-auto max-w-[980px] space-y-4">
      <div className="flex flex-wrap items-end justify-between gap-3">
        <div>
          <h1 className="text-[18px] font-semibold tracking-tight text-[var(--text-primary)]">
            右键菜单
          </h1>
          <p className="mt-0.5 text-xs text-[var(--text-muted)]">
            管理右键操作项与「新建」菜单
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-3">
          {win11Status?.is_win11_or_later ? (
            <div className="inline-flex items-center gap-2 rounded-lg border border-[var(--border-subtle)] bg-[var(--bg-card)] px-2.5 py-1.5 text-xs">
              <span className="text-[var(--text-secondary)]">Win11 经典菜单风格</span>
              <button
                type="button"
                role="switch"
                aria-checked={win11Status.classic_enabled}
                aria-label="切换 Win11 经典菜单风格"
                disabled={win11Busy}
                onClick={() => void handleToggleWin11Classic()}
                className={`relative inline-flex h-[18px] w-8 shrink-0 items-center rounded-full transition-colors disabled:opacity-50 ${
                  win11Status.classic_enabled
                    ? 'bg-[var(--toggle-on)]'
                    : 'bg-[var(--bg-hover)] ring-1 ring-[var(--border-strong)]'
                }`}
              >
                <span
                  className={`inline-block h-3 w-3 transform rounded-full bg-[var(--switch-thumb)] shadow transition-transform ${
                    win11Status.classic_enabled ? 'translate-x-4' : 'translate-x-0.5'
                  }`}
                />
              </button>
            </div>
          ) : null}

          <label className="flex cursor-pointer items-center gap-1.5 text-xs text-[var(--text-secondary)]">
            <input
              type="checkbox"
              checked={showProtected}
              onChange={(e) => setShowProtected(e.target.checked)}
              className="h-3.5 w-3.5"
            />
            <span>显示系统内置项</span>
          </label>

          <button
            type="button"
            disabled={loading}
            onClick={() => void loadInventory(false)}
            className="rc-btn-secondary inline-flex items-center gap-1.5 px-3 py-1.5 text-xs"
          >
            <RefreshCw className={`h-3.5 w-3.5 ${loading ? 'animate-spin' : ''}`} strokeWidth={1.65} />
            刷新
          </button>
        </div>
      </div>

      {showRestartBanner ? (
        <div className="rc-banner-info flex flex-wrap items-center justify-between gap-3 px-4 py-2 text-xs">
          <span>菜单风格已切换，重启资源管理器后立即生效</span>
          <button
            type="button"
            disabled={restartingExplorer}
            onClick={() => setConfirmRestartOpen(true)}
            className="rc-btn-primary px-3 py-1 text-[11px]"
          >
            立即重启资源管理器
          </button>
        </div>
      ) : null}

      {/* Tabs + Search */}
      <div className="rc-divider flex flex-wrap items-center justify-between gap-3 border-b">
        <div className="flex flex-wrap gap-5">
          {(
            [
              { id: 'classic', label: `传统菜单 (${filteredClassic.length})` },
              { id: 'shell_new', label: `新建菜单 (${filteredShellNew.length})` },
              { id: 'blocked', label: `全局阻止 (${filteredBlocked.length})` },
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
                    layoutId="context-menu-tab"
                    transition={{ duration: 0.18, ease: [0.22, 1, 0.36, 1] }}
                    className="absolute right-0 bottom-0 left-0 h-[2px] rounded-full bg-[var(--accent)]"
                  />
                ) : null}
              </button>
            );
          })}
        </div>

        <div className="relative mb-2 w-56 max-w-full">
          <Search
            className="pointer-events-none absolute left-2.5 top-2 h-3.5 w-3.5 text-[var(--text-muted)]"
            strokeWidth={1.65}
          />
          <input
            type="text"
            value={query}
            onChange={(e) => setQuery(e.target.value)}
            placeholder="搜索名称或扩展名…"
            className="rc-input w-full py-1.5 pl-8 pr-3 text-xs"
          />
        </div>
      </div>

      {loading && !inventory ? (
        <div className="py-12 text-center text-xs text-[var(--text-muted)]">
          正在读取右键菜单与图标…
        </div>
      ) : tab === 'classic' ? (
        groupedClassic.length === 0 ? (
          <EmptyState
            icon={<MousePointerClick className="h-5 w-5" strokeWidth={1.65} />}
            title="没有匹配的传统右键菜单项"
            description="可清空搜索词或勾选「显示系统内置项」查看全部条目。"
          />
        ) : (
          <div className="space-y-5">
            {groupedClassic.map((group) => (
              <section key={group.scope} className="space-y-1">
                <div className="rc-divider rc-num flex items-center justify-between border-b pb-1.5 text-xs">
                  <span className="font-semibold text-[var(--text-primary)]">{group.label}</span>
                  <span className="text-[11px] text-[var(--text-muted)]">{group.items.length} 项</span>
                </div>

                <div className="space-y-0.5">
                  {group.items.map((item) => {
                    const expanded = expandedIds.has(item.id);
                    const isToggling = togglingIds.has(item.id);
                    const needsAdmin = isTauri && !isElevated && item.requires_admin;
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
                              aria-label={`${expanded ? '收起' : '展开'} ${item.display_name} 详情`}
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
                            <MenuItemIcon src={item.icon_data_url} label={item.display_name} />
                            <div className="min-w-0 flex-1">
                              <div className="flex flex-wrap items-center gap-2">
                                <span
                                  className="truncate text-[13px] font-medium text-[var(--text-primary)]"
                                  title={item.display_name}
                                >
                                  {item.display_name}
                                </span>
                                <span className="rounded bg-[var(--bg-subtle)] px-1.5 py-0.5 text-[10px] font-medium text-[var(--text-secondary)]">
                                  {CONTEXT_MENU_HIVE_LABELS[item.hive_scope]}
                                </span>
                                {item.shift_only ? (
                                  <span className="rounded bg-[var(--bg-subtle)] px-1.5 py-0.5 text-[10px] text-[var(--text-muted)]">
                                    按住 Shift 显示
                                  </span>
                                ) : null}
                              </div>
                            </div>
                          </div>

                          <div className="flex w-32 shrink-0 items-center justify-end">
                            {item.protected ? (
                              <span onClick={(e) => e.stopPropagation()}>
                                <ProtectedLockBadge label="系统内置" />
                              </span>
                            ) : (
                              <span onClick={(e) => e.stopPropagation()}>
                                <button
                                  type="button"
                                  role="switch"
                                  aria-checked={item.enabled}
                                  aria-label={`${item.enabled ? '停用' : '启用'} ${item.display_name}`}
                                  disabled={isToggling}
                                  onClick={(e) => {
                                    e.stopPropagation();
                                    void handleToggleClassic(item);
                                  }}
                                  className="inline-flex items-center justify-end gap-1.5 disabled:opacity-60"
                                >
                                  {needsAdmin ? (
                                    <Lock className="h-3 w-3 shrink-0 text-[var(--text-muted)]" strokeWidth={1.65} />
                                  ) : null}
                                  {isToggling ? (
                                    <Loader2 className="h-3.5 w-3.5 animate-spin text-[var(--accent)]" strokeWidth={1.65} />
                                  ) : (
                                    <span
                                      className={`text-[11px] font-medium ${
                                        item.enabled ? 'text-[var(--badge-safe-fg)]' : 'text-[var(--text-muted)]'
                                      }`}
                                    >
                                      {item.enabled ? '已启用' : '已停用'}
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
                            )}
                          </div>
                        </div>

                        {item.global_block_state !== 'none' ? (
                          <div className="rc-banner-warn mx-2.5 mb-2 ml-12 flex flex-wrap items-center justify-between gap-2 px-3 py-1.5 text-[11px]">
                            <span className="inline-flex items-center gap-1.5">
                              <AlertTriangle className="h-3.5 w-3.5 shrink-0" strokeWidth={1.65} />
                              该扩展当前处于「全局阻止」列表中，如需重新生效请前往「全局阻止」页签解除
                            </span>
                            <button
                              type="button"
                              onClick={(e) => {
                                e.stopPropagation();
                                setQuery(item.clsid ?? '');
                                setTab('blocked');
                              }}
                              className="font-medium underline underline-offset-2 hover:opacity-80"
                            >
                              去解除
                            </button>
                          </div>
                        ) : null}

                        {expanded ? (
                          <m.div
                            initial={{ opacity: 0 }}
                            animate={{ opacity: 1 }}
                            transition={{ duration: 0.12 }}
                            className="mb-2.5 ml-11 flex flex-wrap items-start justify-between gap-3 border-l border-[var(--border-subtle)] pl-3 text-[11px]"
                          >
                            <div className="min-w-0 flex-1 space-y-1 text-[var(--text-secondary)]">
                              <div>
                                <span className="text-[var(--text-muted)]">原始键名：</span>
                                <span className="font-mono">{item.key_name}</span>
                              </div>
                              {item.clsid ? (
                                <div>
                                  <span className="text-[var(--text-muted)]">扩展标识：</span>
                                  <span className="font-mono">{item.clsid}</span>
                                </div>
                              ) : null}
                              {item.publisher ? (
                                <div>
                                  <span className="text-[var(--text-muted)]">发行方：</span>
                                  {item.publisher}
                                </div>
                              ) : null}
                              {item.command ? (
                                <div className="break-all font-mono">
                                  <span className="font-sans text-[var(--text-muted)]">执行命令：</span>
                                  {item.command}
                                </div>
                              ) : null}
                              {item.executable_path ? (
                                <div className="break-all font-mono">
                                  <span className="font-sans text-[var(--text-muted)]">目标模块：</span>
                                  {item.executable_path}
                                </div>
                              ) : null}
                              {item.disable_reasons.length > 0 ? (
                                <div>
                                  <span className="text-[var(--text-muted)]">停用原因：</span>
                                  {item.disable_reasons
                                    .map((reason) => DISABLE_REASON_LABELS[reason] ?? reason)
                                    .join('、')}
                                </div>
                              ) : null}
                              {item.physical_targets.map((pt, idx) => (
                                <div key={`${idx}-${pt.hive}-${pt.subkey}`} className="break-all font-mono">
                                  <span className="font-sans text-[var(--text-muted)]">注册位置：</span>
                                  {pt.hive === 'hklm' ? '所有用户' : '当前用户'} · {pt.subkey}
                                </div>
                              ))}
                            </div>
                            <div className="flex shrink-0 items-center gap-1.5">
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
                              {item.entry_kind === 'shell_ex_handler' &&
                              Boolean(item.clsid) &&
                              !item.protected &&
                              item.global_block_state === 'none' ? (
                                <button
                                  type="button"
                                  onClick={(e) => {
                                    e.stopPropagation();
                                    setBlockTargetHive(
                                      item.hive_scope === 'machine' ? 'hklm' : 'hkcu',
                                    );
                                    setConfirmBlockItem(item);
                                  }}
                                  className="rc-ghost-btn inline-flex shrink-0 items-center gap-1 px-2.5 py-1 text-[11px] text-[var(--badge-warn-fg)]"
                                >
                                  <ShieldBan className="h-3 w-3" strokeWidth={1.65} />
                                  加入全局阻止
                                </button>
                              ) : null}
                            </div>
                          </m.div>
                        ) : null}
                      </div>
                    );
                  })}
                </div>
              </section>
            ))}
          </div>
        )
      ) : tab === 'shell_new' ? (
        filteredShellNew.length === 0 ? (
          <EmptyState
            icon={<MousePointerClick className="h-5 w-5" strokeWidth={1.65} />}
            title="没有匹配的新建菜单项"
            description="可清空搜索词或勾选「显示系统内置项」查看全部条目。"
          />
        ) : (
          <div className="space-y-0.5">
            {filteredShellNew.map((item) => {
              const isToggling = togglingIds.has(item.id);
              const needsAdmin = isTauri && !isElevated && item.requires_admin;
              return (
                <div
                  key={item.id}
                  className="rc-row-hover flex items-center justify-between gap-4 rounded-lg px-2.5 py-2.5"
                >
                  <div className="flex min-w-0 flex-1 items-center gap-2.5">
                    <MenuItemIcon src={item.icon_data_url} label={item.display_name} />
                    <div className="min-w-0 flex-1">
                      <div className="flex flex-wrap items-center gap-2">
                        <span className="truncate text-[13px] font-medium text-[var(--text-primary)]">
                          {item.display_name}
                        </span>
                        <span className="rounded bg-[var(--bg-subtle)] px-1.5 py-0.5 font-mono text-[10.5px] text-[var(--text-secondary)]">
                          {item.extension}
                        </span>
                        <span className="rounded bg-[var(--bg-subtle)] px-1.5 py-0.5 text-[10px] text-[var(--text-muted)]">
                          {TRIGGER_KIND_LABELS[item.trigger_kind] ?? item.trigger_kind}
                        </span>
                        <span className="rounded bg-[var(--bg-subtle)] px-1.5 py-0.5 text-[10px] text-[var(--text-muted)]">
                          {item.hive === 'hklm' ? '所有用户' : '当前用户'}
                        </span>
                      </div>
                    </div>
                  </div>

                  <div className="flex w-32 shrink-0 items-center justify-end">
                    {item.protected ? (
                      <ProtectedLockBadge label="受保护" />
                    ) : (
                      <button
                        type="button"
                        role="switch"
                        aria-checked={item.enabled}
                        aria-label={`${item.enabled ? '停用' : '启用'} 新建 ${item.display_name}`}
                        disabled={isToggling}
                        onClick={() => void handleToggleShellNew(item)}
                        className="inline-flex items-center justify-end gap-1.5 disabled:opacity-60"
                      >
                        {needsAdmin ? (
                          <Lock className="h-3 w-3 shrink-0 text-[var(--text-muted)]" strokeWidth={1.65} />
                        ) : null}
                        {isToggling ? (
                          <Loader2 className="h-3.5 w-3.5 animate-spin text-[var(--accent)]" strokeWidth={1.65} />
                        ) : (
                          <span
                            className={`text-[11px] font-medium ${
                              item.enabled ? 'text-[var(--badge-safe-fg)]' : 'text-[var(--text-muted)]'
                            }`}
                          >
                            {item.enabled ? '已启用' : '已停用'}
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
                    )}
                  </div>
                </div>
              );
            })}
          </div>
        )
      ) : filteredBlocked.length === 0 ? (
        <EmptyState
          icon={<ShieldBan className="h-5 w-5" strokeWidth={1.65} />}
          title="当前没有被全局阻止的扩展"
          description="被所有用户或当前用户「全局阻止」的右键扩展将在此列出。"
        />
      ) : (
        <div className="space-y-2">
          {filteredBlocked.map((entry) => (
            <div
              key={`${entry.hive}|${entry.clsid}`}
              className="rc-card flex flex-wrap items-start justify-between gap-4 p-4"
            >
              <div className="min-w-0 flex-1 space-y-1.5 text-xs">
                <div className="flex flex-wrap items-center gap-2">
                  <span className="font-semibold text-[var(--text-primary)]">
                    {entry.display_name}
                  </span>
                  <span className="rounded bg-[var(--bg-subtle)] px-1.5 py-0.5 text-[10px] font-medium text-[var(--text-secondary)]">
                    {entry.hive === 'hklm' ? '所有用户' : '当前用户'}
                  </span>
                  {entry.protected ? <ProtectedLockBadge label="系统核心" /> : null}
                </div>
                <div className="font-mono text-[11px] text-[var(--text-muted)]">
                  扩展标识：{entry.clsid}
                </div>
                {entry.dll_path ? (
                  <div className="flex flex-wrap items-center gap-2">
                    <span className="break-all font-mono text-[11px] text-[var(--text-secondary)]">
                      {entry.dll_path}
                    </span>
                    <button
                      type="button"
                      onClick={() => void handleReveal(entry.dll_path)}
                      className="rc-ghost-btn inline-flex items-center gap-1 px-1.5 py-0.5 text-[10.5px]"
                    >
                      <ExternalLink className="h-3 w-3" strokeWidth={1.65} />
                      打开位置
                    </button>
                  </div>
                ) : null}
                {entry.affected_items.length > 0 ? (
                  <div className="flex flex-wrap items-center gap-1.5 pt-0.5">
                    <span className="text-[11px] text-[var(--text-muted)]">受影响菜单：</span>
                    {entry.affected_items.map((name) => (
                      <span
                        key={name}
                        className="rounded bg-[var(--accent-soft)] px-1.5 py-0.5 text-[10.5px] text-[var(--accent)]"
                      >
                        {name}
                      </span>
                    ))}
                  </div>
                ) : null}
              </div>

              <button
                type="button"
                disabled={entry.protected}
                onClick={() => setConfirmUnblock(entry)}
                className="rc-btn-secondary inline-flex shrink-0 items-center gap-1.5 px-3 py-1.5 text-xs"
              >
                {isTauri && !isElevated && entry.requires_admin ? (
                  <Lock className="h-3 w-3 text-[var(--text-muted)]" strokeWidth={1.65} />
                ) : null}
                解除阻止
              </button>
            </div>
          ))}
        </div>
      )}

      <ConfirmModal
        open={Boolean(confirmBlockItem)}
        title="确认加入全局阻止"
        description="将此右键扩展的 CLSID 加入 Windows 全局阻止列表，可防止软件更新后自动恢复右键项，随时可在「全局阻止」页签一键解除。"
        details={
          confirmBlockItem
            ? [
                `扩展名称：${confirmBlockItem.display_name}`,
                `扩展标识：${confirmBlockItem.clsid ?? '—'}`,
                ...(confirmBlockItem.hive_scope !== 'both'
                  ? [
                      `阻止范围：${confirmBlockItem.hive_scope === 'machine' ? '所有用户（需管理员）' : '当前用户'}`,
                    ]
                  : []),
              ]
            : undefined
        }
        extraContent={
          confirmBlockItem?.hive_scope === 'both' ? (
            <div className="rc-card-subtle space-y-2 p-3 text-xs">
              <div className="font-medium text-[var(--text-primary)]">选择阻止范围</div>
              <div className="flex flex-wrap items-center gap-4 text-[var(--text-secondary)]">
                <label className="flex cursor-pointer items-center gap-2">
                  <input
                    type="radio"
                    name="ctx-block-hive"
                    checked={blockTargetHive === 'hkcu'}
                    disabled={blockingClsid}
                    onChange={() => setBlockTargetHive('hkcu')}
                    className="h-3.5 w-3.5"
                  />
                  <span>当前用户</span>
                </label>
                <label className="flex cursor-pointer items-center gap-2">
                  <input
                    type="radio"
                    name="ctx-block-hive"
                    checked={blockTargetHive === 'hklm'}
                    disabled={blockingClsid}
                    onChange={() => setBlockTargetHive('hklm')}
                    className="h-3.5 w-3.5"
                  />
                  <span>所有用户（需管理员）</span>
                </label>
              </div>
            </div>
          ) : undefined
        }
        tone="warning"
        busy={blockingClsid}
        confirmLabel={blockingClsid ? '处理中…' : '加入全局阻止'}
        onConfirm={() => void handleConfirmBlock()}
        onCancel={() => {
          if (!blockingClsid) setConfirmBlockItem(null);
        }}
      />

      <ConfirmModal
        open={Boolean(confirmUnblock)}
        title="确认解除全局阻止"
        description={
          confirmUnblock
            ? `将从${confirmUnblock.hive === 'hklm' ? '所有用户' : '当前用户'}「全局阻止」列表中移除「${confirmUnblock.display_name}」。`
            : ''
        }
        details={
          confirmUnblock && confirmUnblock.affected_items.length > 0
            ? confirmUnblock.affected_items.map((name) => `恢复关联菜单：${name}`)
            : confirmUnblock
              ? [`扩展标识：${confirmUnblock.clsid}`]
              : undefined
        }
        tone="primary"
        busy={unblocking}
        confirmLabel={unblocking ? '处理中…' : '解除阻止'}
        onConfirm={() => void handleConfirmUnblock()}
        onCancel={() => {
          if (!unblocking) setConfirmUnblock(null);
        }}
      />

      <ConfirmModal
        open={confirmRestartOpen}
        title="重启资源管理器"
        description="任务栏和桌面会短暂刷新几秒钟，之后新的右键菜单风格将立即生效。请先保存正在进行的文件操作。"
        tone="warning"
        busy={restartingExplorer}
        confirmLabel={restartingExplorer ? '重启中…' : '立即重启'}
        onConfirm={() => void handleConfirmRestartExplorer()}
        onCancel={() => {
          if (!restartingExplorer) setConfirmRestartOpen(false);
        }}
      />

      <ConfirmModal
        open={Boolean(adminPromptDesc)}
        title="需要管理员权限"
        description={adminPromptDesc ?? ''}
        tone="primary"
        confirmLabel="开启管理员运行"
        onConfirm={() => {
          setAdminPromptDesc(null);
          void triggerRelaunchAsAdmin('enable-skip-uac');
        }}
        onCancel={() => setAdminPromptDesc(null)}
      />
    </div>
  );
}
