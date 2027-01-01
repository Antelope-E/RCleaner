import type { ComponentType } from 'react';
import { m } from 'motion/react';
import {
  Activity,
  ArrowDownToLine,
  Copy,
  Eraser,
  Gauge,
  HardDrive,
  HeartPulse,
  MemoryStick,
  MousePointerClick,
  PackageMinus,
  PanelLeftClose,
  PanelLeftOpen,
  Power,
  Settings,
  Wrench,
} from 'lucide-react';
import type { NavRoute } from '../api/types';
import { NAV_LABELS } from '../i18n/labels';
import {
  navigateTo,
  toggleSidebarCollapsed,
  useAppStore,
} from '../store/useAppStore';

interface NavEntry {
  id: NavRoute;
  label: string;
  icon: ComponentType<{ className?: string; strokeWidth?: number }>;
}

interface NavGroup {
  heading: string;
  items: NavEntry[];
}

const NAV_GROUPS: NavGroup[] = [
  {
    heading: '体检与清理',
    items: [
      { id: 'health', label: NAV_LABELS.health, icon: Activity },
      { id: 'custom_clean', label: NAV_LABELS.custom_clean, icon: Eraser },
    ],
  },
  {
    heading: '性能与启动',
    items: [
      { id: 'optimizer', label: NAV_LABELS.optimizer, icon: Gauge },
      { id: 'memory', label: NAV_LABELS.memory, icon: MemoryStick },
      { id: 'startup', label: NAV_LABELS.startup, icon: Power },
    ],
  },
  {
    heading: '空间与文件',
    items: [
      { id: 'disk', label: NAV_LABELS.disk, icon: HardDrive },
      { id: 'duplicates', label: NAV_LABELS.duplicates, icon: Copy },
      { id: 'disk_health', label: NAV_LABELS.disk_health, icon: HeartPulse },
    ],
  },
  {
    heading: '软件与系统',
    items: [
      { id: 'uninstaller', label: NAV_LABELS.uninstaller, icon: PackageMinus },
      { id: 'context_menu', label: NAV_LABELS.context_menu, icon: MousePointerClick },
      { id: 'updater', label: NAV_LABELS.updater, icon: ArrowDownToLine },
      { id: 'system_tools', label: NAV_LABELS.system_tools, icon: Wrench },
    ],
  },
];

export function Sidebar() {
  const activeRoute = useAppStore((s) => s.activeRoute);
  const sidebarCollapsed = useAppStore((s) => s.sidebarCollapsed);
  const badges = useAppStore((s) => s.badges);
  const badgeTitles = useAppStore((s) => s.badgeTitles);
  const updateCheckResult = useAppStore((s) => s.updateCheckResult);
  const hasUpdate = updateCheckResult?.status === 'update_available';

  return (
    <aside
      className={`rc-sidebar flex h-full shrink-0 flex-col overflow-hidden ${
        sidebarCollapsed ? 'w-[60px]' : 'w-[208px]'
      }`}
    >
      <nav
        aria-label="主导航"
        className={`flex-1 space-y-5 overflow-x-hidden overflow-y-auto py-4 ${
          sidebarCollapsed ? 'px-2' : 'px-2.5'
        }`}
      >
        {NAV_GROUPS.map((group) => (
          <div key={group.heading} className="overflow-hidden">
            {!sidebarCollapsed ? (
              <div className="mb-1.5 px-2.5 text-[10.5px] font-medium tracking-wider text-[var(--text-muted)]">
                {group.heading}
              </div>
            ) : null}
            <div className="space-y-0.5 overflow-hidden">
              {group.items.map((item) => {
                const Icon = item.icon;
                const active = activeRoute === item.id;
                const badge = badges[item.id];
                const badgeTitle = badgeTitles[item.id];
                return (
                  <button
                    key={item.id}
                    type="button"
                    aria-current={active ? 'page' : undefined}
                    title={sidebarCollapsed ? item.label : undefined}
                    onClick={() => navigateTo(item.id)}
                    className={`relative flex w-full items-center gap-2.5 overflow-hidden rounded-lg py-2 text-left text-[12.5px] font-medium transition-colors focus-visible:outline-offset-[-2px] ${
                      active
                        ? 'text-[var(--text-primary)]'
                        : 'text-[var(--text-secondary)] hover:bg-[var(--bg-hover)] hover:text-[var(--text-primary)]'
                    } ${sidebarCollapsed ? 'justify-center px-0' : 'px-2.5'}`}
                  >
                    {active ? (
                      <m.div
                        layoutId="sidebar-active-pill"
                        transition={{ duration: 0.2, ease: [0.22, 1, 0.36, 1] }}
                        className="absolute inset-0 overflow-hidden rounded-lg bg-[var(--accent-soft)]"
                      >
                        <span className="absolute top-2 bottom-2 left-0 w-[2.5px] rounded-full bg-[var(--accent)]" />
                      </m.div>
                    ) : null}
                    <Icon
                      className={`relative z-10 h-4 w-4 shrink-0 ${
                        active ? 'text-[var(--accent)]' : ''
                      }`}
                      strokeWidth={1.65}
                    />
                    {!sidebarCollapsed ? (
                      <>
                        <span className="relative z-10 min-w-0 flex-1 truncate">{item.label}</span>
                        {badge !== undefined ? (
                          <span
                            title={badgeTitle}
                            className="relative z-10 text-[11px] font-medium tabular-nums text-[var(--text-muted)]"
                          >
                            {badge}
                          </span>
                        ) : null}
                      </>
                    ) : badge !== undefined ? (
                      <span
                        title={badgeTitle || String(badge)}
                        className="absolute top-1.5 right-2 z-10 h-1.5 w-1.5 rounded-full bg-[var(--accent)]"
                      />
                    ) : null}
                  </button>
                );
              })}
            </div>
          </div>
        ))}
      </nav>

      <div
        className={`rc-divider space-y-1 overflow-hidden border-t py-2.5 ${
          sidebarCollapsed ? 'px-2' : 'px-2.5'
        }`}
      >
        <button
          type="button"
          aria-current={activeRoute === 'settings' ? 'page' : undefined}
          title={sidebarCollapsed ? '设置与关于' : undefined}
          onClick={() => navigateTo('settings')}
          className={`relative flex w-full items-center gap-2.5 overflow-hidden rounded-lg py-2 text-[12.5px] font-medium transition-colors focus-visible:outline-offset-[-2px] ${
            activeRoute === 'settings'
              ? 'text-[var(--text-primary)]'
              : 'text-[var(--text-secondary)] hover:bg-[var(--bg-hover)] hover:text-[var(--text-primary)]'
          } ${sidebarCollapsed ? 'justify-center px-0' : 'px-2.5'}`}
        >
          {activeRoute === 'settings' ? (
            <m.div
              layoutId="sidebar-active-pill"
              transition={{ duration: 0.2, ease: [0.22, 1, 0.36, 1] }}
              className="absolute inset-0 overflow-hidden rounded-lg bg-[var(--accent-soft)]"
            >
              <span className="absolute top-2 bottom-2 left-0 w-[2.5px] rounded-full bg-[var(--accent)]" />
            </m.div>
          ) : null}
          <Settings
            className={`relative z-10 h-4 w-4 shrink-0 ${
              activeRoute === 'settings' ? 'text-[var(--accent)]' : ''
            }`}
            strokeWidth={1.65}
          />
          {!sidebarCollapsed ? (
            <>
              <span className="relative z-10 min-w-0 flex-1 truncate text-left">设置与关于</span>
              {hasUpdate ? (
                <span
                  title="发现新版本"
                  className="relative z-10 h-2 w-2 shrink-0 rounded-full bg-[var(--accent)]"
                />
              ) : null}
            </>
          ) : hasUpdate ? (
            <span className="absolute top-1.5 right-2 z-10 h-1.5 w-1.5 rounded-full bg-[var(--accent)]" />
          ) : null}
        </button>

        <button
          type="button"
          aria-expanded={!sidebarCollapsed}
          title={sidebarCollapsed ? '展开侧栏' : '折叠侧栏'}
          onClick={toggleSidebarCollapsed}
          className={`rc-ghost-btn flex w-full items-center gap-2 overflow-hidden py-1.5 text-[11.5px] focus-visible:outline-offset-[-2px] ${
            sidebarCollapsed ? 'justify-center px-0' : 'px-2.5'
          }`}
        >
          {sidebarCollapsed ? (
            <PanelLeftOpen className="h-3.5 w-3.5" strokeWidth={1.65} />
          ) : (
            <>
              <PanelLeftClose className="h-3.5 w-3.5" strokeWidth={1.65} />
              <span>收起侧栏</span>
            </>
          )}
        </button>
      </div>
    </aside>
  );
}
