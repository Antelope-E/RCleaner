import { useEffect, useRef, useState } from 'react';
import { getCurrentWindow } from '@tauri-apps/api/window';
import { Minus, Moon, Square, Sun, X } from 'lucide-react';
import { isTauriRuntime } from '../api/client';
import { ROUTE_TITLES } from '../i18n/labels';
import {
  navigateTo,
  toggleTheme,
  toggleUnifiedAdminRun,
  useAppStore,
} from '../store/useAppStore';
import { BrandLogo } from './BrandLogo';

function RestoreIcon() {
  return (
    <svg width="10" height="10" viewBox="0 0 10 10" fill="none" aria-hidden="true">
      <path
        d="M3 2.5V1.2a.2.2 0 0 1 .2-.2h5.6a.2.2 0 0 1 .2.2v5.6a.2.2 0 0 1-.2.2H7.5"
        stroke="currentColor"
        strokeWidth="1.2"
        strokeLinecap="round"
        strokeLinejoin="round"
      />
      <rect
        x="1"
        y="2.8"
        width="6.2"
        height="6.2"
        rx="0.8"
        stroke="currentColor"
        strokeWidth="1.2"
      />
    </svg>
  );
}

export function TitleBar() {
  const activeRoute = useAppStore((s) => s.activeRoute);
  const isTauri = useAppStore((s) => s.isTauri);
  const privilegeStatus = useAppStore((s) => s.privilegeStatus);
  const skipUac = useAppStore((s) => s.pageCache.skipUacStatus);
  const updateCheckResult = useAppStore((s) => s.updateCheckResult);
  const theme = useAppStore((s) => s.theme);

  const [maximized, setMaximized] = useState(false);
  const [adminBusy, setAdminBusy] = useState(false);

  const resizeSeqRef = useRef(0);
  const rafRef = useRef<number | null>(null);

  useEffect(() => {
    if (!isTauriRuntime()) {
      return;
    }
    const win = getCurrentWindow();
    let disposed = false;
    let unlisten: (() => void) | null = null;

    const syncMaximized = () => {
      const seq = ++resizeSeqRef.current;
      void win
        .isMaximized()
        .then((val) => {
          if (!disposed && seq === resizeSeqRef.current) {
            setMaximized(val);
          }
        })
        .catch(() => undefined);
    };

    syncMaximized();

    void win
      .onResized(() => {
        if (rafRef.current !== null) {
          cancelAnimationFrame(rafRef.current);
        }
        rafRef.current = requestAnimationFrame(() => {
          rafRef.current = null;
          syncMaximized();
        });
      })
      .then((fn) => {
        if (disposed) fn();
        else unlisten = fn;
      })
      .catch(() => undefined);

    return () => {
      disposed = true;
      if (rafRef.current !== null) {
        cancelAnimationFrame(rafRef.current);
        rafRef.current = null;
      }
      if (unlisten) unlisten();
    };
  }, []);

  const handleMinimize = () => {
    if (!isTauriRuntime()) return;
    void getCurrentWindow().minimize().catch(() => undefined);
  };

  const handleToggleMaximize = () => {
    if (!isTauriRuntime()) return;
    void getCurrentWindow().toggleMaximize().catch(() => undefined);
  };

  const handleClose = () => {
    if (!isTauriRuntime()) return;
    void getCurrentWindow().close().catch(() => undefined);
  };

  const isElevated = Boolean(privilegeStatus?.is_elevated);
  const adminSwitchOn = Boolean(
    isElevated && skipUac?.enabled && skipUac.task_exists && skipUac.path_matches,
  );
  const hasUpdate = updateCheckResult?.status === 'update_available';

  const handleAdminClick = async () => {
    if (adminBusy) return;
    setAdminBusy(true);
    try {
      await toggleUnifiedAdminRun();
    } finally {
      setAdminBusy(false);
    }
  };

  const adminTitle =
    privilegeStatus === null
      ? '正在检测运行权限…'
      : isElevated
        ? skipUac?.access_denied
          ? '当前为管理员模式，但无法读取自动启动计划任务，点击重试'
          : skipUac?.enabled && skipUac.task_exists && !skipUac.path_matches
            ? '检测到自动启动任务指向旧路径，点击更新为当前程序位置'
            : adminSwitchOn
              ? '当前为管理员模式且已开启下次自动免确认启动，点击关闭'
              : '当前为管理员模式，点击开启下次打开自动管理员启动'
        : '点击开启管理员运行并记住设置（仅需一次系统确认）';

  return (
    <header className="rc-titlebar flex h-[38px] shrink-0 select-none items-center">
      {/* Left: draggable brand mark + route breadcrumb */}
      <div
        data-tauri-drag-region
        className="flex h-full min-w-0 shrink items-center gap-2 pl-3.5 pr-2"
      >
        <BrandLogo size={18} className="pointer-events-none shrink-0" />
        <span className="pointer-events-none shrink-0 text-[12px] font-semibold tracking-tight text-[var(--text-primary)]">
          RCleaner
        </span>
        <span className="pointer-events-none shrink-0 text-[11px] text-[var(--text-muted)]">/</span>
        <span className="pointer-events-none min-w-0 truncate text-[12px] text-[var(--text-muted)]">
          {ROUTE_TITLES[activeRoute]}
        </span>
        {!isTauri ? (
          <span className="pointer-events-none ml-1.5 inline-flex shrink-0 items-center gap-1 text-[11px] text-[var(--dot-info)]">
            <span className="h-1.5 w-1.5 rounded-full bg-[var(--dot-info)]" />
            预览模式
          </span>
        ) : null}
      </div>

      {hasUpdate ? (
        <button
          type="button"
          onClick={() => navigateTo('settings')}
          title={`发现新版本 v${updateCheckResult?.latest_version ?? ''}`}
          className="ml-1 inline-flex h-[20px] shrink-0 items-center gap-1 rounded-full border border-[var(--accent-soft-border)] bg-[var(--accent-soft)] px-2 text-[10.5px] font-medium text-[var(--accent)] transition-opacity hover:opacity-85"
        >
          <span className="h-1.5 w-1.5 rounded-full bg-[var(--accent)]" />
          有新版本
        </button>
      ) : null}

      {/* Center: pure empty draggable strip */}
      <div className="h-full flex-1" data-tauri-drag-region />

      {/* Right: single unified admin toggle (desktop only), theme toggle & window controls */}
      <div className="flex h-full shrink-0 items-center">
        {isTauri ? (
          <button
            type="button"
            role="switch"
            aria-checked={adminSwitchOn}
            aria-label="切换管理员运行"
            disabled={adminBusy || privilegeStatus === null}
            onClick={() => void handleAdminClick()}
            title={adminTitle}
            className="rc-ghost-btn mr-2 inline-flex h-[26px] items-center gap-1.5 rounded-md px-2 disabled:opacity-50"
          >
            <span
              className="h-1.5 w-1.5 shrink-0 rounded-full"
              style={{
                backgroundColor: isElevated ? 'var(--accent)' : 'var(--dot-warn)',
              }}
            />
            <span className="whitespace-nowrap text-[11.5px] font-medium text-[var(--text-secondary)]">
              管理员运行
            </span>
            <span
              className={`relative inline-flex h-[16px] w-7 shrink-0 items-center rounded-full transition-colors ${
                adminSwitchOn
                  ? 'bg-[var(--toggle-on)]'
                  : 'bg-[var(--bg-hover)] ring-1 ring-[var(--border-strong)]'
              }`}
            >
              <span
                className={`inline-block h-2.5 w-2.5 transform rounded-full bg-[var(--switch-thumb)] shadow transition-transform ${
                  adminSwitchOn ? 'translate-x-4' : 'translate-x-0.5'
                }`}
              />
            </span>
          </button>
        ) : null}

        <button
          type="button"
          aria-label="切换浅深色主题"
          title={theme === 'light' ? '切换为深色主题' : '切换为浅色主题'}
          onClick={toggleTheme}
          className={`rc-ghost-btn flex h-[26px] w-[28px] items-center justify-center ${
            isTauri ? 'mr-1' : 'mr-2.5'
          }`}
        >
          {theme === 'light' ? (
            <Moon className="h-3.5 w-3.5" strokeWidth={1.65} />
          ) : (
            <Sun className="h-3.5 w-3.5" strokeWidth={1.65} />
          )}
        </button>

        {isTauri ? (
          <>
            <div className="rc-divider mx-1 h-4 border-l" />

            <button
              type="button"
              aria-label="最小化"
              title="最小化"
              onClick={handleMinimize}
              className="flex h-full w-[42px] items-center justify-center text-[var(--text-secondary)] transition-colors hover:bg-[var(--bg-hover)] hover:text-[var(--text-primary)]"
            >
              <Minus className="h-3.5 w-3.5" strokeWidth={1.65} />
            </button>
            <button
              type="button"
              aria-label={maximized ? '还原窗口' : '最大化'}
              title={maximized ? '还原' : '最大化'}
              onClick={handleToggleMaximize}
              className="flex h-full w-[42px] items-center justify-center text-[var(--text-secondary)] transition-colors hover:bg-[var(--bg-hover)] hover:text-[var(--text-primary)]"
            >
              {maximized ? <RestoreIcon /> : <Square className="h-3 w-3" strokeWidth={1.65} />}
            </button>
            <button
              type="button"
              aria-label="关闭窗口"
              title="关闭"
              onClick={handleClose}
              className="flex h-full w-[42px] items-center justify-center text-[var(--text-secondary)] transition-colors hover:bg-[var(--close-hover-bg)] hover:text-[var(--close-hover-fg)]"
            >
              <X className="h-3.5 w-3.5" strokeWidth={1.65} />
            </button>
          </>
        ) : null}
      </div>
    </header>
  );
}
