import { useEffect, useRef, useState } from 'react';
import { AnimatePresence, domMax, LazyMotion, m, MotionConfig } from 'motion/react';
import { LogOut, Minimize2, X } from 'lucide-react';
import {
  formatCoreError,
  performWindowCloseAction,
  saveAppPreferences,
  subscribeCloseConfirmNeeded,
} from './api/client';
import { Sidebar } from './components/Sidebar';
import { TitleBar } from './components/TitleBar';
import { ToastStack, TopTaskBar } from './components/TopTaskBar';
import { ContextMenuPage } from './pages/ContextMenuPage';
import { CustomCleanPage } from './pages/CustomCleanPage';
import { DiskAnalyzerPage } from './pages/DiskAnalyzerPage';
import { DiskHealthPage } from './pages/DiskHealthPage';
import { DuplicatesPage } from './pages/DuplicatesPage';
import { HealthCheckPage } from './pages/HealthCheckPage';
import { MemoryCleanerPage } from './pages/MemoryCleanerPage';
import { OptimizerPage } from './pages/OptimizerPage';
import { SettingsPage } from './pages/SettingsPage';
import { StartupManagerPage } from './pages/StartupManagerPage';
import { SystemToolsPage } from './pages/SystemToolsPage';
import { UninstallerPage } from './pages/UninstallerPage';
import { UpdaterPage } from './pages/UpdaterPage';
import {
  disposeAppBridge,
  initAppBridge,
  pushToast,
  setAppPreferencesState,
  useAppStore,
} from './store/useAppStore';

export default function App() {
  const activeRoute = useAppStore((s) => s.activeRoute);
  const appPreferences = useAppStore((s) => s.appPreferences);

  const [closeModal, setCloseModal] = useState<{
    open: boolean;
    hasAutomation: boolean;
  }>({ open: false, hasAutomation: false });
  const [rememberCloseChoice, setRememberCloseChoice] = useState(true);
  const [closeBusy, setCloseBusy] = useState(false);
  const closeModalOpenRef = useRef(false);
  closeModalOpenRef.current = closeModal.open;

  useEffect(() => {
    void initAppBridge();
    let disposed = false;
    let unlisten: (() => void) | null = null;
    void subscribeCloseConfirmNeeded((payload) => {
      if (disposed) return;
      if (!closeModalOpenRef.current) {
        setRememberCloseChoice(true);
      }
      setCloseModal({
        open: true,
        hasAutomation: Boolean(payload.has_active_memory_automation),
      });
    }).then((fn) => {
      if (disposed) fn();
      else unlisten = fn;
    });

    return () => {
      disposed = true;
      if (unlisten) unlisten();
      disposeAppBridge();
    };
  }, []);

  useEffect(() => {
    if (!closeModal.open) return;
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key === 'Escape' && !closeBusy) {
        setCloseModal((prev) => ({ ...prev, open: false }));
      }
    };
    window.addEventListener('keydown', onKeyDown);
    return () => window.removeEventListener('keydown', onKeyDown);
  }, [closeModal.open, closeBusy]);

  const handleCloseDecision = async (action: 'minimize_to_tray' | 'exit') => {
    if (closeBusy) return;
    setCloseBusy(true);
    try {
      await performWindowCloseAction(action);
      setCloseModal((prev) => ({ ...prev, open: false }));
      if (rememberCloseChoice) {
        try {
          const nextPrefs = {
            ...appPreferences,
            close_behavior: action,
            close_prompt_remembered: true,
          };
          const saved = await saveAppPreferences(nextPrefs);
          setAppPreferencesState(saved);
        } catch (prefErr) {
          const formatted = formatCoreError(prefErr);
          pushToast('warning', '未能保存关闭偏好', formatted.detail);
        }
      }
    } catch (err) {
      const formatted = formatCoreError(err);
      pushToast('error', formatted.title, formatted.detail);
    } finally {
      setCloseBusy(false);
    }
  };

  const renderPage = () => {
    switch (activeRoute) {
      case 'health':
        return <HealthCheckPage />;
      case 'custom_clean':
        return <CustomCleanPage />;
      case 'optimizer':
        return <OptimizerPage />;
      case 'memory':
        return <MemoryCleanerPage />;
      case 'startup':
        return <StartupManagerPage />;
      case 'disk':
        return <DiskAnalyzerPage />;
      case 'disk_health':
        return <DiskHealthPage />;
      case 'duplicates':
        return <DuplicatesPage />;
      case 'uninstaller':
        return <UninstallerPage />;
      case 'context_menu':
        return <ContextMenuPage />;
      case 'updater':
        return <UpdaterPage />;
      case 'system_tools':
        return <SystemToolsPage />;
      case 'settings':
        return <SettingsPage />;
    }
  };

  return (
    <LazyMotion features={domMax} strict>
      <MotionConfig reducedMotion="user">
        <div className="flex h-screen w-screen flex-col overflow-hidden bg-[var(--bg-canvas)] text-[var(--text-primary)]">
          <TitleBar />
          <div className="flex min-h-0 flex-1 overflow-hidden">
            <Sidebar />
            <div className="flex min-w-0 flex-1 flex-col overflow-hidden">
              <TopTaskBar />
              <main className="flex-1 overflow-y-auto px-6 py-5">
                <div className="mx-auto max-w-[1280px] pb-8">
                  <AnimatePresence mode="wait" initial={false}>
                    <m.div
                      key={activeRoute}
                      initial={{ opacity: 0, y: 5 }}
                      animate={{ opacity: 1, y: 0 }}
                      exit={{ opacity: 0, y: -3 }}
                      transition={{ duration: 0.16, ease: [0.22, 1, 0.36, 1] }}
                    >
                      {renderPage()}
                    </m.div>
                  </AnimatePresence>
                </div>
              </main>
            </div>
          </div>
          <ToastStack />

          <AnimatePresence>
            {closeModal.open ? (
              <m.div
                key="close-confirm-backdrop"
                initial={{ opacity: 0 }}
                animate={{ opacity: 1 }}
                exit={{ opacity: 0 }}
                transition={{ duration: 0.14 }}
                className="rc-backdrop fixed inset-0 z-50 flex items-center justify-center p-4"
                role="dialog"
                aria-modal="true"
                aria-labelledby="rc-close-confirm-title"
                onClick={() => {
                  if (!closeBusy) setCloseModal((prev) => ({ ...prev, open: false }));
                }}
              >
                <m.div
                  key="close-confirm-card"
                  initial={{ opacity: 0, scale: 0.97, y: 6 }}
                  animate={{ opacity: 1, scale: 1, y: 0 }}
                  exit={{ opacity: 0, scale: 0.97, y: 4 }}
                  transition={{ duration: 0.16, ease: [0.22, 1, 0.36, 1] }}
                  className="rc-card w-full max-w-md shadow-2xl"
                  onClick={(e) => e.stopPropagation()}
                >
                  <div className="rc-divider flex items-start justify-between gap-3 border-b px-5 py-4">
                    <div>
                      <h2
                        id="rc-close-confirm-title"
                        className="text-sm font-semibold text-[var(--text-primary)]"
                      >
                        关闭 RCleaner 窗口
                      </h2>
                      <p className="mt-1 text-xs leading-relaxed text-[var(--text-secondary)]">
                        {closeModal.hasAutomation
                          ? '已开启内存自动清理或全局快捷键，关闭窗口后是否最小化到系统托盘继续运行？'
                          : '请选择点击关闭按钮后的默认行为，后续可随时在「设置与关于」中更改。'}
                      </p>
                    </div>
                    <button
                      type="button"
                      aria-label="取消关闭"
                      disabled={closeBusy}
                      onClick={() => {
                        if (!closeBusy) setCloseModal((prev) => ({ ...prev, open: false }));
                      }}
                      className="rc-ghost-btn rounded-md p-1 disabled:opacity-45"
                    >
                      <X className="h-4 w-4" strokeWidth={1.65} />
                    </button>
                  </div>

                  <div className="px-5 py-3.5">
                    <label className="flex cursor-pointer items-center gap-2 text-xs text-[var(--text-secondary)]">
                      <input
                        type="checkbox"
                        disabled={closeBusy}
                        checked={rememberCloseChoice}
                        onChange={(e) => setRememberCloseChoice(e.target.checked)}
                        className="h-3.5 w-3.5"
                      />
                      <span>记住我的选择</span>
                    </label>
                  </div>

                  <div className="rc-divider flex items-center justify-end gap-2 border-t px-5 py-3">
                    <button
                      type="button"
                      disabled={closeBusy}
                      onClick={() => void handleCloseDecision('exit')}
                      className="rc-btn-secondary inline-flex items-center gap-1.5 px-3.5 py-1.5 text-xs"
                    >
                      <LogOut className="h-3.5 w-3.5" strokeWidth={1.65} />
                      退出程序
                    </button>
                    <button
                      type="button"
                      disabled={closeBusy}
                      onClick={() => void handleCloseDecision('minimize_to_tray')}
                      className="rc-btn-primary inline-flex items-center gap-1.5 px-3.5 py-1.5 text-xs"
                    >
                      <Minimize2 className="h-3.5 w-3.5" strokeWidth={1.65} />
                      最小化到托盘
                    </button>
                  </div>
                </m.div>
              </m.div>
            ) : null}
          </AnimatePresence>
        </div>
      </MotionConfig>
    </LazyMotion>
  );
}
