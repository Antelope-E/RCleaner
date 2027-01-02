import { useEffect, useState } from 'react';
import { AnimatePresence, m } from 'motion/react';
import {
  AlertTriangle,
  CheckCircle2,
  Info,
  Loader2,
  StopCircle,
  X,
  XCircle,
} from 'lucide-react';
import {
  cancelLaneTask,
  dismissToast,
  setRoute,
  useActiveTasks,
  useAppStore,
  useToasts,
} from '../store/useAppStore';
import { formatTaskCurrentPath } from '../i18n/labels';
import { formatBytes, formatElapsedMmSs, formatStageLabel } from './EmptyState';

/** Isolated leaf subscriber: only this slim bar re-renders on 60ms backend progress ticks. */
export function TopTaskBar() {
  const activeTasks = useActiveTasks();
  const activeRoute = useAppStore((s) => s.activeRoute);
  const waitingUninstallApp = useAppStore((s) => s.waitingUninstallApp);
  const waitingUninstallStartedAt = useAppStore((s) => s.waitingUninstallStartedAt);
  const showWaitingStrip = Boolean(waitingUninstallApp) && activeRoute !== 'uninstaller';
  const [nowMs, setNowMs] = useState(() => Date.now());

  useEffect(() => {
    if (!showWaitingStrip) return;
    setNowMs(Date.now());
    const timer = window.setInterval(() => setNowMs(Date.now()), 1000);
    return () => window.clearInterval(timer);
  }, [showWaitingStrip, waitingUninstallStartedAt]);

  return (
    <AnimatePresence initial={false}>
      {activeTasks.length > 0 || showWaitingStrip ? (
        <m.div
          key="live-progress-strip"
          initial={{ opacity: 0, y: -6 }}
          animate={{ opacity: 1, y: 0 }}
          exit={{ opacity: 0, y: -6 }}
          transition={{ duration: 0.16, ease: [0.22, 1, 0.36, 1] }}
          className="rc-divider shrink-0 divide-y border-b bg-[var(--bg-card)]"
        >
          {showWaitingStrip && waitingUninstallApp ? (
            <div key="uninstall-wait-strip" className="px-6 py-2">
              <div className="mx-auto flex max-w-[1280px] items-center justify-between gap-3">
                <div className="flex min-w-0 items-center gap-2 text-xs">
                  <Loader2
                    className="h-3.5 w-3.5 shrink-0 animate-spin text-[var(--accent)]"
                    strokeWidth={1.75}
                  />
                  <span className="truncate font-medium text-[var(--text-primary)]">
                    正在等待「{waitingUninstallApp.display_name}」卸载完成
                  </span>
                  <span className="hidden shrink-0 text-[var(--text-muted)] sm:inline">·</span>
                  <span className="hidden truncate text-[var(--text-secondary)] sm:inline">
                    请留意任务栏的官方卸载窗口或系统权限确认提示
                  </span>
                </div>
                <div className="flex shrink-0 items-center gap-2.5">
                  <span className="rc-num text-[11px] text-[var(--text-secondary)]">
                    已耗时 {formatElapsedMmSs(waitingUninstallStartedAt ?? nowMs, nowMs)}
                  </span>
                  <button
                    type="button"
                    onClick={() => setRoute('uninstaller')}
                    className="rc-ghost-btn px-2 py-0.5 text-[11px] text-[var(--accent)]"
                  >
                    查看
                  </button>
                </div>
              </div>
            </div>
          ) : null}
          {activeTasks.map((task) => {
            const ratio =
              task.totalEstimate && task.totalEstimate > 0
                ? Math.min(1, Math.max(0, task.processed / task.totalEstimate))
                : null;
            const percent = ratio !== null ? Math.round(ratio * 100) : null;
            const isWingetStream = task.stage === 'win_get_batch_upgrade' && Boolean(task.message);
            const stageText = isWingetStream ? task.message : formatStageLabel(task.stage);
            const displaySubPath = !isWingetStream ? formatTaskCurrentPath(task.currentPath) : '';
            const showSubPath = Boolean(displaySubPath);

            return (
              <div key={task.lane} className="px-6 py-2">
                <div className="mx-auto max-w-[1280px] space-y-1.5">
                  <div className="flex items-center justify-between gap-3">
                    <div className="flex min-w-0 items-center gap-2 text-xs">
                      <Loader2
                        className="h-3.5 w-3.5 shrink-0 animate-spin text-[var(--accent)]"
                        strokeWidth={1.75}
                      />
                      <span className="shrink-0 font-medium text-[var(--text-primary)]">
                        {task.title}
                      </span>
                      <span className="shrink-0 text-[var(--text-muted)]">·</span>
                      <span
                        className="truncate text-[var(--text-secondary)]"
                        title={stageText}
                      >
                        {stageText}
                      </span>
                    </div>

                    <div className="flex shrink-0 items-center gap-2.5">
                      <span className="rc-num text-[11px] text-[var(--text-secondary)]">
                        {task.totalEstimate
                          ? `${task.processed} / ${task.totalEstimate}`
                          : `已处理 ${task.processed}`}
                        {task.scannedBytes > 0 ? ` · ${formatBytes(task.scannedBytes)}` : ''}
                        {percent !== null ? ` (${percent}%)` : ''}
                      </span>
                      {activeRoute !== task.owner ? (
                        <button
                          type="button"
                          onClick={() => setRoute(task.owner)}
                          className="rc-ghost-btn px-2 py-0.5 text-[11px] text-[var(--accent)]"
                        >
                          查看
                        </button>
                      ) : null}
                      <button
                        type="button"
                        disabled={task.cancelling}
                        onClick={() => void cancelLaneTask(task.lane)}
                        className="rc-ghost-btn inline-flex items-center gap-1 px-2 py-0.5 text-[11px] text-[var(--badge-danger-fg)]"
                      >
                        <StopCircle className="h-3 w-3" strokeWidth={1.65} />
                        {task.cancelling ? '正在取消…' : '取消'}
                      </button>
                    </div>
                  </div>

                  <div className="rc-bar-track h-1 w-full">
                    {ratio !== null ? (
                      <div
                        className="rc-bar-fill bg-[var(--accent)]"
                        style={{ transform: `scaleX(${ratio})` }}
                      />
                    ) : (
                      <div className="rc-progress-indeterminate rounded-full bg-[var(--accent)]" />
                    )}
                  </div>

                  {showSubPath ? (
                    <div className="rc-num truncate text-[10.5px] text-[var(--text-muted)]">
                      {displaySubPath}
                    </div>
                  ) : null}
                </div>
              </div>
            );
          })}
        </m.div>
      ) : null}
    </AnimatePresence>
  );
}

/** Isolated toast stack so notifications never re-render page trees. */
export function ToastStack() {
  const toasts = useToasts();

  return (
    <div
      role="status"
      aria-live="polite"
      className="pointer-events-none fixed right-5 bottom-5 z-50 flex w-80 flex-col gap-2"
    >
      <AnimatePresence initial={false}>
        {toasts.map((toast) => {
          const Icon =
            toast.kind === 'success'
              ? CheckCircle2
              : toast.kind === 'warning'
                ? AlertTriangle
                : toast.kind === 'error'
                  ? XCircle
                  : Info;
          const iconColor =
            toast.kind === 'success'
              ? 'text-[var(--dot-safe)]'
              : toast.kind === 'warning'
                ? 'text-[var(--dot-warn)]'
                : toast.kind === 'error'
                  ? 'text-[var(--dot-danger)]'
                  : 'text-[var(--dot-info)]';

          return (
            <m.div
              key={toast.id}
              initial={{ opacity: 0, y: 10, scale: 0.97 }}
              animate={{ opacity: 1, y: 0, scale: 1 }}
              exit={{ opacity: 0, y: 6, scale: 0.97 }}
              transition={{ duration: 0.16, ease: [0.22, 1, 0.36, 1] }}
              className="rc-card pointer-events-auto flex items-start gap-2.5 p-3 shadow-lg"
            >
              <Icon className={`mt-0.5 h-4 w-4 shrink-0 ${iconColor}`} strokeWidth={1.65} />
              <div className="min-w-0 flex-1">
                <div className="text-xs font-semibold text-[var(--text-primary)]">{toast.title}</div>
                {toast.detail ? (
                  <div className="mt-0.5 break-words text-[11px] text-[var(--text-secondary)]">
                    {toast.detail}
                  </div>
                ) : null}
              </div>
              <button
                type="button"
                aria-label="关闭通知"
                onClick={() => dismissToast(toast.id)}
                className="rc-ghost-btn rounded p-0.5"
              >
                <X className="h-3.5 w-3.5" strokeWidth={1.65} />
              </button>
            </m.div>
          );
        })}
      </AnimatePresence>
    </div>
  );
}
