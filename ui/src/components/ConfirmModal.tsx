import type { ReactNode } from 'react';
import { useEffect, useId } from 'react';
import { AnimatePresence, m } from 'motion/react';
import { AlertTriangle, FolderCheck, Info, ShieldAlert, X } from 'lucide-react';

interface ConfirmModalProps {
  open: boolean;
  title: string;
  description: string;
  tone?: 'primary' | 'warning' | 'danger';
  backupPath?: string;
  showLockedFileNotice?: boolean;
  requireAckText?: string;
  ackChecked?: boolean;
  onAckChange?: (checked: boolean) => void;
  details?: string[];
  extraContent?: ReactNode;
  confirmLabel?: string;
  cancelLabel?: string;
  confirmDisabled?: boolean;
  busy?: boolean;
  onConfirm: () => void;
  onCancel: () => void;
  onDismiss?: () => void;
}

export function ConfirmModal({
  open,
  title,
  description,
  tone = 'warning',
  backupPath,
  showLockedFileNotice = false,
  requireAckText,
  ackChecked = false,
  onAckChange,
  details,
  extraContent,
  confirmLabel = '确认执行',
  cancelLabel = '取消',
  confirmDisabled = false,
  busy = false,
  onConfirm,
  onCancel,
  onDismiss,
}: ConfirmModalProps) {
  const titleId = useId();
  const handleDismiss = onDismiss ?? onCancel;

  useEffect(() => {
    if (!open) return;
    const onKeyDown = (event: KeyboardEvent) => {
      if (event.key === 'Escape' && !busy) handleDismiss();
    };
    window.addEventListener('keydown', onKeyDown);
    return () => window.removeEventListener('keydown', onKeyDown);
  }, [open, busy, handleDismiss]);

  const icon =
    tone === 'danger' ? (
      <ShieldAlert className="h-4.5 w-4.5 text-[var(--dot-danger)]" strokeWidth={1.65} />
    ) : tone === 'warning' ? (
      <AlertTriangle className="h-4.5 w-4.5 text-[var(--dot-warn)]" strokeWidth={1.65} />
    ) : (
      <Info className="h-4.5 w-4.5 text-[var(--dot-info)]" strokeWidth={1.65} />
    );

  const confirmBtnClass =
    tone === 'danger'
      ? 'rc-btn-danger px-4 py-1.5 text-xs'
      : tone === 'warning'
        ? 'rc-btn-warn px-4 py-1.5 text-xs'
        : 'rc-btn-primary px-4 py-1.5 text-xs';

  return (
    <AnimatePresence>
      {open ? (
        <m.div
          key="confirm-backdrop"
          initial={{ opacity: 0 }}
          animate={{ opacity: 1 }}
          exit={{ opacity: 0 }}
          transition={{ duration: 0.14 }}
          className="rc-backdrop fixed inset-0 z-50 flex items-center justify-center p-4"
          role="dialog"
          aria-modal="true"
          aria-labelledby={titleId}
          onClick={() => {
            if (!busy) handleDismiss();
          }}
        >
          <m.div
            key="confirm-card"
            initial={{ opacity: 0, scale: 0.97, y: 6 }}
            animate={{ opacity: 1, scale: 1, y: 0 }}
            exit={{ opacity: 0, scale: 0.97, y: 4 }}
            transition={{ duration: 0.16, ease: [0.22, 1, 0.36, 1] }}
            className="rc-card w-full max-w-lg shadow-2xl"
            onClick={(e) => e.stopPropagation()}
          >
            <div className="rc-divider flex items-start gap-3 border-b px-5 py-4">
              <div className="mt-0.5 shrink-0">{icon}</div>
              <div className="min-w-0 flex-1">
                <h2
                  id={titleId}
                  className="text-sm font-semibold text-[var(--text-primary)]"
                >
                  {title}
                </h2>
                <p className="mt-1 text-xs leading-relaxed text-[var(--text-secondary)]">
                  {description}
                </p>
              </div>
              <button
                type="button"
                aria-label="关闭弹窗"
                disabled={busy}
                onClick={() => {
                  if (!busy) handleDismiss();
                }}
                className="rc-ghost-btn rounded-md p-1 disabled:opacity-45"
              >
                <X className="h-4 w-4" strokeWidth={1.65} />
              </button>
            </div>

            <div className="space-y-3 px-5 py-4">
              {backupPath ? (
                <div className="rc-banner-safe p-3">
                  <div className="flex items-center gap-1.5 text-xs font-medium">
                    <FolderCheck className="h-3.5 w-3.5" strokeWidth={1.65} />
                    备份将保存至
                  </div>
                  <p className="mt-1 break-all font-mono text-[11px] opacity-90">{backupPath}</p>
                </div>
              ) : null}

              {showLockedFileNotice ? (
                <div className="rc-banner-warn p-3 text-xs leading-relaxed">
                  正在使用的文件会被跳过。
                </div>
              ) : null}

              {requireAckText ? (
                <label className="rc-banner-danger flex cursor-pointer items-start gap-2 p-3 text-xs leading-relaxed">
                  <input
                    type="checkbox"
                    disabled={busy}
                    checked={ackChecked}
                    onChange={(e) => onAckChange?.(e.target.checked)}
                    className="rc-check-danger mt-0.5 h-4 w-4 shrink-0"
                  />
                  <span className="font-medium">{requireAckText}</span>
                </label>
              ) : null}

              {details && details.length > 0 ? (
                <ul className="rc-card-subtle max-h-40 space-y-1 overflow-y-auto px-3 py-2 text-[11px] text-[var(--text-secondary)]">
                  {details.map((line, idx) => (
                    <li key={`${idx}-${line}`} className="rc-num break-all">
                      {line}
                    </li>
                  ))}
                </ul>
              ) : null}

              {extraContent}
            </div>

            <div className="rc-divider flex items-center justify-end gap-2 border-t px-5 py-3">
              <button
                type="button"
                disabled={busy}
                onClick={() => {
                  if (!busy) onCancel();
                }}
                className="rc-btn-secondary px-3.5 py-1.5 text-xs"
              >
                {cancelLabel}
              </button>
              <button
                type="button"
                disabled={busy || confirmDisabled || (Boolean(requireAckText) && !ackChecked)}
                onClick={onConfirm}
                className={confirmBtnClass}
              >
                {confirmLabel}
              </button>
            </div>
          </m.div>
        </m.div>
      ) : null}
    </AnimatePresence>
  );
}
