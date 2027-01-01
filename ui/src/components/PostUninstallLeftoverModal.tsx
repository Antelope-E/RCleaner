import { useEffect, useMemo, useRef, useState } from 'react';
import { AnimatePresence, LayoutGroup, m } from 'motion/react';
import {
  AlertTriangle,
  CheckCircle2,
  Database,
  ExternalLink,
  FolderOpen,
  ShieldCheck,
  Trash2,
  X,
} from 'lucide-react';
import {
  cleanPostUninstallLeftovers,
  formatCoreError,
  openInExplorer,
} from '../api/client';
import type { DeepLeftoverCleanReport, DeepLeftoverScanReport } from '../api/types';
import {
  DEEP_FILE_LEFTOVER_KIND_LABELS,
  DEEP_REG_LEFTOVER_KIND_LABELS,
  EVIDENCE_KIND_LABELS,
  formatLeftoverFailureReason,
} from '../i18n/labels';
import { pushToast, runTrackedTask, useHasLaneTask } from '../store/useAppStore';
import { formatBytes } from './EmptyState';
import { ConfidenceBadge } from './RiskBadge';

const SEVEN_DAYS_SECS = 7 * 86400;

interface PostUninstallLeftoverModalProps {
  open: boolean;
  report: DeepLeftoverScanReport | null;
  appStillInstalled?: boolean;
  onCleaned?: () => void;
  onClose: () => void;
}

export function PostUninstallLeftoverModal({
  open,
  report,
  appStillInstalled = false,
  onCleaned,
  onClose,
}: PostUninstallLeftoverModalProps) {
  const pkgBusy = useHasLaneTask('pkg_ops');
  const [tab, setTab] = useState<'files' | 'registry'>('files');
  const [showLowConfidence, setShowLowConfidence] = useState(false);
  const [selectedFileIds, setSelectedFileIds] = useState<Set<string>>(() => new Set());
  const [selectedRegIds, setSelectedRegIds] = useState<Set<string>>(() => new Set());
  const [lowAckChecked, setLowAckChecked] = useState(false);
  const [cleanReport, setCleanReport] = useState<DeepLeftoverCleanReport | null>(null);
  const [cleaning, setCleaning] = useState(false);
  const appStillInstalledRef = useRef(appStillInstalled);
  appStillInstalledRef.current = appStillInstalled;

  const locked = cleaning || pkgBusy;

  useEffect(() => {
    if (!open || !report) return;
    setShowLowConfidence(false);
    setLowAckChecked(false);
    setCleanReport(null);
    setCleaning(false);
    const stillInstalled = appStillInstalledRef.current;
    const defaultFiles = new Set<string>();
    for (const f of report.file_items) {
      if (stillInstalled && f.kind === 'install_dir') continue;
      if (f.default_visible && f.default_selected && f.allow_select_all) defaultFiles.add(f.id);
    }
    const defaultRegs = new Set<string>();
    for (const r of report.registry_items) {
      if (r.default_visible && r.default_selected && r.allow_select_all) defaultRegs.add(r.id);
    }
    setSelectedFileIds(defaultFiles);
    setSelectedRegIds(defaultRegs);
    setTab(report.file_items.length > 0 ? 'files' : 'registry');
  }, [open, report]);

  useEffect(() => {
    if (!open) return;
    const onKeyDown = (event: KeyboardEvent) => {
      if (event.key === 'Escape' && !locked) onClose();
    };
    window.addEventListener('keydown', onKeyDown);
    return () => window.removeEventListener('keydown', onKeyDown);
  }, [open, locked, onClose]);

  const visibleFiles = useMemo(() => {
    if (!report) return [];
    return showLowConfidence
      ? report.file_items
      : report.file_items.filter((f) => f.default_visible);
  }, [report, showLowConfidence]);

  const visibleRegs = useMemo(() => {
    if (!report) return [];
    return showLowConfidence
      ? report.registry_items
      : report.registry_items.filter((r) => r.default_visible);
  }, [report, showLowConfidence]);

  const visibleBytes = useMemo(
    () => visibleFiles.reduce((sum, f) => sum + f.size_bytes, 0),
    [visibleFiles],
  );

  // Strictly restrict selection resolution to currently visible items (never delete hidden items).
  const selectedFiles = useMemo(
    () => visibleFiles.filter((f) => selectedFileIds.has(f.id)),
    [visibleFiles, selectedFileIds],
  );
  const selectedRegs = useMemo(
    () => visibleRegs.filter((r) => selectedRegIds.has(r.id)),
    [visibleRegs, selectedRegIds],
  );

  const selectedBytes = useMemo(
    () => selectedFiles.reduce((sum, f) => sum + f.size_bytes, 0),
    [selectedFiles],
  );

  const hasLowOrQuestionableSelected = useMemo(
    () =>
      selectedFiles.some((f) => !f.allow_select_all) ||
      selectedRegs.some((r) => !r.allow_select_all),
    [selectedFiles, selectedRegs],
  );

  const handleToggleShowLow = (checked: boolean) => {
    setShowLowConfidence(checked);
    if (!checked && report) {
      setLowAckChecked(false);
      const visibleFileIds = new Set(
        report.file_items.filter((f) => f.default_visible).map((f) => f.id),
      );
      const visibleRegIds = new Set(
        report.registry_items.filter((r) => r.default_visible).map((r) => r.id),
      );
      setSelectedFileIds((prev) => new Set(Array.from(prev).filter((id) => visibleFileIds.has(id))));
      setSelectedRegIds((prev) => new Set(Array.from(prev).filter((id) => visibleRegIds.has(id))));
    }
  };

  const handleSelectAllSafe = () => {
    if (!report) return;
    const safeFiles = new Set<string>();
    for (const f of visibleFiles) {
      if (appStillInstalled && f.kind === 'install_dir') continue;
      if (f.allow_select_all) safeFiles.add(f.id);
    }
    const safeRegs = new Set<string>();
    for (const r of visibleRegs) {
      if (r.allow_select_all) safeRegs.add(r.id);
    }
    setSelectedFileIds(safeFiles);
    setSelectedRegIds(safeRegs);
  };

  const handleClean = async () => {
    if (locked || (selectedFiles.length === 0 && selectedRegs.length === 0)) return;
    if (hasLowOrQuestionableSelected && !lowAckChecked) {
      pushToast('warning', '请先勾选风险确认', '当前包含存疑或低置信度残留项。');
      return;
    }
    setCleaning(true);
    try {
      const res = await runTrackedTask(
        '清理卸载残留',
        'cleaner_execute',
        (taskId) =>
          cleanPostUninstallLeftovers(
            taskId,
            selectedFiles,
            selectedRegs,
            hasLowOrQuestionableSelected && lowAckChecked,
          ),
        { lane: 'pkg_ops', owner: 'uninstaller' },
      );
      if (!res) return;
      setCleanReport(res);
      setSelectedFileIds(new Set());
      setSelectedRegIds(new Set());
      onCleaned?.();
      pushToast(
        res.failed_files.length > 0 || res.failed_registry_keys.length > 0 ? 'warning' : 'success',
        '卸载残留清理完成',
        `已释放 ${formatBytes(res.reclaimed_bytes)}，文件 ${res.deleted_files} 项、注册表 ${res.deleted_registry_keys} 项。`,
      );
    } finally {
      setCleaning(false);
    }
  };

  const handleRevealPath = async (target: string) => {
    try {
      await openInExplorer(target);
    } catch (err) {
      const f = formatCoreError(err);
      pushToast('warning', f.title, f.detail);
    }
  };

  const totalCount = report ? report.file_items.length + report.registry_items.length : 0;
  const regBackupPath = cleanReport?.reg_backup_path ?? null;
  const nowUnixSecs = Math.floor(Date.now() / 1000);

  return (
    <AnimatePresence>
      {open && report ? (
        <m.div
          key="leftover-backdrop"
          initial={{ opacity: 0 }}
          animate={{ opacity: 1 }}
          exit={{ opacity: 0 }}
          transition={{ duration: 0.14 }}
          className="rc-backdrop fixed inset-0 z-50 flex items-center justify-center p-4"
          role="dialog"
          aria-modal="true"
          onClick={() => {
            if (!locked) onClose();
          }}
        >
          <LayoutGroup id="post-uninstall-leftover-modal">
            <m.div
              key="leftover-card"
              initial={{ opacity: 0, scale: 0.97, y: 6 }}
              animate={{ opacity: 1, scale: 1, y: 0 }}
              exit={{ opacity: 0, scale: 0.97, y: 4 }}
              transition={{ duration: 0.16, ease: [0.22, 1, 0.36, 1] }}
              className="rc-card flex max-h-[85vh] w-full max-w-3xl flex-col overflow-hidden shadow-2xl"
              onClick={(e) => e.stopPropagation()}
            >
              <div className="rc-divider flex items-start justify-between gap-3 border-b px-5 py-4">
                <div className="min-w-0">
                  <h2 className="text-sm font-semibold text-[var(--text-primary)]">
                    「{report.app_name}」残留扫描结果
                  </h2>
                  <p className="rc-num mt-0.5 text-xs text-[var(--text-secondary)]">
                    可见文件 {visibleFiles.length} 项（{formatBytes(visibleBytes)}）· 可见注册表{' '}
                    {visibleRegs.length} 项
                    {!showLowConfidence && report.hidden_low_confidence_count > 0
                      ? ` · 已隐藏低置信/存疑项 ${report.hidden_low_confidence_count} 项`
                      : ''}
                  </p>
                </div>
                <button
                  type="button"
                  disabled={locked}
                  aria-label="关闭弹窗"
                  onClick={onClose}
                  className="rc-ghost-btn rounded-md p-1"
                >
                  <X className="h-4 w-4" strokeWidth={1.65} />
                </button>
              </div>

              <div className="flex-1 space-y-3 overflow-y-auto px-5 py-4">
                {appStillInstalled && !cleanReport ? (
                  <div className="rc-banner-warn flex items-start gap-2 px-3 py-2 text-[11.5px]">
                    <AlertTriangle className="mt-0.5 h-3.5 w-3.5 shrink-0" strokeWidth={1.65} />
                    <span>检测到该软件仍在已安装列表中，已取消默认勾选安装目录。</span>
                  </div>
                ) : null}

                {cleanReport ? (
                  <div className="rc-banner-safe space-y-2 p-4 text-xs">
                    <div className="flex items-center gap-2 font-semibold">
                      <CheckCircle2 className="h-4 w-4 shrink-0" strokeWidth={1.65} />
                      <span className="rc-num">
                        已清理 {cleanReport.deleted_files} 项文件（释放{' '}
                        {formatBytes(cleanReport.reclaimed_bytes)}）· 注册表{' '}
                        {cleanReport.deleted_registry_keys} 项
                      </span>
                    </div>
                    {regBackupPath ? (
                      <div className="flex flex-wrap items-center justify-between gap-2 pt-1 text-[11px]">
                        <span className="min-w-0 flex-1 break-all">
                          备份：<span className="font-mono">{regBackupPath}</span>
                        </span>
                        <button
                          type="button"
                          onClick={() => void handleRevealPath(regBackupPath)}
                          className="rc-btn-secondary inline-flex shrink-0 items-center gap-1 px-2.5 py-1 text-[11px]"
                        >
                          <ExternalLink className="h-3 w-3" strokeWidth={1.65} />
                          打开备份目录
                        </button>
                      </div>
                    ) : null}
                    {cleanReport.failed_files.length > 0 ||
                    cleanReport.failed_registry_keys.length > 0 ? (
                      <div className="rc-banner-warn mt-2 space-y-1.5 p-3 text-[11px]">
                        <div className="rc-num font-semibold">
                          未能移除：文件 {cleanReport.failed_files.length} 项、注册表{' '}
                          {cleanReport.failed_registry_keys.length} 项
                        </div>
                        {cleanReport.failed_files.length > 0 ? (
                          <ul className="rc-num max-h-24 list-inside list-disc space-y-0.5 overflow-y-auto">
                            {cleanReport.failed_files.map(([p, reason], idx) => (
                              <li key={`f-${idx}-${p}`} className="break-all">
                                <span className="font-mono">{p}</span>（{formatLeftoverFailureReason(reason)}）
                              </li>
                            ))}
                          </ul>
                        ) : null}
                        {cleanReport.failed_registry_keys.length > 0 ? (
                          <ul className="rc-num max-h-24 list-inside list-disc space-y-0.5 overflow-y-auto">
                            {cleanReport.failed_registry_keys.map(([k, reason], idx) => (
                              <li key={`r-${idx}-${k}`} className="break-all">
                                <span className="font-mono">{k}</span>（{formatLeftoverFailureReason(reason)}）
                              </li>
                            ))}
                          </ul>
                        ) : null}
                      </div>
                    ) : null}
                  </div>
                ) : null}

                {!cleanReport && totalCount === 0 ? (
                  <div className="py-10 text-center text-xs text-[var(--text-secondary)]">
                    <CheckCircle2
                      className="mx-auto mb-2 h-8 w-8 text-[var(--dot-safe)]"
                      strokeWidth={1.65}
                    />
                    <div className="font-medium text-[var(--text-primary)]">未检测到残余文件或注册表项</div>
                  </div>
                ) : null}

                {!cleanReport && totalCount > 0 ? (
                  <>
                    <div className="rc-divider flex flex-wrap items-center justify-between gap-2 border-b">
                      <div className="flex items-center gap-4">
                        {(
                          [
                            { id: 'files', label: `文件残留 (${visibleFiles.length})`, icon: FolderOpen },
                            { id: 'registry', label: `注册表残留 (${visibleRegs.length})`, icon: Database },
                          ] as const
                        ).map((t) => {
                          const Icon = t.icon;
                          const active = tab === t.id;
                          return (
                            <button
                              key={t.id}
                              type="button"
                              onClick={() => setTab(t.id)}
                              className={`relative inline-flex items-center gap-1.5 pb-2.5 text-xs font-medium transition-colors ${
                                active
                                  ? 'text-[var(--text-primary)]'
                                  : 'text-[var(--text-muted)] hover:text-[var(--text-primary)]'
                              }`}
                            >
                              <Icon className="h-3.5 w-3.5" strokeWidth={1.65} />
                              <span className="rc-num">{t.label}</span>
                              {active ? (
                                <m.div
                                  layoutId="leftover-modal-tab"
                                  transition={{ duration: 0.18, ease: [0.22, 1, 0.36, 1] }}
                                  className="absolute right-0 bottom-0 left-0 h-[2px] rounded-full bg-[var(--accent)]"
                                />
                              ) : null}
                            </button>
                          );
                        })}
                      </div>

                      <div className="flex flex-wrap items-center gap-3 pb-2">
                        {report.hidden_low_confidence_count > 0 ? (
                          <label className="flex cursor-pointer items-center gap-1.5 text-xs text-[var(--text-secondary)]">
                            <input
                              type="checkbox"
                              checked={showLowConfidence}
                              onChange={(e) => handleToggleShowLow(e.target.checked)}
                              className="rc-check-warn h-3.5 w-3.5"
                            />
                            <span className="rc-num">
                              显示低置信度与存疑残留 ({report.hidden_low_confidence_count})
                            </span>
                          </label>
                        ) : null}
                        <button
                          type="button"
                          onClick={handleSelectAllSafe}
                          className="rc-ghost-btn px-2.5 py-1 text-xs"
                        >
                          全选安全残留
                        </button>
                      </div>
                    </div>

                    {showLowConfidence ? (
                      <div className="rc-banner-warn flex items-start gap-2 px-3 py-2 text-[11.5px]">
                        <AlertTriangle className="mt-0.5 h-3.5 w-3.5 shrink-0" strokeWidth={1.65} />
                        <span>存疑项可能含个人设置或存档，低置信度项可能涉及共享目录，请逐项核对。</span>
                      </div>
                    ) : null}

                    {tab === 'files' ? (
                      <div className="rc-divider divide-y">
                        {visibleFiles.length === 0 ? (
                          <div className="py-8 text-center text-xs text-[var(--text-muted)]">
                            当前视图下没有文件残留项
                          </div>
                        ) : (
                          visibleFiles.map((item) => {
                            const docCount = item.document_count ?? 0;
                            const activeProcs = item.active_process_names ?? [];
                            const isRecent =
                              typeof item.latest_modified_unix === 'number' &&
                              item.latest_modified_unix > 0 &&
                              nowUnixSecs - item.latest_modified_unix < SEVEN_DAYS_SECS;
                            const evidenceLabel = item.evidence_kind
                              ? EVIDENCE_KIND_LABELS[item.evidence_kind]
                              : null;
                            return (
                              <div
                                key={item.id}
                                className="rc-row-hover flex items-start justify-between gap-3 rounded px-2 py-2.5 text-xs"
                              >
                                <label className="flex min-w-0 flex-1 cursor-pointer items-start gap-2.5">
                                  <input
                                    type="checkbox"
                                    checked={selectedFileIds.has(item.id)}
                                    onChange={() => {
                                      setSelectedFileIds((prev) => {
                                        const next = new Set(prev);
                                        if (next.has(item.id)) next.delete(item.id);
                                        else next.add(item.id);
                                        return next;
                                      });
                                    }}
                                    className="mt-0.5 h-4 w-4 shrink-0"
                                  />
                                  <div className="min-w-0 flex-1 space-y-0.5">
                                    <div className="flex flex-wrap items-center gap-2">
                                      <span className="font-medium text-[var(--text-primary)]">
                                        {DEEP_FILE_LEFTOVER_KIND_LABELS[item.kind]}
                                      </span>
                                      <ConfidenceBadge confidence={item.confidence} />
                                      {docCount > 0 ? (
                                        <span className="rounded bg-[var(--badge-warn-bg)] px-1.5 py-0.5 text-[10px] font-medium text-[var(--badge-warn-fg)]">
                                          内含 {docCount} 个文档
                                        </span>
                                      ) : null}
                                      {isRecent ? (
                                        <span className="rounded bg-[var(--badge-warn-bg)] px-1.5 py-0.5 text-[10px] font-medium text-[var(--badge-warn-fg)]">
                                          近 7 天有修改
                                        </span>
                                      ) : null}
                                      {activeProcs.length > 0 ? (
                                        <span className="rounded bg-[var(--badge-danger-bg)] px-1.5 py-0.5 text-[10px] font-medium text-[var(--badge-danger-fg)]">
                                          运行中：{activeProcs.join('、')}
                                        </span>
                                      ) : null}
                                    </div>
                                    <div
                                      className="truncate font-mono text-[11px] text-[var(--text-secondary)]"
                                      title={item.path}
                                    >
                                      {item.path}
                                    </div>
                                    {evidenceLabel || item.evidence_detail ? (
                                      <div className="text-[11px] text-[var(--text-secondary)]">
                                        依据：
                                        {evidenceLabel ? `${evidenceLabel}` : ''}
                                        {evidenceLabel && item.evidence_detail ? ' · ' : ''}
                                        {item.evidence_detail ?? ''}
                                      </div>
                                    ) : null}
                                    <div className="text-[11px] text-[var(--text-muted)]">
                                      {item.risk_note_zh}
                                    </div>
                                  </div>
                                </label>
                                <div className="flex shrink-0 flex-col items-end gap-1">
                                  <span className="rc-num font-medium text-[var(--text-primary)]">
                                    {formatBytes(item.size_bytes)}
                                  </span>
                                  <button
                                    type="button"
                                    title="打开所在位置"
                                    onClick={() => void handleRevealPath(item.path)}
                                    className="rc-ghost-btn inline-flex items-center gap-1 px-1.5 py-0.5 text-[10.5px]"
                                  >
                                    <ExternalLink className="h-3 w-3" strokeWidth={1.65} />
                                    打开位置
                                  </button>
                                </div>
                              </div>
                            );
                          })
                        )}
                      </div>
                    ) : (
                      <div className="rc-divider divide-y">
                        {visibleRegs.length === 0 ? (
                          <div className="py-8 text-center text-xs text-[var(--text-muted)]">
                            当前视图下没有注册表残留项
                          </div>
                        ) : (
                          visibleRegs.map((item) => {
                            const evidenceLabel = item.evidence_kind
                              ? EVIDENCE_KIND_LABELS[item.evidence_kind]
                              : null;
                            return (
                              <label
                                key={item.id}
                                className="rc-row-hover flex cursor-pointer items-start gap-2.5 rounded px-2 py-2.5 text-xs"
                              >
                                <input
                                  type="checkbox"
                                  checked={selectedRegIds.has(item.id)}
                                  onChange={() => {
                                    setSelectedRegIds((prev) => {
                                      const next = new Set(prev);
                                      if (next.has(item.id)) next.delete(item.id);
                                      else next.add(item.id);
                                      return next;
                                    });
                                  }}
                                  className="mt-0.5 h-4 w-4 shrink-0"
                                />
                                <div className="min-w-0 flex-1 space-y-0.5">
                                  <div className="flex flex-wrap items-center gap-2">
                                    <span className="font-medium text-[var(--text-primary)]">
                                      {DEEP_REG_LEFTOVER_KIND_LABELS[item.kind]}
                                    </span>
                                    <ConfidenceBadge confidence={item.confidence} />
                                  </div>
                                  <div className="break-all font-mono text-[11px] text-[var(--text-secondary)]">
                                    {item.hive.toUpperCase()} / {item.view === 'wow64_64' ? '64 位' : '32 位'} /{' '}
                                    {item.subkey}
                                    {item.value_name ? ` → ${item.value_name}` : ''}
                                  </div>
                                  {evidenceLabel || item.evidence_detail ? (
                                    <div className="text-[11px] text-[var(--text-secondary)]">
                                      依据：
                                      {evidenceLabel ? `${evidenceLabel}` : ''}
                                      {evidenceLabel && item.evidence_detail ? ' · ' : ''}
                                      {item.evidence_detail ?? ''}
                                    </div>
                                  ) : null}
                                  <div className="text-[11px] text-[var(--text-muted)]">
                                    {item.risk_note_zh}
                                  </div>
                                </div>
                              </label>
                            );
                          })
                        )}
                      </div>
                    )}

                    {selectedRegs.length > 0 ? (
                      <div className="rc-banner-safe flex items-center gap-2 px-3 py-2 text-[11.5px]">
                        <ShieldCheck className="h-3.5 w-3.5 shrink-0" strokeWidth={1.65} />
                        <span>清理前将自动导出并校验可还原的注册表备份文件（.reg）。</span>
                      </div>
                    ) : null}

                    {hasLowOrQuestionableSelected ? (
                      <label className="rc-banner-danger flex cursor-pointer items-start gap-2 px-3 py-2.5 text-xs">
                        <input
                          type="checkbox"
                          checked={lowAckChecked}
                          onChange={(e) => setLowAckChecked(e.target.checked)}
                          className="rc-check-danger mt-0.5 h-4 w-4 shrink-0"
                        />
                        <span>我已逐项核对所选存疑或低置信度残留，确认安全后继续</span>
                      </label>
                    ) : null}
                  </>
                ) : null}
              </div>

              <div className="rc-divider flex flex-wrap items-center justify-between gap-2 border-t px-5 py-3">
                <div className="rc-num text-xs text-[var(--text-secondary)]">
                  {cleanReport
                    ? '残留处理已完成'
                    : `已选文件 ${selectedFiles.length} 项（${formatBytes(selectedBytes)}）· 注册表 ${selectedRegs.length} 项`}
                </div>
                <div className="flex items-center gap-2">
                  <button
                    type="button"
                    disabled={locked}
                    onClick={onClose}
                    className="rc-btn-secondary px-3.5 py-1.5 text-xs"
                  >
                    {cleanReport ? '关闭' : '稍后处理'}
                  </button>
                  {!cleanReport && totalCount > 0 ? (
                    <button
                      type="button"
                      disabled={
                        locked ||
                        (selectedFiles.length === 0 && selectedRegs.length === 0) ||
                        (hasLowOrQuestionableSelected && !lowAckChecked)
                      }
                      onClick={() => void handleClean()}
                      className="rc-btn-primary inline-flex items-center gap-1.5 px-4 py-1.5 text-xs"
                    >
                      <Trash2 className="h-3.5 w-3.5" strokeWidth={1.65} />
                      {cleaning ? '清理中…' : '安全清理选中残留'}
                    </button>
                  ) : null}
                </div>
              </div>
            </m.div>
          </LayoutGroup>
        </m.div>
      ) : null}
    </AnimatePresence>
  );
}
