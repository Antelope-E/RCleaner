import { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import { Copy, ExternalLink, FolderOpen, Plus, Search, Trash2, X } from 'lucide-react';
import {
  cleanDuplicates,
  findDuplicates,
  formatCoreError,
  listLocalDrives,
  openInExplorer,
  pickDirectory,
} from '../api/client';
import type { CleanExecutionReport, DuplicateGroup, KeepStrategy } from '../api/types';
import { ConfirmModal } from '../components/ConfirmModal';
import { CustomSelect } from '../components/CustomSelect';
import { EmptyState, formatBytes, formatUnixTimestamp } from '../components/EmptyState';
import {
  invalidatePageCache,
  pushToast,
  runTrackedTask,
  updatePageCache,
  useAppStore,
  useHasLaneTask,
} from '../store/useAppStore';

const KEEP_STRATEGY_OPTIONS: ReadonlyArray<{ value: KeepStrategy; label: string }> = [
  { value: 'keep_newest', label: '最新修改' },
  { value: 'keep_oldest', label: '最早修改' },
  { value: 'keep_shortest_path', label: '最短路径' },
];

function normalizeRootPath(raw: string): string {
  const trimmed = raw.trim().replace(/\//g, '\\');
  if (!trimmed) return '';
  if (/^[a-zA-Z]:\\*$/.test(trimmed)) {
    return `${trimmed[0].toUpperCase()}:\\`;
  }
  return trimmed.replace(/\\+$/, '');
}

function normalizeRootKey(raw: string): string {
  return normalizeRootPath(raw).toLowerCase();
}

function splitPathDisplay(rawPath: string): { dirParts: string[]; fileName: string } {
  const normalized = rawPath.replace(/\//g, '\\');
  const parts = normalized.split('\\').filter(Boolean);
  if (parts.length <= 1) {
    return { dirParts: [], fileName: normalized };
  }
  const fileName = parts[parts.length - 1];
  return { dirParts: parts.slice(0, -1), fileName };
}

function computeGroupDirMeta(group: DuplicateGroup): { commonLen: number; allSameDir: boolean } {
  if (group.files.length < 2) return { commonLen: 0, allSameDir: true };
  const splitDirs = group.files.map((f) => splitPathDisplay(f.path).dirParts);
  const firstKey = splitDirs[0].join('\\').toLowerCase();
  const allSameDir = splitDirs.every((d) => d.join('\\').toLowerCase() === firstKey);
  let prefixLen = splitDirs[0].length;
  for (let i = 1; i < splitDirs.length; i += 1) {
    prefixLen = Math.min(prefixLen, splitDirs[i].length);
    for (let j = 0; j < prefixLen; j += 1) {
      if (splitDirs[0][j].toLowerCase() !== splitDirs[i][j].toLowerCase()) {
        prefixLen = j;
        break;
      }
    }
  }
  return { commonLen: prefixLen, allSameDir };
}

function pickRecommendedKeepIndex(
  files: DuplicateGroup['files'],
  strategy: KeepStrategy,
): number {
  if (files.length === 0) return -1;
  let bestIdx = 0;
  for (let i = 1; i < files.length; i += 1) {
    const cand = files[i];
    const best = files[bestIdx];
    if (strategy === 'keep_newest') {
      if (
        cand.modified_unix_secs > best.modified_unix_secs ||
        (cand.modified_unix_secs === best.modified_unix_secs && cand.path < best.path)
      ) {
        bestIdx = i;
      }
    } else if (strategy === 'keep_oldest') {
      if (
        cand.modified_unix_secs < best.modified_unix_secs ||
        (cand.modified_unix_secs === best.modified_unix_secs && cand.path < best.path)
      ) {
        bestIdx = i;
      }
    } else if (
      cand.path.length < best.path.length ||
      (cand.path.length === best.path.length && cand.path < best.path)
    ) {
      bestIdx = i;
    }
  }
  return bestIdx;
}

export function DuplicatesPage() {
  const diskBusy = useHasLaneTask('disk_io');
  const localDrives = useAppStore((s) => s.pageCache.localDrives);
  const report = useAppStore((s) => s.pageCache.duplicatesReport);
  const drives = localDrives ?? [];

  const [roots, setRoots] = useState<string[]>([]);
  const [inputPath, setInputPath] = useState('');
  const [minSizeMb, setMinSizeMb] = useState(1);
  const [keepStrategy, setKeepStrategy] = useState<KeepStrategy>('keep_newest');
  const [selectedPaths, setSelectedPaths] = useState<Set<string>>(() => {
    const next = new Set<string>();
    for (const g of report?.groups ?? []) {
      for (const f of g.files) {
        if (!f.recommended_keep) next.add(f.path);
      }
    }
    return next;
  });
  const [confirmOpen, setConfirmOpen] = useState(false);
  const [execReport, setExecReport] = useState<CleanExecutionReport | null>(null);
  const mountedRef = useRef(true);

  useEffect(() => {
    mountedRef.current = true;
    return () => {
      mountedRef.current = false;
    };
  }, []);

  const groupDirMetaMap = useMemo(() => {
    const map = new Map<string, { commonLen: number; allSameDir: boolean }>();
    for (const group of report?.groups ?? []) {
      map.set(group.blake3_hash, computeGroupDirMeta(group));
    }
    return map;
  }, [report]);

  const handleStrategyChange = (nextStrategy: KeepStrategy) => {
    setKeepStrategy(nextStrategy);
    if (!report) return;
    const nextSelected = new Set<string>();
    const nextGroups = report.groups.map((group) => {
      const keepIdx = pickRecommendedKeepIndex(group.files, nextStrategy);
      const updatedFiles = group.files.map((f, idx) => ({
        ...f,
        recommended_keep: idx === keepIdx,
      }));
      for (const f of updatedFiles) {
        if (!f.recommended_keep) nextSelected.add(f.path);
      }
      return { ...group, files: updatedFiles };
    });
    updatePageCache({
      duplicatesReport: {
        ...report,
        groups: nextGroups,
      },
    });
    setSelectedPaths(nextSelected);
  };

  const loadDrives = useCallback(async () => {
    try {
      const list = await listLocalDrives();
      updatePageCache({ localDrives: list });
    } catch (err) {
      const formatted = formatCoreError(err);
      pushToast('warning', '读取磁盘分区失败', formatted.detail);
    }
  }, []);

  useEffect(() => {
    if (!localDrives) void loadDrives();
  }, [localDrives, loadDrives]);

  const addRoot = (path: string) => {
    const normalized = normalizeRootPath(path);
    if (!normalized) return;
    const key = normalizeRootKey(normalized);
    setRoots((prev) =>
      prev.some((p) => normalizeRootKey(p) === key) ? prev : [...prev, normalized],
    );
    setInputPath('');
  };

  const removeRoot = (path: string) => {
    setRoots((prev) => prev.filter((p) => p !== path));
  };

  const handlePickFolder = async () => {
    try {
      const picked = await pickDirectory('选择要查找重复文件的文件夹');
      if (picked) addRoot(picked);
    } catch (err) {
      const formatted = formatCoreError(err);
      pushToast('error', formatted.title, formatted.detail);
    }
  };

  const handleRevealPath = async (target: string) => {
    try {
      await openInExplorer(target);
    } catch (err) {
      const formatted = formatCoreError(err);
      pushToast('warning', formatted.title, formatted.detail);
    }
  };

  const handleScan = async () => {
    const seen = new Set<string>();
    const finalRoots: string[] = [];
    for (const raw of inputPath.trim() ? [...roots, inputPath] : roots) {
      const normalized = normalizeRootPath(raw);
      if (!normalized) continue;
      const key = normalizeRootKey(normalized);
      if (!seen.has(key)) {
        seen.add(key);
        finalRoots.push(normalized);
      }
    }
    if (finalRoots.length === 0) {
      pushToast('warning', '请先添加至少一个目录或分区');
      return;
    }
    setRoots(finalRoots);
    setInputPath('');
    setExecReport(null);
    const res = await runTrackedTask(
      '查找重复文件',
      'duplicate_walk',
      (taskId) =>
        findDuplicates(taskId, {
          roots: finalRoots,
          min_size_bytes: Math.max(0, Math.round(minSizeMb * 1024 * 1024)),
          partial_chunk_bytes: 64 * 1024,
          skip_protected_system_dirs: true,
          keep_strategy: keepStrategy,
        }),
      {
        lane: 'disk_io',
        owner: 'duplicates',
        onSuccess: (found) => {
          updatePageCache({ duplicatesReport: found });
          pushToast(
            'success',
            '查找完成',
            `发现 ${found.groups.length} 组重复，预计释放 ${formatBytes(found.total_wasted_bytes)}。`,
          );
        },
      },
    );
    if (!res || !mountedRef.current) return;
    const next = new Set<string>();
    for (const g of res.groups) {
      for (const f of g.files) {
        if (!f.recommended_keep) next.add(f.path);
      }
    }
    setSelectedPaths(next);
  };

  const selectedBytes = useMemo(() => {
    let total = 0;
    for (const g of report?.groups ?? []) {
      for (const f of g.files) {
        if (selectedPaths.has(f.path)) total += f.size_bytes;
      }
    }
    return total;
  }, [report, selectedPaths]);

  const handleClean = async () => {
    const paths = Array.from(selectedPaths);
    if (paths.length === 0) return;
    setConfirmOpen(false);
    const res = await runTrackedTask(
      '移入回收站',
      'cleaner_execute',
      (taskId) => cleanDuplicates(taskId, paths, 'recycle_bin'),
      { lane: 'disk_io', owner: 'duplicates' },
    );
    if (!res) return;
    if (mountedRef.current) setExecReport(res);
    if (res.deleted_files > 0) {
      invalidatePageCache(['recycleBinSummary', 'localDrives', 'diskResult']);
    }
    let survivingDeletable = new Set<string>();
    if (report) {
      const deletedSet = new Set(
        res.outcomes.filter((o) => o.kind === 'deleted').map((o) => o.path.toLowerCase()),
      );
      if (deletedSet.size > 0) {
        updatePageCache((prev) => {
          if (!prev.duplicatesReport) return {};
          const nextSurviving = new Set<string>();
          const nextGroups = prev.duplicatesReport.groups
            .map((group) => {
              const remaining = group.files.filter((f) => !deletedSet.has(f.path.toLowerCase()));
              if (remaining.length < 2) {
                return { ...group, files: remaining, wasted_bytes: 0 };
              }
              const keepIdx = pickRecommendedKeepIndex(remaining, keepStrategy);
              const updatedFiles = remaining.map((f, idx) => ({
                ...f,
                recommended_keep: idx === keepIdx,
              }));
              for (const f of updatedFiles) {
                if (!f.recommended_keep) nextSurviving.add(f.path);
              }
              return {
                ...group,
                files: updatedFiles,
                wasted_bytes: group.size_bytes * (updatedFiles.length - 1),
              };
            })
            .filter((group) => group.files.length >= 2);
          survivingDeletable = nextSurviving;
          return {
            duplicatesReport: {
              ...prev.duplicatesReport,
              groups: nextGroups,
              total_wasted_bytes: nextGroups.reduce((sum, g) => sum + g.wasted_bytes, 0),
            },
          };
        });
        if (mountedRef.current) {
          setSelectedPaths(
            (prev) => new Set(Array.from(prev).filter((p) => survivingDeletable.has(p))),
          );
        }
      }
    } else if (mountedRef.current) {
      setSelectedPaths(new Set());
    }
    pushToast(
      res.failed_files > 0 ? 'warning' : 'success',
      '已移入回收站',
      `已移入回收站 ${res.deleted_files} 个文件（${formatBytes(res.freed_bytes)}），清空回收站后释放磁盘空间。`,
    );
  };

  const busy = diskBusy;

  return (
    <div className="mx-auto max-w-[980px] space-y-4">
      <div className="rc-divider space-y-4 border-b pb-4">
        <div>
          <h1 className="text-[18px] font-semibold tracking-tight text-[var(--text-primary)]">
            重复文件查找
          </h1>
          <p className="mt-0.5 text-xs text-[var(--text-muted)]">精确比对内容并清理多余副本</p>
        </div>

        {drives.length > 0 ? (
          <div className="flex flex-wrap items-center gap-1.5">
            <span className="text-[11px] text-[var(--text-muted)]">快捷添加：</span>
            {drives.map((d) => (
              <button
                key={d.root_path}
                type="button"
                onClick={() => addRoot(d.root_path)}
                className="rc-btn-secondary px-2.5 py-1 text-[11px]"
              >
                + {d.volume_label ? `${d.volume_label} (${d.root_path})` : d.root_path}
              </button>
            ))}
          </div>
        ) : null}

        <div className="flex flex-wrap items-center gap-2">
          <input
            type="text"
            value={inputPath}
            onChange={(e) => setInputPath(e.target.value)}
            onKeyDown={(e) => {
              if (e.key === 'Enter') addRoot(inputPath);
            }}
            placeholder="输入要查找的文件夹路径…"
            className="rc-input min-w-[220px] flex-1 px-3 py-1.5 font-mono text-xs"
          />
          <button
            type="button"
            disabled={busy}
            onClick={() => void handlePickFolder()}
            className="rc-btn-secondary inline-flex items-center gap-1.5 px-3 py-1.5 text-xs"
          >
            <FolderOpen className="h-3.5 w-3.5" strokeWidth={1.65} />
            选择文件夹
          </button>
          <button
            type="button"
            onClick={() => addRoot(inputPath)}
            className="rc-btn-secondary inline-flex items-center gap-1 px-3 py-1.5 text-xs"
          >
            <Plus className="h-3.5 w-3.5" strokeWidth={1.65} />
            添加
          </button>
        </div>

        {roots.length > 0 ? (
          <div className="flex flex-wrap gap-1.5">
            {roots.map((r) => (
              <span
                key={r}
                className="rc-badge-info inline-flex items-center gap-1.5 rounded-md px-2 py-0.5 font-mono text-[11px]"
              >
                {r}
                <button
                  type="button"
                  aria-label={`移除 ${r}`}
                  onClick={() => removeRoot(r)}
                  className="opacity-70 hover:opacity-100"
                >
                  <X className="h-3 w-3" strokeWidth={1.65} />
                </button>
              </span>
            ))}
          </div>
        ) : null}

        <div className="flex flex-wrap items-center justify-between gap-3">
          <div className="flex flex-wrap items-center gap-3 text-xs text-[var(--text-secondary)]">
            <label className="flex items-center gap-1.5">
              <span>最小</span>
              <input
                type="number"
                min={0}
                value={minSizeMb}
                onChange={(e) => setMinSizeMb(Math.max(0, Number(e.target.value) || 0))}
                className="rc-input rc-num w-14 px-2 py-1 text-xs"
              />
              <span>MB</span>
            </label>
            <div className="flex items-center gap-1.5">
              <span>保留</span>
              <CustomSelect
                value={keepStrategy}
                onChange={handleStrategyChange}
                options={KEEP_STRATEGY_OPTIONS}
                size="sm"
                className="w-28"
                ariaLabel="选择保留策略"
              />
            </div>
          </div>
          <button
            type="button"
            disabled={busy}
            onClick={() => void handleScan()}
            className="rc-btn-primary inline-flex items-center gap-1.5 px-4 py-1.5 text-xs"
          >
            <Search className="h-3.5 w-3.5" strokeWidth={1.65} />
            开始查找
          </button>
        </div>
      </div>

      {execReport ? (
        <div className="rc-banner-safe rc-num px-4 py-2.5 text-xs">
          已移入回收站 {execReport.deleted_files} 个副本（{formatBytes(execReport.freed_bytes)}），清空回收站后释放磁盘空间。
        </div>
      ) : null}

      {!report ? (
        <EmptyState
          icon={<Copy className="h-5 w-5" strokeWidth={1.65} />}
          title="添加目录后开始查找"
          description="按文件内容精确比对，自动跳过系统共享链接与未下载的云盘文件。"
        />
      ) : report.groups.length === 0 ? (
        <EmptyState
          icon={<Copy className="h-5 w-5" strokeWidth={1.65} />}
          title="未发现重复文件"
          description={`已检查 ${report.scanned_files.toLocaleString()} 个文件。`}
        />
      ) : (
        <div className="space-y-4">
          <div className="flex flex-wrap items-center justify-between gap-3 text-xs">
            <span className="rc-num text-[var(--text-secondary)]">
              {report.groups.length} 组重复 · 多余 {formatBytes(report.total_wasted_bytes)} · 已选{' '}
              <strong className="text-[var(--text-primary)]">{selectedPaths.size}</strong> 个（
              {formatBytes(selectedBytes)}）
              {report.skipped_hardlinks > 0 || report.skipped_cloud_placeholders > 0 ? (
                <span className="ml-2 text-[11px] text-[var(--text-muted)]">
                  · 已跳过系统共享链接 {report.skipped_hardlinks}、云端未下载文件 {report.skipped_cloud_placeholders}
                </span>
              ) : null}
            </span>
            <button
              type="button"
              disabled={busy || selectedPaths.size === 0}
              onClick={() => setConfirmOpen(true)}
              className="rc-btn-secondary inline-flex items-center gap-1.5 px-3.5 py-1.5 text-xs"
            >
              <Trash2 className="h-3.5 w-3.5" strokeWidth={1.65} />
              移入回收站
            </button>
          </div>

          <div className="space-y-5">
            {report.groups.map((group) => {
              const { commonLen, allSameDir } =
                groupDirMetaMap.get(group.blake3_hash) ?? { commonLen: 0, allSameDir: true };
              const selectedInGroup = group.files.reduce(
                (acc, f) => acc + (selectedPaths.has(f.path) ? 1 : 0),
                0,
              );
              return (
                <section key={group.blake3_hash}>
                  <div className="rc-divider rc-num flex items-center justify-between border-b pb-1.5 text-xs">
                    <span className="font-medium text-[var(--text-primary)]">
                      单文件 {formatBytes(group.size_bytes)} · {group.files.length} 份
                    </span>
                    <span className="text-[11px] text-[var(--badge-warn-fg)]">
                      多余 {formatBytes(group.wasted_bytes)}
                    </span>
                  </div>
                  <div className="rc-divider divide-y">
                    {group.files.map((file) => {
                      const { dirParts, fileName } = splitPathDisplay(file.path);
                      const diffDir = dirParts.slice(commonLen).join('\\');
                      const prefixDisplay = commonLen > 0 ? '…\\' : '';
                      const fullDir = dirParts.join('\\');
                      const isChecked = selectedPaths.has(file.path);
                      const isLastUnselected =
                        !isChecked && selectedInGroup >= group.files.length - 1;
                      return (
                        <div
                          key={file.path}
                          className="rc-row-hover flex items-center justify-between gap-3 px-2 py-2.5 text-xs"
                        >
                          <div className="flex min-w-0 flex-1 items-start gap-2.5">
                            <input
                              type="checkbox"
                              aria-label={`选择 ${file.path}`}
                              title={isLastUnselected ? '每组重复文件至少需保留 1 份' : undefined}
                              checked={isChecked}
                              onChange={() => {
                                if (!isChecked && selectedInGroup + 1 >= group.files.length) {
                                  pushToast(
                                    'warning',
                                    '至少需保留 1 份副本',
                                    '为防止误删全部文件，每组重复文件不允许全部勾选。',
                                  );
                                  return;
                                }
                                setSelectedPaths((prev) => {
                                  const next = new Set(prev);
                                  if (next.has(file.path)) next.delete(file.path);
                                  else next.add(file.path);
                                  return next;
                                });
                              }}
                              className="mt-0.5 h-4 w-4 shrink-0"
                            />
                            <div className="min-w-0 flex-1 space-y-0.5">
                              <div className="flex min-w-0 flex-wrap items-baseline gap-x-2 gap-y-0.5">
                                <span
                                  className="truncate font-semibold text-[var(--text-primary)]"
                                  title={fileName}
                                >
                                  {fileName}
                                </span>
                                {allSameDir && commonLen > 0 ? (
                                  <span className="text-[11px] text-[var(--text-muted)]">
                                    同目录
                                  </span>
                                ) : diffDir ? (
                                  <span className="truncate font-mono text-[11px] text-[var(--text-secondary)]">
                                    <span className="text-[var(--text-muted)]">{prefixDisplay}</span>
                                    <span className="rounded bg-[var(--accent-soft)] px-1 py-0.5 text-[var(--text-primary)]">
                                      {diffDir}
                                    </span>
                                  </span>
                                ) : fullDir ? (
                                  <span className="truncate font-mono text-[11px] text-[var(--text-secondary)]">
                                    <span className="rounded bg-[var(--accent-soft)] px-1 py-0.5 text-[var(--text-primary)]">
                                      {fullDir}\
                                    </span>
                                  </span>
                                ) : null}
                              </div>
                              <div
                                className="rc-num truncate font-mono text-[10.5px] text-[var(--text-muted)]"
                                title={file.path}
                              >
                                {file.path} · {formatUnixTimestamp(file.modified_unix_secs)}
                              </div>
                            </div>
                          </div>

                          <div className="flex shrink-0 items-center gap-2.5">
                            {file.recommended_keep ? (
                              <span className="inline-flex shrink-0 items-center gap-1.5 text-[11px] font-medium text-[var(--badge-safe-fg)]">
                                <span className="h-1.5 w-1.5 rounded-full bg-[var(--dot-safe)]" />
                                建议保留
                              </span>
                            ) : null}
                            <button
                              type="button"
                              onClick={() => void handleRevealPath(file.path)}
                              className="rc-ghost-btn inline-flex items-center gap-1 px-2 py-1 text-[11px]"
                              title="打开所在位置"
                            >
                              <ExternalLink className="h-3 w-3" strokeWidth={1.65} />
                              打开位置
                            </button>
                          </div>
                        </div>
                      );
                    })}
                  </div>
                </section>
              );
            })}
          </div>
        </div>
      )}

      <ConfirmModal
        open={confirmOpen}
        title="确认清理重复文件"
        description={`将把选中的 ${selectedPaths.size} 个副本（${formatBytes(selectedBytes)}）移入回收站。`}
        tone="warning"
        confirmLabel="移入回收站"
        onConfirm={() => void handleClean()}
        onCancel={() => setConfirmOpen(false)}
      />
    </div>
  );
}
