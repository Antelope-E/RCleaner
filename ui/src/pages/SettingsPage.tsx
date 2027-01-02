import { useCallback, useEffect, useRef, useState } from 'react';
import {
  Archive,
  Download,
  ExternalLink,
  FolderOpen,
  Moon,
  RefreshCw,
  ShieldCheck,
  Sun,
  Trash2,
} from 'lucide-react';
import {
  checkAppUpdate,
  formatCoreError,
  getBackupStorageSummary,
  openExternalUrl,
  openInExplorer,
  parseCoreError,
  purgeBackupStorage,
  saveAppPreferences,
} from '../api/client';
import type {
  BackupCategorySummary,
  BackupPurgeScope,
  CloseBehavior,
} from '../api/types';
import { BrandLogo } from '../components/BrandLogo';
import { ConfirmModal } from '../components/ConfirmModal';
import { CustomSelect } from '../components/CustomSelect';
import { formatBytes } from '../components/EmptyState';
import { sanitizeUserDetail } from '../i18n/labels';
import {
  navigateTo,
  pushToast,
  refreshSkipUacStatus,
  setAppPreferencesState,
  setTheme,
  setUpdateCheckResult,
  toggleUnifiedAdminRun,
  triggerRelaunchAsAdmin,
  updatePageCache,
  useAppStore,
} from '../store/useAppStore';

const GITHUB_REPO_URL = 'https://github.com/Antelope-E/RCleaner';

const CLOSE_BEHAVIOR_OPTIONS: ReadonlyArray<{ value: CloseBehavior; label: string }> = [
  { value: 'exit', label: '退出程序' },
  { value: 'minimize_to_tray', label: '最小化到系统托盘' },
  { value: 'ask', label: '每次关闭前询问' },
];

export function SettingsPage() {
  const appPreferences = useAppStore((s) => s.appPreferences);
  const updateCheckResult = useAppStore((s) => s.updateCheckResult);
  const backupSummary = useAppStore((s) => s.pageCache.backupSummary);
  const isTauri = useAppStore((s) => s.isTauri);
  const privilegeStatus = useAppStore((s) => s.privilegeStatus);
  const skipUac = useAppStore((s) => s.pageCache.skipUacStatus);
  const theme = useAppStore((s) => s.theme);

  const [adminBusy, setAdminBusy] = useState(false);
  const [backupLoading, setBackupLoading] = useState(false);
  const [purging, setPurging] = useState(false);
  const [purgeConfirm, setPurgeConfirm] = useState<{
    open: boolean;
    scope: BackupPurgeScope;
    label: string;
  }>({ open: false, scope: 'all', label: '' });
  const [adminPromptDesc, setAdminPromptDesc] = useState<string | null>(null);
  const [checkingUpdate, setCheckingUpdate] = useState(false);

  const mountedRef = useRef(true);
  const backupAttemptedRef = useRef(false);

  useEffect(() => {
    mountedRef.current = true;
    return () => {
      mountedRef.current = false;
    };
  }, []);

  useEffect(() => {
    if (!skipUac) {
      void refreshSkipUacStatus();
    }
  }, [skipUac]);

  const loadBackupSummary = useCallback(async () => {
    if (mountedRef.current) setBackupLoading(true);
    try {
      const summary = await getBackupStorageSummary();
      updatePageCache({ backupSummary: summary });
    } catch (err) {
      const formatted = formatCoreError(err);
      pushToast('warning', '读取备份占用失败', formatted.detail);
    } finally {
      if (mountedRef.current) setBackupLoading(false);
    }
  }, []);

  useEffect(() => {
    if (backupSummary || backupAttemptedRef.current) return;
    backupAttemptedRef.current = true;
    void loadBackupSummary();
  }, [backupSummary, loadBackupSummary]);

  const handleSavePrefs = async (patch: Partial<typeof appPreferences>, quiet = false) => {
    const next = { ...appPreferences, ...patch };
    try {
      const saved = await saveAppPreferences(next);
      setAppPreferencesState(saved);
      if (!quiet) {
        pushToast('success', '偏好设置已保存');
      }
    } catch (err) {
      const formatted = formatCoreError(err);
      pushToast('error', formatted.title, formatted.detail);
    }
  };

  const handleAdminToggle = async () => {
    if (adminBusy) return;
    setAdminBusy(true);
    try {
      await toggleUnifiedAdminRun();
    } finally {
      if (mountedRef.current) setAdminBusy(false);
    }
  };

  const handleOpenDir = async (dirPath: string) => {
    try {
      await openInExplorer(dirPath);
    } catch (err) {
      const formatted = formatCoreError(err);
      pushToast('warning', formatted.title, formatted.detail);
    }
  };

  const handleConfirmPurge = async () => {
    if (purging) return;
    const { scope, label } = purgeConfirm;
    setPurging(true);
    try {
      const res = await purgeBackupStorage(scope);
      if (mountedRef.current) setPurgeConfirm((prev) => ({ ...prev, open: false }));
      if (res.failed_paths.length > 0 && res.deleted_files === 0) {
        const rawErr = res.failed_paths[0]?.[1];
        const safeErr = rawErr ? sanitizeUserDetail(rawErr, '未能完成清理，请检查权限或文件占用后重试') : undefined;
        pushToast('warning', `未能清理${label}`, safeErr);
      } else {
        pushToast(
          res.failed_paths.length > 0 ? 'warning' : 'success',
          `已清理${label}`,
          `删除 ${res.deleted_files} 个文件，释放 ${formatBytes(res.freed_bytes)}。`,
        );
      }
      updatePageCache({ searchStatus: null, driverBackups: null });
      await loadBackupSummary();
    } catch (err) {
      if (mountedRef.current) setPurgeConfirm((prev) => ({ ...prev, open: false }));
      if (parseCoreError(err)?.code === 'PERMISSION_DENIED') {
        if (mountedRef.current) {
          setAdminPromptDesc(`清理「${label}」需要管理员权限，是否开启管理员运行？`);
        } else {
          pushToast('warning', '需要管理员权限', `清理「${label}」需要开启管理员运行。`);
        }
        return;
      }
      const formatted = formatCoreError(err);
      pushToast('error', formatted.title, formatted.detail);
    } finally {
      if (mountedRef.current) setPurging(false);
    }
  };

  const handleCheckUpdateNow = async () => {
    if (checkingUpdate) return;
    setCheckingUpdate(true);
    try {
      const res = await checkAppUpdate(true);
      setUpdateCheckResult(res);
      if (res.status === 'update_available') {
        pushToast('success', `发现新版本 v${res.latest_version ?? ''}`, '可在下方查看更新日志并前往下载。');
      } else if (res.status === 'up_to_date') {
        pushToast('success', '当前已是最新版本', `RCleaner v${res.current_version}`);
      } else if (res.status === 'no_release_yet') {
        pushToast('info', '暂未检测到已发布的远端版本', res.message ?? undefined);
      } else if (res.status === 'skipped_throttled') {
        pushToast('info', '今日已检查过更新', res.message ?? undefined);
      } else {
        pushToast('warning', '暂未连接到更新服务', res.message ?? '请检查网络或代理设置。');
      }
    } catch (err) {
      const formatted = formatCoreError(err);
      pushToast('warning', formatted.title, formatted.detail);
    } finally {
      if (mountedRef.current) setCheckingUpdate(false);
    }
  };

  const handleOpenExternal = async (url: string) => {
    try {
      await openExternalUrl(url);
    } catch (err) {
      const formatted = formatCoreError(err);
      pushToast('warning', formatted.title, formatted.detail);
    }
  };

  const isElevated = Boolean(privilegeStatus?.is_elevated);
  const skipUacPathMismatch = Boolean(
    skipUac?.enabled && skipUac.task_exists && !skipUac.path_matches,
  );
  const adminSwitchOn = Boolean(
    isElevated && skipUac?.enabled && skipUac.task_exists && skipUac.path_matches,
  );

  const backupRows: Array<{ scope: BackupPurgeScope; item: BackupCategorySummary; label: string }> =
    backupSummary
      ? [
          { scope: 'reg_backups', item: backupSummary.reg_backups, label: '注册表备份' },
          { scope: 'driver_backups', item: backupSummary.driver_backups, label: '旧驱动备份' },
          {
            scope: 'search_db_backups',
            item: backupSummary.search_db_backups,
            label: '搜索索引旧备份',
          },
        ]
      : [];

  const updateBannerClass =
    updateCheckResult?.status === 'update_available'
      ? 'rc-banner-safe'
      : updateCheckResult?.status === 'offline_or_error'
        ? 'rc-banner-warn'
        : 'rc-banner-info';

  const updateBannerMessage = updateCheckResult
    ? updateCheckResult.message ??
      (updateCheckResult.status === 'update_available'
        ? `发现新版本 v${updateCheckResult.latest_version ?? ''}`
        : updateCheckResult.status === 'no_release_yet'
          ? '暂未检测到已发布的远端版本'
          : updateCheckResult.status === 'skipped_throttled'
            ? '今日已检查过更新'
            : '当前已是最新版本')
    : '';

  const releaseUrl = updateCheckResult?.release_url ?? null;

  return (
    <div className="mx-auto max-w-[980px] space-y-5">
      <div className="rc-divider flex flex-wrap items-end justify-between gap-3 border-b pb-4">
        <div>
          <h1 className="text-[18px] font-semibold tracking-tight text-[var(--text-primary)]">
            设置与关于
          </h1>
          <p className="mt-0.5 text-xs text-[var(--text-muted)]">
            管理外观、权限、备份与更新
          </p>
        </div>
      </div>

      {/* Card 1: 常规 */}
      <section className="rc-card space-y-4 p-5">
        <div className="flex items-center gap-2 text-sm font-semibold text-[var(--text-primary)]">
          <ShieldCheck className="h-4 w-4 text-[var(--accent)]" strokeWidth={1.65} />
          常规
        </div>

        <div className="rc-divider divide-y text-xs">
          <div className="flex flex-wrap items-center justify-between gap-3 py-3">
            <div>
              <div className="font-medium text-[var(--text-primary)]">界面主题</div>
              <p className="mt-0.5 text-[11px] text-[var(--text-muted)]">
                切换浅色或深色界面外观
              </p>
            </div>
            <div className="flex items-center gap-1.5">
              <button
                type="button"
                onClick={() => setTheme('light')}
                className={`inline-flex items-center gap-1.5 rounded-lg border px-3 py-1.5 text-xs font-medium transition-colors ${
                  theme === 'light'
                    ? 'border-[var(--accent-soft-border)] bg-[var(--accent-soft)] text-[var(--accent)]'
                    : 'border-[var(--border-subtle)] text-[var(--text-secondary)] hover:bg-[var(--bg-hover)]'
                }`}
              >
                <Sun className="h-3.5 w-3.5" strokeWidth={1.65} />
                浅色
              </button>
              <button
                type="button"
                onClick={() => setTheme('dark')}
                className={`inline-flex items-center gap-1.5 rounded-lg border px-3 py-1.5 text-xs font-medium transition-colors ${
                  theme === 'dark'
                    ? 'border-[var(--accent-soft-border)] bg-[var(--accent-soft)] text-[var(--accent)]'
                    : 'border-[var(--border-subtle)] text-[var(--text-secondary)] hover:bg-[var(--bg-hover)]'
                }`}
              >
                <Moon className="h-3.5 w-3.5" strokeWidth={1.65} />
                深色
              </button>
            </div>
          </div>

          <div className="flex flex-wrap items-center justify-between gap-3 py-3">
            <div>
              <div className="flex items-center gap-2 font-medium text-[var(--text-primary)]">
                <span>管理员运行</span>
                <span
                  className="h-1.5 w-1.5 rounded-full"
                  style={{
                    backgroundColor: skipUacPathMismatch
                      ? 'var(--dot-warn)'
                      : isElevated
                        ? 'var(--accent)'
                        : 'var(--dot-warn)',
                  }}
                />
                <span
                  className={`text-[11px] font-normal ${
                    skipUacPathMismatch
                      ? 'text-[var(--badge-warn-fg)]'
                      : 'text-[var(--text-muted)]'
                  }`}
                >
                  {privilegeStatus === null
                    ? '检测中…'
                    : skipUacPathMismatch
                      ? '路径已变更，需重新开启'
                      : isElevated
                        ? adminSwitchOn
                          ? '已开启'
                          : '仅本次有效'
                        : '未开启'}
                </span>
              </div>
              <p className="mt-0.5 text-[11px] text-[var(--text-muted)]">
                {skipUacPathMismatch
                  ? '检测到程序位置已变化，原自动管理员启动配置已失效，请重新开启以更新路径。'
                  : '开启后每次启动自动以管理员身份运行'}
              </p>
            </div>
            {isTauri ? (
              <button
                type="button"
                role="switch"
                aria-checked={adminSwitchOn}
                aria-label="切换管理员运行"
                disabled={adminBusy || privilegeStatus === null}
                onClick={() => void handleAdminToggle()}
                className={`relative inline-flex h-5 w-9 shrink-0 items-center rounded-full transition-colors disabled:opacity-50 ${
                  adminSwitchOn
                    ? 'bg-[var(--toggle-on)]'
                    : 'bg-[var(--bg-hover)] ring-1 ring-[var(--border-strong)]'
                }`}
              >
                <span
                  className={`inline-block h-3.5 w-3.5 transform rounded-full bg-[var(--switch-thumb)] shadow transition-transform ${
                    adminSwitchOn ? 'translate-x-4.5' : 'translate-x-1'
                  }`}
                />
              </button>
            ) : null}
          </div>

          <div className="flex flex-wrap items-center justify-between gap-3 py-3">
            <div>
              <div className="font-medium text-[var(--text-primary)]">内存清理自动化与热键</div>
              <p className="mt-0.5 text-[11px] text-[var(--text-muted)]">
                配置物理内存清理阈值、定时清理间隔与全局快捷键
              </p>
            </div>
            <button
              type="button"
              onClick={() => navigateTo('memory')}
              className="rc-btn-secondary px-3 py-1.5 text-xs"
            >
              前往内存清理阈值与热键设置
            </button>
          </div>

          <div className="flex flex-wrap items-center justify-between gap-3 py-3">
            <div>
              <div className="font-medium text-[var(--text-primary)]">点击关闭按钮时</div>
              <p className="mt-0.5 text-[11px] text-[var(--text-muted)]">
                最小化到托盘后可从系统托盘快捷清理内存或退出程序
              </p>
            </div>
            <CustomSelect
              value={appPreferences.close_behavior}
              onChange={(val) =>
                void handleSavePrefs({
                  close_behavior: val,
                  close_prompt_remembered: val !== 'ask',
                })
              }
              options={CLOSE_BEHAVIOR_OPTIONS}
              size="sm"
              className="w-44"
              ariaLabel="选择点击关闭按钮时的行为"
            />
          </div>
        </div>
      </section>

      {/* Card 2: 备份管理 */}
      <section className="rc-card space-y-4 p-5">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div>
            <div className="flex items-center gap-2 text-sm font-semibold text-[var(--text-primary)]">
              <Archive className="h-4 w-4 text-[var(--accent)]" strokeWidth={1.65} />
              备份管理
            </div>
            <p className="rc-num mt-0.5 text-[11px] text-[var(--text-muted)]">
              {backupSummary
                ? `共 ${backupSummary.total_files} 个历史备份文件，占用 ${formatBytes(backupSummary.total_bytes)}`
                : '查看并清理注册表、旧驱动与搜索索引历史备份'}
            </p>
          </div>
          <div className="flex items-center gap-2">
            <button
              type="button"
              disabled={backupLoading || purging}
              onClick={() => void loadBackupSummary()}
              className="rc-ghost-btn inline-flex items-center gap-1.5 px-2.5 py-1.5 text-xs"
            >
              <RefreshCw
                className={`h-3.5 w-3.5 ${backupLoading ? 'animate-spin' : ''}`}
                strokeWidth={1.65}
              />
              刷新
            </button>
            <button
              type="button"
              disabled={!backupSummary || backupSummary.total_files === 0 || purging}
              onClick={() =>
                setPurgeConfirm({
                  open: true,
                  scope: 'all',
                  label: '全部历史备份',
                })
              }
              className="rc-btn-secondary inline-flex items-center gap-1.5 px-3 py-1.5 text-xs"
            >
              <Trash2 className="h-3.5 w-3.5" strokeWidth={1.65} />
              一键清理历史备份
            </button>
          </div>
        </div>

        {backupLoading && !backupSummary ? (
          <div className="py-6 text-center text-xs text-[var(--text-muted)]">
            正在统计历史备份占用…
          </div>
        ) : (
          <div className="rc-divider divide-y text-xs">
            {backupRows.map(({ scope, item, label }) => (
              <div
                key={scope}
                className="flex flex-wrap items-center justify-between gap-3 py-3"
              >
                <div className="min-w-0 flex-1">
                  <div className="font-medium text-[var(--text-primary)]">{label}</div>
                  <div
                    className="truncate font-mono text-[10.5px] text-[var(--text-muted)]"
                    title={item.dir_path}
                  >
                    {item.dir_path}
                  </div>
                </div>
                <div className="flex shrink-0 items-center gap-2.5">
                  <span className="rc-num text-[11.5px] text-[var(--text-secondary)]">
                    {item.file_count} 项 · {formatBytes(item.total_bytes)}
                  </span>
                  <button
                    type="button"
                    disabled={item.file_count === 0}
                    title={item.file_count === 0 ? '暂无备份文件' : '打开备份目录'}
                    onClick={() => void handleOpenDir(item.dir_path)}
                    className="rc-ghost-btn inline-flex items-center gap-1 px-2 py-1 text-[11px]"
                  >
                    <FolderOpen className="h-3.5 w-3.5" strokeWidth={1.65} />
                    打开位置
                  </button>
                  <button
                    type="button"
                    disabled={item.file_count === 0 || purging}
                    onClick={() =>
                      setPurgeConfirm({
                        open: true,
                        scope,
                        label,
                      })
                    }
                    className="rc-btn-secondary px-2.5 py-1 text-[11px]"
                  >
                    清理
                  </button>
                </div>
              </div>
            ))}
          </div>
        )}
      </section>

      {/* Card 3: 关于与版本更新 */}
      <section className="rc-card space-y-4 p-5">
        <div className="flex flex-wrap items-center justify-between gap-4">
          <div className="flex items-center gap-3.5">
            <BrandLogo size={40} />
            <div className="flex items-center gap-2.5">
              <span className="text-lg font-semibold tracking-tight text-[var(--text-primary)]">
                RCleaner
              </span>
              <span className="rc-num rounded-full border border-[var(--accent-soft-border)] bg-[var(--accent-soft)] px-2 py-0.5 text-[11px] font-medium text-[var(--accent)]">
                v{__APP_VERSION__}
              </span>
            </div>
          </div>

          <button
            type="button"
            onClick={() => void handleOpenExternal(GITHUB_REPO_URL)}
            className="rc-btn-secondary inline-flex items-center gap-1.5 px-3 py-1.5 text-xs"
          >
            <ExternalLink className="h-3.5 w-3.5" strokeWidth={1.65} />
            访问 GitHub 仓库
          </button>
        </div>

        <div className="rc-divider flex flex-wrap items-center justify-between gap-3 border-t pt-4 text-xs">
          <div>
            <div className="font-medium text-[var(--text-primary)]">自动检查更新</div>
            <p className="mt-0.5 text-[11px] text-[var(--text-muted)]">
              每日自动检查一次新版本
            </p>
          </div>
          <div className="flex items-center gap-3">
            <button
              type="button"
              disabled={checkingUpdate}
              onClick={() => void handleCheckUpdateNow()}
              className="rc-btn-secondary inline-flex items-center gap-1.5 px-3 py-1.5 text-xs"
            >
              <RefreshCw
                className={`h-3.5 w-3.5 ${checkingUpdate ? 'animate-spin' : ''}`}
                strokeWidth={1.65}
              />
              {checkingUpdate ? '检查中…' : '立即检查更新'}
            </button>
            <button
              type="button"
              role="switch"
              aria-checked={appPreferences.auto_check_updates}
              aria-label="切换自动检查更新"
              onClick={() =>
                void handleSavePrefs({ auto_check_updates: !appPreferences.auto_check_updates })
              }
              className={`relative inline-flex h-5 w-9 shrink-0 items-center rounded-full transition-colors ${
                appPreferences.auto_check_updates
                  ? 'bg-[var(--toggle-on)]'
                  : 'bg-[var(--bg-hover)] ring-1 ring-[var(--border-strong)]'
              }`}
            >
              <span
                className={`inline-block h-3.5 w-3.5 transform rounded-full bg-[var(--switch-thumb)] shadow transition-transform ${
                  appPreferences.auto_check_updates ? 'translate-x-4.5' : 'translate-x-1'
                }`}
              />
            </button>
          </div>
        </div>

        {updateCheckResult ? (
          <div className={`px-3.5 py-2.5 text-xs ${updateBannerClass}`}>
            <div className="flex flex-wrap items-center justify-between gap-2">
              <span className="font-medium">{updateBannerMessage}</span>
              {updateCheckResult.status === 'update_available' && releaseUrl ? (
                <button
                  type="button"
                  onClick={() => void handleOpenExternal(releaseUrl)}
                  className="rc-btn-primary inline-flex items-center gap-1 px-3 py-1 text-[11px]"
                >
                  <Download className="h-3 w-3" strokeWidth={1.65} />
                  前往下载
                </button>
              ) : null}
            </div>
            {updateCheckResult.release_notes ? (
              <details className="mt-2">
                <summary className="cursor-pointer text-[11px] opacity-85">
                  查看更新日志
                </summary>
                <pre className="mt-1.5 max-h-44 overflow-auto whitespace-pre-wrap font-sans text-[11px] opacity-90">
                  {updateCheckResult.release_notes}
                </pre>
              </details>
            ) : null}
          </div>
        ) : null}
      </section>

      <ConfirmModal
        open={purgeConfirm.open}
        title="确认清理历史备份"
        description={`即将清理「${purgeConfirm.label}」，删除后将无法通过这些历史备份回滚对应操作。`}
        tone="warning"
        busy={purging}
        confirmLabel={purging ? '清理中…' : '确认清理'}
        onConfirm={() => void handleConfirmPurge()}
        onCancel={() => {
          if (!purging) setPurgeConfirm((prev) => ({ ...prev, open: false }));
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
