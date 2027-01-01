import type { ReactNode } from 'react';
import {
  formatServiceStartTypePlain,
  STAGE_LABELS,
  STARTUP_SOURCE_LABELS,
} from '../i18n/labels';
import type {
  AiModelFormat,
  AiToolKind,
  BrowserKind,
  ProgressStage,
  ServiceStartType,
  SocialAppKind,
  SocialItemCategory,
  StartupSourceKind,
} from '../api/types';

export function formatBytes(bytes: number): string {
  if (!Number.isFinite(bytes) || bytes <= 0) {
    return '0 B';
  }
  const units = ['B', 'KB', 'MB', 'GB', 'TB'];
  let value = bytes;
  let idx = 0;
  while (value >= 1024 && idx < units.length - 1) {
    value /= 1024;
    idx += 1;
  }
  const digits = idx === 0 ? 0 : value >= 100 ? 0 : value >= 10 ? 1 : 2;
  return `${value.toFixed(digits)} ${units[idx]}`;
}

export function formatSignedBytes(delta: number): string {
  if (delta === 0) {
    return '0 B';
  }
  const sign = delta > 0 ? '+' : '-';
  return `${sign}${formatBytes(Math.abs(delta))}`;
}

export function formatDurationMs(ms: number): string {
  if (ms < 1000) {
    return `${Math.round(ms)} ms`;
  }
  return `${(ms / 1000).toFixed(2)} s`;
}

export function formatElapsedMmSs(startMs: number, nowMs: number): string {
  const totalSecs = Math.max(0, Math.floor((nowMs - startMs) / 1000));
  const mins = Math.floor(totalSecs / 60);
  const secs = totalSecs % 60;
  return `${String(mins).padStart(2, '0')}:${String(secs).padStart(2, '0')}`;
}

export function formatUnixTimestamp(unixSecs: number): string {
  if (!unixSecs) {
    return '—';
  }
  return new Date(unixSecs * 1000).toLocaleString('zh-CN', {
    hour12: false,
  });
}

export function formatStageLabel(stage: ProgressStage | string): string {
  return STAGE_LABELS[stage as ProgressStage] ?? stage;
}

export function formatBrowserName(browser: BrowserKind): string {
  if (typeof browser === 'object' && 'chromium_other' in browser) {
    return browser.chromium_other;
  }
  switch (browser) {
    case 'chrome':
      return 'Google Chrome';
    case 'edge':
      return 'Microsoft Edge';
    case 'brave':
      return 'Brave';
  }
}

export function formatBrowserExtensionUrl(browser: BrowserKind): string {
  if (typeof browser === 'object') {
    return 'chrome://extensions';
  }
  switch (browser) {
    case 'chrome':
      return 'chrome://extensions';
    case 'edge':
      return 'edge://extensions';
    case 'brave':
      return 'brave://extensions';
  }
}

export function formatSocialAppName(app: SocialAppKind): string {
  switch (app) {
    case 'we_chat':
      return '微信 (WeChat)';
    case 'qq':
      return 'QQ';
    case 'nt_qq':
      return 'NTQQ';
    case 'telegram':
      return 'Telegram';
    case 'ding_talk':
      return '钉钉 (DingTalk)';
    case 'feishu':
      return '飞书 (Feishu)';
    case 'we_com':
      return '企业微信 (WeCom)';
  }
}

export function formatSocialCategory(category: SocialItemCategory): string {
  switch (category) {
    case 'temp_cache':
      return '临时缓存';
    case 'logs':
      return '运行日志';
    case 'thumbnails':
      return '缩略图缓存';
    case 'received_images':
      return '接收图片';
    case 'received_videos':
      return '接收视频';
    case 'received_files':
      return '接收文件';
    case 'chat_database':
      return '聊天数据库';
  }
}

export function formatAiToolName(tool: AiToolKind): string {
  if (typeof tool === 'object' && 'custom' in tool) {
    return tool.custom;
  }
  switch (tool) {
    case 'cursor':
      return 'Cursor';
    case 'claude':
      return 'Claude';
    case 'codex':
      return 'Codex';
    case 'windsurf':
      return 'Windsurf';
    case 'lm_studio':
      return 'LM Studio';
    case 'ollama':
      return 'Ollama';
    case 'antigravity':
      return 'Antigravity';
    case 'hugging_face':
      return 'Hugging Face';
    case 'py_torch':
      return 'PyTorch';
  }
}

export function formatAiModelFormat(format: AiModelFormat): string {
  switch (format) {
    case 'gguf':
      return 'GGUF';
    case 'safetensors':
      return 'Safetensors';
    case 'onnx':
      return 'ONNX';
    case 'ckpt':
      return 'CKPT';
    case 'py_torch_pt':
      return 'PT';
    case 'py_torch_pth':
      return 'PTH';
    case 'ollama_blob':
      return 'Ollama Blob';
  }
}

export function formatServiceStartType(st: ServiceStartType | null): string {
  return formatServiceStartTypePlain(st);
}

export function formatStartupSourceLabel(source: StartupSourceKind): string {
  return STARTUP_SOURCE_LABELS[source];
}

export async function copyToClipboard(text: string): Promise<boolean> {
  try {
    if (
      typeof navigator !== 'undefined' &&
      navigator.clipboard &&
      typeof navigator.clipboard.writeText === 'function'
    ) {
      await navigator.clipboard.writeText(text);
      return true;
    }
  } catch {
    // Fall through to the hidden textarea fallback below.
  }
  if (typeof document === 'undefined') {
    return false;
  }
  let textarea: HTMLTextAreaElement | null = null;
  try {
    textarea = document.createElement('textarea');
    textarea.value = text;
    textarea.setAttribute('readonly', '');
    textarea.style.position = 'fixed';
    textarea.style.top = '-9999px';
    textarea.style.left = '-9999px';
    textarea.style.opacity = '0';
    document.body.appendChild(textarea);
    textarea.focus();
    textarea.select();
    return document.execCommand('copy');
  } catch {
    return false;
  } finally {
    if (textarea && textarea.parentNode) {
      textarea.parentNode.removeChild(textarea);
    }
  }
}

interface EmptyStateProps {
  icon: ReactNode;
  title: string;
  description: string;
  action?: ReactNode;
}

export function EmptyState({ icon, title, description, action }: EmptyStateProps) {
  return (
    <div className="rc-card flex flex-col items-center justify-center px-6 py-12 text-center">
      <div className="mb-3 flex h-12 w-12 items-center justify-center rounded-xl bg-[var(--bg-subtle)] text-[var(--text-secondary)]">
        {icon}
      </div>
      <h3 className="text-sm font-semibold text-[var(--text-primary)]">{title}</h3>
      <p className="mt-1.5 max-w-md text-xs text-[var(--text-secondary)]">{description}</p>
      {action ? <div className="mt-5">{action}</div> : null}
    </div>
  );
}
