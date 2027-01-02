import { formatBytes } from '../components/EmptyState';
import type {
  AiCacheReport,
  AiModelSpaceReport,
  AppGroup,
  AppPaths,
  AppPreferences,
  BackupStorageSummary,
  BrowserInspectionReport,
  CleanScanSummary,
  ContextMenuInventoryView,
  DeepLeftoverScanReport,
  DiskDeltaInterval,
  DiskDiffReport,
  DiskHealthLedgerView,
  DiskHealthReport,
  DiskHealthSnapshot,
  DiskHealthSyncResult,
  DiskScanReport,
  DiskSnapshot,
  DiskSnapshotRecord,
  DiskTreeChildrenPage,
  DriverAnalysisReport,
  DriverBackupEntry,
  DuplicateGroup,
  DuplicateScanReport,
  HealthCheckReport,
  HibernationStatus,
  InstalledApp,
  KeepStrategy,
  LeftoverCandidate,
  LegacyWindowsReport,
  LocalDriveInfo,
  MemoryCleanerSettings,
  MemorySnapshot,
  OptimizerAppsView,
  PhysicalDiskHealth,
  ProcessMetric,
  RecycleBinSummary,
  RegistryOrphanEntry,
  SceneProfile,
  SearchDbStatus,
  SkipUacStatus,
  SmartAttributeRow,
  SocialScanReport,
  StartupItem,
  StateSnapshot,
  ThisPcNamespaceEntry,
  WinGetUpgradeReport,
  WinSxSAnalysisReport,
} from './types';

const NOW_UNIX = Math.floor(Date.now() / 1000);
const MB = 1024 * 1024;
const GB = 1024 * MB;
const TB_DECIMAL = 1_000_000_000_000;

function formatDecimalBytesMock(bytes: number): string {
  if (!Number.isFinite(bytes) || bytes <= 0) {
    return '0 B';
  }
  const units = ['B', 'KB', 'MB', 'GB', 'TB'];
  let value = bytes;
  let idx = 0;
  while (value >= 1000 && idx < units.length - 1) {
    value /= 1000;
    idx += 1;
  }
  const digits = idx === 0 ? 0 : value >= 100 ? 0 : value >= 10 ? 1 : 2;
  return `${value.toFixed(digits)} ${units[idx]}`;
}

interface MockDiskRootEntry {
  path: string;
  name: string;
  own_file_bytes: number;
  total_bytes: number;
  file_count: number;
  dir_count: number;
  is_protected: boolean;
}

const MOCK_DISK_ROOT_ENTRIES: Record<'C:\\' | 'D:\\', MockDiskRootEntry[]> = {
  'C:\\': [
    {
      path: 'C:\\DemoUser',
      name: 'DemoUser',
      own_file_bytes: Math.round(0.6 * GB),
      total_bytes: Math.round(52.4 * GB),
      file_count: 48200,
      dir_count: 3120,
      is_protected: false,
    },
    {
      path: 'C:\\Windows',
      name: 'Windows',
      own_file_bytes: Math.round(1.2 * GB),
      total_bytes: Math.round(28.4 * GB),
      file_count: 91200,
      dir_count: 18400,
      is_protected: true,
    },
    {
      path: 'C:\\DemoPrograms',
      name: 'DemoPrograms',
      own_file_bytes: Math.round(0.4 * GB),
      total_bytes: Math.round(22.8 * GB),
      file_count: 26300,
      dir_count: 2150,
      is_protected: false,
    },
    {
      path: 'C:\\ProgramData',
      name: 'ProgramData',
      own_file_bytes: Math.round(0.3 * GB),
      total_bytes: Math.round(9.4 * GB),
      file_count: 11800,
      dir_count: 920,
      is_protected: true,
    },
    {
      path: 'C:\\DemoTempISO',
      name: 'DemoTempISO',
      own_file_bytes: Math.round(4.2 * GB),
      total_bytes: Math.round(4.2 * GB),
      file_count: 3,
      dir_count: 1,
      is_protected: false,
    },
  ],
  'D:\\': [
    {
      path: 'D:\\AIModels',
      name: 'AIModels',
      own_file_bytes: Math.round(1.1 * GB),
      total_bytes: Math.round(15.0 * GB),
      file_count: 18,
      dir_count: 4,
      is_protected: false,
    },
    {
      path: 'D:\\WeChat Files',
      name: 'WeChat Files',
      own_file_bytes: Math.round(0.4 * GB),
      total_bytes: Math.round(14.7 * GB),
      file_count: 14200,
      dir_count: 320,
      is_protected: false,
    },
    {
      path: 'D:\\Tencent Files',
      name: 'Tencent Files',
      own_file_bytes: Math.round(0.2 * GB),
      total_bytes: Math.round(6.8 * GB),
      file_count: 5410,
      dir_count: 112,
      is_protected: false,
    },
    {
      path: 'D:\\Projects',
      name: 'Projects',
      own_file_bytes: Math.round(1.9 * GB),
      total_bytes: Math.round(5.1 * GB),
      file_count: 8920,
      dir_count: 430,
      is_protected: false,
    },
    {
      path: 'D:\\Videos',
      name: 'Videos',
      own_file_bytes: Math.round(3.4 * GB),
      total_bytes: Math.round(3.4 * GB),
      file_count: 42,
      dir_count: 2,
      is_protected: false,
    },
  ],
};

export function createMockAppPaths(): AppPaths {
  return {
    mode: 'portable',
    root_dir: 'C:\\DemoPrograms\\RCleaner\\data',
    config_path: 'C:\\DemoPrograms\\RCleaner\\data\\config.json',
    custom_rules_dir: 'C:\\DemoPrograms\\RCleaner\\data\\rules',
    optimizer_snapshots_dir: 'C:\\DemoPrograms\\RCleaner\\data\\optimizer_snapshots',
    disk_snapshots_dir: 'C:\\DemoPrograms\\RCleaner\\data\\disk_snapshots',
    reg_backups_dir: 'C:\\DemoPrograms\\RCleaner\\data\\reg_backups',
  };
}

export function createMockCleanScan(includeDisabledRules: boolean): CleanScanSummary {
  const reports: CleanScanSummary['reports'] = [
    {
      rule_id: 'system.user_temp',
      rule_name: '用户临时文件 (%TEMP%)',
      category: 'system_temp',
      risk: 'low',
      risk_tier: 'safe',
      risk_note: '系统运行临时文件，正在占用的文件会自动标记为未立即完成并跳过。',
      allow_select_all: true,
      default_selected: true,
      total_bytes: 486 * MB + 12 * MB + 84 * MB,
      skipped: [
        {
          rule_id: 'system.user_temp',
          path: 'C:\\DemoUser\\AppData\\Local\\Temp\\demo_link_target',
          reason: 'symlink_or_reparse_point',
          detail: '检测到快捷链接或特殊系统映射，已安全跳过。',
        },
      ],
      matched_files: [
        {
          rule_id: 'system.user_temp',
          path: 'C:\\DemoUser\\AppData\\Local\\Temp\\setup_bundle_8821.tmp',
          size_bytes: 486 * MB,
          modified_unix_secs: NOW_UNIX - 86400 * 2,
        },
        {
          rule_id: 'system.user_temp',
          path: 'C:\\DemoUser\\AppData\\Local\\Temp\\app_active_session.lock',
          size_bytes: 12 * MB,
          modified_unix_secs: NOW_UNIX - 600,
        },
        {
          rule_id: 'system.user_temp',
          path: 'C:\\DemoUser\\AppData\\Local\\Temp\\render_preview_cache.dat',
          size_bytes: 84 * MB,
          modified_unix_secs: NOW_UNIX - 86400,
        },
      ],
    },
    {
      rule_id: 'system.windows_temp',
      rule_name: 'Windows 临时目录',
      category: 'system_temp',
      risk: 'low',
      risk_tier: 'safe',
      risk_note: 'Windows 临时缓存目录，删除后按需重建。',
      allow_select_all: true,
      default_selected: true,
      total_bytes: 215 * MB,
      skipped: [],
      matched_files: [
        {
          rule_id: 'system.windows_temp',
          path: 'C:\\Windows\\Temp\\update_extract_01.cab',
          size_bytes: 215 * MB,
          modified_unix_secs: NOW_UNIX - 86400 * 5,
        },
      ],
    },
    {
      rule_id: 'system.wer_reports',
      rule_name: 'Windows 错误报告归档',
      category: 'system_logs',
      risk: 'low',
      risk_tier: 'safe',
      risk_note: '已归档的错误报告副本，清理不影响系统稳定性。',
      allow_select_all: true,
      default_selected: true,
      total_bytes: 64 * MB,
      skipped: [],
      matched_files: [
        {
          rule_id: 'system.wer_reports',
          path: 'C:\\DemoUser\\AppData\\Local\\Microsoft\\Windows\\WER\\ReportArchive\\demo_crash_01.wer',
          size_bytes: 64 * MB,
          modified_unix_secs: NOW_UNIX - 86400 * 11,
        },
      ],
    },
    {
      rule_id: 'browser.chrome_cache',
      rule_name: 'Google Chrome 网页缓存',
      category: 'browser_cache',
      risk: 'low',
      risk_tier: 'safe',
      risk_note: '仅清理 HTTP 与脚本缓存，不涉及书签、密码或扩展。',
      allow_select_all: true,
      default_selected: true,
      total_bytes: 612 * MB + 148 * MB,
      skipped: [],
      matched_files: [
        {
          rule_id: 'browser.chrome_cache',
          path: 'C:\\DemoUser\\AppData\\Local\\Google\\Chrome\\User Data\\Default\\Cache\\Cache_Data\\data_3',
          size_bytes: 612 * MB,
          modified_unix_secs: NOW_UNIX - 3600 * 3,
        },
        {
          rule_id: 'browser.chrome_cache',
          path: 'C:\\DemoUser\\AppData\\Local\\Google\\Chrome\\User Data\\Default\\Code Cache\\js\\bundle_pack',
          size_bytes: 148 * MB,
          modified_unix_secs: NOW_UNIX - 3600 * 5,
        },
      ],
    },
    {
      rule_id: 'browser.edge_cache',
      rule_name: 'Microsoft Edge 网页缓存',
      category: 'browser_cache',
      risk: 'low',
      risk_tier: 'safe',
      risk_note: '仅清理 HTTP 与脚本缓存，不涉及书签、密码或扩展。',
      allow_select_all: true,
      default_selected: true,
      total_bytes: 328 * MB,
      skipped: [],
      matched_files: [
        {
          rule_id: 'browser.edge_cache',
          path: 'C:\\DemoUser\\AppData\\Local\\Microsoft\\Edge\\User Data\\Default\\Cache\\Cache_Data\\data_2',
          size_bytes: 328 * MB,
          modified_unix_secs: NOW_UNIX - 3600 * 2,
        },
      ],
    },
  ];

  if (includeDisabledRules) {
    reports.push(
      {
        rule_id: 'system.cbs_logs',
        rule_name: 'CBS 组件服务历史日志',
        category: 'system_logs',
        risk: 'medium',
        risk_tier: 'moderate',
        risk_note: '系统组件服务历史日志，排查更新故障时可能有用。',
        allow_select_all: true,
        default_selected: false,
        total_bytes: 194 * MB,
        skipped: [],
        matched_files: [
          {
            rule_id: 'system.cbs_logs',
            path: 'C:\\Windows\\Logs\\CBS\\CbsPersist_20261110.log',
            size_bytes: 194 * MB,
            modified_unix_secs: NOW_UNIX - 86400 * 14,
          },
        ],
      },
      {
        rule_id: 'system.minidumps',
        rule_name: '蓝屏 Minidump 转储文件',
        category: 'memory_dumps',
        risk: 'medium',
        risk_tier: 'moderate',
        risk_note: '蓝屏排查转储文件，无排查需求时可清理。',
        allow_select_all: true,
        default_selected: false,
        total_bytes: 96 * MB,
        skipped: [],
        matched_files: [
          {
            rule_id: 'system.minidumps',
            path: 'C:\\Windows\\Minidump\\110226-14200-01.dmp',
            size_bytes: 96 * MB,
            modified_unix_secs: NOW_UNIX - 86400 * 22,
          },
        ],
      },
      {
        rule_id: 'ai.huggingface_cache',
        rule_name: 'Hugging Face Hub 下载缓存',
        category: 'ai_tool_cache',
        risk: 'high',
        risk_tier: 'caution',
        risk_note: '含大体积模型或数据集缓存，清理后需重新下载，请看清再清。',
        allow_select_all: false,
        default_selected: false,
        total_bytes: 3.4 * GB,
        skipped: [],
        matched_files: [
          {
            rule_id: 'ai.huggingface_cache',
            path: 'C:\\DemoUser\\.cache\\huggingface\\hub\\models--demo-encoder\\blobs\\blob_001',
            size_bytes: Math.round(3.4 * GB),
            modified_unix_secs: NOW_UNIX - 86400 * 18,
          },
        ],
      },
    );
  }

  return {
    reports,
    total_files: reports.reduce((acc, r) => acc + r.matched_files.length, 0),
    total_bytes: reports.reduce((acc, r) => acc + r.total_bytes, 0),
    total_skipped: reports.reduce((acc, r) => acc + r.skipped.length, 0),
  };
}

export function createMockAiCacheReport(): AiCacheReport {
  const entries: AiCacheReport['entries'] = [
    {
      tool: 'cursor',
      path: 'C:\\DemoUser\\AppData\\Roaming\\Cursor\\Cache\\Cache_Data',
      size_bytes: 286 * MB,
      risk_tier: 'safe',
      default_selected: true,
      allow_select_all: true,
      risk_note: 'Cursor 界面与网页临时缓存，不影响项目与配置。',
    },
    {
      tool: 'claude',
      path: 'C:\\DemoUser\\AppData\\Roaming\\Claude\\Cache\\GPUCache',
      size_bytes: 164 * MB,
      risk_tier: 'safe',
      default_selected: true,
      allow_select_all: true,
      risk_note: 'Claude 客户端临时缓存。',
    },
    {
      tool: 'cursor',
      path: 'C:\\DemoUser\\AppData\\Roaming\\Cursor\\logs\\202612',
      size_bytes: 92 * MB,
      risk_tier: 'moderate',
      default_selected: false,
      allow_select_all: true,
      risk_note: 'Cursor 运行日志，无故障排查需求时可清理。',
    },
    {
      tool: 'ollama',
      path: 'C:\\DemoUser\\AppData\\Local\\Ollama\\logs\\server.log',
      size_bytes: 58 * MB,
      risk_tier: 'moderate',
      default_selected: false,
      allow_select_all: true,
      risk_note: 'Ollama 服务日志，可按需清理。',
    },
    {
      tool: 'hugging_face',
      path: 'C:\\DemoUser\\.cache\\huggingface\\hub',
      size_bytes: Math.round(3.4 * GB),
      risk_tier: 'caution',
      default_selected: false,
      allow_select_all: false,
      risk_note: '可能含模型或数据集缓存，清理后需重新下载，请看清再清。',
    },
    {
      tool: 'py_torch',
      path: 'C:\\DemoUser\\.cache\\torch\\hub\\checkpoints',
      size_bytes: Math.round(1.15 * GB),
      risk_tier: 'caution',
      default_selected: false,
      allow_select_all: false,
      risk_note: '可能含预训练权重缓存，清理后需重新下载，请看清再清。',
    },
  ];

  const safe_bytes = entries
    .filter((e) => e.risk_tier === 'safe')
    .reduce((a, b) => a + b.size_bytes, 0);
  const moderate_bytes = entries
    .filter((e) => e.risk_tier === 'moderate')
    .reduce((a, b) => a + b.size_bytes, 0);
  const caution_bytes = entries
    .filter((e) => e.risk_tier === 'caution')
    .reduce((a, b) => a + b.size_bytes, 0);

  return {
    entries,
    total_bytes: safe_bytes + moderate_bytes + caution_bytes,
    safe_bytes,
    moderate_bytes,
    caution_bytes,
    skipped_unsafe_count: 1,
  };
}

export function createMockAiModelSpaceReport(): AiModelSpaceReport {
  return {
    groups: [
      {
        tool: 'ollama',
        root_dir: 'C:\\DemoUser\\.ollama\\models',
        total_bytes: Math.round(14.8 * GB),
        file_count: 4,
      },
      {
        tool: 'lm_studio',
        root_dir: 'D:\\DemoData\\AIModels\\LMStudio',
        total_bytes: Math.round(9.6 * GB),
        file_count: 2,
      },
      {
        tool: 'hugging_face',
        root_dir: 'D:\\DemoData\\AIModels\\HF_Weights',
        total_bytes: Math.round(5.4 * GB),
        file_count: 3,
      },
      {
        tool: 'py_torch',
        root_dir: 'C:\\DemoUser\\.cache\\torch\\hub',
        total_bytes: Math.round(1.2 * GB),
        file_count: 2,
      },
    ],
    bytes_by_format: {
      ollama_blob: Math.round(14.8 * GB),
      gguf: Math.round(9.6 * GB),
      safetensors: Math.round(4.6 * GB),
      onnx: Math.round(0.8 * GB),
      py_torch_pt: Math.round(1.2 * GB),
    },
    largest_files: [
      {
        tool: 'ollama',
        format: 'ollama_blob',
        path: 'C:\\DemoUser\\.ollama\\models\\blobs\\sha256-demo-14b-q4km',
        size_bytes: Math.round(9.1 * GB),
      },
      {
        tool: 'lm_studio',
        format: 'gguf',
        path: 'D:\\DemoData\\AIModels\\LMStudio\\demo-coder-7b-q6k.gguf',
        size_bytes: Math.round(6.2 * GB),
      },
      {
        tool: 'ollama',
        format: 'ollama_blob',
        path: 'C:\\DemoUser\\.ollama\\models\\blobs\\sha256-demo-8b-q4km',
        size_bytes: Math.round(4.9 * GB),
      },
      {
        tool: 'lm_studio',
        format: 'gguf',
        path: 'D:\\DemoData\\AIModels\\LMStudio\\demo-embed-large-f16.gguf',
        size_bytes: Math.round(3.4 * GB),
      },
      {
        tool: 'hugging_face',
        format: 'safetensors',
        path: 'D:\\DemoData\\AIModels\\HF_Weights\\vision-base\\model.safetensors',
        size_bytes: Math.round(2.9 * GB),
      },
    ],
    total_bytes: Math.round(31.0 * GB),
    total_files: 11,
  };
}

export function createMockBrowserInspection(): BrowserInspectionReport {
  return {
    running_statuses: [
      {
        browser: 'chrome',
        is_running: true,
        matched_process_names: ['chrome.exe'],
      },
      {
        browser: 'edge',
        is_running: true,
        matched_process_names: ['msedge.exe'],
      },
      {
        browser: 'brave',
        is_running: false,
        matched_process_names: [],
      },
    ],
    extensions: [
      {
        browser: 'chrome',
        id: 'cjpalhdlnbpafiamejdnhcphjbkeiagm',
        name: 'uBlock Origin Lite',
        version: '2026.1102.0',
        enabled: true,
        disable_reasons: 0,
        path: 'C:\\DemoUser\\AppData\\Local\\Google\\Chrome\\User Data\\Default\\Extensions\\cjpalhdlnbpafiamejdnhcphjbkeiagm\\2026.1102.0',
        manifest_missing: false,
        warning: null,
      },
      {
        browser: 'chrome',
        id: 'demoextbitwarden0000000000000001',
        name: 'Password Vault Helper',
        version: '2026.10.1',
        enabled: true,
        disable_reasons: 0,
        path: 'C:\\DemoUser\\AppData\\Local\\Google\\Chrome\\User Data\\Default\\Extensions\\demoextbitwarden0000000000000001\\2026.10.1',
        manifest_missing: false,
        warning: null,
      },
      {
        browser: 'chrome',
        id: 'demoextlegacy0000000000000000002',
        name: 'Legacy Theme Pack',
        version: '1.4.2',
        enabled: false,
        disable_reasons: 1,
        path: 'C:\\DemoUser\\AppData\\Local\\Google\\Chrome\\User Data\\Default\\Extensions\\demoextlegacy0000000000000000002\\1.4.2',
        manifest_missing: true,
        warning: '未找到 manifest.json，可能为残留目录或已损坏。',
      },
      {
        browser: 'edge',
        id: 'demoexttranslator000000000000003',
        name: 'Page Reader Translate',
        version: '3.2.0',
        enabled: true,
        disable_reasons: 0,
        path: 'C:\\DemoUser\\AppData\\Local\\Microsoft\\Edge\\User Data\\Default\\Extensions\\demoexttranslator000000000000003\\3.2.0',
        manifest_missing: false,
        warning: null,
      },
      {
        browser: 'edge',
        id: 'demoextjsonview00000000000000004',
        name: 'JSON Formatter Offline',
        version: '1.9.4',
        enabled: true,
        disable_reasons: 0,
        path: 'C:\\DemoUser\\AppData\\Local\\Microsoft\\Edge\\User Data\\Default\\Extensions\\demoextjsonview00000000000000004\\1.9.4',
        manifest_missing: false,
        warning: null,
      },
    ],
    warnings: [
      '检测到 Chrome 与 Edge 正在运行，部分缓存文件可能处于锁定状态。',
      '扩展管理严格只读，如需启用/停用或移除扩展，请前往浏览器内置扩展页操作。',
    ],
  };
}

export function createMockSocialReport(): SocialScanReport {
  const cleanable_files: SocialScanReport['cleanable_files'] = [
    {
      app: 'we_chat',
      category: 'temp_cache',
      disposition: { kind: 'cleanable', risk_tier: 'safe' },
      path: 'D:\\DemoData\\WeChat Files\\wxid_demo01\\FileStorage\\Cache\\2026-11\\thumb_pack.dat',
      size_bytes: 540 * MB,
      default_selected: true,
      allow_select_all: true,
      risk_note: '微信图片缩略图与临时预览缓存，可安全清理。',
    },
    {
      app: 'we_chat',
      category: 'logs',
      disposition: { kind: 'cleanable', risk_tier: 'moderate' },
      path: 'D:\\DemoData\\WeChat Files\\wxid_demo01\\Log\\wechat_202611.xlog',
      size_bytes: 128 * MB,
      default_selected: false,
      allow_select_all: true,
      risk_note: '微信运行日志，无排查问题需求时可清理。',
    },
    {
      app: 'we_chat',
      category: 'received_videos',
      disposition: { kind: 'cleanable', risk_tier: 'caution' },
      path: 'D:\\DemoData\\WeChat Files\\wxid_demo01\\FileStorage\\Video\\2026-10',
      size_bytes: Math.round(2.45 * GB),
      default_selected: false,
      allow_select_all: false,
      risk_note: '接收过的视频原文件，删除后可能无法再从聊天记录打开，请看清再清。',
    },
    {
      app: 'nt_qq',
      category: 'thumbnails',
      disposition: { kind: 'cleanable', risk_tier: 'safe' },
      path: 'D:\\DemoData\\Tencent Files\\100001\\nt_qq\\nt_data\\Pic\\Thumb',
      size_bytes: 382 * MB,
      default_selected: true,
      allow_select_all: true,
      risk_note: 'NTQQ 临时缩略图缓存，清理不影响聊天记录。',
    },
    {
      app: 'nt_qq',
      category: 'received_files',
      disposition: { kind: 'cleanable', risk_tier: 'caution' },
      path: 'D:\\DemoData\\Tencent Files\\100001\\FileRecv',
      size_bytes: Math.round(1.68 * GB),
      default_selected: false,
      allow_select_all: false,
      risk_note: 'QQ 接收的文件目录，可能包含重要文档，请看清再清。',
    },
    {
      app: 'ding_talk',
      category: 'temp_cache',
      disposition: { kind: 'cleanable', risk_tier: 'safe' },
      path: 'C:\\DemoUser\\AppData\\Roaming\\DingTalk\\demo_org\\cache\\web_cache',
      size_bytes: 214 * MB,
      default_selected: true,
      allow_select_all: true,
      risk_note: '钉钉内置网页临时缓存。',
    },
    {
      app: 'telegram',
      category: 'received_images',
      disposition: { kind: 'cleanable', risk_tier: 'caution' },
      path: 'C:\\DemoUser\\AppData\\Roaming\\Telegram Desktop\\tdata\\user_data\\media_cache',
      size_bytes: 790 * MB,
      default_selected: false,
      allow_select_all: false,
      risk_note: 'Telegram 媒体缓存，清理后需重新从会话加载。',
    },
  ];

  const locked_entries: SocialScanReport['locked_entries'] = [
    {
      app: 'we_chat',
      category: 'chat_database',
      disposition: { kind: 'locked_protected' },
      path: 'D:\\DemoData\\WeChat Files\\wxid_demo01\\Msg\\Multi\\MSG0.db',
      size_bytes: Math.round(1.82 * GB),
      default_selected: false,
      allow_select_all: false,
      risk_note: '聊天记录核心数据库（永久只读保护，禁止删除）。',
    },
    {
      app: 'we_chat',
      category: 'chat_database',
      disposition: { kind: 'locked_protected' },
      path: 'D:\\DemoData\\WeChat Files\\wxid_demo01\\Msg\\MicroMsg.db',
      size_bytes: 426 * MB,
      default_selected: false,
      allow_select_all: false,
      risk_note: '联系人与会话索引数据库（永久只读保护，禁止删除）。',
    },
    {
      app: 'nt_qq',
      category: 'chat_database',
      disposition: { kind: 'locked_protected' },
      path: 'D:\\DemoData\\Tencent Files\\100001\\nt_qq\\nt_db\\nt_msg.db',
      size_bytes: Math.round(1.14 * GB),
      default_selected: false,
      allow_select_all: false,
      risk_note: 'NTQQ 聊天记录核心数据库（永久只读保护，禁止删除）。',
    },
    {
      app: 'ding_talk',
      category: 'chat_database',
      disposition: { kind: 'locked_protected' },
      path: 'C:\\DemoUser\\AppData\\Roaming\\DingTalk\\demo_org\\DB\\msg.db',
      size_bytes: 312 * MB,
      default_selected: false,
      allow_select_all: false,
      risk_note: '钉钉消息数据库（永久只读保护，禁止删除）。',
    },
  ];

  const apps: SocialScanReport['apps'] = [
    {
      app: 'we_chat',
      discovered_roots: ['D:\\DemoData\\WeChat Files\\wxid_demo01'],
      cleanable_bytes: 540 * MB + 128 * MB + Math.round(2.45 * GB),
      caution_bytes: Math.round(2.45 * GB),
      locked_protected_bytes: Math.round(1.82 * GB) + 426 * MB,
      cleanable_file_count: 3,
      locked_file_count: 2,
    },
    {
      app: 'nt_qq',
      discovered_roots: ['D:\\DemoData\\Tencent Files\\100001'],
      cleanable_bytes: 382 * MB + Math.round(1.68 * GB),
      caution_bytes: Math.round(1.68 * GB),
      locked_protected_bytes: Math.round(1.14 * GB),
      cleanable_file_count: 2,
      locked_file_count: 1,
    },
    {
      app: 'ding_talk',
      discovered_roots: ['C:\\DemoUser\\AppData\\Roaming\\DingTalk\\demo_org'],
      cleanable_bytes: 214 * MB,
      caution_bytes: 0,
      locked_protected_bytes: 312 * MB,
      cleanable_file_count: 1,
      locked_file_count: 1,
    },
    {
      app: 'telegram',
      discovered_roots: ['C:\\DemoUser\\AppData\\Roaming\\Telegram Desktop\\tdata'],
      cleanable_bytes: 790 * MB,
      caution_bytes: 790 * MB,
      locked_protected_bytes: 0,
      cleanable_file_count: 1,
      locked_file_count: 0,
    },
  ];

  return {
    apps,
    cleanable_files,
    locked_entries,
    total_cleanable_bytes: cleanable_files.reduce((a, b) => a + b.size_bytes, 0),
    total_safe_bytes: cleanable_files
      .filter((e) => e.disposition.kind === 'cleanable' && e.disposition.risk_tier === 'safe')
      .reduce((a, b) => a + b.size_bytes, 0),
    total_moderate_bytes: cleanable_files
      .filter((e) => e.disposition.kind === 'cleanable' && e.disposition.risk_tier === 'moderate')
      .reduce((a, b) => a + b.size_bytes, 0),
    total_caution_bytes: cleanable_files
      .filter((e) => e.disposition.kind === 'cleanable' && e.disposition.risk_tier === 'caution')
      .reduce((a, b) => a + b.size_bytes, 0),
    total_locked_bytes: locked_entries.reduce((a, b) => a + b.size_bytes, 0),
    skipped_unsafe_count: 0,
  };
}

export function createMockRegistryOrphans(): RegistryOrphanEntry[] {
  return [
    {
      scope: 'mui_cache',
      hive: 'hkcu',
      view: 'wow64_64',
      subkey: 'Software\\Classes\\Local Settings\\Software\\Microsoft\\Windows\\Shell\\MuiCache',
      value_name: 'C:\\DemoPrograms\\RemovedEditor\\editor.exe.FriendlyAppName',
      referenced_path: 'C:\\DemoPrograms\\RemovedEditor\\editor.exe',
      backup_value: { type: 'string', value: 'Demo Markdown Editor' },
      reason: '关联程序主文件已卸载或移动，残留的界面名称缓存可放心清理',
      source_label_zh: '应用显示名缓存',
      reason_zh: '关联程序主文件已卸载或移动，残留的界面名称缓存可放心清理',
      risk_tier: 'safe',
      companion_values: [],
    },
    {
      scope: 'app_paths',
      hive: 'hklm',
      view: 'wow64_64',
      subkey: 'SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\App Paths\\old_player.exe',
      value_name: null,
      referenced_path: 'C:\\DemoPrograms\\OldPlayer\\old_player.exe',
      backup_value: { type: 'string', value: 'C:\\DemoPrograms\\OldPlayer\\old_player.exe' },
      reason: '关联程序主文件已卸载或移动，快捷运行路径已失效',
      source_label_zh: '程序快捷路径',
      reason_zh: '关联程序主文件已卸载或移动，快捷运行路径已失效',
      risk_tier: 'moderate',
      companion_values: [],
    },
    {
      scope: 'shared_dlls',
      hive: 'hklm',
      view: 'wow64_32',
      subkey: 'SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\SharedDLLs',
      value_name: 'C:\\DemoPrograms\\LegacyPlugin\\plugin_rt.dll',
      referenced_path: 'C:\\DemoPrograms\\LegacyPlugin\\plugin_rt.dll',
      backup_value: { type: 'dword', value: 1 },
      reason: '指向的共享组件文件已不存在，建议确认后再清理',
      source_label_zh: '共享组件引用',
      reason_zh: '指向的共享组件文件已不存在，建议确认后再清理',
      risk_tier: 'caution',
      companion_values: [],
    },
    {
      scope: 'mui_cache',
      hive: 'hkcu',
      view: 'wow64_64',
      subkey: 'Software\\Classes\\Local Settings\\Software\\Microsoft\\Windows\\Shell\\MuiCache',
      value_name: 'D:\\DemoData\\Portable\\temp_tool.exe.ApplicationCompany',
      referenced_path: 'D:\\DemoData\\Portable\\temp_tool.exe',
      backup_value: { type: 'string', value: 'Demo Studio' },
      reason: '关联程序主文件已卸载或移动，残留的界面名称缓存可放心清理',
      source_label_zh: '应用显示名缓存',
      reason_zh: '关联程序主文件已卸载或移动，残留的界面名称缓存可放心清理',
      risk_tier: 'safe',
      companion_values: [],
    },
  ];
}

export function createInitialMockStartupItems(): StartupItem[] {
  return [
    {
      id: 'run:hkcu:demochat',
      name: 'DemoChat Tray',
      source: 'registry_run',
      command: '"C:\\DemoPrograms\\DemoChat\\demochat.exe" --minimized',
      executable_path: 'C:\\DemoPrograms\\DemoChat\\demochat.exe',
      publisher: 'DemoChat Corp',
      enabled: true,
      protected: false,
      hive: 'hkcu',
      view: 'wow64_64',
      location: 'HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run',
      service_start_type: null,
      raw_approved_bytes: [2, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
    },
    {
      id: 'run:hkcu:demolauncher',
      name: 'DemoGame Launcher',
      source: 'registry_run',
      command: '"C:\\DemoPrograms\\DemoGame\\launcher.exe" -silent',
      executable_path: 'C:\\DemoPrograms\\DemoGame\\launcher.exe',
      publisher: 'DemoGame Interactive',
      enabled: true,
      protected: false,
      hive: 'hkcu',
      view: 'wow64_64',
      location: 'HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run',
      service_start_type: null,
      raw_approved_bytes: [2, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
    },
    {
      id: 'run:hklm:securityhealth',
      name: 'Windows Security Notification',
      source: 'registry_run',
      command: 'C:\\Windows\\System32\\SecurityHealthSystray.exe',
      executable_path: 'C:\\Windows\\System32\\SecurityHealthSystray.exe',
      publisher: 'Microsoft Corporation',
      enabled: true,
      protected: true,
      hive: 'hklm',
      view: 'wow64_64',
      location: 'HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run',
      service_start_type: null,
      raw_approved_bytes: [2, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
    },
    {
      id: 'folder:user:demostickynote',
      name: 'QuickNotes.lnk',
      source: 'startup_folder',
      command: 'C:\\DemoPrograms\\QuickNotes\\notes.exe',
      executable_path: 'C:\\DemoPrograms\\QuickNotes\\notes.exe',
      publisher: 'OpenNotes Project',
      enabled: false,
      protected: false,
      hive: null,
      view: null,
      location: 'C:\\DemoUser\\AppData\\Roaming\\Microsoft\\Windows\\Start Menu\\Programs\\Startup',
      service_start_type: null,
      raw_approved_bytes: [3, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
    },
    {
      id: 'task:demoupdater',
      name: 'DemoGame Updater Task',
      source: 'scheduled_task',
      command: '"C:\\DemoPrograms\\DemoGame\\updater.exe" --check',
      executable_path: 'C:\\DemoPrograms\\DemoGame\\updater.exe',
      publisher: 'DemoGame Interactive',
      enabled: true,
      protected: false,
      hive: null,
      view: null,
      location: '\\DemoGame\\DemoGameUpdater',
      service_start_type: null,
      raw_approved_bytes: null,
    },
    {
      id: 'task:defender_scan',
      name: 'Windows Defender Scheduled Scan',
      source: 'scheduled_task',
      command: 'C:\\ProgramData\\Microsoft\\Windows Defender\\Platform\\MpCmdRun.exe',
      executable_path: 'C:\\ProgramData\\Microsoft\\Windows Defender\\Platform\\MpCmdRun.exe',
      publisher: 'Microsoft Corporation',
      enabled: true,
      protected: true,
      hive: null,
      view: null,
      location: '\\Microsoft\\Windows\\Windows Defender\\Windows Defender Scheduled Scan',
      service_start_type: null,
      raw_approved_bytes: null,
    },
    {
      id: 'svc:demogame_helper',
      name: 'DemoGameHelperSvc',
      source: 'service',
      command: '"C:\\DemoPrograms\\DemoGame\\helper_svc.exe"',
      executable_path: 'C:\\DemoPrograms\\DemoGame\\helper_svc.exe',
      publisher: 'DemoGame Interactive',
      enabled: true,
      protected: false,
      hive: 'hklm',
      view: 'wow64_64',
      location: 'HKLM\\SYSTEM\\CurrentControlSet\\Services\\DemoGameHelperSvc',
      service_start_type: 'automatic',
      raw_approved_bytes: null,
    },
    {
      id: 'svc:demochat_update',
      name: 'DemoChatUpdateSvc',
      source: 'service',
      command: '"C:\\DemoPrograms\\DemoChat\\update_svc.exe"',
      executable_path: 'C:\\DemoPrograms\\DemoChat\\update_svc.exe',
      publisher: 'DemoChat Corp',
      enabled: true,
      protected: false,
      hive: 'hklm',
      view: 'wow64_64',
      location: 'HKLM\\SYSTEM\\CurrentControlSet\\Services\\DemoChatUpdateSvc',
      service_start_type: 'automatic_delayed',
      raw_approved_bytes: null,
    },
    {
      id: 'svc:windefend',
      name: 'WinDefend',
      source: 'service',
      command: 'C:\\ProgramData\\Microsoft\\Windows Defender\\Platform\\MsMpEng.exe',
      executable_path: 'C:\\ProgramData\\Microsoft\\Windows Defender\\Platform\\MsMpEng.exe',
      publisher: 'Microsoft Corporation',
      enabled: true,
      protected: true,
      hive: 'hklm',
      view: 'wow64_64',
      location: 'HKLM\\SYSTEM\\CurrentControlSet\\Services\\WinDefend',
      service_start_type: 'automatic',
      raw_approved_bytes: null,
    },
    {
      id: 'shell:demozip',
      name: '用 DemoZip 解压到当前目录',
      source: 'shell_context_menu',
      command: 'C:\\DemoPrograms\\DemoZip\\demozip_shell.dll',
      executable_path: 'C:\\DemoPrograms\\DemoZip\\demozip_shell.dll',
      publisher: 'DemoZip Tools',
      enabled: true,
      protected: false,
      hive: 'hkcr',
      view: 'wow64_64',
      location: 'HKCR\\*\\shellex\\ContextMenuHandlers\\DemoZip',
      service_start_type: null,
      raw_approved_bytes: null,
      shell_menu_scope: 'file',
    },
    {
      id: 'shell:open_verb',
      name: 'open',
      source: 'shell_context_menu',
      command: null,
      executable_path: null,
      publisher: 'Microsoft Corporation',
      enabled: true,
      protected: true,
      hive: 'hkcr',
      view: 'wow64_64',
      location: 'HKCR\\*\\shell\\open',
      service_start_type: null,
      raw_approved_bytes: null,
      shell_menu_scope: 'file',
    },
  ];
}

export function buildAppGroupsFromItems(items: StartupItem[]): AppGroup[] {
  const map = new Map<string, AppGroup>();
  for (const item of items) {
    const key = item.publisher
      ? `pub:${item.publisher.toLowerCase()}`
      : `name:${item.name.toLowerCase()}`;
    const existing = map.get(key);
    const installRoot = item.executable_path
      ? item.executable_path.split('\\').slice(0, -1).join('\\')
      : null;
    if (existing) {
      existing.items.push(item);
      if (item.protected) {
        existing.protected_count += 1;
      }
    } else {
      map.set(key, {
        id: key,
        name: item.publisher === 'Microsoft Corporation' ? 'Windows 核心与安全' : item.publisher ?? item.name,
        publisher: item.publisher,
        install_root: installRoot,
        items: [item],
        protected_count: item.protected ? 1 : 0,
      });
    }
  }
  return Array.from(map.values()).sort((a, b) => b.items.length - a.items.length);
}

export function createMockSceneProfiles(): SceneProfile[] {
  return [
    {
      kind: 'game',
      name: 'Game Mode（游戏专注）',
      description: '显式暂停用户勾选的非必要更新器与后台托盘项，保持安全防护与反作弊完整。',
      rules: [
        { item_id: 'run:hkcu:demochat', action: 'disable' },
        { item_id: 'svc:demochat_update', action: { set_service_start_type: 'manual' } },
        { item_id: 'task:demoupdater', action: 'disable' },
      ],
      rollback_on_partial_failure: true,
    },
    {
      kind: 'work',
      name: 'Work Mode（办公专注）',
      description: '暂停游戏启动器及辅助更新服务，减少桌面弹窗与后台占用。',
      rules: [
        { item_id: 'run:hkcu:demolauncher', action: 'disable' },
        { item_id: 'svc:demogame_helper', action: { set_service_start_type: 'manual' } },
        { item_id: 'task:demoupdater', action: 'disable' },
      ],
      rollback_on_partial_failure: false,
    },
    {
      kind: 'default',
      name: 'Default Mode（默认基线）',
      description: '恢复常用应用自启基线，无强制覆盖规则。',
      rules: [
        { item_id: 'run:hkcu:demochat', action: 'enable' },
        { item_id: 'run:hkcu:demolauncher', action: 'enable' },
      ],
      rollback_on_partial_failure: false,
    },
  ];
}

export function createInitialMockOptimizerSnapshots(items: StartupItem[]): StateSnapshot[] {
  const sampleItems = items.filter((i) => !i.protected).slice(0, 3);
  return [
    {
      schema_version: 1,
      snapshot_id: 'snap-game-1766500000',
      profile_kind: 'game',
      created_at_unix_secs: NOW_UNIX - 86400 * 2,
      entries: sampleItems.map((item) => ({
        item,
        original_enabled: item.enabled,
        original_service_start_type: item.service_start_type,
        original_raw_approved_bytes: item.raw_approved_bytes,
      })),
    },
  ];
}

export function createMockProcessMetrics(): ProcessMetric[] {
  return [
    { pid: 10420, name: 'chrome.exe', cpu_percent: 4.8, working_set_bytes: 1240 * MB },
    { pid: 8824, name: 'Code.exe', cpu_percent: 3.1, working_set_bytes: 980 * MB },
    { pid: 6120, name: 'WeChat.exe', cpu_percent: 1.4, working_set_bytes: 612 * MB },
    { pid: 4412, name: 'msedge.exe', cpu_percent: 1.1, working_set_bytes: 530 * MB },
    { pid: 2980, name: 'explorer.exe', cpu_percent: 0.6, working_set_bytes: 288 * MB },
    { pid: 7340, name: 'DemoGameHelperSvc.exe', cpu_percent: 0.3, working_set_bytes: 112 * MB },
    { pid: 9512, name: 'ollama.exe', cpu_percent: 0.1, working_set_bytes: 84 * MB },
  ];
}

export function createMockDiskSnapshots(): DiskSnapshotRecord[] {
  const baseDirs: Record<string, number> = {
    'C:\\DemoUser': Math.round(48.2 * GB),
    'C:\\DemoUser\\AppData': Math.round(18.6 * GB),
    'C:\\DemoUser\\.ollama': Math.round(14.8 * GB),
    'C:\\DemoPrograms': Math.round(24.1 * GB),
    'C:\\Windows': Math.round(27.5 * GB),
    'D:\\DemoData\\WeChat Files': Math.round(12.2 * GB),
    'D:\\DemoData\\AIModels': Math.round(15.0 * GB),
  };

  const currDirs: Record<string, number> = {
    'C:\\DemoUser': Math.round(52.4 * GB),
    'C:\\DemoUser\\AppData': Math.round(21.1 * GB),
    'C:\\DemoUser\\.ollama': Math.round(14.8 * GB),
    'C:\\DemoPrograms': Math.round(22.8 * GB),
    'C:\\Windows': Math.round(28.4 * GB),
    'D:\\DemoData\\WeChat Files': Math.round(14.7 * GB),
    'D:\\DemoData\\AIModels': Math.round(15.0 * GB),
    'C:\\DemoTempISO': Math.round(4.2 * GB),
  };

  return [
    {
      id: 'disk-snap-baseline',
      label: '上周五基线快照',
      file_path: 'C:\\DemoPrograms\\RCleaner\\data\\disk_snapshots\\disk-snap-baseline.json',
      snapshot: {
        schema_version: 1,
        volume_root: 'C:\\',
        captured_at_unix_secs: NOW_UNIX - 86400 * 7,
        captured_at_utc: new Date((NOW_UNIX - 86400 * 7) * 1000).toISOString(),
        total_bytes: Object.values(baseDirs).reduce((a, b) => a + b, 0),
        dir_sizes: baseDirs,
      },
    },
    {
      id: 'disk-snap-latest',
      label: '当前对比快照',
      file_path: 'C:\\DemoPrograms\\RCleaner\\data\\disk_snapshots\\disk-snap-latest.json',
      snapshot: {
        schema_version: 1,
        volume_root: 'C:\\',
        captured_at_unix_secs: NOW_UNIX - 3600 * 4,
        captured_at_utc: new Date((NOW_UNIX - 3600 * 4) * 1000).toISOString(),
        total_bytes: Object.values(currDirs).reduce((a, b) => a + b, 0),
        dir_sizes: currDirs,
      },
    },
  ];
}

export function createMockDiskScanReport(root: string, preferMft: boolean): DiskScanReport {
  const driveKey: 'C:\\' | 'D:\\' = root.toUpperCase().startsWith('D:') ? 'D:\\' : 'C:\\';
  const isD = driveKey === 'D:\\';
  const engine = preferMft && isD ? 'ntfs_mft' : 'fast_parallel_walk';
  const fallback_kind: DiskScanReport['fallback_kind'] =
    engine === 'fast_parallel_walk' && preferMft ? 'permission_denied' : null;
  const fallback_reason =
    engine === 'fast_parallel_walk'
      ? preferMft
        ? '当前为普通权限模式，已自动使用常规扫描；如需更快读取全盘索引，请以管理员身份运行。'
        : '已关闭高速索引扫描，当前使用常规目录扫描。'
      : null;

  const top_dirs = MOCK_DISK_ROOT_ENTRIES[driveKey].map((entry) => ({
    path: entry.path,
    own_file_bytes: entry.own_file_bytes,
    total_bytes: entry.total_bytes,
    file_count: entry.file_count,
    dir_count: entry.dir_count,
  }));

  const total_bytes = top_dirs.reduce((acc, d) => acc + d.total_bytes, 0);
  const dir_sizes: Record<string, number> = {};
  for (const d of top_dirs) {
    dir_sizes[d.path] = d.total_bytes;
  }

  const snapshot: DiskSnapshot = {
    schema_version: 1,
    volume_root: root,
    captured_at_unix_secs: Math.floor(Date.now() / 1000),
    captured_at_utc: new Date().toISOString(),
    total_bytes,
    dir_sizes,
  };

  return {
    root,
    engine,
    fallback_reason,
    fallback_kind,
    truncated: false,
    elapsed_ms: engine === 'ntfs_mft' ? 420 : 1860,
    total_bytes,
    total_files: top_dirs.reduce((acc, d) => acc + d.file_count, 0),
    total_dirs: top_dirs.reduce((acc, d) => acc + d.dir_count, 0),
    top_dirs,
    top_files: [
      {
        path: `${root}\\DemoUser\\.ollama\\models\\blobs\\sha256-demo-14b-q4km`.replace('\\\\', '\\'),
        size_bytes: Math.round(9.1 * GB),
        file_category: '普通文件',
        risk_tier: 'caution',
        deletable: false,
        protected_reason: '本地 AI 模型权重',
      },
      {
        path: 'D:\\DemoData\\AIModels\\LMStudio\\demo-coder-7b-q6k.gguf',
        size_bytes: Math.round(6.2 * GB),
        file_category: '普通文件',
        risk_tier: 'caution',
        deletable: false,
        protected_reason: '本地 AI 模型权重',
      },
      {
        path: 'C:\\DemoTempISO\\demo_workstation_2026.iso',
        size_bytes: Math.round(4.2 * GB),
        file_category: '磁盘镜像',
        risk_tier: 'caution',
        deletable: true,
        protected_reason: null,
      },
      {
        path: 'C:\\DemoUser\\Videos\\sample_recording_2026.mp4',
        size_bytes: Math.round(1.95 * GB),
        file_category: '视频媒体',
        risk_tier: 'caution',
        deletable: true,
        protected_reason: null,
      },
      {
        path: 'C:\\ProgramData\\Microsoft\\Search\\Data\\Applications\\Windows\\Windows.db',
        size_bytes: Math.round(2.45 * GB),
        file_category: '普通文件',
        risk_tier: 'caution',
        deletable: false,
        protected_reason: '系统核心目录',
      },
      {
        path: 'D:\\DemoData\\WeChat Files\\wxid_demo01\\Msg\\Multi\\MSG0.db',
        size_bytes: Math.round(1.82 * GB),
        file_category: '普通文件',
        risk_tier: 'caution',
        deletable: false,
        protected_reason: '受保护的聊天数据库',
      },
    ],
    snapshot,
  };
}

export function computeDiskDiff(base: DiskSnapshot, target: DiskSnapshot): DiskDiffReport {
  const keys = new Set([...Object.keys(base.dir_sizes), ...Object.keys(target.dir_sizes)]);
  const grown: DiskDiffReport['top_grown'] = [];
  const shrunk: DiskDiffReport['top_shrunk'] = [];
  const added: DiskDiffReport['added_dirs'] = [];
  const removed: DiskDiffReport['removed_dirs'] = [];

  for (const path of keys) {
    const old_bytes = base.dir_sizes[path] ?? 0;
    const new_bytes = target.dir_sizes[path] ?? 0;
    const delta_bytes = new_bytes - old_bytes;
    if (!(path in base.dir_sizes)) {
      added.push({ path, old_bytes, new_bytes, delta_bytes });
    } else if (!(path in target.dir_sizes)) {
      removed.push({ path, old_bytes, new_bytes, delta_bytes });
    } else if (delta_bytes > 0) {
      grown.push({ path, old_bytes, new_bytes, delta_bytes });
    } else if (delta_bytes < 0) {
      shrunk.push({ path, old_bytes, new_bytes, delta_bytes });
    }
  }

  grown.sort((a, b) => b.delta_bytes - a.delta_bytes);
  shrunk.sort((a, b) => a.delta_bytes - b.delta_bytes);
  added.sort((a, b) => b.new_bytes - a.new_bytes);
  removed.sort((a, b) => b.old_bytes - a.old_bytes);

  return {
    net_delta_bytes: target.total_bytes - base.total_bytes,
    top_grown: grown,
    top_shrunk: shrunk,
    added_dirs: added,
    removed_dirs: removed,
  };
}

function pickKeepIndex(files: DuplicateGroup['files'], strategy: KeepStrategy): number {
  let idx = 0;
  for (let i = 1; i < files.length; i += 1) {
    if (strategy === 'keep_newest' && files[i].modified_unix_secs > files[idx].modified_unix_secs) {
      idx = i;
    } else if (strategy === 'keep_oldest' && files[i].modified_unix_secs < files[idx].modified_unix_secs) {
      idx = i;
    } else if (strategy === 'keep_shortest_path' && files[i].path.length < files[idx].path.length) {
      idx = i;
    }
  }
  return idx;
}

export function createMockDuplicatesReport(strategy: KeepStrategy): DuplicateScanReport {
  const rawGroups: DuplicateGroup[] = [
    {
      blake3_hash: '9e8c3f1a4b2d705c6e8f9a1b2c3d4e5f77a8b9c0d1e2f3a4b5c6d7e8f9a0b1c2',
      size_bytes: 248 * MB,
      wasted_bytes: 248 * MB * 2,
      files: [
        {
          path: 'D:\\DemoData\\Downloads\\SDK_Installer_v4.zip',
          size_bytes: 248 * MB,
          modified_unix_secs: NOW_UNIX - 86400 * 3,
          identity: { volume_serial: 1001, file_index: 44102 },
          recommended_keep: false,
        },
        {
          path: 'D:\\DemoData\\Backup\\2026\\SDK_Installer_v4_copy.zip',
          size_bytes: 248 * MB,
          modified_unix_secs: NOW_UNIX - 86400 * 12,
          identity: { volume_serial: 1001, file_index: 44109 },
          recommended_keep: false,
        },
        {
          path: 'C:\\DemoUser\\Desktop\\SDK_Installer_v4.zip',
          size_bytes: 248 * MB,
          modified_unix_secs: NOW_UNIX - 86400 * 1,
          identity: { volume_serial: 1000, file_index: 88211 },
          recommended_keep: false,
        },
      ],
    },
    {
      blake3_hash: '2a1b4c6d8e0f112233445566778899aabbccddeeff00112233445566778899aa',
      size_bytes: 86 * MB,
      wasted_bytes: 86 * MB,
      files: [
        {
          path: 'D:\\DemoData\\DesignAssets\\DemoShowreel.mp4',
          size_bytes: 86 * MB,
          modified_unix_secs: NOW_UNIX - 86400 * 30,
          identity: { volume_serial: 1001, file_index: 51201 },
          recommended_keep: false,
        },
        {
          path: 'D:\\DemoData\\WeChat Files\\wxid_demo01\\FileStorage\\Video\\DemoShowreel.mp4',
          size_bytes: 86 * MB,
          modified_unix_secs: NOW_UNIX - 86400 * 9,
          identity: { volume_serial: 1001, file_index: 51990 },
          recommended_keep: false,
        },
      ],
    },
  ];

  const groups = rawGroups.map((g) => {
    const keepIdx = pickKeepIndex(g.files, strategy);
    return {
      ...g,
      files: g.files.map((f, i) => ({ ...f, recommended_keep: i === keepIdx })),
    };
  });

  return {
    groups,
    scanned_files: 12840,
    skipped_hardlinks: 3,
    skipped_cloud_placeholders: 2,
    total_wasted_bytes: groups.reduce((acc, g) => acc + g.wasted_bytes, 0),
    skipped: [
      {
        path: 'C:\\DemoUser\\OneDrive\\OfflineDeck.pptx',
        reason: 'cloud_placeholder',
        detail: '检测到云端按需占位符属性，已避免触发联网回源下载。',
      },
      {
        path: 'C:\\Windows\\System32',
        reason: 'protected_path',
        detail: '系统受保护目录已按安全红线跳过。',
      },
    ],
  };
}

export function createMockInstalledApps(): InstalledApp[] {
  return [
    {
      id: 'app:demo_editor_inno',
      display_name: 'Demo Code Editor',
      display_version: '1.92.0',
      publisher: 'DemoDev Studio',
      install_location: 'C:\\DemoPrograms\\DemoCodeEditor',
      uninstall_string: '"C:\\DemoPrograms\\DemoCodeEditor\\unins000.exe"',
      quiet_uninstall_string: '"C:\\DemoPrograms\\DemoCodeEditor\\unins000.exe" /VERYSILENT /SUPPRESSMSGBOXES /NORESTART',
      installer_type: 'inno_setup',
      hive: 'hkcu',
      view: 'wow64_64',
      estimated_size_kb: 412000,
    },
    {
      id: 'app:demo_runtime_msi',
      display_name: 'Demo SDK Runtime (x64)',
      display_version: '8.0.12',
      publisher: 'OpenDemo Foundation',
      install_location: 'C:\\DemoPrograms\\DemoSDK',
      uninstall_string: 'msiexec /I{11112222-3333-4444-5555-666677778888}',
      quiet_uninstall_string: null,
      installer_type: 'msi',
      hive: 'hklm',
      view: 'wow64_64',
      estimated_size_kb: 285000,
    },
    {
      id: 'app:demo_archive_nsis',
      display_name: 'DemoZip Archiver',
      display_version: '24.08',
      publisher: 'DemoZip Tools',
      install_location: 'C:\\DemoPrograms\\DemoZip',
      uninstall_string: 'C:\\DemoPrograms\\DemoZip\\Uninstall.exe',
      quiet_uninstall_string: null,
      installer_type: 'nsis',
      hive: 'hklm',
      view: 'wow64_32',
      estimated_size_kb: 18400,
    },
    {
      id: 'app:demo_legacy_unknown',
      display_name: 'Legacy Audio Utility',
      display_version: '3.1.4',
      publisher: 'RetroAudio Lab',
      install_location: 'C:\\DemoPrograms\\LegacyAudio',
      uninstall_string: '"C:\\DemoPrograms\\LegacyAudio\\remove_tool.exe" --gui',
      quiet_uninstall_string: null,
      installer_type: 'unknown',
      hive: 'hkcu',
      view: 'wow64_64',
      estimated_size_kb: 64200,
    },
  ];
}

export function createMockLeftovers(app: InstalledApp): LeftoverCandidate[] {
  const base: LeftoverCandidate[] = [];
  if (app.install_location) {
    base.push({
      path: app.install_location,
      kind: 'install_directory',
      recommended_delete: true,
      reason: '程序主安装目录，卸载后如仍为空或含残余 DLL 可人工确认清理。',
    });
  }
  const slug = app.display_name.replace(/[^a-zA-Z0-9]+/g, '');
  base.push(
    {
      path: `C:\\DemoUser\\AppData\\Local\\${slug}\\Cache`,
      kind: 'app_cache',
      recommended_delete: true,
      reason: '应用本地临时缓存目录。',
    },
    {
      path: `C:\\DemoUser\\AppData\\Roaming\\${slug}`,
      kind: 'user_config',
      recommended_delete: false,
      reason: '包含个人配置、快捷键或插件设置，系统默认严禁自动勾选。',
    },
    {
      path: `C:\\DemoUser\\Documents\\${slug}`,
      kind: 'user_documents',
      recommended_delete: false,
      reason: '可能包含用户工程或导出文档，系统默认严禁自动勾选。',
    },
  );
  return base;
}

export function createMockWingetUpgrades(): WinGetUpgradeReport {
  return {
    raw_line_count: 14,
    exit_code: 0,
    suppressed_up_to_date_count: 1,
    items: [
      {
        name: '7-Zip',
        id: '7zip.7zip',
        current_version: '24.07',
        available_version: '24.09',
        source: 'winget',
        detected_real_version: '24.08',
        version_mismatch_note:
          '主程序实际版本为 24.08（系统登记为 24.07，软件内置更新未同步注册表）',
      },
      {
        name: 'Git',
        id: 'Git.Git',
        current_version: '2.46.0',
        available_version: '2.47.1',
        source: 'winget',
      },
      {
        name: 'PowerShell',
        id: 'Microsoft.PowerShell',
        current_version: '7.4.5',
        available_version: '7.4.6',
        source: 'winget',
      },
      {
        name: 'Ripgrep MSVC',
        id: 'BurntSushi.ripgrep.MSVC',
        current_version: '14.1.0',
        available_version: '14.1.1',
        source: 'winget',
      },
      {
        name: 'Demo Offline Tool (模拟失败包)',
        id: 'Demo.OfflinePackage',
        current_version: '1.2.0',
        available_version: '1.3.0',
        source: 'winget',
      },
    ],
  };
}

export function createMockDriverAnalysis(backupDir: string): DriverAnalysisReport {
  const all_drivers: DriverAnalysisReport['all_drivers'] = [
    {
      published_name: 'oem14.inf',
      original_name: 'demoaudio.inf',
      provider_name: 'DemoAudio Semiconductors',
      class_name: 'MEDIA',
      driver_version_raw: '03/14/2025 6.0.9410.1',
      version_tuple: [6, 0, 9410, 1],
      is_active: false,
      is_critical_class: false,
      estimated_bytes: 148 * MB,
      driver_store_dir: 'demoaudio.inf_amd64_1111111111111111',
    },
    {
      published_name: 'oem31.inf',
      original_name: 'demoaudio.inf',
      provider_name: 'DemoAudio Semiconductors',
      class_name: 'MEDIA',
      driver_version_raw: '09/20/2026 6.0.9720.1',
      version_tuple: [6, 0, 9720, 1],
      is_active: true,
      is_critical_class: false,
      estimated_bytes: 156 * MB,
      driver_store_dir: 'demoaudio.inf_amd64_2222222222222222',
    },
    {
      published_name: 'oem27.inf',
      original_name: 'demogpu.inf',
      provider_name: 'DemoGraphics Corp',
      class_name: 'Display',
      driver_version_raw: '06/02/2025 31.0.15.4600',
      version_tuple: [31, 0, 15, 4600],
      is_active: false,
      is_critical_class: false,
      estimated_bytes: 820 * MB,
      driver_store_dir: 'demogpu.inf_amd64_3333333333333333',
    },
    {
      published_name: 'oem42.inf',
      original_name: 'demogpu.inf',
      provider_name: 'DemoGraphics Corp',
      class_name: 'Display',
      driver_version_raw: '10/18/2026 32.0.16.1020',
      version_tuple: [32, 0, 16, 1020],
      is_active: true,
      is_critical_class: false,
      estimated_bytes: 860 * MB,
      driver_store_dir: 'demogpu.inf_amd64_4444444444444444',
    },
    {
      published_name: 'oem08.inf',
      original_name: 'demonvme.inf',
      provider_name: 'DemoStorage',
      class_name: 'SCSIAdapter',
      driver_version_raw: '01/12/2025 2.0.1.0',
      version_tuple: [2, 0, 1, 0],
      is_active: false,
      is_critical_class: true,
      estimated_bytes: 4 * MB,
      driver_store_dir: 'demonvme.inf_amd64_5555555555555555',
    },
  ];

  return {
    total_drivers: all_drivers.length,
    active_driver_names: ['oem31.inf', 'oem42.inf'],
    all_drivers,
    old_candidates: [
      {
        package: all_drivers[0],
        superseded_by: 'oem31.inf',
        export_command: {
          program: 'pnputil',
          args: ['/export-driver', 'oem14.inf', backupDir],
        },
        delete_command: {
          program: 'pnputil',
          args: ['/delete-driver', 'oem14.inf'],
        },
      },
      {
        package: all_drivers[2],
        superseded_by: 'oem42.inf',
        export_command: {
          program: 'pnputil',
          args: ['/export-driver', 'oem27.inf', backupDir],
        },
        delete_command: {
          program: 'pnputil',
          args: ['/delete-driver', 'oem27.inf'],
        },
      },
    ],
    warnings: [],
  };
}

export function createMockSearchDbStatus(thresholdBytes: number, elevated: boolean): SearchDbStatus {
  const size_bytes = Math.round(2.45 * GB);
  return {
    path: 'C:\\ProgramData\\Microsoft\\Search\\Data\\Applications\\Windows\\Windows.db',
    exists: elevated,
    size_bytes: elevated ? size_bytes : 0,
    threshold_bytes: thresholdBytes,
    is_bloated: elevated ? size_bytes >= thresholdBytes : false,
    requires_elevation: !elevated,
    access_status: elevated ? 'accessible' : 'requires_elevation',
    db_kind: elevated ? 'windows_db' : 'none',
    detail: elevated
      ? null
      : '当前为普通权限，重建系统搜索索引需要以管理员身份运行。',
  };
}

export function createMockThisPcNamespaces(): ThisPcNamespaceEntry[] {
  return [
    {
      hive: 'hklm',
      view: 'wow64_64',
      subkey: 'SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Explorer\\MyComputer\\NameSpace\\{B4BFCC3A-DB2C-424C-B029-7FE99A87C641}',
      clsid: '{B4BFCC3A-DB2C-424C-B029-7FE99A87C641}',
      display_name: '桌面 (Desktop)',
      protected: true,
      backup_values: [[null, { type: 'string', value: '桌面 (Desktop)' }]],
    },
    {
      hive: 'hklm',
      view: 'wow64_64',
      subkey: 'SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Explorer\\MyComputer\\NameSpace\\{D3162B92-9365-467A-956B-92703ACA08AF}',
      clsid: '{D3162B92-9365-467A-956B-92703ACA08AF}',
      display_name: '文档 (Documents)',
      protected: true,
      backup_values: [[null, { type: 'string', value: '文档 (Documents)' }]],
    },
    {
      hive: 'hklm',
      view: 'wow64_64',
      subkey: 'SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Explorer\\MyComputer\\NameSpace\\{088E3905-0323-4B02-9826-5D99428E115F}',
      clsid: '{088E3905-0323-4B02-9826-5D99428E115F}',
      display_name: '下载 (Downloads)',
      protected: true,
      backup_values: [[null, { type: 'string', value: '下载 (Downloads)' }]],
    },
    {
      hive: 'hkcu',
      view: 'wow64_64',
      subkey: 'Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\MyComputer\\NameSpace\\{AAAAAAAA-1111-2222-3333-444455556666}',
      clsid: '{AAAAAAAA-1111-2222-3333-444455556666}',
      display_name: 'DemoCloud 快捷入口',
      protected: false,
      backup_values: [[null, { type: 'string', value: 'DemoCloud 快捷入口' }]],
    },
    {
      hive: 'hklm',
      view: 'wow64_64',
      subkey: 'SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Explorer\\MyComputer\\NameSpace\\{BBBBBBBB-1111-2222-3333-444455557777}',
      clsid: '{BBBBBBBB-1111-2222-3333-444455557777}',
      display_name: 'DemoDrive 虚拟磁盘图标',
      protected: false,
      backup_values: [[null, { type: 'string', value: 'DemoDrive 虚拟磁盘图标' }]],
    },
  ];
}

export function createMockHealthCheckReport(
  clean: CleanScanSummary,
  social: SocialScanReport,
  aiCache: AiCacheReport,
  startupItems: StartupItem[],
  extensionsCount: number,
  outdatedDriverCount: number,
  outdatedPkgCount: number,
  searchDbBytes: number | null,
): HealthCheckReport {
  const safeCleanBytes = clean.reports
    .filter((r) => r.risk_tier === 'safe')
    .reduce((a, b) => a + b.total_bytes, 0);

  const now = Math.floor(Date.now() / 1000);
  const appGroups = buildAppGroupsFromItems(startupItems);
  const optimizableGroups = appGroups.filter((group) =>
    group.items.some((item) => item.enabled && !item.protected),
  );

  const items: HealthCheckReport['items'] = [
      {
        id: 'clean:system.user_temp',
        category: 'junk_cleanup',
        title: '系统与用户临时文件 (%TEMP% / Windows Temp)',
        detail: '常规临时文件与归档错误报告，锁定文件会自动标记未立即完成。',
        impact_note: '可安全清理，不影响软件设置或个人文件；正在使用的文件会被跳过。',
        breakdown: [
          {
            label: '用户临时目录',
            bytes: safeCleanBytes,
            file_count: 18,
            sample_paths: ['C:\\DemoUser\\AppData\\Local\\Temp\\setup_bundle_8821.tmp'],
          },
        ],
        reclaimable_bytes: safeCleanBytes,
        risk: 'low',
        risk_tier: 'safe',
        allow_select_all: true,
        selectable: true,
        default_selected: true,
      },
      {
        id: 'social:safe_cache',
        category: 'social_cleanup',
        title: '社交软件临时缓存与缩略图',
        detail: '聊天记录数据库已永久只读锁定，不在清理范围。',
        impact_note: '仅清理可再生缓存与缩略图，不会删除聊天记录数据库。',
        breakdown: [
          {
            label: '微信',
            bytes: social.total_safe_bytes,
            file_count: 12,
            sample_paths: ['D:\\DemoData\\WeChat Files\\wxid_demo01\\FileStorage\\Cache\\thumb.dat'],
          },
        ],
        reclaimable_bytes: social.total_safe_bytes,
        risk: 'low',
        risk_tier: 'safe',
        allow_select_all: true,
        selectable: true,
        default_selected: true,
      },
      {
        id: 'ai:safe_cache',
        category: 'ai_cache_cleanup',
        title: 'AI 客户端界面与临时缓存',
        detail: '不包含本地大模型权重文件（权重报告请前往磁盘分析只读查看）。',
        impact_note: '仅清理界面渲染与临时缓冲，不会删除对话记录或模型权重。',
        breakdown: [
          {
            label: 'Cursor',
            bytes: aiCache.safe_bytes,
            file_count: 9,
            sample_paths: ['C:\\DemoUser\\AppData\\Roaming\\Cursor\\Cache\\Cache_Data'],
          },
        ],
        reclaimable_bytes: aiCache.safe_bytes,
        risk: 'low',
        risk_tier: 'safe',
        allow_select_all: true,
        selectable: true,
        default_selected: true,
      },
      {
        id: 'clean:system.cbs_logs',
        category: 'junk_cleanup',
        title: '诊断与服务历史日志 (CBS / Ollama Logs)',
        detail: '无故障排查需求时可清理，默认不勾选，可纳入主动全选。',
        impact_note: '历史诊断日志无日常使用影响，默认不勾选。',
        breakdown: [
          {
            label: '系统诊断日志',
            bytes: aiCache.moderate_bytes + 194 * MB,
            file_count: 6,
            sample_paths: ['C:\\Windows\\Logs\\CBS\\CbsPersist.log'],
          },
        ],
        reclaimable_bytes: aiCache.moderate_bytes + 194 * MB,
        risk: 'medium',
        risk_tier: 'moderate',
        allow_select_all: true,
        selectable: true,
        default_selected: false,
      },
      {
        id: 'social:caution_media',
        category: 'social_cleanup',
        title: '社交软件接收的视频/文件/媒体缓存',
        detail: '可能含重要历史附件，删除后无法恢复，严禁被全选按钮选中。',
        impact_note: '可能包含聊天原图、视频或文档，清理前将移入回收站并需二次确认。',
        breakdown: [
          {
            label: '微信接收视频',
            bytes: social.total_caution_bytes,
            file_count: 4,
            sample_paths: ['D:\\DemoData\\WeChat Files\\wxid_demo01\\FileStorage\\Video\\clip.mp4'],
          },
        ],
        reclaimable_bytes: social.total_caution_bytes,
        risk: 'high',
        risk_tier: 'caution',
        allow_select_all: false,
        selectable: true,
        default_selected: false,
      },
      {
        id: 'ai:caution_cache',
        category: 'ai_cache_cleanup',
        title: 'AI 模型与数据集缓存 (Hugging Face / PyTorch)',
        detail: '清理后再次使用需重新下载数 GB 权重，严禁被全选按钮选中。',
        impact_note: '删除后重新加载模型需再次下载大体积文件，请确认不再需要。',
        breakdown: [
          {
            label: 'Hugging Face',
            bytes: aiCache.caution_bytes,
            file_count: 3,
            sample_paths: ['C:\\DemoUser\\.cache\\huggingface\\hub\\blob_001'],
          },
        ],
        reclaimable_bytes: aiCache.caution_bytes,
        risk: 'high',
        risk_tier: 'caution',
        allow_select_all: false,
        selectable: true,
        default_selected: false,
      },
      {
        id: 'browser:readonly_inventory',
        category: 'browser_extension',
        title: '浏览器已安装扩展（仅查看）',
        detail: `已扫描 ${extensionsCount} 个扩展，RCleaner 不会修改浏览器扩展启停状态。`,
        reclaimable_bytes: 0,
        risk: 'protected',
        risk_tier: 'caution',
        allow_select_all: false,
        selectable: false,
        default_selected: false,
      },
      ...optimizableGroups.map((group) => {
        const enabledUnprotected = group.items.filter(
          (item) => item.enabled && !item.protected,
        ).length;
        return {
          id: `startup_group:${group.id}`,
          category: 'startup_optimization' as const,
          title: group.name,
          detail: `共 ${group.items.length} 个关联项，其中 ${enabledUnprotected} 个可控自启项处于启用状态`,
          reclaimable_bytes: 0,
          risk: 'medium' as const,
          risk_tier: 'moderate' as const,
          allow_select_all: false,
          selectable: false,
          default_selected: false,
        };
      }),
      {
        id: 'system:search_db',
        category: 'system_maintenance',
        title: 'Windows Search 索引库 Windows.db 膨胀',
        detail: '超过 1 GB 警戒值，可前往「系统瘦身」以管理员身份备份并重建索引。',
        reclaimable_bytes: searchDbBytes ?? 0,
        risk: 'medium',
        risk_tier: 'moderate',
        allow_select_all: false,
        selectable: false,
        default_selected: false,
      },
      {
        id: 'update:winget_packages',
        category: 'software_update',
        title: `WinGet 可升级软件包 (${outdatedPkgCount} 个)`,
        detail: '请前往软件更新页逐包确认或发起静默升级。',
        reclaimable_bytes: 0,
        risk: 'low',
        risk_tier: 'safe',
        allow_select_all: false,
        selectable: false,
        default_selected: false,
      },
  ];

  const isCleanable = (category: HealthCheckReport['items'][number]['category']) =>
    category === 'junk_cleanup' ||
    category === 'social_cleanup' ||
    category === 'ai_cache_cleanup';
  const cleanableItems = items.filter((item) => isCleanable(item.category));
  const totalReclaimableBytes = cleanableItems.reduce(
    (sum, item) => sum + item.reclaimable_bytes,
    0,
  );
  const safeReclaimableBytes = cleanableItems
    .filter((item) => item.selectable && item.risk_tier === 'safe' && item.default_selected)
    .reduce((sum, item) => sum + item.reclaimable_bytes, 0);
  const socialReclaimableBytes = cleanableItems
    .filter((item) => item.category === 'social_cleanup')
    .reduce((sum, item) => sum + item.reclaimable_bytes, 0);
  const aiCacheReclaimableBytes = cleanableItems
    .filter((item) => item.category === 'ai_cache_cleanup')
    .reduce((sum, item) => sum + item.reclaimable_bytes, 0);

  return {
    generated_at_unix_secs: now,
    generated_at_utc: new Date(now * 1000).toISOString(),
    total_reclaimable_bytes: totalReclaimableBytes,
    social_reclaimable_bytes: socialReclaimableBytes,
    ai_cache_reclaimable_bytes: aiCacheReclaimableBytes,
    windows_search_db_bytes: searchDbBytes,
    outdated_driver_count: outdatedDriverCount,
    total_startup_items: startupItems.length,
    total_app_groups: appGroups.length,
    total_extensions: extensionsCount,
    total_outdated_packages: outdatedPkgCount,
    items,
    warnings: [
      '检测到 Google Chrome 与 Microsoft Edge 正在运行，执行清理时锁定文件将被标记为“文件占用，暂未清理”。',
      '搜索索引体积超过 1 GB，重建索引需要管理员权限。',
      '聊天记录数据库与本地 AI 模型文件已保护，不会被修改或删除。',
    ],
    cleanable_rule_files: {
      'clean:system.user_temp': ['C:\\DemoUser\\AppData\\Local\\Temp\\setup_bundle_8821.tmp'],
      'social:safe_cache': ['D:\\DemoData\\WeChat Files\\wxid_demo01\\FileStorage\\Cache\\thumb.dat'],
      'ai:safe_cache': ['C:\\DemoUser\\AppData\\Roaming\\Cursor\\Cache\\Cache_Data'],
      'clean:system.cbs_logs': ['C:\\Windows\\Logs\\CBS\\CbsPersist.log'],
      'social:caution_media': ['D:\\DemoData\\WeChat Files\\wxid_demo01\\FileStorage\\Video\\clip.mp4'],
      'ai:caution_cache': ['C:\\DemoUser\\.cache\\huggingface\\hub\\blob_001'],
    },
    safe_reclaimable_bytes: safeReclaimableBytes,
    running_browsers: [
      { browser: 'chrome', is_running: true, matched_process_names: ['chrome.exe'] },
      { browser: 'edge', is_running: true, matched_process_names: ['msedge.exe'] },
    ],
  };
}

export function createMockDeepLeftoverScanReport(
  appName: string,
  publisher: string | null,
): DeepLeftoverScanReport {
  return {
    app_name: appName,
    publisher,
    file_items: [
      {
        id: 'mock-file-1',
        path: `C:\\DemoUser\\AppData\\Local\\${appName}\\Cache`,
        is_dir: true,
        size_bytes: 128 * MB,
        kind: 'app_data_cache',
        confidence: 'very_high',
        risk_note_zh: '应用专属临时缓存目录，可放心清理',
        default_visible: true,
        default_selected: true,
        allow_select_all: true,
      },
      {
        id: 'mock-file-2',
        path: `C:\\DemoPrograms\\${appName}`,
        is_dir: true,
        size_bytes: 34 * MB,
        kind: 'install_dir',
        confidence: 'high',
        risk_note_zh: '原安装目录残留空文件与日志',
        default_visible: true,
        default_selected: false,
        allow_select_all: true,
      },
      {
        id: 'mock-file-3',
        path: `C:\\DemoUser\\AppData\\Roaming\\${appName}`,
        is_dir: true,
        size_bytes: 12 * MB,
        kind: 'app_data_config',
        confidence: 'questionable',
        risk_note_zh: '可能包含软件配置或个人存档，清理前请确认',
        default_visible: false,
        default_selected: false,
        allow_select_all: false,
      },
    ],
    registry_items: [
      {
        id: 'mock-reg-1',
        hive: 'hkcu',
        view: 'wow64_64',
        subkey: `Software\\${appName}`,
        value_name: null,
        kind: 'software_key',
        confidence: 'high',
        risk_note_zh: '已卸载软件的残留配置键，清理前自动生成备份',
        default_visible: true,
        default_selected: false,
        allow_select_all: true,
        backup_values: [['InstallPath', { type: 'string', value: `C:\\DemoPrograms\\${appName}` }]],
      },
    ],
    total_reclaimable_bytes: 174 * MB,
    hidden_low_confidence_count: 1,
  };
}

export function createMockLocalDrives(): LocalDriveInfo[] {
  return [
    {
      root_path: 'C:\\',
      volume_label: '系统盘',
      file_system: 'NTFS',
      total_bytes: 500 * GB,
      free_bytes: 185 * GB,
      used_bytes: 315 * GB,
      used_percent: 63,
      is_ntfs: true,
      is_fixed: true,
    },
    {
      root_path: 'D:\\',
      volume_label: '数据盘',
      file_system: 'NTFS',
      total_bytes: 1000 * GB,
      free_bytes: 620 * GB,
      used_bytes: 380 * GB,
      used_percent: 38,
      is_ntfs: true,
      is_fixed: true,
    },
  ];
}

export function createMockDiskTreePage(root: string): DiskTreeChildrenPage {
  const base = root.endsWith('\\') ? root : `${root}\\`;
  const driveKey: 'C:\\' | 'D:\\' = base.toUpperCase().startsWith('D:') ? 'D:\\' : 'C:\\';
  const rootEntries = MOCK_DISK_ROOT_ENTRIES[driveKey];

  if (base.toUpperCase() === driveKey) {
    const totalBytes = rootEntries.reduce((sum, entry) => sum + entry.total_bytes, 0);
    return {
      current_path: driveKey,
      parent_path: null,
      breadcrumbs: [[driveKey, driveKey]],
      total_children: rootEntries.length,
      nodes: rootEntries.map((entry) => ({
        path: entry.path,
        name: entry.name,
        is_dir: true,
        total_bytes: entry.total_bytes,
        self_bytes: entry.own_file_bytes,
        file_count: entry.file_count,
        dir_count: entry.dir_count,
        share_percent: totalBytes > 0 ? (entry.total_bytes / totalBytes) * 100 : 0,
        has_children: entry.dir_count > 1 || entry.file_count > 3,
        is_protected: entry.is_protected,
      })),
    };
  }

  const trimmed = base.replace(/\\+$/, '');
  const matchedEntry = rootEntries.find(
    (entry) => entry.path.toLowerCase() === trimmed.toLowerCase(),
  );
  const parentBytes = matchedEntry?.total_bytes ?? Math.round(10 * GB);
  const firstBytes = Math.round(parentBytes * 0.65);
  const secondBytes = parentBytes - firstBytes;
  const parts = trimmed.split('\\').filter(Boolean);
  const breadcrumbs: Array<[string, string]> = parts.map((part, idx) => {
    if (idx === 0) {
      return [driveKey, driveKey];
    }
    return [part, `${parts.slice(0, idx + 1).join('\\')}`];
  });
  const parentPath =
    parts.length <= 2 ? driveKey : parts.slice(0, parts.length - 1).join('\\');

  return {
    current_path: trimmed,
    parent_path: parentPath,
    breadcrumbs,
    total_children: 2,
    nodes: [
      {
        path: `${trimmed}\\Data`,
        name: 'Data',
        is_dir: true,
        total_bytes: firstBytes,
        self_bytes: Math.round(firstBytes * 0.2),
        file_count: Math.max(1, Math.round((matchedEntry?.file_count ?? 100) * 0.7)),
        dir_count: Math.max(1, Math.round((matchedEntry?.dir_count ?? 10) * 0.6)),
        share_percent: parentBytes > 0 ? (firstBytes / parentBytes) * 100 : 0,
        has_children: false,
        is_protected: Boolean(matchedEntry?.is_protected),
      },
      {
        path: `${trimmed}\\Cache`,
        name: 'Cache',
        is_dir: true,
        total_bytes: secondBytes,
        self_bytes: secondBytes,
        file_count: Math.max(1, (matchedEntry?.file_count ?? 100) - Math.max(1, Math.round((matchedEntry?.file_count ?? 100) * 0.7))),
        dir_count: Math.max(0, (matchedEntry?.dir_count ?? 10) - Math.max(1, Math.round((matchedEntry?.dir_count ?? 10) * 0.6))),
        share_percent: parentBytes > 0 ? (secondBytes / parentBytes) * 100 : 0,
        has_children: false,
        is_protected: Boolean(matchedEntry?.is_protected),
      },
    ],
  };
}

export function createMockOptimizerAppsView(
  startupItems: StartupItem[],
  excludedIds: Set<string>,
  sleepingIds: Map<string, string>,
): OptimizerAppsView {
  const active: OptimizerAppsView['active'] = [];
  const sleeping: OptimizerAppsView['sleeping'] = [];
  const excluded: OptimizerAppsView['excluded'] = [];

  const thirdParty = startupItems.filter((i) => !i.protected);
  const byApp = new Map<string, StartupItem[]>();
  for (const item of thirdParty) {
    const key = item.publisher ?? item.name;
    const list = byApp.get(key) ?? [];
    list.push(item);
    byApp.set(key, list);
  }

  for (const [label, list] of byApp.entries()) {
    const appId = `mock:${label.toLowerCase().replace(/[^a-z0-9]+/g, '-')}`;
    const snapId = sleepingIds.get(appId) ?? null;
    const isExcluded = excludedIds.has(appId);
    const enabledCount = list.filter((i) => i.enabled).length;
    const status = isExcluded
      ? 'excluded'
      : snapId
        ? 'sleeping'
        : 'active';
    const manualOnlyServices =
      status === 'active' &&
      list.every((i) => i.source === 'service' && i.service_start_type === 'manual');
    const card: OptimizerAppsView['active'][number] = {
      app_id: appId,
      display_name: label,
      publisher: list[0]?.publisher ?? null,
      executable_path: list[0]?.executable_path ?? null,
      impact_level: manualOnlyServices
        ? 'low'
        : list.length >= 2
          ? 'high'
          : enabledCount > 0
            ? 'medium'
            : 'low',
      impact_score: manualOnlyServices
        ? 18
        : list.length >= 2
          ? 78
          : enabledCount > 0
            ? 52
            : 12,
      impact_reasons: manualOnlyServices
        ? ['仅含手动按需服务']
        : list.length >= 2
          ? ['包含多项自启组件', '常驻后台占用内存']
          : enabledCount > 0
            ? ['已开启开机自启']
            : ['当前未启用后台自启'],
      status,
      sleeping_source: status === 'sleeping' ? 'r_cleaner' : null,
      item_ids: list.map((i) => i.id),
      enabled_item_count: snapId ? 0 : enabledCount,
      total_item_count: list.length,
      running_process_count: snapId || manualOnlyServices ? 0 : 1,
      working_set_bytes: snapId || manualOnlyServices ? 0 : list.length * 112 * MB,
      cpu_percent: snapId || manualOnlyServices ? 0 : 0.8,
      active_snapshot_id: snapId,
      icon_data_url: null,
      manual_only_services: manualOnlyServices,
      background_items: list.map((i) => ({
        id: i.id,
        name: i.name,
        source: i.source,
        enabled: snapId ? false : i.enabled,
        location: i.location,
      })),
    };
    if (status === 'excluded') {
      excluded.push(card);
    } else if (status === 'sleeping') {
      sleeping.push(card);
    } else {
      active.push(card);
    }
  }

  return {
    active,
    sleeping,
    excluded,
    total_third_party: active.length + sleeping.length + excluded.length,
  };
}

// ---------------------------------------------------------------------------
// Dev-Only Memory Cleaner & Skip-UAC Mock Factories
// ---------------------------------------------------------------------------

export function createDefaultMemorySettings(): MemoryCleanerSettings {
  return {
    options: {
      working_set: false,
      system_file_cache: true,
      modified_page_list: false,
      standby_list: true,
      standby_list_low: true,
      modified_file_cache: true,
      registry_cache: true,
      combine_memory_lists: true,
    },
    auto_clean_on_threshold: false,
    threshold_percent: 80,
    auto_clean_on_interval: false,
    interval_minutes: 30,
    hotkey_enabled: false,
    hotkey: 'Ctrl+F1',
  };
}

export function createMockMemorySnapshot(standbyRatio = 0.24): MemorySnapshot {
  const total = 16 * GB;
  const used = Math.round(total * 0.56);
  const available = total - used;
  const standby = Math.min(available, Math.round(total * standbyRatio));
  const pagefileTotal = 8 * GB;
  const pagefileUsed = Math.round(1.6 * GB);
  return {
    total_physical_bytes: total,
    available_physical_bytes: available,
    used_physical_bytes: used,
    memory_load_percent: Math.round((used / total) * 100),
    standby_cache_bytes: standby,
    pagefile_total_bytes: pagefileTotal,
    pagefile_used_bytes: pagefileUsed,
    pagefile_configured: true,
    commit_total_bytes: total + pagefileTotal,
    commit_used_bytes: used + pagefileUsed,
  };
}

export function createMockSkipUacStatus(): SkipUacStatus {
  return {
    enabled: false,
    task_exists: false,
    path_matches: false,
    requires_elevation: true,
    access_denied: false,
  };
}

// ---------------------------------------------------------------------------
// v0.9.0 Dev-Only Context Menu, Backup Governance & Preferences Mock Factories
// ---------------------------------------------------------------------------

export function createDefaultAppPreferences(): AppPreferences {
  return {
    close_behavior: 'exit',
    close_prompt_remembered: false,
    auto_check_updates: true,
    last_update_check_unix_secs: 0,
  };
}

export function createMockContextMenuInventory(): ContextMenuInventoryView {
  return {
    classic_items: [
      {
        id: 'classic:file:shell_verb:demo_edit',
        scope: 'file',
        entry_kind: 'shell_verb',
        key_name: 'DemoEdit',
        display_name: '使用 DemoEditor 编辑',
        command: '"C:\\DemoPrograms\\DemoEditor\\editor.exe" "%1"',
        clsid: null,
        executable_path: 'C:\\DemoPrograms\\DemoEditor\\editor.exe',
        icon_path: 'C:\\DemoPrograms\\DemoEditor\\editor.exe',
        icon_index: 0,
        publisher: 'DemoSoft',
        enabled: true,
        shift_only: false,
        disable_reasons: [],
        global_block_state: 'none',
        protected: false,
        requires_admin: false,
        hive_scope: 'user',
        physical_targets: [
          {
            hive: 'hkcu',
            subkey: 'Software\\Classes\\*\\shell\\DemoEdit',
            in_disabled_container: false,
            has_pao: false,
            has_legacy_disable: false,
            has_velocity_hide: false,
            enabled: true,
            original_clsid_raw: null,
          },
        ],
      },
      {
        id: 'classic:directory:shellex_handler:demo_zip',
        scope: 'directory',
        entry_kind: 'shell_ex_handler',
        key_name: 'DemoZip',
        display_name: 'DemoZip 压缩菜单',
        command: null,
        clsid: '{12345678-1234-1234-1234-1234567890AB}',
        executable_path: 'C:\\DemoPrograms\\DemoZip\\demozip.dll',
        icon_path: 'C:\\DemoPrograms\\DemoZip\\demozip.dll',
        icon_index: 0,
        publisher: 'DemoZip Tools',
        enabled: true,
        shift_only: true,
        disable_reasons: [],
        global_block_state: 'machine',
        protected: false,
        requires_admin: true,
        hive_scope: 'machine',
        physical_targets: [
          {
            hive: 'hklm',
            subkey: 'SOFTWARE\\Classes\\Directory\\shellex\\ContextMenuHandlers\\DemoZip',
            in_disabled_container: false,
            has_pao: false,
            has_legacy_disable: false,
            has_velocity_hide: false,
            enabled: true,
            original_clsid_raw: '{12345678-1234-1234-1234-1234567890AB}',
          },
        ],
      },
    ],
    shell_new_items: [
      {
        id: 'shell_new:hkcu:.txt',
        extension: '.txt',
        prog_id: 'txtfile',
        display_name: '文本文档 (.txt)',
        icon_path: null,
        icon_index: null,
        enabled: true,
        protected: false,
        requires_admin: false,
        hive: 'hkcu',
        active_subkey: 'SOFTWARE\\Classes\\.txt\\ShellNew',
        disabled_subkey: 'SOFTWARE\\Classes\\.txt\\-ShellNew',
        trigger_kind: 'NullFile',
      },
    ],
    blocked_clsids: [
      {
        hive: 'hklm',
        clsid: '{12345678-1234-1234-1234-1234567890AB}',
        display_name: 'DemoZip 压缩菜单',
        blocked_label: 'DemoZip',
        dll_path: 'C:\\DemoPrograms\\DemoZip\\demozip.dll',
        affected_items: ['DemoZip 压缩菜单'],
        requires_admin: true,
        protected: false,
      },
    ],
    win11_classic_status: {
      classic_enabled: false,
      is_win11_or_later: true,
    },
  };
}

export function createMockBackupStorageSummary(paths: AppPaths): BackupStorageSummary {
  const regBytes = 2 * MB;
  const drvBytes = 180 * MB;
  const searchBytes = 1280 * MB;
  return {
    reg_backups: {
      category: 'reg_backups',
      label: '注册表备份',
      dir_path: paths.reg_backups_dir,
      file_count: 3,
      total_bytes: regBytes,
    },
    driver_backups: {
      category: 'driver_backups',
      label: '旧驱动备份',
      dir_path: paths.driver_backups_dir ?? `${paths.root_dir}\\driver_backups`,
      file_count: 2,
      total_bytes: drvBytes,
    },
    search_db_backups: {
      category: 'search_db_backups',
      label: '搜索索引旧备份',
      dir_path: 'C:\\ProgramData\\Microsoft\\Search\\Data\\Applications\\Windows',
      file_count: 1,
      total_bytes: searchBytes,
    },
    total_bytes: regBytes + drvBytes + searchBytes,
    total_files: 6,
  };
}

export function createMockRecycleBinSummary(): RecycleBinSummary {
  const cBytes = 420 * MB;
  const dBytes = 185 * MB;
  return {
    total_items: 17,
    total_bytes: cBytes + dBytes,
    drives: [
      { drive_root: 'C:\\', item_count: 12, total_bytes: cBytes },
      { drive_root: 'D:\\', item_count: 5, total_bytes: dBytes },
    ],
  };
}

// ---------------------------------------------------------------------------
// Synthetic Disk Health & System Slimming Mock Factories
// ---------------------------------------------------------------------------

export function createMockDiskHealthReport(): DiskHealthReport {
  return {
    elevated_required_any: false,
    disks: [
      {
        disk_index: 0,
        model: 'Sample NVMe SSD 1TB',
        serial_number: 'SN-SAMPLE-NVME-0001',
        firmware_revision: 'FW1.0',
        bus_type: 'nvme',
        capacity_bytes: 1024 * GB,
        drive_letters: ['C:'],
        telemetry_status: 'ok',
        telemetry_note: null,
        health_level: 'healthy',
        health_percent: 94,
        percentage_used: 6,
        available_spare_percent: 100,
        available_spare_threshold_percent: 10,
        temperature_celsius: 41,
        total_bytes_read: Math.round(18.4 * TB_DECIMAL),
        total_bytes_written: Math.round(12.0 * TB_DECIMAL),
        power_on_hours: 1840,
        power_cycles: 412,
        unsafe_shutdowns: 6,
        media_errors: 0,
        error_log_entries: 0,
        reallocated_sectors: null,
        pending_sectors: null,
        uncorrectable_sectors: null,
        critical_warnings: {
          available_spare_below_threshold: false,
          temperature_exceeded: false,
          reliability_degraded: false,
          media_read_only: false,
          volatile_backup_failed: false,
          persistent_memory_read_only: false,
        },
        disk_uid: 'nvme-sn-sample-nvme-0001',
        nvme_extended: {
          host_read_commands: 482910322,
          host_write_commands: 319402188,
          controller_busy_minutes: 1284,
          warning_temp_time_minutes: 12,
          critical_temp_time_minutes: 0,
          temperature_sensors_celsius: [41, 47],
          thermal_mgmt_t1_count: 3,
          thermal_mgmt_t2_count: 0,
          thermal_mgmt_t1_seconds: 95,
          thermal_mgmt_t2_seconds: 0,
        },
        smart_attributes: [],
      },
      {
        disk_index: 1,
        model: 'Sample SATA SSD 2TB',
        serial_number: 'SN-SAMPLE-SATA-0002',
        firmware_revision: 'FW2.1',
        bus_type: 'sata',
        capacity_bytes: 2048 * GB,
        drive_letters: ['D:'],
        telemetry_status: 'ok',
        telemetry_note: null,
        health_level: 'warning',
        health_percent: null,
        percentage_used: null,
        available_spare_percent: null,
        available_spare_threshold_percent: null,
        temperature_celsius: 36,
        total_bytes_read: null,
        total_bytes_written: null,
        power_on_hours: 4210,
        power_cycles: 688,
        unsafe_shutdowns: null,
        media_errors: null,
        error_log_entries: null,
        reallocated_sectors: 2,
        pending_sectors: 0,
        uncorrectable_sectors: 0,
        critical_warnings: null,
        disk_uid: 'sata-sn-sample-sata-0002',
        nvme_extended: null,
        smart_attributes: [
          {
            id: 5,
            id_hex: '0x05',
            name: '重新映射扇区计数',
            current: 99,
            worst: 99,
            threshold: 10,
            raw_value: 2,
            raw_hex: '000000000002',
            status: 'warning',
          },
          {
            id: 9,
            id_hex: '0x09',
            name: '通电时长',
            current: 96,
            worst: 96,
            threshold: 0,
            raw_value: 4210,
            raw_hex: '000000001072',
            status: 'ok',
          },
          {
            id: 12,
            id_hex: '0x0C',
            name: '通电周期计数',
            current: 98,
            worst: 98,
            threshold: 0,
            raw_value: 688,
            raw_hex: '0000000002B0',
            status: 'ok',
          },
          {
            id: 194,
            id_hex: '0xC2',
            name: '设备温度',
            current: 64,
            worst: 58,
            threshold: 0,
            raw_value: 36,
            raw_hex: '000000000024',
            status: 'ok',
          },
          {
            id: 197,
            id_hex: '0xC5',
            name: '当前待处理扇区计数',
            current: 100,
            worst: 100,
            threshold: 0,
            raw_value: 0,
            raw_hex: '000000000000',
            status: 'ok',
          },
          {
            id: 198,
            id_hex: '0xC6',
            name: '脱机不可纠正扇区计数',
            current: 100,
            worst: 100,
            threshold: 0,
            raw_value: 0,
            raw_hex: '000000000000',
            status: 'ok',
          },
          {
            id: 231,
            id_hex: '0xE7',
            name: 'SSD 剩余寿命',
            current: 92,
            worst: 92,
            threshold: 10,
            raw_value: 92,
            raw_hex: '00000000005C',
            status: 'ok',
          },
          {
            id: 233,
            id_hex: '0xE9',
            name: '介质磨损指标',
            current: 92,
            worst: 92,
            threshold: 0,
            raw_value: 1540,
            raw_hex: '000000000604',
            status: 'ok',
          },
          {
            id: 241,
            id_hex: '0xF1',
            name: '主机总写入量',
            current: 100,
            worst: 100,
            threshold: 0,
            raw_value: 24576,
            raw_hex: '000000006000',
            status: 'ok',
          },
          {
            id: 242,
            id_hex: '0xF2',
            name: '主机总读取量',
            current: 100,
            worst: 100,
            threshold: 0,
            raw_value: 32768,
            raw_hex: '000000008000',
            status: 'ok',
          },
        ],
      },
      {
        disk_index: 2,
        model: 'Generic USB Drive 4TB',
        serial_number: null,
        firmware_revision: 'USB3',
        bus_type: 'usb',
        capacity_bytes: 4096 * GB,
        drive_letters: ['E:'],
        telemetry_status: 'unsupported_controller',
        telemetry_note: '当前磁盘控制器或 USB 桥接不支持读取底层 S.M.A.R.T. 信息',
        health_level: 'unknown',
        health_percent: null,
        percentage_used: null,
        available_spare_percent: null,
        available_spare_threshold_percent: null,
        temperature_celsius: null,
        total_bytes_read: null,
        total_bytes_written: null,
        power_on_hours: null,
        power_cycles: null,
        unsafe_shutdowns: null,
        media_errors: null,
        error_log_entries: null,
        reallocated_sectors: null,
        pending_sectors: null,
        uncorrectable_sectors: null,
        critical_warnings: null,
        disk_uid: 'usb-model-generic-usb-drive-4tb-cap-4000',
        nvme_extended: null,
        smart_attributes: [],
      },
    ],
  };
}

export function createMockHibernationStatus(enabled: boolean): HibernationStatus {
  const bytes = enabled ? Math.round(6.4 * GB) : 0;
  return {
    enabled,
    hiberfil_exists: enabled,
    hiberfil_path: 'C:\\hiberfil.sys',
    hiberfil_bytes: bytes,
    hiber_type_percent: enabled ? 40 : null,
  };
}

export function createMockWinSxSAnalysis(): WinSxSAnalysisReport {
  return {
    component_store_bytes: Math.round(8.6 * GB),
    shared_with_windows_bytes: Math.round(5.9 * GB),
    backups_and_disabled_bytes: Math.round(2.3 * GB),
    cache_and_temp_bytes: Math.round(0.4 * GB),
    reclaimable_packages: 4,
    cleanup_recommended: true,
    analyzed_unix_secs: NOW_UNIX,
  };
}

export function createMockLegacyWindowsReport(): LegacyWindowsReport {
  return {
    system_drive: 'C:',
    entries: [
      {
        name: 'Windows.old',
        path: 'C:\\Windows.old',
        total_bytes: Math.round(14.2 * GB),
        file_count: 68420,
      },
      {
        name: '$Windows.~BT',
        path: 'C:\\$Windows.~BT',
        total_bytes: Math.round(1.1 * GB),
        file_count: 3420,
      },
    ],
    total_bytes: Math.round(15.3 * GB),
  };
}

export function createMockDriverBackups(backupDir: string): DriverBackupEntry[] {
  return [
    {
      name: 'oem12\\sample_audio.inf',
      inf_path: `${backupDir}\\oem12\\sample_audio.inf`,
      backup_dir: `${backupDir}\\oem12`,
      total_bytes: 96 * MB,
      modified_unix_secs: NOW_UNIX - 86400 * 3,
    },
  ];
}

const MOCK_DISK_MAX_SNAPSHOTS = 180;
const MOCK_DISK_AUTO_MIN_COOLDOWN_SECS = 30 * 60;
const MOCK_DISK_AUTO_MIN_ELAPSED_SECS = 6 * 3600;
const MOCK_DISK_AUTO_MIN_DELTA_BYTES = GB;
const MOCK_MIN_TBW_BUDGET_GB = 1;
const MOCK_MAX_TBW_BUDGET_GB = 100_000_000;

function cloneMockValue<T>(value: T): T {
  return JSON.parse(JSON.stringify(value)) as T;
}

function computeMockDeltas(snapshots: DiskHealthSnapshot[]): DiskDeltaInterval[] {
  if (snapshots.length < 2) return [];
  const deltas: DiskDeltaInterval[] = [];
  for (let i = 1; i < snapshots.length; i += 1) {
    const from = snapshots[i - 1];
    const to = snapshots[i];
    const elapsedSecs = Math.max(0, to.recorded_unix_secs - from.recorded_unix_secs);
    const deltaRead =
      from.total_bytes_read !== null &&
      to.total_bytes_read !== null &&
      to.total_bytes_read >= from.total_bytes_read
        ? to.total_bytes_read - from.total_bytes_read
        : null;
    const deltaWritten =
      from.total_bytes_written !== null &&
      to.total_bytes_written !== null &&
      to.total_bytes_written >= from.total_bytes_written
        ? to.total_bytes_written - from.total_bytes_written
        : null;
    const hourlyRate = (delta: number | null): number | null => {
      if (delta === null || elapsedSecs < 60) return null;
      return Math.round((delta * 3600) / elapsedSecs);
    };
    deltas.push({
      from_unix_secs: from.recorded_unix_secs,
      to_unix_secs: to.recorded_unix_secs,
      elapsed_secs: elapsedSecs,
      delta_read_bytes: deltaRead,
      delta_written_bytes: deltaWritten,
      avg_read_bytes_per_hour: hourlyRate(deltaRead),
      avg_written_bytes_per_hour: hourlyRate(deltaWritten),
      end_temperature_celsius: to.temperature_celsius,
      manual: to.manual,
      note: to.note,
    });
  }
  return deltas;
}

const mockNvmeSeedReadBytes = Math.round(18.4 * TB_DECIMAL);
const mockNvmeSeedWrittenBytes = Math.round(12.0 * TB_DECIMAL);

const mockNvmeSnapshots: DiskHealthSnapshot[] = [
  {
    recorded_unix_secs: NOW_UNIX - 2 * 86400,
    total_bytes_read: mockNvmeSeedReadBytes - 86 * GB,
    total_bytes_written: mockNvmeSeedWrittenBytes - 52 * GB,
    temperature_celsius: 39,
    health_percent: 95,
    power_on_hours: 1792,
    manual: false,
    note: null,
  },
  {
    recorded_unix_secs: NOW_UNIX - 86400,
    total_bytes_read: mockNvmeSeedReadBytes - 41 * GB,
    total_bytes_written: mockNvmeSeedWrittenBytes - 24 * GB,
    temperature_celsius: 40,
    health_percent: 94,
    power_on_hours: 1816,
    manual: false,
    note: '每日自动快照',
  },
  {
    recorded_unix_secs: NOW_UNIX - 7200,
    total_bytes_read: mockNvmeSeedReadBytes - 3 * GB,
    total_bytes_written: mockNvmeSeedWrittenBytes - 2 * GB,
    temperature_celsius: 41,
    health_percent: 94,
    power_on_hours: 1840,
    manual: true,
    note: '手动基线快照',
  },
];

const mockSataSnapshots: DiskHealthSnapshot[] = [
  {
    recorded_unix_secs: NOW_UNIX - 129600,
    total_bytes_read: null,
    total_bytes_written: null,
    temperature_celsius: 35,
    health_percent: null,
    power_on_hours: 4180,
    manual: false,
    note: null,
  },
  {
    recorded_unix_secs: NOW_UNIX - 43200,
    total_bytes_read: null,
    total_bytes_written: null,
    temperature_celsius: 36,
    health_percent: null,
    power_on_hours: 4210,
    manual: true,
    note: '更换数据线后复检',
  },
];

const mockDiskLedgerState: DiskHealthLedgerView = {
  schema_version: 1,
  disks: [
    {
      disk_uid: 'nvme-sn-sample-nvme-0001',
      model: 'Sample NVMe SSD 1TB',
      tbw_budget_gb: 600000,
      snapshots: mockNvmeSnapshots,
      deltas: computeMockDeltas(mockNvmeSnapshots),
    },
    {
      disk_uid: 'sata-sn-sample-sata-0002',
      model: 'Sample SATA SSD 2TB',
      tbw_budget_gb: null,
      snapshots: mockSataSnapshots,
      deltas: computeMockDeltas(mockSataSnapshots),
    },
  ],
};

function diskHasSnapshotMetric(disk: PhysicalDiskHealth): boolean {
  return (
    disk.total_bytes_read !== null ||
    disk.total_bytes_written !== null ||
    disk.temperature_celsius !== null ||
    disk.health_percent !== null ||
    disk.power_on_hours !== null
  );
}

function mockByteChangeAtLeast(
  current: number | null,
  previous: number | null,
  minDelta: number,
): boolean {
  if (current === null || previous === null) return false;
  return current - previous >= minDelta;
}

function sanitizeMockDiskNote(note: string | null): string | null {
  if (note === null) return null;
  const cleaned = note
    .replace(/[\u0000-\u001F\u007F]+/g, ' ')
    .trim()
    .slice(0, 60);
  return cleaned.length > 0 ? cleaned : null;
}

export function createMockDiskHealthLedgerView(): DiskHealthLedgerView {
  return cloneMockValue(mockDiskLedgerState);
}

export function createMockDiskHealthSyncResult(
  manual: boolean,
  note: string | null,
): DiskHealthSyncResult {
  const report = createMockDiskHealthReport();
  const recordedUnixSecs = Math.floor(Date.now() / 1000);
  const cleanedNote = sanitizeMockDiskNote(note);

  for (const disk of report.disks) {
    if (disk.telemetry_status !== 'ok' || !diskHasSnapshotMetric(disk)) continue;
    const uid = disk.disk_uid.trim() || `mock-${disk.bus_type}-${disk.model}`;
    let record = mockDiskLedgerState.disks.find((item) => item.disk_uid === uid);
    if (!record) {
      record = {
        disk_uid: uid,
        model: disk.model,
        tbw_budget_gb: null,
        snapshots: [],
        deltas: [],
      };
      mockDiskLedgerState.disks.push(record);
    }

    if (!manual) {
      const last = record.snapshots[record.snapshots.length - 1];
      if (last) {
        const elapsed = Math.max(0, recordedUnixSecs - last.recorded_unix_secs);
        if (elapsed < MOCK_DISK_AUTO_MIN_COOLDOWN_SECS) {
          continue;
        }
        const readChanged = mockByteChangeAtLeast(
          disk.total_bytes_read,
          last.total_bytes_read,
          MOCK_DISK_AUTO_MIN_DELTA_BYTES,
        );
        const writeChanged = mockByteChangeAtLeast(
          disk.total_bytes_written,
          last.total_bytes_written,
          MOCK_DISK_AUTO_MIN_DELTA_BYTES,
        );
        if (elapsed < MOCK_DISK_AUTO_MIN_ELAPSED_SECS && !readChanged && !writeChanged) {
          continue;
        }
      }
    }

    record.model = disk.model;
    record.snapshots.push({
      recorded_unix_secs: recordedUnixSecs,
      total_bytes_read: disk.total_bytes_read,
      total_bytes_written: disk.total_bytes_written,
      temperature_celsius: disk.temperature_celsius,
      health_percent: disk.health_percent,
      power_on_hours: disk.power_on_hours,
      manual,
      note: cleanedNote,
    });
    if (record.snapshots.length > MOCK_DISK_MAX_SNAPSHOTS) {
      record.snapshots.splice(0, record.snapshots.length - MOCK_DISK_MAX_SNAPSHOTS);
    }
    record.deltas = computeMockDeltas(record.snapshots);
  }

  return {
    report,
    ledger: cloneMockValue(mockDiskLedgerState),
  };
}

export function updateMockDiskTbwBudget(
  diskUid: string,
  model: string,
  tbwBudgetGb: number | null,
): DiskHealthLedgerView {
  if (
    tbwBudgetGb !== null &&
    (!Number.isInteger(tbwBudgetGb) ||
      tbwBudgetGb < MOCK_MIN_TBW_BUDGET_GB ||
      tbwBudgetGb > MOCK_MAX_TBW_BUDGET_GB)
  ) {
    throw new Error(
      `写入寿命预算（TBW）需在 ${MOCK_MIN_TBW_BUDGET_GB} 至 100,000,000 GB（最高 100,000 TB）之间`,
    );
  }
  const uid = diskUid.trim();
  if (uid.length > 0) {
    const trimmedModel = model.trim();
    let record = mockDiskLedgerState.disks.find((item) => item.disk_uid === uid);
    if (!record) {
      record = {
        disk_uid: uid,
        model: trimmedModel,
        tbw_budget_gb: tbwBudgetGb,
        snapshots: [],
        deltas: [],
      };
      mockDiskLedgerState.disks.push(record);
    } else {
      record.tbw_budget_gb = tbwBudgetGb;
      if (trimmedModel.length > 0) record.model = trimmedModel;
    }
  }
  return cloneMockValue(mockDiskLedgerState);
}

const MOCK_DISK_BUS_LABELS: Record<PhysicalDiskHealth['bus_type'], string> = {
  nvme: 'NVMe',
  sata: 'SATA',
  sas: 'SAS',
  usb: 'USB',
  raid: 'RAID',
  unknown: '未知',
};

const MOCK_DISK_STATUS_LABELS: Record<PhysicalDiskHealth['telemetry_status'], string> = {
  ok: '正常',
  permission_denied: '需要管理员权限',
  unsupported_controller: '控制器不支持',
  read_error: '读取失败',
};

const MOCK_DISK_HEALTH_LABELS: Record<PhysicalDiskHealth['health_level'], string> = {
  healthy: '健康',
  warning: '警告',
  critical: '严重',
  unknown: '未知',
};

const MOCK_SMART_STATUS_LABELS: Record<SmartAttributeRow['status'], string> = {
  ok: '正常',
  warning: '警告',
  critical: '严重',
  unknown: '未知',
};

export function createMockDiskHealthTextReport(
  disk: PhysicalDiskHealth,
  tbwBudgetGb: number | null,
): string {
  const lines: string[] = [];
  lines.push('=== RCleaner 磁盘健康诊断报告 ===');
  lines.push(`磁盘编号: PhysicalDrive${disk.disk_index}`);
  if (disk.disk_uid.trim().length > 0) {
    lines.push(`稳定标识: ${disk.disk_uid}`);
  }
  lines.push(`型号: ${disk.model}`);
  lines.push(`接口总线: ${MOCK_DISK_BUS_LABELS[disk.bus_type]}`);
  lines.push(`容量: ${formatBytes(disk.capacity_bytes)}`);
  if (disk.drive_letters.length > 0) {
    lines.push(`关联盘符: ${disk.drive_letters.join(', ')}`);
  }
  if (disk.firmware_revision !== null) {
    lines.push(`固件版本: ${disk.firmware_revision}`);
  }
  lines.push(`采集状态: ${MOCK_DISK_STATUS_LABELS[disk.telemetry_status]}`);
  lines.push(`健康评级: ${MOCK_DISK_HEALTH_LABELS[disk.health_level]}`);
  if (disk.telemetry_note !== null) {
    lines.push(`说明: ${disk.telemetry_note}`);
  }

  lines.push('');
  lines.push('[核心指标]');
  if (disk.health_percent !== null) {
    lines.push(`健康度: ${disk.health_percent}%`);
  }
  if (disk.percentage_used !== null) {
    lines.push(`已用寿命: ${disk.percentage_used}%`);
  }
  if (disk.available_spare_percent !== null) {
    if (disk.available_spare_threshold_percent !== null) {
      lines.push(
        `可用备用块: ${disk.available_spare_percent}%（阈值 ${disk.available_spare_threshold_percent}%）`,
      );
    } else {
      lines.push(`可用备用块: ${disk.available_spare_percent}%`);
    }
  }
  if (disk.temperature_celsius !== null) {
    lines.push(`当前温度: ${disk.temperature_celsius} °C`);
  }
  if (disk.total_bytes_read !== null) {
    lines.push(`累计读取: ${formatDecimalBytesMock(disk.total_bytes_read)}`);
  }
  if (disk.total_bytes_written !== null) {
    lines.push(`累计写入: ${formatDecimalBytesMock(disk.total_bytes_written)}`);
  }
  if (tbwBudgetGb !== null && tbwBudgetGb > 0) {
    if (disk.total_bytes_written !== null) {
      const pct = (disk.total_bytes_written / (tbwBudgetGb * 1_000_000_000)) * 100;
      lines.push(
        `TBW 预算进度（十进制 GB）: ${pct.toFixed(2)}%（预算 ${tbwBudgetGb} GB）`,
      );
    } else {
      lines.push(`TBW 预算（十进制 GB）: ${tbwBudgetGb} GB`);
    }
  }
  if (disk.power_on_hours !== null) {
    lines.push(`通电时长: ${disk.power_on_hours} 小时`);
  }
  if (disk.power_cycles !== null) {
    lines.push(`通电周期: ${disk.power_cycles} 次`);
  }
  if (disk.unsafe_shutdowns !== null) {
    lines.push(`异常断电: ${disk.unsafe_shutdowns} 次`);
  }
  if (disk.media_errors !== null) {
    lines.push(`介质错误: ${disk.media_errors}`);
  }
  if (disk.error_log_entries !== null) {
    lines.push(`错误日志条数: ${disk.error_log_entries}`);
  }
  if (disk.reallocated_sectors !== null) {
    lines.push(`重新映射扇区: ${disk.reallocated_sectors}`);
  }
  if (disk.pending_sectors !== null) {
    lines.push(`当前待处理扇区: ${disk.pending_sectors}`);
  }
  if (disk.uncorrectable_sectors !== null) {
    lines.push(`脱机不可纠正扇区: ${disk.uncorrectable_sectors}`);
  }

  if (disk.nvme_extended !== null) {
    const ext = disk.nvme_extended;
    lines.push('');
    lines.push('[NVMe 扩展健康指标]');
    lines.push(`主机读命令数: ${ext.host_read_commands}`);
    lines.push(`主机写命令数: ${ext.host_write_commands}`);
    lines.push(`控制器繁忙时长: ${ext.controller_busy_minutes} 分钟`);
    lines.push(
      `高温警告/严重时长: ${ext.warning_temp_time_minutes} / ${ext.critical_temp_time_minutes} 分钟`,
    );
    if (ext.temperature_sensors_celsius.length > 0) {
      lines.push(
        `传感器温度: ${ext.temperature_sensors_celsius.map((t) => `${t} °C`).join(', ')}`,
      );
    }
    lines.push(
      `热管理 T1/T2 次数: ${ext.thermal_mgmt_t1_count} / ${ext.thermal_mgmt_t2_count}，时长: ${ext.thermal_mgmt_t1_seconds} / ${ext.thermal_mgmt_t2_seconds} 秒`,
    );
  }

  if (disk.smart_attributes.length > 0) {
    lines.push('');
    lines.push('[S.M.A.R.T. 属性详表]');
    lines.push('ID     名称                       当前  最差  阈值  原始值(Hex/Dec)           状态');
    for (const row of disk.smart_attributes) {
      const threshold = row.threshold !== null ? String(row.threshold) : '-';
      lines.push(
        `${row.id_hex.padEnd(6)} ${row.name.padEnd(24)} ${String(row.current).padStart(4)}  ${String(row.worst).padStart(4)}  ${threshold.padStart(4)}  0x${row.raw_hex} (${row.raw_value})  ${MOCK_SMART_STATUS_LABELS[row.status]}`,
      );
    }
  }

  return `${lines.join('\n')}\n`;
}

export function createMockCachedWinSxSAnalysis(): WinSxSAnalysisReport | null {
  return null;
}
