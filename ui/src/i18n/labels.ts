// Centralized plain-Chinese UI dictionary (zero engineering jargon in primary views).

import type {
  ContextMenuHiveScope,
  ContextMenuScope,
  DeepFileLeftoverKind,
  DeepRegistryLeftoverKind,
  DeleteStrategy,
  DiskFallbackKind,
  FileCleanOutcomeKind,
  HealthCategory,
  ImpactLevel,
  InstallerType,
  LeftoverConfidence,
  LeftoverEvidenceKind,
  LeftoverKind,
  NavRoute,
  ProgressStage,
  RegistryScanScope,
  ServiceStartType,
  SleepingSource,
  StartupSourceKind,
  StorageMode,
} from '../api/types';

export const CONTEXT_MENU_SCOPE_LABELS: Record<ContextMenuScope, string> = {
  file: '文件',
  directory: '目录',
  folder: '文件夹',
  directory_background: '文件夹背景',
  desktop_background: '桌面背景',
  drive: '驱动器',
  all_filesystem_objects: '全部文件与目录',
};

export const CONTEXT_MENU_HIVE_LABELS: Record<ContextMenuHiveScope, string> = {
  user: '当前用户',
  machine: '所有用户',
  both: '系统与用户',
};

export const TRIGGER_KIND_LABELS: Record<string, string> = {
  NullFile: '空文件',
  FileName: '模板文件',
  Data: '预置内容',
  Command: '自定义命令',
  Handler: '扩展处理程序',
  Directory: '文件夹模板',
};

export const DISABLE_REASON_LABELS: Record<string, string> = {
  ProgrammaticAccessOnly: '仅限程序调用（已隐藏）',
  LegacyDisable: '传统方式停用',
  '系统默认隐藏': '系统默认隐藏',
  '系统默认隐藏（只读门控）': '系统默认隐藏',
  '位于禁用容器': '已移至停用分组',
  'CLSID 已前置减号禁用': '已标记停用',
};

export const MEMORY_REGION_LABELS: Record<string, string> = {
  working_set: '工作集',
  system_file_cache: '系统文件缓存',
  modified_page_list: '已修改页面列表',
  standby_list: '待机列表',
  standby_list_low: '低优先级待机列表',
  modified_file_cache: '已修改文件缓存',
  registry_cache: '注册表缓存',
  combine_memory_lists: '合并内存列表',
};

export const NAV_LABELS: Record<NavRoute, string> = {
  health: '一键体检',
  custom_clean: '自定义清理',
  optimizer: '性能优化',
  memory: '内存清理',
  startup: '启动项管理',
  disk: '磁盘空间分析',
  disk_health: '磁盘健康',
  duplicates: '重复文件查找',
  uninstaller: '卸载程序',
  context_menu: '右键菜单',
  updater: '软件更新',
  system_tools: '系统瘦身',
  settings: '设置与关于',
};

export const ROUTE_TITLES: Record<NavRoute, string> = {
  health: '一键体检',
  custom_clean: '自定义清理',
  optimizer: '性能优化',
  memory: '内存清理',
  startup: '启动项管理',
  disk: '磁盘空间分析',
  disk_health: '磁盘健康',
  duplicates: '重复文件查找',
  uninstaller: '卸载程序',
  context_menu: '右键菜单',
  updater: '软件更新',
  system_tools: '系统瘦身',
  settings: '设置与关于',
};

export const STORAGE_MODE_LABELS: Record<StorageMode, string> = {
  portable: '便携版',
  standard: '标准版',
};

export const HEALTH_CATEGORY_LABELS: Record<HealthCategory, string> = {
  junk_cleanup: '系统垃圾',
  social_cleanup: '社交专清',
  ai_cache_cleanup: 'AI 缓存',
  browser_extension: '浏览器扩展',
  startup_optimization: '开机启动项',
  process_snapshot: '资源占用',
  system_maintenance: '系统维护',
  software_update: '软件更新',
};

export const DELETE_STRATEGY_LABELS: Record<DeleteStrategy, string> = {
  recycle_bin: '移入回收站',
  dry_run: '仅预览（不删除）',
  permanent: '彻底删除',
};

export const CLEAN_OUTCOME_LABELS: Record<FileCleanOutcomeKind, string> = {
  deleted: '已清理',
  not_immediately_completed: '文件占用，暂未清理',
  skipped_protected: '已保护跳过',
  failed: '清理失败',
};

export const STAGE_LABELS: Record<ProgressStage, string> = {
  cleaner_scan: '正在扫描垃圾与临时文件',
  cleaner_execute: '正在安全清理所选文件',
  registry_orphan_scan: '正在检查失效的注册表记录',
  registry_orphan_clean: '正在备份并清理失效记录',
  duplicate_walk: '正在扫描目录中的文件',
  duplicate_partial_hash: '正在快速比对文件特征',
  duplicate_full_hash: '正在精确校验文件内容',
  social_scan: '正在扫描社交软件缓存',
  ai_storage_scan: '正在分析 AI 工具与模型占用',
  disk_mft_scan: '正在高速分析磁盘空间',
  disk_fast_walk: '正在扫描目录与文件占用',
  system_tools_scan: '正在检测系统瘦身项目',
  win_get_batch_upgrade: '正在逐个升级所选软件',
  health_check: '正在汇总体检结果',
};

export const IMPACT_LEVEL_LABELS: Record<ImpactLevel, string> = {
  high: '高影响',
  medium: '中影响',
  low: '低影响',
};

export const STARTUP_SOURCE_LABELS: Record<StartupSourceKind, string> = {
  registry_run: '开机自启',
  registry_run_once: '一次性自启',
  startup_folder: '启动文件夹',
  scheduled_task: '计划任务',
  service: '后台服务',
  shell_context_menu: '右键菜单',
};

export const REGISTRY_SCOPE_OPTIONS: Array<{
  id: RegistryScanScope;
  label: string;
  desc: string;
}> = [
  {
    id: 'mui_cache',
    label: '应用显示名缓存',
    desc: '已卸载软件留下的名称显示记录，可安全清理',
  },
  {
    id: 'app_paths',
    label: '程序快捷路径',
    desc: '指向已删除软件的快捷运行记录',
  },
  {
    id: 'shared_dlls',
    label: '共享组件引用',
    desc: '已不存在的共享组件计数记录，建议确认后清理',
  },
];

export const INSTALLER_TYPE_LABELS: Record<InstallerType, string> = {
  msi: 'Windows 安装程序',
  inno_setup: 'Inno Setup 安装包',
  nsis: 'NSIS 安装包',
  burn: 'WiX 捆绑安装包',
  squirrel: 'Squirrel 安装包',
  install_shield: 'InstallShield 安装包',
  seven_zip_sfx: '7-Zip 自解压包',
  unknown: '常规卸载程序',
};

export const LEFTOVER_KIND_LABELS: Record<LeftoverKind, string> = {
  install_directory: '程序安装目录',
  app_cache: '临时缓存目录',
  user_config: '个人配置目录',
  user_documents: '个人文档目录',
};

export const EVIDENCE_KIND_LABELS: Record<LeftoverEvidenceKind, string> = {
  install_location: '匹配安装目录',
  inferred_install_dir: '推断安装目录',
  broken_shortcut: '失效快捷方式',
  publisher_and_app: '发行商与应用名',
  app_name_match: '应用名称匹配',
  uninstall_registry: '卸载注册表项',
  startup_run: '开机自启记录',
  app_paths: '程序快捷路径',
  mui_cache: '显示名缓存',
  app_compat: '兼容性记录',
};

export const SLEEPING_SOURCE_LABELS: Record<SleepingSource, string> = {
  r_cleaner: '已暂停后台',
  external: '系统或外部已停用',
};

export const LEFTOVER_CONFIDENCE_LABELS: Record<LeftoverConfidence, string> = {
  very_high: '高度确定',
  high: '可能残留',
  questionable: '待确认',
  low: '需谨慎核对',
};

export const DEEP_FILE_LEFTOVER_KIND_LABELS: Record<DeepFileLeftoverKind, string> = {
  install_dir: '安装目录残留',
  app_data_cache: '应用临时缓存',
  app_data_config: '应用配置目录',
  program_data: '公共数据目录',
  broken_shortcut: '失效快捷方式',
  empty_dir: '空残留目录',
};

export const DEEP_REG_LEFTOVER_KIND_LABELS: Record<DeepRegistryLeftoverKind, string> = {
  uninstall_key: '卸载信息残留',
  software_key: '软件配置键',
  run_entry: '自启残留项',
  app_path: '快捷路径记录',
  mui_cache: '显示名缓存',
  app_compat: '兼容性记录',
};

export function formatServiceStartTypePlain(st: ServiceStartType | null): string {
  if (!st) {
    return '—';
  }
  if (typeof st === 'object' && 'unknown' in st) {
    return '其他模式';
  }
  switch (st) {
    case 'boot':
      return '随系统引导';
    case 'system':
      return '系统核心';
    case 'automatic':
      return '自动运行';
    case 'automatic_delayed':
      return '延迟自动运行';
    case 'manual':
      return '按需启动';
    case 'disabled':
      return '已停用';
  }
}

/** Fallback friendly display name cleaner for raw startup/service/shortcut names. */
export function formatFriendlyAppName(raw: string): string {
  let s = raw.trim();
  if (!s) return '未知应用';
  const low = s.toLowerCase();
  for (const prefix of ['electron.app.', 'com.squirrel.']) {
    if (low.startsWith(prefix) && s.length > prefix.length) {
      s = s.slice(prefix.length).trim();
      break;
    }
  }
  const lowAfter = s.toLowerCase();
  for (const suffix of ['.lnk', '.bat', '.cmd', '.vbs', '.msc', '.exe']) {
    if (lowAfter.endsWith(suffix) && s.length > suffix.length) {
      s = s.slice(0, s.length - suffix.length).trim();
      break;
    }
  }
  if (!s.includes(' ') && /[a-z][A-Z]/.test(s)) {
    const lowS = s.toLowerCase();
    const serviceSuffixes = [
      'elevationservice',
      'service',
      'updater',
      'helper',
      'daemon',
      'agent',
      'monitor',
      'broker',
      'task',
    ];
    if (serviceSuffixes.some((sfx) => lowS.endsWith(sfx) && lowS.length > sfx.length)) {
      s = s
        .replace(/([a-z0-9])([A-Z])/g, '$1 $2')
        .replace(/([A-Z]+)([A-Z][a-z])/g, '$1 $2')
        .trim();
    }
  }
  return s || raw.trim();
}

export function formatDiskFallbackReason(
  kind: DiskFallbackKind | null | undefined,
  reason: string,
): string {
  if (kind === 'permission_denied') {
    return '当前为普通权限模式，已自动使用常规扫描；如需更快读取全盘索引，请以管理员身份运行。';
  }
  if (kind === 'not_ntfs') {
    return '目标分区不是 NTFS 文件系统，已自动使用常规扫描。';
  }
  if (kind === 'subdirectory') {
    return '当前分析的是子目录，已自动使用常规扫描。';
  }
  if (kind === 'mft_cross_check') {
    return '高速索引结果与目录校验存在差异，已自动切换为常规扫描以确保结果准确。';
  }
  if (kind === 'mft_error') {
    return '高速索引扫描未能完成，已自动切换为常规扫描。';
  }
  const low = reason.trim().toLowerCase();
  if (
    low.includes('elevation') ||
    low.includes('admin') ||
    low.includes('privilege') ||
    low.includes('access is denied') ||
    low.includes('permission')
  ) {
    return '当前为普通权限模式，已自动使用常规扫描；如需更快读取全盘索引，请以管理员身份运行。';
  }
  if (low.includes('ntfs') || low.includes('filesystem') || low.includes('file system')) {
    return '目标分区不是 NTFS 文件系统，已自动使用常规扫描。';
  }
  if (low.includes('subdirectory') || low.includes('not a volume') || low.includes('root')) {
    return '当前分析的是子目录，已自动使用常规扫描。';
  }
  if (low.includes('cross') || low.includes('mismatch') || low.includes('verify')) {
    return '高速索引结果与目录校验存在差异，已自动切换为常规扫描以确保结果准确。';
  }
  if (low.includes('mft') || low.includes('error') || low.includes('fail')) {
    return '高速索引扫描未能完成，已自动切换为常规扫描。';
  }
  return '已自动切换为常规目录扫描模式。';
}

const RAW_TECH_DETAIL_RE =
  /\b(?:Win32|NTSTATUS|HRESULT|IOCTL|CreateFileW|DeviceIoControl|RegOpenKeyExW|RegCreateKeyExW|RegSetValueExW|RegDeleteTreeW|RegDeleteValueW|OpenServiceW|ChangeServiceConfigW|ShellExecuteW|E_FAIL|E_ACCESSDENIED|ERROR_[A-Z0-9_]+|STATUS_[A-Z0-9_]+|os error \d+|exit code|stderr|stdout|reparse|symlink|junction)\b|\b0x[0-9a-f]{4,}\b|\\\\\.\\|错误码\s*\d+|退出码\s*-?\d+|\bat\s+[\w.$<>]+\s*\(|panicked at|stack backtrace/i;

/** Filters low-level technical error details into safe, plain-Chinese text for end users. */
export function sanitizeUserDetail(
  raw: string | null | undefined,
  fallback = '操作未能完成，请稍后重试',
): string {
  const trimmed = (raw ?? '').replace(/\s+/g, ' ').trim();
  if (!trimmed) return '';
  const hasChinese = /[\u4e00-\u9fff]/.test(trimmed);
  if (hasChinese && !RAW_TECH_DETAIL_RE.test(trimmed)) {
    return trimmed;
  }
  const low = trimmed.toLowerCase();
  if (
    /access is denied|permission denied|privilege|elevation|0x80070005|0x800702e4|0xc0000061|0xc0000022|error 5\b|错误码\s*5\b|错误码\s*740\b|权限不足|拒绝访问|管理员/.test(
      low,
    )
  ) {
    return '权限不足，请以管理员身份运行后重试';
  }
  if (/reparse|symlink|junction|符号链接/.test(low)) {
    return '检测到快捷链接或特殊系统映射，已安全跳过';
  }
  if (/cloud|placeholder|offline|recall/.test(low)) {
    return '检测到云端未下载文件，已安全跳过';
  }
  if (
    /sharing violation|being used by another process|locked|error 32\b|error 33\b|错误码\s*32\b|错误码\s*33\b|占用/.test(
      low,
    )
  ) {
    return '文件正被其他程序占用，请关闭相关程序后再试';
  }
  if (/protected|unsafe path|受保护|禁止删除/.test(low)) {
    return '属于系统受保护项目，已安全跳过';
  }
  if (
    /not found|cannot find|does not exist|error 2\b|error 3\b|错误码\s*2\b|错误码\s*3\b|不存在/.test(
      low,
    )
  ) {
    return '目标项目已不存在或已被移除';
  }
  if (/not empty|不为空/.test(low)) {
    return '目录内仍有受保护或被占用的文件，暂未移除';
  }
  if (/already exists|error 183\b|已存在/.test(low)) {
    return '目标位置已存在同名项目，已取消操作';
  }
  if (/cancel|已取消/.test(low)) {
    return '操作已取消';
  }
  if (/timeout|timed out|network|connect|dns|ssl|http|超时|网络/.test(low)) {
    return '网络连接异常或请求超时，请检查网络后重试';
  }
  if (/installer|winget|1603|1618|exit code|退出码/.test(low)) {
    return '安装程序未能完成，请关闭正在运行的软件或手动安装后重试';
  }
  if (/no space|disk full|磁盘空间不足/.test(low)) {
    return '磁盘空间不足，请先释放部分空间后再试';
  }
  return fallback;
}

const INTERNAL_RULE_PREFIX_LABELS: Record<string, string> = {
  system: '正在检查系统临时文件…',
  browser: '正在检查浏览器缓存…',
  ai: '正在检查 AI 工具缓存…',
  dev: '正在检查开发工具缓存…',
  game: '正在检查游戏启动器缓存…',
  app: '正在检查桌面应用缓存…',
  social: '正在检查社交软件缓存…',
  disk: '正在分析磁盘空间占用…',
  registry: '正在检查失效注册表记录…',
  optimizer: '正在扫描后台自启项目…',
  uninstaller: '正在扫描软件残留项…',
  winget: '正在检测软件更新…',
  dism: '正在处理系统组件存储…',
};

/** Translates raw device paths or internal task tokens into friendly progress labels. */
export function formatTaskCurrentPath(raw: string | null | undefined): string {
  const trimmed = (raw ?? '').trim();
  if (!trimmed) return '';

  const driveOnlyMatch = trimmed.match(/^\\\\\.\\([a-zA-Z]:)\\?$/);
  if (driveOnlyMatch) {
    return `${driveOnlyMatch[1].toUpperCase()} 盘`;
  }
  const drivePathMatch = trimmed.match(/^\\\\\.\\([a-zA-Z]:)\\(.+)$/);
  if (drivePathMatch) {
    return `${drivePathMatch[1].toUpperCase()}\\${drivePathMatch[2]}`;
  }
  const physicalDriveMatch = trimmed.match(/^\\\\\.\\PhysicalDrive(\d+)$/i);
  if (physicalDriveMatch) {
    return `物理磁盘 ${physicalDriveMatch[1]}`;
  }
  if (trimmed.startsWith('\\\\.\\')) {
    return '正在读取磁盘信息…';
  }

  const low = trimmed.toLowerCase();
  if (low.startsWith('health_check:')) {
    if (low.includes('junk') || low.includes('clean')) {
      return '正在检查系统与浏览器垃圾…';
    }
    if (low.includes('social')) {
      return '正在检查社交软件缓存…';
    }
    if (low.includes('ai')) {
      return '正在检查 AI 工具缓存…';
    }
    if (low.includes('browser')) {
      return '正在扫描浏览器扩展…';
    }
    if (low.includes('startup')) {
      return '正在检查开机自启项目…';
    }
    if (low.includes('system') || low.includes('maintenance')) {
      return '正在检查系统维护项…';
    }
    if (low.includes('update') || low.includes('winget')) {
      return '正在检查软件更新…';
    }
    return '正在汇总体检项目…';
  }

  const hasChinese = /[\u4e00-\u9fff]/.test(trimmed);
  if (!hasChinese) {
    if (RAW_TECH_DETAIL_RE.test(trimmed)) {
      return '正在处理中…';
    }
    const dotPrefixMatch = low.match(/^([a-z]+)\.[a-z0-9_.-]+$/);
    if (dotPrefixMatch) {
      return INTERNAL_RULE_PREFIX_LABELS[dotPrefixMatch[1]] ?? '正在处理中…';
    }
    if (!/[\\/]/.test(trimmed) && /^[a-z][a-z0-9]*[_:][a-z0-9_:-]+$/i.test(trimmed)) {
      return '正在处理中…';
    }
  } else if (RAW_TECH_DETAIL_RE.test(trimmed)) {
    return '正在处理中…';
  }

  return trimmed;
}

/** Maps low-level English leftover cleanup error strings into plain Chinese reasons. */
export function formatLeftoverFailureReason(raw: string): string {
  if (
    /[\u4e00-\u9fff]/.test(raw) &&
    !/access is denied|reparse|sharing violation|protected target|being used by another process|Win32|NTSTATUS|HRESULT|0x[0-9a-f]{4,}|\\\\\.\\|错误码\s*\d+/i.test(
      raw,
    )
  ) {
    return raw;
  }
  const low = raw.toLowerCase();
  if (
    low.includes('disallowed reparse point') ||
    low.includes('reparse point') ||
    low.includes('symlink')
  ) {
    return '检测到快捷链接或特殊系统映射，已安全跳过';
  }
  if (low.includes('access is denied') || low.includes('permission denied') || low.includes('error 5')) {
    return '权限不足，请以管理员身份运行后再试';
  }
  if (low.includes('sharing violation') || low.includes('being used by another process') || low.includes('locked')) {
    return '文件正被其他程序占用，请关闭相关程序后再试';
  }
  if (low.includes('protected target') || low.includes('protected path') || low.includes('unsafe path')) {
    return '属于系统受保护位置，已禁止删除';
  }
  if (low.includes('not found') || low.includes('cannot find the file') || low.includes('cannot find the path')) {
    return '目标已不存在或已被移除';
  }
  if (low.includes('directory is not empty')) {
    return '目录内仍有受保护或被占用的文件，未能移除';
  }
  return '未能完成移除，可能正被占用或权限不足';
}
