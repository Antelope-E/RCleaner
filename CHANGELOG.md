# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [1.0.1] - 2027-01-02

### 优化与修复 / Changed & Fixed

- **体验与文案优化**：全栈统一界面提示、进度反馈与错误说明措辞，消除底层技术术语、英文原始错误码及控制台原文直出；全仓统一「普通权限 / 管理员模式 / 下次自动以管理员身份运行」表述。
- **文档与视觉资产校准**：润色中英文 README 普通用户章节并补充 LINUX DO 社区致谢；修正内置演示数据的体积汇总与百分比口径，重生成磁盘空间分析、磁盘健康、首页浅深对比图及无框大 Logo 社交分享图。
- **底层细节微调**：优化 Windows 11 右键菜单样式切换与部分核心模块的错误提示归类，新增对应单元测试覆盖（全仓 299 项测试通过）。

## [1.0.0] - 2027-01-01

### 新增功能 / Added

- **一键体检与 36 条声明式清理规则 / Health Check & 36 Declarative Rules**：统一聚合清理、启动项、资源占用、系统维护与更新状态；内置规则库 `default_rules.json` 包含 **36 条**声明式清理规则（25 条默认启用、11 条默认关闭），覆盖系统与服务临时目录、Windows Update 与传递优化缓存、显卡着色器、Explorer 缩略图/图标缓存、Defender 可重建缓存、系统级与用户级 WER 报告、NVIDIA 历史驱动包、IE Web 缓存、转储与更新诊断日志、主流与区域 Chromium 浏览器缓存、IDE/开发与游戏启动器缓存、桌面通讯/音乐客户端缓存及 AI/开发包缓存（Hugging Face、PyTorch、Ollama、pip、uv、npm/pnpm/Yarn、Cargo），并支持仅预览（Dry-Run）模式、社交专清与失效注册表记录扫描。
- **磁盘空间分析（NTFS `$MFT` 与快照对比）/ Disk Space Analyzer**：内置纯 Rust NTFS `$MFT` 高速扫描引擎与多线程目录回退遍历，支持逐级目录树下钻、大文件定位、回收站直清与多时间点空间快照增量对比。
- **独立磁盘健康（S.M.A.R.T. / NVMe / TBW 台账）/ Standalone Disk Health**：基于纯只读 Win32 IOCTL 获取物理盘 NVMe Health Log 与 SATA S.M.A.R.T. 指标，展示剩余健康度、实时温度、备用块、通电时长与读写总量，支持自定义 TBW 预算进度、**30 分钟自动冷却**的本地增量记录台账及纯文本健康报告导出。
- **卸载程序与深度残留扫描 / Uninstaller & Deep Leftover Scan**：汇总 64/32 位已安装软件，内置基于 PE 节表与 Overlay 尾部的安装器探测（识别 Inno Setup、MSI、NSIS 等常见安装包类型），卸载完成后自动衔接多信号残留扫描（安装目录、缓存/配置目录、失效快捷方式与相关注册表项），并支持失效卸载条目带备份清理。
- **启动项管理与右键菜单管理 / Startup & Context Menu Manager**：统一启停注册表自启项、启动文件夹、计划任务、系统服务与 UWP 应用自启（支持托管快照禁用/恢复与系统关键服务保护）；独立的右键菜单页管理传统壳层与 `New` 新建菜单，支持 Windows 11 经典右键菜单模式一键切换、扩展 `CLSID` 全局阻止与解除恢复，以及重启资源管理器提示流。
- **重复文件查找（BLAKE3 留一保护）/ Duplicate File Finder**：通过“体积分组 → 局部摘要 → 完整 BLAKE3 内容哈希”三阶段精确识别字节级重复文件，支持保留策略选择，并在后端强制执行“每组至少保留 1 份副本”护栏。
- **性能优化与物理内存清理 / Performance Optimizer & Memory Cleaner**：采样高占用进程，支持休眠/唤醒非关键第三方后台应用与场景快照回滚；手动释放工作集、系统文件缓存、待机列表与已修改页面列表，提供仅在进程运行期间生效的阈值自动清理、定时清理与可配置全局热键（默认 `Ctrl+F1`）。
- **软件更新（WinGet）/ Software Updater**：仅在用户手动触发时调用本机官方 `winget.exe` 检测可更新软件并逐项升级，内置多代码页控制台防乱码解码（UTF-8 → `CP_OEMCP` → `CP_ACP`）与版本核对。
- **系统瘦身四大能力与回收站/备份治理 / System Slimming, Recycle Bin & Backup Governance**：
  1. 本地 `pnputil` 旧驱动分析、导出备份清理与恢复（禁用 `/force`）；
  2. Windows Search 索引数据库（`Windows.db` / `Windows.edb`）膨胀检测与回滚安全重建；
  3. 「此电脑」第三方命名空间图标治理（内置系统受保护 `CLSID` 屏蔽与强制 `.reg` 备份）；
  4. 休眠开关、DISM `WinSxS` 组件存储分析/清理、旧版 Windows 安装检测与系统磁盘清理快捷入口。
  同时提供按固定本地卷统计与安全清空回收站能力，以及 `reg_backups`、`driver_backups` 与搜索索引 `.bak` 按天龄清理的备份治理中心。
- **只读版本更新检查与双模式存储 / Read-Only Update Checker & Dual-Mode Storage**：通过零依赖 Windows `winhttp.dll` 按每 24 小时节流只读检查 GitHub Releases（默认开启、可关闭、仅提示不自动下载/安装，外链受仓库 URL 白名单校验）；支持标准模式（`%LOCALAPPDATA%\RCleaner`）与便携模式（`.exe` 同级旁置 `RCleaner.portable.json` 或 `.portable`，数据落盘 `<exe_dir>\data`）。

### 安全与架构 / Security & Architecture

- **双轨并发与免 UAC 首帧无闪烁置前 / Dual-Lane Concurrency & Skip-UAC Handoff**：任务拆分为 `disk_io` 与 `pkg_ops` 两条并发轨道，配合 RAII `CancelToken`、会话级扫描路径白名单与有界目录树缓存；完善单实例互斥交接、按需免 UAC 计划任务（无周期触发器、用户 SID 最小 ACL 校验）以及首帧同步无闪烁置前显示。
- **删除与数据硬保护 / Safety Guardrails**：文件清理默认移入 Windows 回收站并支持 Dry-Run 预览；注册表修改、失效项清理与「此电脑」命名空间调整前强制导出 UTF-16LE `.reg` 备份；聊天记录数据库（微信、QQ/NTQQ、企业微信、飞书、钉钉）、浏览器书签/密码/登录态及本地 AI 模型权重默认只读锁定；全链路校验重解析点、符号链接、云端占位符与 Windows Update 活跃状态。
- **最小权限面 / Minimal Host Surface**：收口并锁定 `90` 个强类型 IPC 命令与 `8` 项最小 Tauri 权限（`capabilities/default.json`），零广告、零账号、零遥测、零后台常驻服务。

### 体验与演示 / Experience

- 切换侧栏页面时保留已完成的一键体检、磁盘空间分析与磁盘健康扫描结果，避免重复扫描或状态丢失。
- 内置非 Tauri 浏览器环境下的零隐私演示回退数据，便于离线审阅与界面验证。
