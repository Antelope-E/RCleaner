<div align="center">
  <img src="ui/src/assets/brand-logo-128.png" width="96" alt="RCleaner Logo" />
  <h1>RCleaner</h1>
  <p>轻量、便携、无广告的 Windows 系统清理与维护工具箱</p>

  <p>
    <strong>简体中文</strong> | <a href="README_EN.md">English</a>
  </p>

  <p>
    <a href="https://github.com/Antelope-E/RCleaner/releases/latest">
      <img src="https://img.shields.io/github/v/release/Antelope-E/RCleaner?style=flat-square&label=release&color=0F766E" alt="Latest Release" />
    </a>
    <a href="LICENSE">
      <img src="https://img.shields.io/badge/license-GPL--3.0--only-0F766E?style=flat-square" alt="License GPL-3.0-only" />
    </a>
    <img src="https://img.shields.io/badge/platform-Windows%2010%20%7C%2011%20x64-0F766E?style=flat-square" alt="Windows 10 | 11 x64" />
    <img src="https://img.shields.io/badge/core-Rust-0F766E?style=flat-square" alt="Rust Core" />
    <img src="https://img.shields.io/badge/shell-Tauri%20v2-0F766E?style=flat-square" alt="Tauri v2" />
  </p>

  <p>
    <a href="#核心功能">核心功能</a> ·
    <a href="#界面预览">界面预览</a> ·
    <a href="#架构概览">架构</a> ·
    <a href="#安全边界与网络行为">安全与网络</a> ·
    <a href="#下载与使用">下载</a> ·
    <a href="#从源码构建">从源码构建</a> ·
    <a href="#已知限制">已知限制</a>
  </p>
</div>

> [!NOTE]
> 当前应用界面为**简体中文**，项目尚未经过独立第三方安全审计。文件清理默认移入 Windows 回收站，并提供仅预览（Dry-Run）模式与自动 `.reg` 备份；在执行系统清理、注册表调整或残留移除前，仍请仔细核对所选项目并提前备份重要数据。

<p align="center">
  <img src="docs/assets/hero-light-dark.png" alt="RCleaner 浅色与深色双主题对比" width="94%" />
</p>

## 为什么做 RCleaner

Windows 长期使用后容易积累临时缓存、失效注册表记录、残留卸载项与冗余右键菜单，但许多传统工具往往伴随弹窗推广、后台常驻或黑盒删除。RCleaner 选择了四条克制的取舍：

- **单文件免安装，支持纯便携**：不依赖安装器即可直接运行；默认保存至 `%LOCALAPPDATA%\RCleaner`，在 `.exe` 同级旁置 `RCleaner.portable.json` 或空文件 `.portable` 即可切换为纯便携模式（全部数据写入 `<exe_dir>\data`）。
- **本地优先，零广告零遥测**：无广告、无账号体系、无遥测上报、无后台常驻服务；内存监控与全局热键仅在应用运行期间生效，退出即停。
- **先预览再动手，全链路可逆**：支持仅预览（Dry-Run）扫描与回收站优先删除；注册表修改、失效项清理与旧驱动移除前自动导出可回滚备份。
- **关键数据硬保护**：聊天记录数据库、浏览器凭证与本地 AI 模型权重默认只读锁定，不会被纳入一键清理或全选操作。

## 核心功能

- **一键体检与 36 条规则自定义清理**：内置 **36 条**声明式清理规则（25 条默认启用、11 条默认关闭），覆盖系统与服务临时目录、Windows Update 与传递优化缓存、显卡着色器、Defender 可重建缓存、主流与区域 Chromium 浏览器缓存、IDE/开发与游戏启动器缓存、桌面通讯/音乐客户端缓存以及 AI/开发包缓存（Hugging Face、PyTorch、Ollama、pip、uv、npm/pnpm/Yarn、Cargo）；同时支持社交专清（微信、QQ/NTQQ、企业微信、飞书、钉钉、Telegram）与失效注册表记录扫描。
- **磁盘空间分析（`$MFT` 与快照对比）**：内置纯 Rust NTFS `$MFT` 高速扫描引擎与多线程目录回退方案，支持逐级目录树下钻、大文件定位、回收站直清与多时间点空间快照增量对比。
- **独立磁盘健康（S.M.A.R.T. / NVMe / TBW 台账）**：基于纯只读 Win32 IOCTL 获取物理盘 NVMe Health Log 与 SATA S.M.A.R.T. 指标，展示剩余健康度、温度、备用块、通电时长与读写总量，支持自定义 TBW 预算进度与 30 分钟自动冷却的本地增量记录台账，并可导出纯文本健康报告。
- **卸载程序与深度残留扫描**：汇总 64/32 位已安装软件并识别 Inno Setup、MSI、NSIS 等常见安装包类型；卸载完成后自动衔接深度残留扫描，涵盖安装目录、缓存/配置目录、失效快捷方式与相关注册表项，并支持失效卸载条目带备份清理。
- **启动项与右键菜单管理**：统一启停注册表自启项、启动文件夹、计划任务、系统服务与 UWP 应用自启（内置系统关键服务保护）；独立的右键菜单页管理传统壳层与 `New` 新建菜单，支持 Windows 11 经典菜单模式一键切换以及 `CLSID` 全局阻止与恢复。
- **重复文件查找（BLAKE3 校验）**：通过“体积分组 → 局部摘要 → 完整 BLAKE3 内容哈希”三阶段精确识别字节级重复文件，支持保留最新/最旧/最短路径策略，并在后端强制执行“每组至少保留 1 份”护栏。

<details>
<summary><strong>展开更多内置工具模块</strong></summary>

- **性能优化**：采样高占用进程，支持将非关键第三方后台应用置入休眠或随时唤醒，并提供应用排除列表与场景快照回滚。
- **物理内存清理与热键**：手动释放工作集、系统文件缓存、待机列表与已修改页面列表；提供仅在进程运行期间生效的阈值自动清理、定时清理与可配置全局热键（默认 `Ctrl+F1`）。
- **软件更新（WinGet）**：仅在用户手动触发时调用本机官方 `winget.exe` 检测可更新软件并逐项静默或交互升级，内置控制台输出多编码防乱码解码。
- **系统瘦身四大能力**：
  1. 旧驱动分析与治理（基于本地 `pnputil`，先导出备份再移除，支持按备份恢复，禁用 `/force`）；
  2. Windows Search 索引数据库（`Windows.db` / `Windows.edb`）膨胀检测与回滚安全重建；
  3. 「此电脑」第三方命名空间图标治理（内置系统受保护 `CLSID` 屏蔽与 mandatory `.reg` 备份）；
  4. 休眠文件开关、DISM `WinSxS` 组件存储分析与清理、旧版 Windows 安装检测及系统磁盘清理快捷入口。
- **备份存储治理与回收站管理**：集中查看与按天龄清理 `reg_backups`、`driver_backups` 及陈旧搜索索引 `.bak` 备份；提供按固定卷统计与安全清空 Windows 回收站能力。

</details>

## 界面预览

> 以下截图均来自内置零隐私演示模式（`mockData.ts`），不含任何个人路径、真实磁盘型号或账号信息。

<table>
  <tr>
    <td align="center" width="50%">
      <img src="docs/assets/screenshot-disk-analyzer.png" alt="磁盘空间分析" /><br />
      <sub><b>磁盘空间分析</b> — NTFS <code>$MFT</code> 高速扫描、目录树下钻与快照对比</sub>
    </td>
    <td align="center" width="50%">
      <img src="docs/assets/screenshot-disk-health.png" alt="磁盘健康" /><br />
      <sub><b>磁盘健康</b> — 物理盘卡片、剩余健康度、TBW 预算与增量台账</sub>
    </td>
  </tr>
  <tr>
    <td align="center" width="50%">
      <img src="docs/assets/screenshot-uninstaller.png" alt="卸载程序" /><br />
      <sub><b>卸载程序</b> — 安装包类型识别、右侧详情与深度残留预览</sub>
    </td>
    <td align="center" width="50%">
      <img src="docs/assets/screenshot-context-menu.png" alt="右键菜单" /><br />
      <sub><b>右键菜单</b> — COM 扩展详情、开关控制与「加入全局阻止」</sub>
    </td>
  </tr>
</table>

## 架构概览

<p align="center">
  <img src="docs/assets/architecture.svg" alt="RCleaner 三层架构图" width="100%" />
</p>

```text
RCleaner/
├── crates/rcleaner_core/     # 纯 Rust + Win32 原生核心（规则、安全守卫、$MFT、BLAKE3、S.M.A.R.T.、DISM/WinGet）
│   └── src/rules/            # 内置 36 条声明式清理规则（default_rules.json）
├── src-tauri/                # Tauri v2 桌面宿主（90 个强类型 IPC 命令、8 项最小权限、双轨并发、免 UAC、winhttp 更新检查）
│   └── capabilities/         # default.json（最小窗口与事件权限清单）
├── ui/                       # React 19 + TypeScript + Tailwind CSS v4 前端（含非 Tauri 演示回退数据）
├── docs/assets/              # 视觉预览图、社交卡片与矢量架构图
└── .github/workflows/        # 单 Job CI 校验（前端构建、clippy、test、静态合规检查）
```

## 安全边界与网络行为

### 安全保护矩阵

| 保护机制 | 实际行为与边界 |
| --- | --- |
| 回收站与仅预览模式 | 文件清理默认调用系统回收站；支持 `dry_run` 仅预览模式验证影响范围 |
| 自动 UTF-16LE `.reg` 备份 | 清理失效注册表项、卸载残留及修改「此电脑」命名空间前强制导出 `.reg` 备份 |
| 核心数据硬保护 | 微信/QQ/NTQQ/企业微信/飞书/钉钉聊天数据库、浏览器书签/密码/登录态及本地 AI 模型权重默认只读锁定，不可全选误删 |
| 路径、重解析点与更新守卫 | 扫描与删除前校验符号链接、目录联接、云端占位符（`OFFLINE` / `RECALL_*`）与 Windows Update 活跃状态；会话级扫描白名单拒绝任意未扫描路径删除 |
| 重复文件留一护栏 | 后端强制每组字节级重复文件至少保留 1 份副本，避免整组误清空 |
| 最小权限与前端隔离 | `90` 个强类型 IPC 命令、`8` 项最小 Tauri 权限（`capabilities/default.json`）、严格 CSP 与 `freezePrototype: true` |

### 完整网络行为表

| 模块 | 是否联网 | 目标与频率 | 行为与可控性 |
| --- | --- | --- | --- |
| 版本更新检查（`updater.rs`） | 默认开启（可关闭） | 启动 3 秒后按每 **24 小时**至多一次节流，通过 Windows `winhttp.dll` 只读 `GET api.github.com/repos/Antelope-E/RCleaner/releases/latest` | 仅读取版本号与发布说明，**绝不自动下载或安装**；外部链接通过仓库 URL 白名单校验；可在「设置与关于」随时关闭（`auto_check_updates`） |
| 软件更新页（`winget.rs`） | 仅手动触发 | 本机官方 `winget.exe` 及其配置的软件源 | 仅在用户主动点击检查或升级时运行，不在后台自动扫描或静默安装 |
| 遥测 / 广告 / 账号 / 云服务 | **从不联网** | 无 | 零广告、零账号体系、零分析上报、零文件上传、零后台常驻服务 |

## 下载与使用

请前往 [GitHub Releases 最新页](https://github.com/Antelope-E/RCleaner/releases/latest) 下载对应版本的发布文件（以下 `<version>` 为版本号占位符）：

| 文件 | 用途 | 备注 |
| --- | --- | --- |
| `RCleaner-v<version>.exe` | Windows 10 / 11（64 位）单文件可执行程序 | 未购买商业 Authenticode 代码签名，首次运行可能触发 Windows SmartScreen 提示 |
| `RCleaner-v<version>.exe.sha256` | 官方 SHA-256 校验值 | 建议运行前核对完整性 |

```powershell
# 下载后核验文件 SHA-256 是否与 Release 页一致
Get-FileHash .\RCleaner-v<version>.exe -Algorithm SHA256
```

**双模式存储**

- **标准模式（默认）**：无需安装，配置、快照、备份与磁盘健康台账默认保存于 `%LOCALAPPDATA%\RCleaner`。
- **纯便携模式**：在 `RCleaner-v<version>.exe` 同级目录放置 `RCleaner.portable.json` 或空文件 `.portable`，启动后自动切换为便携模式，全部数据保存于 `<exe_dir>\data`。

**系统要求与提权提示**

- 操作系统：Windows 10 / Windows 11（64 位），依赖 Microsoft Edge WebView2 Runtime（Windows 11 已内置）。
- 权限说明：普通权限即可完成大部分扫描与日常清理；涉及系统目录、NTFS `$MFT` 直接读取、S.M.A.R.T. 底层信息或系统级修改时，可按需开启管理员运行。
- **请勿在公共下载目录或网盘共享等不可信目录中启用免 UAC 自动提权**，详细安全边界与停用方式请参阅 [SECURITY.md](SECURITY.md)。

## 从源码构建

### 前置环境

- Rust 稳定版（`x86_64-pc-windows-msvc`）与 Visual Studio Build Tools（MSVC C++ 生成工具）
- Node.js 22+（最低 20+）与 npm
- Microsoft Edge WebView2 Runtime

> **Local Environment Note**：切勿将本地 `.cargo/config.toml`（例如私有镜像源或个人路径）提交至仓库。构建对外分发的 Release 二进制时，建议通过环境变量为 `RUSTFLAGS` 传入 `--remap-path-prefix` 以避免在二进制字符串中嵌入本地构建路径。

### 构建与测试命令

```powershell
# 1. 安装前端依赖（锁定版本）
npm --prefix ui ci

# 2. 类型检查并构建前端资源
npm --prefix ui run build

# 3. 运行 Rust 工作区测试
cargo test --workspace

# 4. 编译单文件可执行程序（不打包安装器）
npx --prefix ui tauri build --no-bundle
```

构建完成后，可执行文件位于 `target\release\` 目录。

## 已知限制

- 当前应用界面仅提供简体中文，暂未支持英文 UI 切换。
- 尚未购买商业 Authenticode 代码签名证书，首次启动可能弹出 SmartScreen 提示。
- USB 转接盒、部分 RAID/SAS 阵列或虚拟磁盘可能无法透传原生 NVMe / SATA S.M.A.R.T. 指标，界面会如实降级显示“控制器不支持”。
- 右键菜单管理当前覆盖传统壳层菜单与 `New` 新建模板；Windows 11 现代打包（Sparse/AppX）菜单、`SendTo` 与 `OpenWith` 规划在后续版本评估。
- 磁盘空间分析目前提供目录树下钻、大文件榜与快照对比，暂未内置 Treemap 矩形树图可视化。

## 反馈与安全

- Bug 反馈与功能建议：请前往 [GitHub Issues](https://github.com/Antelope-E/RCleaner/issues)。
- 贡献代码与本地门禁：请参阅 [CONTRIBUTING.md](CONTRIBUTING.md)。
- 版本变更记录：请参阅 [CHANGELOG.md](CHANGELOG.md)。
- 安全漏洞：请勿公开提交 Issue，请通过 [SECURITY.md](SECURITY.md) 所述的 GitHub Security Advisories 私密反馈。

## 开源协议与商标声明

- 本项目基于 [GNU General Public License v3.0（GPL-3.0-only）](LICENSE) 开源。
- 依据 GPLv3 第 7 条 (e) 款，`RCleaner` 名称与官方图标权益保留，详见 [TRADEMARK.md](TRADEMARK.md)。

## 免责声明

RCleaner 按“原样（AS IS）”提供，不附带任何明示或暗示的担保。尽管软件内置回收站删除、仅预览模式、自动 `.reg` 备份、路径校验与关键数据锁定等多重保护机制，请在执行清理、注册表调整、驱动移除或卸载残留清理前仔细核对所选项目并提前备份重要数据。

---

## 社区与致谢

- 感谢 **[LINUX DO](https://linux.do/)** 社区对本项目的讨论、测试反馈与同行评审。
