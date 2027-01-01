# 贡献指南 / Contributing Guide

感谢关注并愿意为 **RCleaner** 做出贡献！请在提交 Issue 或 Pull Request 前阅读以下约定。

## 开发环境

- **操作系统**：Windows 10 / Windows 11（64 位）
- **Rust 工具链**：稳定版（`x86_64-pc-windows-msvc`）与 Visual Studio Build Tools（MSVC C++ 生成工具）
- **前端环境**：Node.js 22+（最低 20+）与 npm
- **运行依赖**：Microsoft Edge WebView2 Runtime

> **本地环境提示**：请勿将个人机器的 `.cargo/config.toml`（例如本地镜像源或私有路径配置）提交到仓库。

## 目录分工

- `crates/rcleaner_core/`：纯 Rust + Win32 原生核心库（规则引擎、安全校验、NTFS `$MFT`、BLAKE3、S.M.A.R.T.、卸载与右键菜单、DISM/WinGet、双模式存储）
- `src-tauri/`：Tauri v2 桌面宿主（IPC 命令、双轨并发与取消令牌、单实例、托盘、按需免 UAC、`winhttp.dll` 更新检查）
- `ui/`：React 19 + TypeScript + Tailwind CSS v4 前端（非 Tauri 环境下自动使用内置演示数据）

## 本地验证门禁

提交 Pull Request 前，请在仓库根目录执行并确认全部通过：

```powershell
# 1. 类型检查
npx --prefix ui tsc --noEmit -p ui/tsconfig.json

# 2. 前端构建
npm --prefix ui run build

# 3. Rust 静态检查（零警告）
cargo clippy --workspace --all-targets -- -D warnings

# 4. 工作区测试
cargo test --workspace
```

如改动涉及界面交互或安全边界，请在 PR 描述中补充对应的手动验证步骤与 Windows 版本。

## 安全红线

RCleaner 直接面对用户的本地文件、注册表与系统组件，任何涉及修改或删除的改动必须遵守以下底线：

1. **回收站优先**：文件清理默认移入 Windows 回收站，并提供仅预览（Dry-Run）路径。
2. **禁止无备份破坏性操作**：修改或删除注册表项前必须导出可回滚的 UTF-16LE `.reg` 备份；旧驱动清理必须先导出备份。
3. **路径与重解析点校验**：扫描与执行前校验符号链接、目录联接、云端占位符、受保护系统路径与 Windows Update 活跃状态。
4. **核心个人数据保护**：聊天记录数据库、浏览器凭证与本地 AI 模型权重默认只读保护，不得纳入一键清理或全选。
5. **最小权限与零遥测**：新增 IPC 能力优先复用现有最小权限集；严禁引入广告、账号体系、遥测上报或后台常驻服务。
6. **严禁隐私泄漏**：不得在代码、测试、文档、截图或提交记录中留下个人用户名、绝对路径、邮箱、真实硬件型号/序列号或 `.cargo/config.toml`。

## 协议与商标约定

- 本项目采用 [GNU General Public License v3.0（GPL-3.0-only）](LICENSE) 开源协议；向本仓库提交贡献即表示你同意你的代码在 `GPL-3.0-only` 下分发。
- 名称与视觉标识的使用范围请参见 [TRADEMARK.md](TRADEMARK.md)。
