## 变更类型与摘要 / Summary

请简明描述本次 Pull Request 的修改内容与动机：

- [ ] 新功能（feat）
- [ ] 问题修复（fix）
- [ ] 文档 / 模板更新（docs / chore）
- [ ] CI / 工程配置（ci / build）
- [ ] 性能或结构优化（perf / refactor）

关联 Issue（如有）：

## 影响模块 / Target Modules

- [ ] 核心逻辑（`crates/rcleaner_core`）
- [ ] 桌面端宿主（`src-tauri`）
- [ ] 前端界面（`ui`）
- [ ] 文档或社区治理模板（`README*` / `.github/`）

## 本地验证清单 / Verification Checklist

- [ ] `npx --prefix ui tsc --noEmit -p ui/tsconfig.json` 通过
- [ ] `npm --prefix ui run build` 通过
- [ ] `cargo clippy --workspace --all-targets -- -D warnings` 通过
- [ ] `cargo test --workspace` 通过
- 环境说明（Windows 版本、运行模式等，如涉及 UI 或系统交互）：

## 安全红线与合规自查 / Safety & Compliance

- [ ] **回收站优先与可逆性**：文件清理默认移入 Windows 回收站，未绕过 `dry_run` 或路径安全校验
- [ ] **注册表自动备份**：涉及注册表修改、失效项清理或命名空间调整时保留自动 UTF-16LE `.reg` 备份
- [ ] **零敏感与构建残留**：未提交 `.cargo/config.toml`、本机路径、私人邮箱、二进制构建产物或真实隐私数据
- [ ] **开源协议合规**：确认本次贡献遵守 `GPL-3.0-only` 协议，未引入不兼容第三方代码
- [ ] **文档同步**：如涉及用户可见行为变更，已同步检查 `README.md` 与 `README_EN.md`
