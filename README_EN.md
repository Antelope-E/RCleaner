<div align="center">
  <img src="ui/src/assets/brand-logo-128.png" width="96" alt="RCleaner Logo" />
  <h1>RCleaner</h1>
  <p>Offline-First Windows System Cleaner &amp; Maintenance Toolbox</p>

  <p>
    <a href="README.md">简体中文</a> | <strong>English</strong>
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
    <a href="#features">Features</a> ·
    <a href="#screenshots">Screenshots</a> ·
    <a href="#architecture">Architecture</a> ·
    <a href="#security-and-network">Security &amp; Network</a> ·
    <a href="#download-and-usage">Download</a> ·
    <a href="#build-from-source">Build</a> ·
    <a href="#known-limitations">Limitations</a>
  </p>
</div>

> [!NOTE]
> **The application UI is currently in Simplified Chinese only.** This project has not yet undergone an independent third-party security audit. File cleanup moves items to the Windows Recycle Bin by default alongside a **preview-only mode** and automatic `.reg` backups; please review selected items and back up important data before making system changes.

<p align="center">
  <img src="docs/assets/hero-light-dark.png" alt="RCleaner light and dark theme comparison" width="94%" />
</p>

## Why RCleaner

Windows accumulates temp caches, orphaned registry entries, leftover uninstall artifacts, and cluttered context menus over time, while many legacy cleaners bundle ads, background daemons, or opaque deletions. RCleaner makes four deliberate trade-offs:

- **Single Portable Executable**: Runs directly with no installer required. Stores data in `%LOCALAPPDATA%\RCleaner` by default, or switches automatically to fully portable mode (`<exe_dir>\data`) when `RCleaner.portable.json` or an empty `.portable` file sits beside the `.exe`.
- **Local-First, Zero Ads & Zero Telemetry**: No ads, no accounts, no telemetry, and no resident background services. Memory automation and global hotkeys exist strictly inside the active process and stop on exit.
- **Preview First, Reversible by Design**: Preview-only scans and Recycle Bin deletion by default, plus mandatory UTF-16LE `.reg` backups and driver exports before mutating registry keys or removing old drivers.
- **Hard Locks on Personal Data**: Chat databases, browser credentials, and local AI model weights stay read-only protected and excluded from one-click cleanup or select-all actions.

## Features

- **Health Check & 36 Built-In Cleanup Rules**: Ships **36** declarative rules (25 enabled by default, 11 opt-in) covering Windows/service temp folders, Windows Update and Delivery Optimization caches, GPU shaders, rebuildable Defender caches, major and regional Chromium-based browsers, IDE/dev and game launcher caches, desktop communication/music client caches, and AI/developer package caches (Hugging Face, PyTorch, Ollama, pip, uv, npm/pnpm/Yarn, Cargo), plus social app cleanup (WeChat, QQ/NTQQ, WeCom, Feishu, DingTalk, Telegram) and invalid registry orphan scanning.
- **Disk Space Analyzer (Fast Index & Snapshot Diff)**: Built-in NTFS fast index scanning with automatic fallback to standard multithreaded folder scanning, interactive tree drill-down, top-file recycling, and multi-point snapshot diffing.
- **Standalone Disk Health (S.M.A.R.T. / NVMe / TBW Ledger)**: Read-only physical drive health metrics for NVMe and SATA S.M.A.R.T. attributes—showing remaining health, temperature, spare blocks, power-on hours, host read/write totals, custom TBW budget tracking, a 30-minute cooldown delta ledger, and plain-text report export.
- **Uninstaller & Deep Leftover Scanner**: Inventories 64/32-bit applications with Inno Setup, MSI, and NSIS installer detection, chaining automatically into deep leftover scans across install folders, caches, broken shortcuts, and registry entries, with backup-first removal for broken uninstall keys.
- **Startup & Context Menu Manager**: Manages registry Run entries, startup folders, scheduled tasks, services, and UWP startup apps with critical service protection; dedicated context menu manager for desktop/file right-click items and `New` entries, including a Windows 11 classic menu toggle and reversible global extension blocking.
- **Duplicate File Finder (Content Verified)**: Three-stage byte-accurate matching (size grouping → partial digest → full file content verification) with newest/oldest/shortest-path retention policies and a backend-enforced keep-one-copy invariant per group.

<details>
<summary><strong>More built-in maintenance modules</strong></summary>

- **Performance Optimizer**: Samples resource-heavy processes, supports sleeping/waking non-critical third-party background apps, and keeps an exclusion list with rollback snapshots.
- **Physical Memory Cleaner & Hotkey**: Manual working set, system file cache, standby list, and modified page list trimming; in-process threshold/interval auto-clean and configurable global hotkey (`Ctrl+F1` by default).
- **Software Updater (WinGet)**: Runs the local official `winget.exe` strictly on manual user action with multi-codepage console decoding to prevent garbled output.
- **System Slimming (4 Capabilities)**:
  1. Local `pnputil` old third-party driver analysis with export-backup-before-delete and restore support (no `/force`);
  2. Windows Search index database (`Windows.db` / `Windows.edb`) bloat detection and rollback-safe rebuild;
  3. "This PC" third-party shortcut icon cleanup with protected system entry safeguards and mandatory `.reg` backup;
  4. Hibernation toggle, DISM `WinSxS` component store analysis/cleanup, legacy Windows installation detection, and Disk Cleanup launcher.
- **Backup Storage & Recycle Bin Governance**: Inspect and age-prune registry backups, old driver backups, and stale Search index backups; inspect per-volume Recycle Bin usage and empty safely.

</details>

## Screenshots

> All screenshots are captured from the built-in privacy-safe demo mode and contain no personal paths, real drive models, or account information.

<table>
  <tr>
    <td align="center" width="50%">
      <img src="docs/assets/screenshot-disk-analyzer.png" alt="Disk Space Analyzer" /><br />
      <sub><b>Disk Space Analyzer</b> — Fast scan, tree drill-down, and snapshot diff</sub>
    </td>
    <td align="center" width="50%">
      <img src="docs/assets/screenshot-disk-health.png" alt="Disk Health" /><br />
      <sub><b>Disk Health</b> — Physical drive cards, remaining health, TBW budget, and delta ledger</sub>
    </td>
  </tr>
  <tr>
    <td align="center" width="50%">
      <img src="docs/assets/screenshot-uninstaller.png" alt="Uninstaller" /><br />
      <sub><b>Uninstaller</b> — Installer type detection, detail pane, and leftover preview</sub>
    </td>
    <td align="center" width="50%">
      <img src="docs/assets/screenshot-context-menu.png" alt="Context Menu Manager" /><br />
      <sub><b>Context Menu</b> — Extension details, toggles, and global block list</sub>
    </td>
  </tr>
</table>

## Architecture

<p align="center">
  <img src="docs/assets/architecture.svg" alt="RCleaner Three-Layer Architecture" width="100%" />
</p>

```text
RCleaner/
├── crates/rcleaner_core/     # Pure Rust + Win32 native core (rules, safety, $MFT, BLAKE3, S.M.A.R.T., DISM/WinGet)
│   └── src/rules/            # 36 built-in declarative cleanup rules (default_rules.json)
├── src-tauri/                # Tauri v2 host (90 typed IPC commands, 8 minimal capabilities, dual-lane, skip-UAC, winhttp updater)
│   └── capabilities/         # default.json (minimal window & event capability set)
├── ui/                       # React 19 + TypeScript + Tailwind CSS v4 frontend (with mock fallback outside Tauri)
├── docs/assets/              # Preview screenshots, social card, and vector architecture diagram
└── .github/workflows/        # Single-job CI (UI build, clippy, workspace tests, compliance checks)
```

## Security and Network

### Safety Protection Matrix

| Control | Guarantee & Boundary |
| --- | --- |
| Recycle Bin & Preview Mode | File cleanup sends items to the Windows Recycle Bin by default, with a preview-only mode to check impact first |
| Automatic UTF-16LE `.reg` Backups | Exports rollback-ready `.reg` files before cleaning registry orphans, uninstall leftovers, or "This PC" namespaces |
| Hard Locks on Sensitive Data | Chat databases (WeChat, QQ/NTQQ, WeCom, Feishu, DingTalk), browser bookmarks/passwords/sessions, and local AI model weights stay read-only locked |
| Shortcut, Cloud & Update Guards | Safely skips shortcuts, special system mappings, and un-downloaded cloud files, and respects active Windows Update activity; a session scan allowlist blocks unscanned arbitrary paths |
| Duplicate Keep-One Guard | Backend enforces keeping at least one copy per byte-identical group |
| Minimal Surface & Isolation | `90` typed IPC commands, `8` minimal Tauri permissions (`capabilities/default.json`), strict CSP, and `freezePrototype: true` |

### Complete Network Activity Table

| Component | Network Access | Endpoint & Frequency | Behavior & User Control |
| --- | --- | --- | --- |
| Release Update Check | Enabled by default (opt-out) | 3 s after launch, throttled to at most once every **24 hours** via native Windows networking (read-only query to the latest GitHub Release) | Reads version metadata only; **never downloads or installs automatically**. External links pass a strict GitHub URL allowlist. Toggle off anytime in Settings. |
| Software Updater | Manual click only | Local official `winget.exe` and its configured package sources | Runs only when the user manually clicks check or upgrade—no background polling or silent installs |
| Telemetry / Ads / Accounts / Cloud | **Never** | None | Zero ads, zero accounts, zero telemetry, zero uploads, zero background services |

## Download and Usage

Download the latest release assets from the [GitHub Releases page](https://github.com/Antelope-E/RCleaner/releases/latest) (`<version>` is a version placeholder):

| File | Purpose | Notes |
| --- | --- | --- |
| `RCleaner-v<version>.exe` | Windows 10 / 11 (64-bit) single executable | Not signed with a commercial Authenticode certificate; Windows SmartScreen may warn on first run |
| `RCleaner-v<version>.exe.sha256` | Official SHA-256 checksum | Recommended to verify integrity before launching |

```powershell
# Verify the SHA-256 checksum in PowerShell
Get-FileHash .\RCleaner-v<version>.exe -Algorithm SHA256
```

**Dual-Mode Storage**

- **Standard Mode (default)**: No installer required; config, snapshots, backups, and the disk health ledger are stored in `%LOCALAPPDATA%\RCleaner`.
- **Portable Mode**: Place `RCleaner.portable.json` or an empty `.portable` file beside `RCleaner-v<version>.exe` to store all application data under `<exe_dir>\data`.

**Requirements & Administrator Notice**

- OS: Windows 10 / Windows 11 (64-bit) with Microsoft Edge WebView2 Runtime (preinstalled on Windows 11).
- Privileges: Standard user privileges cover most everyday scans and cleanup. Switch to administrator mode on demand for system folders, direct full-disk fast index scans, hardware health metrics, or machine-wide changes.
- **Do not enable automatic administrator launch from untrusted shared or public download folders.** See [SECURITY.md](SECURITY.md) for full details and removal steps.

## Build from Source

### Prerequisites

- Rust stable (`x86_64-pc-windows-msvc`) with Visual Studio Build Tools (MSVC C++ toolset)
- Node.js 22+ (minimum 20+) and npm
- Microsoft Edge WebView2 Runtime

> **Local Environment Note**: Never commit a local `.cargo/config.toml` (such as private mirrors or machine-specific paths). When producing release binaries for distribution, pass `--remap-path-prefix` via `RUSTFLAGS` to avoid embedding local build paths.

### Build & Test Commands

```powershell
# 1. Install frontend dependencies from lockfile
npm --prefix ui ci

# 2. Type-check and build the frontend bundle
npm --prefix ui run build

# 3. Run the Rust workspace test suite
cargo test --workspace

# 4. Build the standalone executable (without installer bundling)
npx --prefix ui tauri build --no-bundle
```

The compiled executable is placed under `target\release\`.

## Known Limitations

- The desktop UI is currently available in Simplified Chinese only.
- Binaries are unsigned (no commercial Authenticode certificate), so Windows SmartScreen may show a warning on first launch.
- USB enclosures, certain RAID/SAS controllers, and virtual disks may not pass through raw NVMe / SATA S.M.A.R.T. metrics; these honestly report "controller unsupported".
- Context menu management currently covers classic shell entries and `New` templates; Windows 11 modern packaged menus, `SendTo`, and `OpenWith` are planned for evaluation.
- Disk Space Analyzer currently provides directory tree drill-down, top-file lists, and snapshot diffs without a Treemap visualization yet.

## Feedback and Security

- Bug reports & feature requests: [GitHub Issues](https://github.com/Antelope-E/RCleaner/issues)
- Contributing & verification gates: [CONTRIBUTING.md](CONTRIBUTING.md)
- Release history: [CHANGELOG.md](CHANGELOG.md)
- Security vulnerabilities: Do not open a public issue; follow the private disclosure path in [SECURITY.md](SECURITY.md).

## License and Trademark

- Licensed under the [GNU General Public License v3.0 (GPL-3.0-only)](LICENSE).
- Under GPLv3 Section 7(e), rights to the `RCleaner` name and official icons are reserved; see [TRADEMARK.md](TRADEMARK.md).

## Disclaimer

RCleaner is provided "AS IS" without warranty of any kind, express or implied. Although it includes Recycle Bin deletion, preview-only scans, automatic `.reg` backups, path validation, and sensitive-data locks, please review selected items carefully and back up important data before running cleanup, registry changes, driver removal, or leftover deletion.
---

## Community & Acknowledgments

- Thanks to the **[LINUX DO](https://linux.do/)** community for discussion and testing feedback on this project.
