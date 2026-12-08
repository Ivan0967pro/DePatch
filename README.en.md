# DePatch (`v1.5.0`)

[Русский](README.md) | **English**

Removes client-side regional/eligibility blocks (*"Sorry, this account is ineligible"*) in **Google Antigravity** (2.0, IDE, CLI, and VS Code) — one click, reversible backups, and automatic update protection.

> **Note about VPN / DNS:** DePatch removes the **client-side eligibility check** inside the app (which blocks sign-in even when a VPN is active). Server-side API requests from unsupported regions still require a **VPN or working DNS proxy**, otherwise Google servers return `HTTP 400: User location is not supported for the API use`.

[![CI](https://img.shields.io/github/actions/workflow/status/Ivan0967pro/DePatch/build-python.yml?branch=main&style=flat-square&label=CI)](https://github.com/Ivan0967pro/DePatch/actions/workflows/build-python.yml)
[![Release](https://img.shields.io/github/v/release/Ivan0967pro/DePatch?style=flat-square&color=2f6feb&label=Release)](https://github.com/Ivan0967pro/DePatch/releases/latest)
[![Downloads](https://img.shields.io/github/downloads/Ivan0967pro/DePatch/total?style=flat-square&color=34c77b&label=Downloads)](https://github.com/Ivan0967pro/DePatch/releases)
[![OS](https://img.shields.io/badge/OS-Windows%20%7C%20Linux%20%7C%20macOS-555?style=flat-square)](#install)
[![License](https://img.shields.io/badge/License-GPL--3.0-555?style=flat-square)](./LICENSE)

---

## Install

### Windows 10 / 11

Download [`DePatch_Windows_x64.exe`](https://github.com/Ivan0967pro/DePatch/releases/latest) (or `arm64.exe`) and double-click — no Python required.

Or run in PowerShell (installs to `%LOCALAPPDATA%\DePatch` with SHA-256 verification, creates Desktop & Start Menu shortcuts, and launches):
```powershell
irm https://raw.githubusercontent.com/Ivan0967pro/DePatch/main/scripts/quick_install_windows.ps1 | iex
```

### Ubuntu / Linux

```bash
curl -fsSL https://raw.githubusercontent.com/Ivan0967pro/DePatch/main/scripts/quick_install_linux.sh | bash
```

### macOS (Intel / Apple Silicon)

```bash
curl -fsSL https://raw.githubusercontent.com/Ivan0967pro/DePatch/main/scripts/quick_install_macos.sh | bash
```

---

## Highlights

- **Full Google Antigravity lineup:** Antigravity 2.0 (`hasValidAuth` + `onboardUser bypass` on both x64 and Apple Silicon ARM64), Antigravity IDE (including built-in `extensions/agy`, `--hub`, and InnoSetup `_/` in v2.8+/v2.9+), CLI (`agy`), and VS Code / remote `~/.antigravity-ide-server` extensions (x64, ARM64, and macOS `universal2`, including Rudex).
- **Antigravity 2.0 SSH Host & IDE SSH / WSL Remote without VPN on the VPS (reverse SSH tunnel):** On connect, both Antigravity 2.0 (`~/.antigravity-hub-server`) and Antigravity IDE (`~/.antigravity-ide-server`) automatically establish a reverse SSH tunnel back to your PC, auto-patch the remote binary (`language_server` / `agy`, `x64` & `arm64`), and route **only Google AI API requests** through your PC's VPN. No VPN is needed on the VPS itself, and all other server traffic flows normally.
- **Survives updates & runs 24/7 in background (`Update Guard`):** Lightweight 3-second background watcher with Windows hot-swap for locked `language_server.exe`, automatic task migration, and 24/7 Smart Logs even when the GUI window is closed.
- **Safe 1-click DNS / `hosts` repair:** Detects `no such host` / broken proxy DNS automatically, cleans conflicting entries with backup, auto-rollback on failure, and a 1-click restore button (`--fix-dns` / `--restore-dns`).
- **1-click self-update in GUI:** Click **Update** in the banner to download the latest GitHub release, verify SHA-256, sync copies & shortcuts/icons across Windows/Linux/macOS, and relaunch automatically.
- **Auto-launch & isolated Antigravity IDE restart:** Automatically opens the processed client and gracefully restarts only **Antigravity IDE** before clearing V8 `CachedData` without disturbing a running **Antigravity 2.0** instance (toggleable in the UI).
- **Safe, reversible & cleanly uninstallable:** Local backups before every write, atomic POSIX replacement, 1-click restore, and a full confirmed self-uninstaller in GUI and `--uninstall`.
- **Native desktop app + CLI:** No browser tabs, no local ports, no telemetry.
- **Smart diagnostics & logs (on by default):** Tracks launch, sign-in, chat (including `~/Library/Logs/Antigravity/` on macOS), Antigravity auto-updates/version changes, and errors locally, verifying DNS, TCP:443, and real TLS handshakes (catching DPI/SNI timeouts), with 1-click copy/save/clear and automatic token, email, and username redaction.

---

## From Source & Developers

Requires Python 3.10+ (`python3-tk` on Linux for GUI):

```bash
git clone https://github.com/Ivan0967pro/DePatch.git
cd DePatch
pip install -e ".[dev]"
python3 -m unittest discover -s tests -v
```

CLI flags: `--gui`, `--cli`, `--patch-all`, `--status`, `--diagnose`, `--fix-dns`, `--restore-dns`, `--watch-launch`, `--clear-logs`, `--cleanup` (`--clean-hosts`), `--guard`, `--guard-once`, `--uninstall`, `--no-color`, `--skip-update-check`, `--version`, `--help`.

- [Architecture](docs/ARCHITECTURE.md) · [Contributing](CONTRIBUTING.md) · [Security](SECURITY.md) · [Changelog](CHANGELOG.md) · [Code of Conduct](CODE_OF_CONDUCT.md) · [Notices](NOTICE)
- **License:** [GPL-3.0](LICENSE) — based on open-source work by AvenCores and QNIX-Dev ([eligibility-antigravity-patcher](https://github.com/QNIX-Dev/eligibility-antigravity-patcher), MIT).
