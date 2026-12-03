# DePatch (`v2.4.0`)

[Русский](README.md) | **English**

Cross-platform open-source native desktop & CLI utility for **Google Antigravity 2.0**, **Antigravity IDE**, **Antigravity CLI (`agy`)**, and the **Antigravity VS Code extension** — with reversible local backups, atomic updates, and automatic `Update Guard` protection across Windows, Linux, and macOS.

[![CI](https://img.shields.io/github/actions/workflow/status/Ivan0967pro/DePatch/build-python.yml?branch=main&style=flat-square&label=CI)](https://github.com/Ivan0967pro/DePatch/actions/workflows/build-python.yml)
[![Release](https://img.shields.io/github/v/release/Ivan0967pro/DePatch?style=flat-square&color=2f6feb&label=Release)](https://github.com/Ivan0967pro/DePatch/releases/latest)
[![Downloads](https://img.shields.io/github/downloads/Ivan0967pro/DePatch/total?style=flat-square&color=34c77b&label=Downloads)](https://github.com/Ivan0967pro/DePatch/releases)
[![Python](https://img.shields.io/badge/Python-3.10%2B-3776ab?style=flat-square)](#developer-setup--source-installation)
[![OS](https://img.shields.io/badge/OS-Windows%20%7C%20Linux%20%7C%20macOS-555?style=flat-square)](#installation)
[![License](https://img.shields.io/badge/License-GPL--3.0-555?style=flat-square)](./LICENSE)

---

## Installation

### Windows 10 / 11

Download [`DePatch_Windows_x64.exe`](https://github.com/Ivan0967pro/DePatch/releases/latest) (or `DePatch_Windows_arm64.exe`) from **Releases** and double-click to launch — no Python installation required.

Or install and launch via PowerShell (downloads into **Downloads**, creates a Desktop shortcut, and reuses the cached binary on subsequent runs until a newer release is published):

```powershell
irm https://raw.githubusercontent.com/Ivan0967pro/DePatch/main/scripts/quick_install_windows.ps1 | iex
```

### Ubuntu / Debian / Linux

```bash
curl -fsSL https://raw.githubusercontent.com/Ivan0967pro/DePatch/main/scripts/quick_install_linux.sh | bash
```

Detects `x64` or `ARM64`, saves the binary to **Downloads**, links `~/.local/bin/depatch`, creates an application menu entry, and launches DePatch.

### macOS (Intel & Apple Silicon)

```bash
curl -fsSL https://raw.githubusercontent.com/Ivan0967pro/DePatch/main/scripts/quick_install_macos.sh | bash
```

Saves `DePatch_macOS` to **Downloads**, clears quarantine attributes, links `~/.local/bin/depatch`, and creates `~/Applications/DePatch.command`.

---

## Key Features

- **Native Desktop GUI (Tkinter) + Headless CLI (`--cli`):** Zero browser tabs, zero open local ports, zero telemetry. Supports Windows 11 dark titlebar, HiDPI scaling, and native file pickers.
- **Per-Target Update Guard (enabled by default):** Lightweight background watcher using `os.stat()` fingerprints. Tracks only user-selected components (`protected_targets`), integrates with Windows Task Scheduler (UAC-free), `systemd --user` / XDG Autostart on Linux, and `LaunchAgent` on macOS.
- **Full Product Coverage:**
  1. **Antigravity 2.0** (`language_server` — x64 & ARM64, including `disp32` Go signatures and Rudex unpacked `app/package.json` version detection)
  2. **Antigravity IDE** (`main.js` + `CachedData` and `Code Cache/js` cleanup)
  3. **Antigravity CLI (`agy`)** — x64 & ARM64 (`w1`, `w2`, `w4`)
  4. **VS Code Extension** (`google.google-antigravity-*` + `~/.gemini/bin/antigravity`, including Snap and Flatpak paths)
- **Safe & Reversible:** Creates `.agybak` / `.bak` / `.vscodebak` backups before modifying any file; uses targeted offset writes on Windows (<2 ms) and symlink-safe `atomic_replace_posix` + ad-hoc `codesign` on POSIX/macOS.
- **Built-in Network Diagnostics, Anonymous Device Profile & Smart Launch/Auth/Chat Logs:** Checks DNS and TCP:443 reachability, parses Antigravity 2.0 `language_server.log` (auth success, region/eligibility rejections, CloudCode API, conversation/chat readiness) and IDE logs in real time (`--watch-launch`), preserves cross-restart monitor history in `session_trace.log`, includes an anonymous technical device profile (OS, model, CPU, RAM — zero serials, HWIDs, hostnames, or personal data), and provides GUI buttons for **Watch Launch**, **Copy Report**, **Save Log...**, and **Clear Logs** (`--diagnose`, `--clear-logs`).

---

## Developer Setup & Source Installation

Requires **Python 3.10+** (and `python3-tk` on Linux for GUI mode):

```bash
git clone https://github.com/Ivan0967pro/DePatch.git
cd DePatch

# Editable developer install with `depatch` CLI entrypoint:
python3 -m venv .venv
source .venv/bin/activate   # Windows: .\.venv\Scripts\Activate.ps1
pip install -e ".[dev]"

# Run checks & unit tests:
python3 -m compileall -q source
python3 -m unittest discover -s tests -v

# CLI usage:
depatch --status
depatch --help
python3 -m patcher --version
```

### Local Standalone Builds

```bash
.\scripts\build_windows.ps1     # Windows (x64 / arm64)
./scripts/build_linux.sh        # Ubuntu / Linux
./scripts/build_macos.sh        # macOS (universal2)
```

---

## Project Documentation

- [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md) — module architecture, signature gates, atomic file operations, and Update Guard design
- [`CONTRIBUTING.md`](CONTRIBUTING.md) — contribution guidelines, script formatting rules, testing, and PR workflow
- [`CHANGELOG.md`](CHANGELOG.md) — release history
- [`SECURITY.md`](SECURITY.md) — security model, `SHA256SUMS.txt` verification, and private vulnerability reporting
- [`CODE_OF_CONDUCT.md`](CODE_OF_CONDUCT.md) — community guidelines
- [`NOTICE`](NOTICE) — license attributions and third-party notices

---

## License & Attributions

Licensed under **GNU GPL-3.0** (see [`LICENSE`](LICENSE) and [`NOTICE`](NOTICE)).

- **Ivan0967pro** — author and maintainer of **DePatch**
- **AvenCores** (Open AG Patcher) and **QNIX-Dev** ([eligibility-antigravity-patcher](https://github.com/QNIX-Dev/eligibility-antigravity-patcher), MIT) — original open-source foundation
