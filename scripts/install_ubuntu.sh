#!/usr/bin/env bash
set -euo pipefail

# Ubuntu / Debian installer for Open AG Patcher:
# - Installs python3 + python3-packaging (and python3-venv) via apt if missing
# - Installs ~/.local/bin/open-ag-patcher CLI shortcut
# - Installs ~/.local/share/applications/open-ag-patcher.desktop desktop entry

SCRIPT_DIR="$(cd -P "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT_DIR="$(cd -P "$SCRIPT_DIR/.." && pwd)"
LAUNCHER="$ROOT_DIR/run_ubuntu.sh"

if [ ! -f "$LAUNCHER" ]; then
    echo "[!] Error: $LAUNCHER not found." >&2
    exit 1
fi

chmod +x "$LAUNCHER" "$ROOT_DIR/run_linux.sh" "$SCRIPT_DIR/build_linux.sh" 2>/dev/null || true

if command -v apt-get >/dev/null 2>&1; then
    if ! command -v python3 >/dev/null 2>&1 || ! python3 -c "import packaging" >/dev/null 2>&1; then
        echo "[*] Installing python3 and python3-packaging via apt..."
        if [ "$(id -u)" -eq 0 ]; then
            apt-get update -qq
            apt-get install -y python3 python3-venv python3-packaging
        else
            sudo apt-get update -qq
            sudo apt-get install -y python3 python3-venv python3-packaging
        fi
    fi
fi

# Determine real user's home even when run with sudo
TARGET_HOME="$HOME"
if [ "$(id -u)" -eq 0 ] && [ -n "${SUDO_USER:-}" ]; then
    TARGET_HOME="$(getent passwd "$SUDO_USER" | cut -d: -f6 || echo "$HOME")"
fi

BIN_DIR="$TARGET_HOME/.local/bin"
APP_DIR="$TARGET_HOME/.local/share/applications"

mkdir -p "$BIN_DIR" "$APP_DIR"

ln -sf "$LAUNCHER" "$BIN_DIR/open-ag-patcher"

cat > "$APP_DIR/open-ag-patcher.desktop" <<EOF
[Desktop Entry]
Type=Application
Name=Open AG Patcher
Comment=Open-source patcher for Antigravity IDE, 2.0, CLI and VS Code extension
Exec=$LAUNCHER
Path=$ROOT_DIR
Terminal=true
Categories=Development;Utility;
EOF

if [ "$(id -u)" -eq 0 ] && [ -n "${SUDO_UID:-}" ] && [ -n "${SUDO_GID:-}" ]; then
    chown -h "$SUDO_UID:$SUDO_GID" "$BIN_DIR/open-ag-patcher" 2>/dev/null || true
    chown "$SUDO_UID:$SUDO_GID" "$APP_DIR/open-ag-patcher.desktop" 2>/dev/null || true
fi

echo "[+] Installed CLI launcher: $BIN_DIR/open-ag-patcher"
echo "[+] Installed desktop entry: $APP_DIR/open-ag-patcher.desktop"
if [[ ":$PATH:" != *":$BIN_DIR:"* ]]; then
    echo "[i] Add ~/.local/bin to PATH to run 'open-ag-patcher' from any terminal:"
    echo "    echo 'export PATH=\"\$HOME/.local/bin:\$PATH\"' >> ~/.bashrc && source ~/.bashrc"
fi
echo "[i] You can also run directly: $LAUNCHER"
