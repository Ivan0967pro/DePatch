#!/usr/bin/env bash
set -euo pipefail

# Ubuntu / Debian installer for DePatch (from cloned/downloaded repo):
# - Installs python3 + python3-packaging (and python3-venv) via apt if missing
# - Installs ~/.local/bin/depatch CLI shortcut
# - Installs ~/.local/share/applications/depatch.desktop menu entry

SCRIPT_DIR="$(cd -P "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT_DIR="$(cd -P "$SCRIPT_DIR/.." && pwd)"
LAUNCHER="$ROOT_DIR/run_ubuntu.sh"

if [ ! -f "$LAUNCHER" ]; then
    echo "[!] Error: $LAUNCHER not found." >&2
    exit 1
fi

chmod +x "$LAUNCHER" "$ROOT_DIR/run_linux.sh" "$SCRIPT_DIR/build_linux.sh" 2>/dev/null || true

if command -v apt-get >/dev/null 2>&1; then
    if ! command -v python3 >/dev/null 2>&1 || ! python3 -c "import packaging, tkinter" >/dev/null 2>&1; then
        echo "[*] Установка python3, python3-tk и python3-packaging через apt..."
        if [ "$(id -u)" -eq 0 ]; then
            apt-get update -qq
            apt-get install -y python3 python3-venv python3-tk python3-packaging
        else
            sudo apt-get update -qq
            sudo apt-get install -y python3 python3-venv python3-tk python3-packaging
        fi
    fi
fi

TARGET_HOME="$HOME"
if [ "$(id -u)" -eq 0 ] && [ -n "${SUDO_USER:-}" ]; then
    TARGET_HOME="$(getent passwd "$SUDO_USER" | cut -d: -f6 || echo "$HOME")"
fi

BIN_DIR="$TARGET_HOME/.local/bin"
APP_DIR="$TARGET_HOME/.local/share/applications"

mkdir -p "$BIN_DIR" "$APP_DIR"

ln -sf "$LAUNCHER" "$BIN_DIR/depatch"

cat > "$APP_DIR/depatch.desktop" <<EOF
[Desktop Entry]
Type=Application
Name=DePatch
Comment=DePatch — снятие региональных ограничений Google Antigravity и Gemini
Exec=$LAUNCHER
Path=$ROOT_DIR
Terminal=false
Categories=Development;Utility;
EOF

if [ "$(id -u)" -eq 0 ] && [ -n "${SUDO_UID:-}" ] && [ -n "${SUDO_GID:-}" ]; then
    chown -h "$SUDO_UID:$SUDO_GID" "$BIN_DIR/depatch" 2>/dev/null || true
    chown "$SUDO_UID:$SUDO_GID" "$APP_DIR/depatch.desktop" 2>/dev/null || true
fi

echo "[+] Установлена CLI-команда: $BIN_DIR/depatch"
echo "[+] Создан ярлык в меню Ubuntu: $APP_DIR/depatch.desktop"
if [[ ":$PATH:" != *":$BIN_DIR:"* ]]; then
    echo "[i] Добавьте ~/.local/bin в PATH для запуска командой 'depatch':"
    echo "    echo 'export PATH=\"\$HOME/.local/bin:\$PATH\"' >> ~/.bashrc && source ~/.bashrc"
fi
echo "[i] Или запускайте напрямую: $LAUNCHER"
