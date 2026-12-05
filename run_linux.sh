#!/usr/bin/env bash
set -euo pipefail

# Универсальный лаунчер DePatch для Linux (Ubuntu, Debian, Fedora, Arch, openSUSE)

SCRIPT_PATH="${BASH_SOURCE[0]}"
while [ -L "$SCRIPT_PATH" ]; do
    SCRIPT_DIR="$(cd -P -- "$(dirname -- "$SCRIPT_PATH")" && pwd)"
    SCRIPT_PATH="$(readlink "$SCRIPT_PATH")"
    [[ "$SCRIPT_PATH" != /* ]] && SCRIPT_PATH="$SCRIPT_DIR/$SCRIPT_PATH"
done
ROOT_DIR="$(cd -P -- "$(dirname -- "$SCRIPT_PATH")" && pwd)"
SRC_DIR="$ROOT_DIR/source"
VENV_DIR="$SRC_DIR/.venv"

cd "$ROOT_DIR"

print_distro_hint() {
    echo "[i] Установите Python 3.10+, tkinter и packaging/venv для вашего дистрибутива:" >&2
    if command -v apt-get >/dev/null 2>&1; then
        echo "    sudo apt update && sudo apt install -y python3 python3-venv python3-tk python3-packaging" >&2
    elif command -v dnf >/dev/null 2>&1; then
        echo "    sudo dnf install -y python3 python3-tkinter python3-packaging" >&2
    elif command -v pacman >/dev/null 2>&1; then
        echo "    sudo pacman -S --needed python tk python-packaging" >&2
    elif command -v zypper >/dev/null 2>&1; then
        echo "    sudo zypper install -y python3 python3-tk python3-packaging" >&2
    else
        echo "    Установите python3 (>=3.10), python3-tk и модуль Python 'packaging'." >&2
    fi
}

if [ ! -f "$SRC_DIR/main.py" ]; then
    echo "[!] Ошибка: файл $SRC_DIR/main.py не найден." >&2
    exit 1
fi

if ! command -v python3 >/dev/null 2>&1 || ! python3 -c "import sys; raise SystemExit(0 if sys.version_info >= (3, 10) else 1)" >/dev/null 2>&1; then
    echo "[!] Требуется python3 версии 3.10 или новее." >&2
    print_distro_hint
    exit 1
fi

WANT_GUI=1
for arg in "$@"; do
    case "$arg" in
        --cli|--status|--diagnose|--fix-dns|--restore-dns|--watch-launch|--clear-logs|--cleanup|--guard|--guard-once|--uninstall|--patch-all|--version|-v|--help|-h)
            WANT_GUI=0
            break
            ;;
    esac
done

SYS_HAS_TK=0
if python3 -c "import tkinter" >/dev/null 2>&1; then
    SYS_HAS_TK=1
elif [ "$WANT_GUI" -eq 1 ] && { [ -n "${DISPLAY:-}" ] || [ -n "${WAYLAND_DISPLAY:-}" ]; }; then
    echo "[i] Модуль python3-tk не найден — при необходимости будет открыт консольный режим." >&2
    print_distro_hint
fi

if [ -x "$VENV_DIR/bin/python" ] && "$VENV_DIR/bin/python" -c "import sys, packaging; raise SystemExit(0 if sys.version_info >= (3, 10) else 1)" >/dev/null 2>&1; then
    if [ "$SYS_HAS_TK" -eq 0 ] || "$VENV_DIR/bin/python" -c "import tkinter" >/dev/null 2>&1; then
        exec "$VENV_DIR/bin/python" "$SRC_DIR/main.py" "$@"
    fi
fi

if python3 -c "import packaging" >/dev/null 2>&1; then
    exec python3 "$SRC_DIR/main.py" "$@"
fi

rm -rf "$VENV_DIR" 2>/dev/null || true
if python3 -m venv "$VENV_DIR" 2>/dev/null && "$VENV_DIR/bin/python" -m pip install --quiet -r "$SRC_DIR/requirements.txt" 2>/dev/null; then
    exec "$VENV_DIR/bin/python" "$SRC_DIR/main.py" "$@"
fi

rm -rf "$VENV_DIR" 2>/dev/null || true
exec python3 "$SRC_DIR/main.py" "$@"
