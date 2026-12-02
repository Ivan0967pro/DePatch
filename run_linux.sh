#!/usr/bin/env bash
set -euo pipefail

# Универсальный лаунчер DePatch для Linux (Ubuntu, Debian, Fedora, Arch, openSUSE)

SCRIPT_PATH="${BASH_SOURCE[0]}"
while [ -L "$SCRIPT_PATH" ]; do
    SCRIPT_DIR="$(cd -P "$(dirname "$SCRIPT_PATH")" && pwd)"
    SCRIPT_PATH="$(readlink "$SCRIPT_PATH")"
    [[ "$SCRIPT_PATH" != /* ]] && SCRIPT_PATH="$SCRIPT_DIR/$SCRIPT_PATH"
done
ROOT_DIR="$(cd -P "$(dirname "$SCRIPT_PATH")" && pwd)"
SRC_DIR="$ROOT_DIR/source"
VENV_DIR="$SRC_DIR/.venv"

print_distro_hint() {
    echo "[i] Установите Python 3 и модуль packaging/venv для вашего дистрибутива:" >&2
    if command -v apt-get >/dev/null 2>&1; then
        echo "    sudo apt update && sudo apt install -y python3 python3-venv python3-packaging" >&2
    elif command -v dnf >/dev/null 2>&1; then
        echo "    sudo dnf install -y python3 python3-packaging" >&2
    elif command -v pacman >/dev/null 2>&1; then
        echo "    sudo pacman -S --needed python python-packaging" >&2
    elif command -v zypper >/dev/null 2>&1; then
        echo "    sudo zypper install -y python3 python3-packaging" >&2
    else
        echo "    Установите python3 и модуль Python 'packaging'." >&2
    fi
}

if [ ! -f "$SRC_DIR/main.py" ]; then
    echo "[!] Ошибка: файл $SRC_DIR/main.py не найден." >&2
    exit 1
fi

if ! command -v python3 >/dev/null 2>&1; then
    echo "[!] python3 не установлен." >&2
    print_distro_hint
    exit 1
fi

if [ -x "$VENV_DIR/bin/python" ] && "$VENV_DIR/bin/python" -c "import packaging" >/dev/null 2>&1; then
    exec "$VENV_DIR/bin/python" "$SRC_DIR/main.py" "$@"
fi

if python3 -c "import packaging" >/dev/null 2>&1; then
    exec python3 "$SRC_DIR/main.py" "$@"
fi

if python3 -m venv "$VENV_DIR" 2>/dev/null && "$VENV_DIR/bin/python" -m pip install --quiet -r "$SRC_DIR/requirements.txt" 2>/dev/null; then
    exec "$VENV_DIR/bin/python" "$SRC_DIR/main.py" "$@"
fi

rm -rf "$VENV_DIR" 2>/dev/null || true
exec python3 "$SRC_DIR/main.py" "$@"
