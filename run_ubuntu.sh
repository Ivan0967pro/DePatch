#!/usr/bin/env bash
set -euo pipefail

# DePatch — лаунчер для Ubuntu / Debian (корректно обходит PEP 668)

SCRIPT_PATH="${BASH_SOURCE[0]}"
while [ -L "$SCRIPT_PATH" ]; do
    SCRIPT_DIR="$(cd -P "$(dirname "$SCRIPT_PATH")" && pwd)"
    SCRIPT_PATH="$(readlink "$SCRIPT_PATH")"
    [[ "$SCRIPT_PATH" != /* ]] && SCRIPT_PATH="$SCRIPT_DIR/$SCRIPT_PATH"
done
ROOT_DIR="$(cd -P "$(dirname "$SCRIPT_PATH")" && pwd)"
SRC_DIR="$ROOT_DIR/source"
VENV_DIR="$SRC_DIR/.venv"

if [ ! -f "$SRC_DIR/main.py" ]; then
    echo "[!] Ошибка: файл $SRC_DIR/main.py не найден." >&2
    exit 1
fi

if ! command -v python3 >/dev/null 2>&1; then
    echo "[!] python3 не установлен." >&2
    echo "[i] Установите его в Ubuntu/Debian командой:" >&2
    echo "    sudo apt update && sudo apt install -y python3 python3-venv python3-packaging" >&2
    exit 1
fi

# Fast path 1: existing virtualenv with packaging
if [ -x "$VENV_DIR/bin/python" ] && "$VENV_DIR/bin/python" -c "import packaging" >/dev/null 2>&1; then
    exec "$VENV_DIR/bin/python" "$SRC_DIR/main.py" "$@"
fi

# Fast path 2: system python3 already has python3-packaging installed (zero setup needed)
if python3 -c "import packaging" >/dev/null 2>&1; then
    exec python3 "$SRC_DIR/main.py" "$@"
fi

# Otherwise try bootstrapping an isolated .venv (avoids Ubuntu 23.04+/24.04+ PEP 668 pip error).
# If venv/pip is unavailable, fall back directly to system python3 (built-in version parser works without extra deps).
if python3 -m venv "$VENV_DIR" 2>/dev/null && "$VENV_DIR/bin/python" -m pip install --quiet -r "$SRC_DIR/requirements.txt" 2>/dev/null; then
    exec "$VENV_DIR/bin/python" "$SRC_DIR/main.py" "$@"
fi

rm -rf "$VENV_DIR" 2>/dev/null || true
exec python3 "$SRC_DIR/main.py" "$@"
