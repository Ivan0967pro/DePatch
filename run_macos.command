#!/usr/bin/env bash
set -euo pipefail

# Лаунчер DePatch для macOS (запускается двойным кликом)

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

if [ ! -f "$SRC_DIR/main.py" ]; then
    echo "[!] Ошибка: файл $SRC_DIR/main.py не найден." >&2
    exit 1
fi

PYTHON_BIN=""
FALLBACK_PY=""
SYS_CMD_PY="$(command -v python3 2>/dev/null || true)"

for cand in \
    /Library/Frameworks/Python.framework/Versions/Current/bin/python3 \
    /opt/homebrew/bin/python3 \
    /usr/local/bin/python3 \
    "$SYS_CMD_PY"
do
    [ -n "$cand" ] && [ -x "$cand" ] || continue
    if [ "$cand" = "/usr/bin/python3" ] && ! xcode-select -p >/dev/null 2>&1; then
        continue
    fi
    if "$cand" -c "import sys; raise SystemExit(0 if sys.version_info >= (3, 10) else 1)" >/dev/null 2>&1; then
        [ -z "$FALLBACK_PY" ] && FALLBACK_PY="$cand"
        if "$cand" -c "import tkinter" >/dev/null 2>&1; then
            PYTHON_BIN="$cand"
            break
        fi
    fi
done

if [ -z "$PYTHON_BIN" ]; then
    PYTHON_BIN="$FALLBACK_PY"
fi

if [ -z "$PYTHON_BIN" ]; then
    echo "[!] Python 3.10+ не найден." >&2
    echo "[i] Установите Python 3 через Homebrew (brew install python python-tk) или с https://www.python.org/downloads/" >&2
    exit 1
fi

PYTHON_HAS_TK=0
if "$PYTHON_BIN" -c "import tkinter" >/dev/null 2>&1; then
    PYTHON_HAS_TK=1
else
    echo "[i] Модуль tkinter не найден (для GUI на macOS: brew install python-tk или установщик с python.org)." >&2
fi

if [ -x "$VENV_DIR/bin/python" ] && "$VENV_DIR/bin/python" -c "import sys, packaging; raise SystemExit(0 if sys.version_info >= (3, 10) else 1)" >/dev/null 2>&1; then
    if [ "$PYTHON_HAS_TK" -eq 0 ] || "$VENV_DIR/bin/python" -c "import tkinter" >/dev/null 2>&1; then
        exec "$VENV_DIR/bin/python" "$SRC_DIR/main.py" "$@"
    fi
fi

if "$PYTHON_BIN" -c "import packaging" >/dev/null 2>&1; then
    exec "$PYTHON_BIN" "$SRC_DIR/main.py" "$@"
fi

rm -rf "$VENV_DIR" 2>/dev/null || true
if "$PYTHON_BIN" -m venv "$VENV_DIR" 2>/dev/null && "$VENV_DIR/bin/python" -m pip install --quiet -r "$SRC_DIR/requirements.txt" 2>/dev/null; then
    exec "$VENV_DIR/bin/python" "$SRC_DIR/main.py" "$@"
fi

rm -rf "$VENV_DIR" 2>/dev/null || true
exec "$PYTHON_BIN" "$SRC_DIR/main.py" "$@"
