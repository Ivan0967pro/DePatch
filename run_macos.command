#!/usr/bin/env bash
set -euo pipefail

# macOS double-clickable launcher for Open AG Patcher

SCRIPT_PATH="${BASH_SOURCE[0]}"
while [ -L "$SCRIPT_PATH" ]; do
    SCRIPT_DIR="$(cd -P "$(dirname "$SCRIPT_PATH")" && pwd)"
    SCRIPT_PATH="$(readlink "$SCRIPT_PATH")"
    [[ "$SCRIPT_PATH" != /* ]] && SCRIPT_PATH="$SCRIPT_DIR/$SCRIPT_PATH"
done
ROOT_DIR="$(cd -P "$(dirname "$SCRIPT_PATH")" && pwd)"
SRC_DIR="$ROOT_DIR/source"
VENV_DIR="$SRC_DIR/.venv"

cd "$ROOT_DIR"

if [ ! -f "$SRC_DIR/main.py" ]; then
    echo "[!] Error: $SRC_DIR/main.py not found." >&2
    exit 1
fi

PYTHON_BIN=""
for cand in /opt/homebrew/bin/python3 /usr/local/bin/python3 "$(command -v python3 2>/dev/null || true)"; do
    if [ -n "$cand" ] && [ -x "$cand" ]; then
        PYTHON_BIN="$cand"
        break
    fi
done

if [ -z "$PYTHON_BIN" ]; then
    echo "[!] python3 was not found." >&2
    echo "[i] Install Python 3 via Homebrew (brew install python) or https://www.python.org/downloads/" >&2
    exit 1
fi

if [ -x "$VENV_DIR/bin/python" ] && "$VENV_DIR/bin/python" -c "import packaging" >/dev/null 2>&1; then
    exec "$VENV_DIR/bin/python" "$SRC_DIR/main.py" "$@"
fi

if "$PYTHON_BIN" -c "import packaging" >/dev/null 2>&1; then
    exec "$PYTHON_BIN" "$SRC_DIR/main.py" "$@"
fi

if "$PYTHON_BIN" -m venv "$VENV_DIR" 2>/dev/null && "$VENV_DIR/bin/python" -m pip install --quiet -r "$SRC_DIR/requirements.txt" 2>/dev/null; then
    exec "$VENV_DIR/bin/python" "$SRC_DIR/main.py" "$@"
fi

rm -rf "$VENV_DIR" 2>/dev/null || true
exec "$PYTHON_BIN" "$SRC_DIR/main.py" "$@"
