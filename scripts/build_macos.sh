#!/usr/bin/env bash
set -euo pipefail

# Build standalone macOS binary via PyInstaller (universal2 by default, with native fallback on single-arch Python)

SCRIPT_DIR="$(cd -P -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
ROOT_DIR="$(cd -P -- "$SCRIPT_DIR/.." && pwd)"
SRC_DIR="$ROOT_DIR/source"
VENV_DIR="$SRC_DIR/.venv-build"
TARGET_ARCH="${1:-universal2}"
OUTPUT_NAME="DePatch_macOS"

MACHINE="$(uname -m)"
ROSETTA="$(/usr/sbin/sysctl -n sysctl.proc_translated 2>/dev/null || sysctl -n sysctl.proc_translated 2>/dev/null || echo 0)"
if [ "$MACHINE" = "arm64" ] || [ "$MACHINE" = "aarch64" ] || [ "$ROSETTA" = "1" ]; then
    HOST_ARCH="arm64"
else
    HOST_ARCH="x86_64"
fi

PYTHON_BIN=""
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
    if "$cand" -c "import sys, tkinter; raise SystemExit(0 if sys.version_info >= (3, 10) else 1)" >/dev/null 2>&1; then
        PYTHON_BIN="$cand"
        break
    fi
done

if [ -z "$PYTHON_BIN" ]; then
    echo "[!] Error: Python 3.10+ with tkinter is required on macOS (brew install python python-tk or python.org universal2 installer)." >&2
    exit 1
fi

echo "[*] Building ${OUTPUT_NAME} (target=${TARGET_ARCH}, host=${HOST_ARCH}) from ${SRC_DIR} ..."

if [ ! -x "$VENV_DIR/bin/python" ] || ! "$VENV_DIR/bin/python" -c "import sys, tkinter; raise SystemExit(0 if sys.version_info >= (3, 10) else 1)" >/dev/null 2>&1; then
    rm -rf "$VENV_DIR"
    "$PYTHON_BIN" -m venv "$VENV_DIR"
fi

"$VENV_DIR/bin/python" -m pip install --quiet --upgrade pip
"$VENV_DIR/bin/python" -m pip install --quiet -r "$SRC_DIR/requirements-build.txt"

OUT_FILE="$SRC_DIR/dist/$OUTPUT_NAME"
rm -f "$OUT_FILE" "${OUT_FILE}.sha256"

COMMON_ARGS=(
    --onefile
    --icon=icon.ico
    --add-data "icon.ico:."
    --add-data "patcher/flow/extension:patcher/flow/extension"
    --name="$OUTPUT_NAME"
    --noupx
    --hidden-import=tkinter
    --hidden-import=packaging
    --hidden-import=packaging.version
    --hidden-import=packaging.specifiers
    --hidden-import=packaging.requirements
    --hidden-import=patcher.gui.app
    --hidden-import=patcher.core.engine
    --hidden-import=patcher.core.guard
    --hidden-import=patcher.core.diagnostics
    --hidden-import=patcher.core.uninstall
    --hidden-import=patcher.core.cleanup
    --hidden-import=patcher.utils.binary
    --collect-submodules=patcher
    --collect-submodules=packaging
    --clean
    main.py
)

cd "$SRC_DIR"
if [ "$TARGET_ARCH" = "universal2" ]; then
    if ! "$VENV_DIR/bin/pyinstaller" --target-arch universal2 "${COMMON_ARGS[@]}"; then
        echo "[i] Python/Tk is single-arch; falling back to native macOS build (${HOST_ARCH})..."
        "$VENV_DIR/bin/pyinstaller" "${COMMON_ARGS[@]}"
    fi
else
    "$VENV_DIR/bin/pyinstaller" --target-arch "$TARGET_ARCH" "${COMMON_ARGS[@]}"
fi

if [ ! -f "$OUT_FILE" ]; then
    echo "[!] Build failed: $OUT_FILE not found." >&2
    exit 1
fi

chmod +x "$OUT_FILE"

if command -v shasum >/dev/null 2>&1; then
    (cd "$SRC_DIR/dist" && shasum -a 256 "$OUTPUT_NAME" > "${OUTPUT_NAME}.sha256")
fi

echo "[+] Built: $OUT_FILE"
