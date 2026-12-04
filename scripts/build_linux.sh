#!/usr/bin/env bash
set -euo pipefail

# Build standalone Linux / Ubuntu ELF binary via PyInstaller

SCRIPT_DIR="$(cd -P "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT_DIR="$(cd -P "$SCRIPT_DIR/.." && pwd)"
SRC_DIR="$ROOT_DIR/source"
VENV_DIR="$SRC_DIR/.venv-build"

MACHINE="$(uname -m)"
case "$MACHINE" in
    x86_64|amd64) ARCH="x64" ;;
    aarch64|arm64) ARCH="arm64" ;;
    *) ARCH="$MACHINE" ;;
esac

OUTPUT_NAME="DePatch_Linux_${ARCH}"

echo "[*] Building ${OUTPUT_NAME} from ${SRC_DIR} ..."

if [ ! -x "$VENV_DIR/bin/python" ]; then
    python3 -m venv "$VENV_DIR"
fi

"$VENV_DIR/bin/python" -m pip install --quiet --upgrade pip
"$VENV_DIR/bin/python" -m pip install --quiet -r "$SRC_DIR/requirements-build.txt"

cd "$SRC_DIR"
"$VENV_DIR/bin/pyinstaller" \
    --onefile \
    --icon=icon.ico \
    --name="$OUTPUT_NAME" \
    --hidden-import=tkinter \
    --hidden-import=packaging \
    --hidden-import=packaging.version \
    --hidden-import=packaging.specifiers \
    --hidden-import=packaging.requirements \
    --hidden-import=patcher.gui.app \
    --hidden-import=patcher.core.engine \
    --hidden-import=patcher.core.guard \
    --hidden-import=patcher.core.diagnostics \
    --hidden-import=patcher.core.uninstall \
    --hidden-import=patcher.core.cleanup \
    --hidden-import=patcher.utils.binary \
    --clean \
    main.py

OUT_FILE="$SRC_DIR/dist/$OUTPUT_NAME"
chmod +x "$OUT_FILE"

if command -v sha256sum >/dev/null 2>&1; then
    (cd "$SRC_DIR/dist" && sha256sum "$OUTPUT_NAME" > "${OUTPUT_NAME}.sha256")
fi

echo "[+] Built: $OUT_FILE"
