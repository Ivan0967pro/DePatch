#!/usr/bin/env bash
set -euo pipefail

# Build standalone Linux / Ubuntu ELF binary via PyInstaller

SCRIPT_DIR="$(cd -P -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
ROOT_DIR="$(cd -P -- "$SCRIPT_DIR/.." && pwd)"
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

if ! command -v python3 >/dev/null 2>&1 || ! python3 -c "import sys; raise SystemExit(0 if sys.version_info >= (3, 10) else 1)" >/dev/null 2>&1; then
    echo "[!] Error: Python 3.10+ is required to build DePatch." >&2
    exit 1
fi

if ! python3 -c "import tkinter" >/dev/null 2>&1; then
    echo "[!] Error: python3-tk (tkinter) is required to build the GUI binary." >&2
    echo "    Ubuntu/Debian: sudo apt install -y python3-venv python3-tk libtk8.6 libtcl8.6" >&2
    echo "    Fedora:        sudo dnf install -y python3-tkinter" >&2
    echo "    Arch:          sudo pacman -S --needed tk" >&2
    exit 1
fi

if [ ! -x "$VENV_DIR/bin/python" ] || ! "$VENV_DIR/bin/python" -c "import sys, tkinter; raise SystemExit(0 if sys.version_info >= (3, 10) else 1)" >/dev/null 2>&1; then
    rm -rf "$VENV_DIR"
    python3 -m venv "$VENV_DIR"
fi

"$VENV_DIR/bin/python" -m pip install --quiet --upgrade pip
"$VENV_DIR/bin/python" -m pip install --quiet -r "$SRC_DIR/requirements-build.txt"

OUT_FILE="$SRC_DIR/dist/$OUTPUT_NAME"
rm -f "$OUT_FILE" "${OUT_FILE}.sha256"

cd "$SRC_DIR"
"$VENV_DIR/bin/pyinstaller" \
    --onefile \
    --icon=icon.ico \
    --add-data "icon.ico:." \
    --add-data "patcher/flow/extension:patcher/flow/extension" \
    --name="$OUTPUT_NAME" \
    --noupx \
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
    --collect-submodules=patcher \
    --collect-submodules=packaging \
    --clean \
    main.py

if [ ! -f "$OUT_FILE" ]; then
    echo "[!] Build failed: $OUT_FILE not found." >&2
    exit 1
fi

chmod +x "$OUT_FILE"

if command -v sha256sum >/dev/null 2>&1; then
    (cd "$SRC_DIR/dist" && sha256sum "$OUTPUT_NAME" > "${OUTPUT_NAME}.sha256")
elif command -v shasum >/dev/null 2>&1; then
    (cd "$SRC_DIR/dist" && shasum -a 256 "$OUTPUT_NAME" > "${OUTPUT_NAME}.sha256")
fi

echo "[+] Built: $OUT_FILE"
