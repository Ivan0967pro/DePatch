#!/usr/bin/env bash
set -euo pipefail

# DePatch — 1-click installer for macOS (Intel & Apple Silicon)
# Usage: curl -fsSL https://raw.githubusercontent.com/Ivan0967pro/DePatch/main/scripts/quick_install_macos.sh | bash

REPO="Ivan0967pro/DePatch"
ASSET="DePatch_macOS"
URL="https://github.com/${REPO}/releases/latest/download/${ASSET}"
BIN_DIR="${HOME}/.local/bin"
TARGET="${BIN_DIR}/depatch"
APP_CMD="${HOME}/Applications/DePatch.command"

echo ""
echo "  ==========================================="
echo "    DePatch — установка в 1 клик (macOS)"
echo "  ==========================================="
echo ""

mkdir -p "$BIN_DIR" "${HOME}/Applications"

echo "[*] Скачивание ${ASSET}..."
curl -fL --progress-bar "$URL" -o "$TARGET"
chmod +x "$TARGET"
/usr/bin/xattr -dr com.apple.quarantine "$TARGET" 2>/dev/null || true

cat > "$APP_CMD" <<EOF
#!/usr/bin/env bash
exec "${TARGET}" "\$@"
EOF
chmod +x "$APP_CMD"
/usr/bin/xattr -dr com.apple.quarantine "$APP_CMD" 2>/dev/null || true

echo "[+] Установлено: ${TARGET}"
echo "[+] Создан лаунчер: ${APP_CMD} (можно открывать двойным кликом)"
echo "[*] Запускаю DePatch..."
exec "$TARGET" "$@"
