#!/usr/bin/env bash
set -euo pipefail

# DePatch — 1-click installer for macOS (Intel & Apple Silicon)
# Usage: curl -fsSL https://raw.githubusercontent.com/Ivan0967pro/DePatch/main/scripts/quick_install_macos.sh | bash

REPO="Ivan0967pro/DePatch"
ASSET="DePatch_macOS"
URL="https://github.com/${REPO}/releases/latest/download/${ASSET}"
BIN_DIR="${HOME}/.local/bin"
TARGET="${BIN_DIR}/depatch"
TMP_TARGET="${TARGET}.tmp.$$"
APP_CMD="${HOME}/Applications/DePatch.command"

cleanup() {
    rm -f "$TMP_TARGET" 2>/dev/null || true
}
trap cleanup EXIT

echo ""
echo "  ==========================================="
echo "    DePatch — установка в 1 клик (macOS)"
echo "  ==========================================="
echo ""

mkdir -p "$BIN_DIR" "${HOME}/Applications"

echo "[*] Скачивание ${ASSET}..."
curl -fL --progress-bar "$URL" -o "$TMP_TARGET"

if [ ! -s "$TMP_TARGET" ] || [ "$(wc -c < "$TMP_TARGET")" -lt 1048576 ]; then
    echo "[!] Скачанный файл повреждён или неполный. Проверьте сеть/VPN." >&2
    exit 1
fi

chmod +x "$TMP_TARGET"
/usr/bin/xattr -dr com.apple.quarantine "$TMP_TARGET" 2>/dev/null || true
mv -f "$TMP_TARGET" "$TARGET"

cat > "$APP_CMD" <<EOF
#!/usr/bin/env bash
exec "${TARGET}" "\$@"
EOF
chmod +x "$APP_CMD"
/usr/bin/xattr -dr com.apple.quarantine "$APP_CMD" 2>/dev/null || true

echo "[+] Установлено: ${TARGET}"
echo "[+] Создан лаунчер: ${APP_CMD} (можно открывать двойным кликом)"
echo "[*] Запускаю DePatch..."
nohup "$TARGET" "$@" </dev/null >/dev/null 2>&1 &
echo "[+] Окно DePatch запущено."
