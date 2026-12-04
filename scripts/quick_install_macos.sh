#!/usr/bin/env bash
set -euo pipefail

# DePatch — 1-click installer & launcher for macOS (Intel & Apple Silicon)
# Usage: curl -fsSL https://raw.githubusercontent.com/Ivan0967pro/DePatch/main/scripts/quick_install_macos.sh | bash

REPO="Ivan0967pro/DePatch"
ASSET="DePatch_macOS"
URL="https://github.com/${REPO}/releases/latest/download/${ASSET}"
API_URL="https://api.github.com/repos/${REPO}/releases/latest"

DOWNLOADS_DIR="${HOME}/Downloads"
BIN_DIR="${HOME}/.local/bin"
STATE_DIR="${HOME}/.depatch"
TAG_FILE="${STATE_DIR}/installed_release.txt"
TARGET="${DOWNLOADS_DIR}/${ASSET}"
TMP_TARGET="${TARGET}.tmp.$$"
APP_CMD="${HOME}/Applications/DePatch.command"

cleanup() {
    rm -f "$TMP_TARGET" 2>/dev/null || true
}
trap cleanup EXIT

launch_depatch() {
    echo "[*] Открываю меню DePatch..."
    nohup "$TARGET" "$@" </dev/null >/dev/null 2>&1 &
    echo "[+] Окно DePatch запущено."
}

echo ""
echo "  ==========================================="
echo "    DePatch — запуск в 1 клик (macOS)"
echo "  ==========================================="
echo ""

mkdir -p "$DOWNLOADS_DIR" "$BIN_DIR" "${HOME}/Applications" "$STATE_DIR"

LOCAL_TAG=""
if [ -f "$TAG_FILE" ]; then
    LOCAL_TAG="$(tr -d '[:space:]' < "$TAG_FILE" 2>/dev/null || true)"
fi

LATEST_TAG="$(curl -fsSL --max-time 4 -H "User-Agent: DePatch-Installer" "$API_URL" 2>/dev/null | sed -n 's/.*"tag_name"[[:space:]]*:[[:space:]]*"\([^"]*\)".*/\1/p' | head -n 1 || true)"

if [ -x "$TARGET" ] && [ "$(wc -c < "$TARGET")" -ge 1048576 ] && { [ -z "$LATEST_TAG" ] || [ "$LOCAL_TAG" = "$LATEST_TAG" ]; }; then
    echo "[+] DePatch уже скачан (${LOCAL_TAG:-локально}): ${TARGET}"
    ln -sf "$TARGET" "${BIN_DIR}/depatch"
    launch_depatch "$@"
    exit 0
fi

echo "[*] Скачивание ${ASSET} в папку Загрузки..."
curl -fL --progress-bar "$URL" -o "$TMP_TARGET"

if [ ! -s "$TMP_TARGET" ] || [ "$(wc -c < "$TMP_TARGET")" -lt 1048576 ]; then
    echo "[!] Скачанный файл повреждён или неполный. Проверьте сеть/VPN." >&2
    exit 1
fi

chmod +x "$TMP_TARGET"
/usr/bin/xattr -dr com.apple.quarantine "$TMP_TARGET" 2>/dev/null || true
mv -f "$TMP_TARGET" "$TARGET"
ln -sf "$TARGET" "${BIN_DIR}/depatch"

if [ -n "$LATEST_TAG" ]; then
    printf '%s' "$LATEST_TAG" > "$TAG_FILE"
fi

cat > "$APP_CMD" <<EOF
#!/usr/bin/env bash
exec "${TARGET}" "\$@"
EOF
chmod +x "$APP_CMD"
/usr/bin/xattr -dr com.apple.quarantine "$APP_CMD" 2>/dev/null || true

if [ -d "${HOME}/Desktop" ]; then
    cp -f "$APP_CMD" "${HOME}/Desktop/DePatch.command" 2>/dev/null || true
    chmod +x "${HOME}/Desktop/DePatch.command" 2>/dev/null || true
    /usr/bin/xattr -dr com.apple.quarantine "${HOME}/Desktop/DePatch.command" 2>/dev/null || true
fi

echo "[+] Сохранено в Загрузки: ${TARGET}"
echo "[+] Создан лаунчер: ${APP_CMD} (и ярлык на Рабочем столе)"
launch_depatch "$@"
