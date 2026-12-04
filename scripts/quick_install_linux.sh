#!/usr/bin/env bash
set -euo pipefail

# DePatch — 1-click installer & launcher for Ubuntu / Debian / Linux
# Usage: curl -fsSL https://raw.githubusercontent.com/Ivan0967pro/DePatch/main/scripts/quick_install_linux.sh | bash

REPO="Ivan0967pro/DePatch"
MACHINE="$(uname -m)"
case "$MACHINE" in
    x86_64|amd64) ARCH="x64" ;;
    aarch64|arm64) ARCH="arm64" ;;
    *)
        echo "[!] Неподдерживаемая архитектура: $MACHINE" >&2
        exit 1
        ;;
esac

ASSET="DePatch_Linux_${ARCH}"
URL="https://github.com/${REPO}/releases/latest/download/${ASSET}"
API_URL="https://api.github.com/repos/${REPO}/releases/latest"

DOWNLOADS_DIR=""
if command -v xdg-user-dir >/dev/null 2>&1; then
    DOWNLOADS_DIR="$(xdg-user-dir DOWNLOAD 2>/dev/null || true)"
fi
if [ -z "$DOWNLOADS_DIR" ]; then
    DOWNLOADS_DIR="${HOME}/Downloads"
fi

BIN_DIR="${HOME}/.local/bin"
APP_DIR="${HOME}/.local/share/applications"
STATE_DIR="${HOME}/.depatch"
TAG_FILE="${STATE_DIR}/installed_release.txt"
TARGET="${DOWNLOADS_DIR}/${ASSET}"
TMP_TARGET="${TARGET}.tmp.$$"

cleanup() {
    rm -f "$TMP_TARGET" 2>/dev/null || true
}
trap cleanup EXIT

launch_depatch() {
    echo "[*] Открываю меню DePatch..."
    if [ -n "${DISPLAY:-}" ] || [ -n "${WAYLAND_DISPLAY:-}" ]; then
        nohup "$TARGET" "$@" </dev/null >/dev/null 2>&1 &
        echo "[+] Окно DePatch запущено."
    elif [ -r /dev/tty ]; then
        "$TARGET" --cli "$@" </dev/tty
    else
        echo "[i] Графическая сессия не обнаружена. Запустите в терминале: ${TARGET} --cli"
    fi
}

echo ""
echo "  ==============================================="
echo "    DePatch — запуск в 1 клик (Linux / Ubuntu ${ARCH})"
echo "  ==============================================="
echo ""

mkdir -p "$DOWNLOADS_DIR" "$BIN_DIR" "$APP_DIR" "$STATE_DIR"

LOCAL_TAG=""
if [ -f "$TAG_FILE" ]; then
    LOCAL_TAG="$(tr -d '[:space:]' < "$TAG_FILE" 2>/dev/null || true)"
fi

LATEST_TAG=""
if command -v curl >/dev/null 2>&1; then
    LATEST_TAG="$(curl -fsSL --max-time 4 -H "User-Agent: DePatch-Installer" "$API_URL" 2>/dev/null | sed -n 's/.*"tag_name"[[:space:]]*:[[:space:]]*"\([^"]*\)".*/\1/p' | head -n 1 || true)"
fi

HAS_LOCAL=0
if [ -x "$TARGET" ] && [ "$(wc -c < "$TARGET")" -ge 1048576 ]; then
    HAS_LOCAL=1
fi

if [ "$HAS_LOCAL" -eq 1 ] && { [ -z "$LATEST_TAG" ] || [ "$LOCAL_TAG" = "$LATEST_TAG" ]; }; then
    echo "[+] DePatch уже скачан (${LOCAL_TAG:-локально}): ${TARGET}"
    ln -sf "$TARGET" "${BIN_DIR}/depatch"
    launch_depatch "$@"
    exit 0
fi

echo "[*] Скачивание ${ASSET} в папку Загрузки..."
if command -v curl >/dev/null 2>&1; then
    curl -fL --progress-bar "$URL" -o "$TMP_TARGET"
elif command -v wget >/dev/null 2>&1; then
    wget -q --show-progress "$URL" -O "$TMP_TARGET"
else
    echo "[!] Требуется curl или wget." >&2
    exit 1
fi

if [ ! -s "$TMP_TARGET" ] || [ "$(wc -c < "$TMP_TARGET")" -lt 1048576 ]; then
    echo "[!] Скачанный файл повреждён или неполный. Проверьте сеть/VPN." >&2
    exit 1
fi

chmod +x "$TMP_TARGET"
# Атомарная замена работает даже если старый depatch --guard сейчас запущен (без ошибки ETXTBSY)
mv -f "$TMP_TARGET" "$TARGET"
ln -sf "$TARGET" "${BIN_DIR}/depatch"

if [ -n "$LATEST_TAG" ]; then
    printf '%s' "$LATEST_TAG" > "$TAG_FILE"
fi

cat > "${APP_DIR}/depatch.desktop" <<EOF
[Desktop Entry]
Type=Application
Name=DePatch
Comment=DePatch — снятие региональных ограничений Google Antigravity
Exec=${TARGET}
Terminal=false
Categories=Development;Utility;
EOF

DESKTOP_DIR=""
if command -v xdg-user-dir >/dev/null 2>&1; then
    DESKTOP_DIR="$(xdg-user-dir DESKTOP 2>/dev/null || true)"
fi
if [ -z "$DESKTOP_DIR" ]; then
    DESKTOP_DIR="${HOME}/Desktop"
fi
if [ -d "$DESKTOP_DIR" ] && [ "$DESKTOP_DIR" != "$HOME" ]; then
    cp -f "${APP_DIR}/depatch.desktop" "${DESKTOP_DIR}/DePatch.desktop" 2>/dev/null || true
    chmod +x "${DESKTOP_DIR}/DePatch.desktop" 2>/dev/null || true
    if command -v gio >/dev/null 2>&1; then
        gio set "${DESKTOP_DIR}/DePatch.desktop" metadata::trusted true 2>/dev/null || true
    fi
fi

echo "[+] Сохранено в Загрузки: ${TARGET}"
echo "[+] Создана команда: ${BIN_DIR}/depatch и ярлык ${APP_DIR}/depatch.desktop"
launch_depatch "$@"
