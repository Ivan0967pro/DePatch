#!/usr/bin/env bash
set -euo pipefail

# DePatch — 1-click installer for Ubuntu / Debian / Linux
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
BIN_DIR="${HOME}/.local/bin"
APP_DIR="${HOME}/.local/share/applications"
TARGET="${BIN_DIR}/depatch"
TMP_TARGET="${TARGET}.tmp.$$"

cleanup() {
    rm -f "$TMP_TARGET" 2>/dev/null || true
}
trap cleanup EXIT

echo ""
echo "  ==============================================="
echo "    DePatch — установка в 1 клик (Linux / Ubuntu ${ARCH})"
echo "  ==============================================="
echo ""

mkdir -p "$BIN_DIR" "$APP_DIR"

echo "[*] Скачивание ${ASSET}..."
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

cat > "${APP_DIR}/depatch.desktop" <<EOF
[Desktop Entry]
Type=Application
Name=DePatch
Comment=DePatch — снятие региональных ограничений Google Antigravity и Gemini
Exec=${TARGET}
Terminal=false
Categories=Development;Utility;
EOF

echo "[+] Установлено: ${TARGET}"
echo "[+] Создан ярлык в меню приложений: ${APP_DIR}/depatch.desktop"
if [[ ":$PATH:" != *":$BIN_DIR:"* ]]; then
    echo "[i] Чтобы запускать командой 'depatch' из любого терминала:"
    echo "    echo 'export PATH=\"\$HOME/.local/bin:\$PATH\"' >> ~/.bashrc && source ~/.bashrc"
fi

echo "[*] Запускаю DePatch..."
if [ -n "${DISPLAY:-}" ] || [ -n "${WAYLAND_DISPLAY:-}" ]; then
    nohup "$TARGET" "$@" </dev/null >/dev/null 2>&1 &
    echo "[+] Окно DePatch запущено."
elif [ -r /dev/tty ]; then
    "$TARGET" --cli "$@" </dev/tty
else
    echo "[i] Графическая сессия не обнаружена. Запустите в терминале: ${TARGET} --cli"
fi
