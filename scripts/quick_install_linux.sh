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
API_URL="https://api.github.com/repos/${REPO}/releases/latest"

TARGET_HOME="$HOME"
if [ "$(id -u)" -eq 0 ] && [ -n "${SUDO_USER:-}" ]; then
    RESOLVED_HOME="$(getent passwd "$SUDO_USER" 2>/dev/null | cut -d: -f6 || true)"
    if [ -n "$RESOLVED_HOME" ] && [ -d "$RESOLVED_HOME" ]; then
        TARGET_HOME="$RESOLVED_HOME"
    fi
fi

DOWNLOADS_DIR=""
if [ "$TARGET_HOME" = "$HOME" ] && command -v xdg-user-dir >/dev/null 2>&1; then
    DOWNLOADS_DIR="$(xdg-user-dir DOWNLOAD 2>/dev/null || true)"
fi
if [ -z "$DOWNLOADS_DIR" ] || [ "$DOWNLOADS_DIR" = "$TARGET_HOME" ]; then
    DOWNLOADS_DIR="${TARGET_HOME}/Downloads"
fi

BIN_DIR="${TARGET_HOME}/.local/bin"
APP_DIR="${TARGET_HOME}/.local/share/applications"
STATE_DIR="${TARGET_HOME}/.depatch"
TAG_FILE="${STATE_DIR}/installed_release.txt"
TARGET="${DOWNLOADS_DIR}/${ASSET}"
TMP_TARGET="${TARGET}.tmp.$$"

cleanup() {
    rm -f "$TMP_TARGET" 2>/dev/null || true
}
trap cleanup EXIT

compute_sha256() {
    local file="$1"
    if command -v sha256sum >/dev/null 2>&1; then
        sha256sum "$file" | awk '{print tolower($1)}'
    elif command -v shasum >/dev/null 2>&1; then
        shasum -a 256 "$file" | awk '{print tolower($1)}'
    elif command -v openssl >/dev/null 2>&1; then
        openssl dgst -sha256 "$file" | awk '{print tolower($NF)}'
    else
        echo ""
    fi
}

fetch_text_url() {
    local url="$1"
    if command -v curl >/dev/null 2>&1; then
        curl -fsSL --tlsv1.2 --connect-timeout 8 --max-time 15 -H "User-Agent: DePatch-Installer" "$url" 2>/dev/null || true
    elif command -v wget >/dev/null 2>&1; then
        wget -qO- --https-only --timeout=10 --header="User-Agent: DePatch-Installer" "$url" 2>/dev/null || true
    else
        echo ""
    fi
}

escape_desktop_arg() {
    local s="$1"
    s="${s//\\/\\\\}"
    s="${s//\"/\\\"}"
    s="${s//\$/\\\$}"
    s="${s//\`/\\\`}"
    printf '"%s"' "$s"
}

launch_depatch() {
    echo "[*] Открываю меню DePatch..."
    if [ -n "${DISPLAY:-}" ] || [ -n "${WAYLAND_DISPLAY:-}" ]; then
        nohup "$TARGET" "$@" </dev/null >/dev/null 2>&1 &
        echo "[+] Окно DePatch запущено."
    elif [ -r /dev/tty ]; then
        "$TARGET" --cli "$@" </dev/tty
    else
        echo "[i] Графическая сессия не обнаружена. Запустите в терминале: \"${TARGET}\" --cli"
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

API_JSON="$(fetch_text_url "$API_URL")"
LATEST_TAG=""
if [ -n "$API_JSON" ]; then
    LATEST_TAG="$(printf '%s\n' "$API_JSON" | sed -n 's/.*"tag_name"[[:space:]]*:[[:space:]]*"\([^"]*\)".*/\1/p' | head -n 1 || true)"
fi

if [ -n "$LATEST_TAG" ]; then
    URL="https://github.com/${REPO}/releases/download/${LATEST_TAG}/${ASSET}"
    SUMS_URL="https://github.com/${REPO}/releases/download/${LATEST_TAG}/SHA256SUMS.txt"
else
    URL="https://github.com/${REPO}/releases/latest/download/${ASSET}"
    SUMS_URL="https://github.com/${REPO}/releases/latest/download/SHA256SUMS.txt"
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
    curl -fL --tlsv1.2 --connect-timeout 15 --retry 2 --progress-bar -H "User-Agent: DePatch-Installer" "$URL" -o "$TMP_TARGET"
elif command -v wget >/dev/null 2>&1; then
    wget --https-only --timeout=20 --tries=3 -q --show-progress --header="User-Agent: DePatch-Installer" "$URL" -O "$TMP_TARGET"
else
    echo "[!] Требуется curl или wget." >&2
    exit 1
fi

if [ ! -s "$TMP_TARGET" ] || [ "$(wc -c < "$TMP_TARGET")" -lt 1048576 ]; then
    echo "[!] Скачанный файл повреждён или неполный. Проверьте сеть/VPN." >&2
    exit 1
fi

SUMS_TEXT="$(fetch_text_url "$SUMS_URL")"
if [ -n "$SUMS_TEXT" ]; then
    EXPECTED_SHA="$(printf '%s\n' "$SUMS_TEXT" | awk -v want="$ASSET" '
        NF >= 2 {
            fname = $NF
            sub(/^\*/, "", fname)
            if (tolower(fname) == tolower(want) && length($1) == 64) {
                print tolower($1)
                exit
            }
        }
    ')"
    if [ -n "$EXPECTED_SHA" ]; then
        ACTUAL_SHA="$(compute_sha256 "$TMP_TARGET")"
        if [ -n "$ACTUAL_SHA" ]; then
            if [ "$ACTUAL_SHA" != "$EXPECTED_SHA" ]; then
                echo "[!] Ошибка проверки SHA-256 (ожидалось ${EXPECTED_SHA}, получено ${ACTUAL_SHA})." >&2
                exit 1
            fi
            echo "[+] Контрольная сумма SHA-256 проверена."
        fi
    fi
fi

chmod +x "$TMP_TARGET"
# Атомарная замена работает даже если старый depatch --guard сейчас запущен (без ошибки ETXTBSY)
mv -f "$TMP_TARGET" "$TARGET"
ln -sf "$TARGET" "${BIN_DIR}/depatch"

if [ -n "$LATEST_TAG" ]; then
    printf '%s' "$LATEST_TAG" > "$TAG_FILE"
fi

EXEC_QUOTED="$(escape_desktop_arg "$TARGET")"
cat > "${APP_DIR}/depatch.desktop" <<EOF
[Desktop Entry]
Type=Application
Name=DePatch
Comment=DePatch — снятие региональных ограничений Google Antigravity
Exec=${EXEC_QUOTED}
Terminal=false
Categories=Development;Utility;
EOF

DESKTOP_DIR=""
if [ "$TARGET_HOME" = "$HOME" ] && command -v xdg-user-dir >/dev/null 2>&1; then
    DESKTOP_DIR="$(xdg-user-dir DESKTOP 2>/dev/null || true)"
fi
if [ -z "$DESKTOP_DIR" ]; then
    DESKTOP_DIR="${TARGET_HOME}/Desktop"
fi
if [ -d "$DESKTOP_DIR" ] && [ "$DESKTOP_DIR" != "$TARGET_HOME" ]; then
    cp -f "${APP_DIR}/depatch.desktop" "${DESKTOP_DIR}/DePatch.desktop" 2>/dev/null || true
    chmod +x "${DESKTOP_DIR}/DePatch.desktop" 2>/dev/null || true
    if [ "$TARGET_HOME" = "$HOME" ] && command -v gio >/dev/null 2>&1; then
        gio set "${DESKTOP_DIR}/DePatch.desktop" metadata::trusted true 2>/dev/null || true
    fi
fi

if [ "$(id -u)" -eq 0 ] && [ -n "${SUDO_UID:-}" ] && [ -n "${SUDO_GID:-}" ]; then
    chown "$SUDO_UID:$SUDO_GID" "$TARGET" "$TAG_FILE" "${APP_DIR}/depatch.desktop" "${DESKTOP_DIR}/DePatch.desktop" 2>/dev/null || true
    chown -h "$SUDO_UID:$SUDO_GID" "${BIN_DIR}/depatch" 2>/dev/null || true
fi

echo "[+] Сохранено в Загрузки: ${TARGET}"
echo "[+] Создана команда: ${BIN_DIR}/depatch и ярлык ${APP_DIR}/depatch.desktop"
launch_depatch "$@"
