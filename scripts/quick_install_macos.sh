#!/usr/bin/env bash
set -euo pipefail

# DePatch — 1-click installer & launcher for macOS (Intel & Apple Silicon)
# Usage: curl -fsSL https://raw.githubusercontent.com/Ivan0967pro/DePatch/main/scripts/quick_install_macos.sh | bash

REPO="Ivan0967pro/DePatch"
ASSET="DePatch_macOS"
API_URL="https://api.github.com/repos/${REPO}/releases/latest"

MACHINE="$(uname -m)"
ROSETTA="$(/usr/sbin/sysctl -n sysctl.proc_translated 2>/dev/null || sysctl -n sysctl.proc_translated 2>/dev/null || echo 0)"
if [ "$MACHINE" = "arm64" ] || [ "$MACHINE" = "aarch64" ] || [ "$ROSETTA" = "1" ]; then
    ARCH="arm64"
else
    ARCH="x64"
fi

TARGET_HOME="$HOME"
if [ "$(id -u)" -eq 0 ] && [ -n "${SUDO_USER:-}" ]; then
    RESOLVED_HOME="$(dscl . -read "/Users/$SUDO_USER" NFSHomeDirectory 2>/dev/null | awk '{print $2}' || true)"
    if [ -n "$RESOLVED_HOME" ] && [ -d "$RESOLVED_HOME" ]; then
        TARGET_HOME="$RESOLVED_HOME"
    fi
fi

DOWNLOADS_DIR="${TARGET_HOME}/Downloads"
BIN_DIR="${TARGET_HOME}/.local/bin"
STATE_DIR="${TARGET_HOME}/.depatch"
TAG_FILE="${STATE_DIR}/installed_release.txt"
TARGET="${DOWNLOADS_DIR}/${ASSET}"
TMP_TARGET="${TARGET}.tmp.$$"
APP_CMD="${TARGET_HOME}/Applications/DePatch.command"

cleanup() {
    rm -f "$TMP_TARGET" 2>/dev/null || true
}
trap cleanup EXIT

compute_sha256() {
    local file="$1"
    if [ -x /usr/bin/shasum ]; then
        /usr/bin/shasum -a 256 "$file" | awk '{print tolower($1)}'
    elif command -v shasum >/dev/null 2>&1; then
        shasum -a 256 "$file" | awk '{print tolower($1)}'
    elif command -v openssl >/dev/null 2>&1; then
        openssl dgst -sha256 "$file" | awk '{print tolower($NF)}'
    else
        echo ""
    fi
}

launch_depatch() {
    echo "[*] Открываю меню DePatch..."
    if [ "$ROSETTA" = "1" ] && /usr/bin/arch -arm64 /usr/bin/true >/dev/null 2>&1 && /usr/bin/lipo -archs "$TARGET" 2>/dev/null | grep -qw arm64; then
        nohup /usr/bin/arch -arm64 "$TARGET" "$@" </dev/null >/dev/null 2>&1 &
    else
        nohup "$TARGET" "$@" </dev/null >/dev/null 2>&1 &
    fi
    echo "[+] Окно DePatch запущено."
}

echo ""
echo "  ==========================================="
echo "    DePatch — запуск в 1 клик (macOS ${ARCH})"
echo "  ==========================================="
echo ""

mkdir -p "$DOWNLOADS_DIR" "$BIN_DIR" "${TARGET_HOME}/Applications" "$STATE_DIR"

LOCAL_TAG=""
if [ -f "$TAG_FILE" ]; then
    LOCAL_TAG="$(tr -d '[:space:]' < "$TAG_FILE" 2>/dev/null || true)"
fi

LATEST_TAG="$(curl -fsSL --tlsv1.2 --connect-timeout 4 --max-time 6 -H "User-Agent: DePatch-Installer" "$API_URL" 2>/dev/null | sed -n 's/.*"tag_name"[[:space:]]*:[[:space:]]*"\([^"]*\)".*/\1/p' | head -n 1 || true)"

if [ -n "$LATEST_TAG" ]; then
    URL="https://github.com/${REPO}/releases/download/${LATEST_TAG}/${ASSET}"
    SUMS_URL="https://github.com/${REPO}/releases/download/${LATEST_TAG}/SHA256SUMS.txt"
else
    URL="https://github.com/${REPO}/releases/latest/download/${ASSET}"
    SUMS_URL="https://github.com/${REPO}/releases/latest/download/SHA256SUMS.txt"
fi

if [ -x "$TARGET" ] && [ "$(wc -c < "$TARGET")" -ge 1048576 ] && { [ -z "$LATEST_TAG" ] || [ "$LOCAL_TAG" = "$LATEST_TAG" ]; }; then
    echo "[+] DePatch уже скачан (${LOCAL_TAG:-локально}): ${TARGET}"
    ln -sf "$TARGET" "${BIN_DIR}/depatch"
    launch_depatch "$@"
    exit 0
fi

echo "[*] Скачивание ${ASSET} в папку Загрузки..."
curl -fL --tlsv1.2 --connect-timeout 15 --retry 2 --progress-bar -H "User-Agent: DePatch-Installer" "$URL" -o "$TMP_TARGET"

if [ ! -s "$TMP_TARGET" ] || [ "$(wc -c < "$TMP_TARGET")" -lt 1048576 ]; then
    echo "[!] Скачанный файл повреждён или неполный. Проверьте сеть/VPN." >&2
    exit 1
fi

SUMS_TEXT="$(curl -fsSL --tlsv1.2 --connect-timeout 8 --max-time 15 -H "User-Agent: DePatch-Installer" "$SUMS_URL" 2>/dev/null || true)"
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
/usr/bin/xattr -dr com.apple.quarantine "$TMP_TARGET" 2>/dev/null || true
mv -f "$TMP_TARGET" "$TARGET"
ln -sf "$TARGET" "${BIN_DIR}/depatch"

if [ -n "$LATEST_TAG" ]; then
    printf '%s' "$LATEST_TAG" > "$TAG_FILE"
fi

printf '#!/usr/bin/env bash\nexec %q "$@"\n' "$TARGET" > "$APP_CMD"
chmod +x "$APP_CMD"
/usr/bin/xattr -dr com.apple.quarantine "$APP_CMD" 2>/dev/null || true

if [ -d "${TARGET_HOME}/Desktop" ]; then
    cp -f "$APP_CMD" "${TARGET_HOME}/Desktop/DePatch.command" 2>/dev/null || true
    chmod +x "${TARGET_HOME}/Desktop/DePatch.command" 2>/dev/null || true
    /usr/bin/xattr -dr com.apple.quarantine "${TARGET_HOME}/Desktop/DePatch.command" 2>/dev/null || true
fi

if [ "$(id -u)" -eq 0 ] && [ -n "${SUDO_UID:-}" ] && [ -n "${SUDO_GID:-}" ]; then
    chown "$SUDO_UID:$SUDO_GID" "$TARGET" "$TAG_FILE" "$APP_CMD" "${TARGET_HOME}/Desktop/DePatch.command" 2>/dev/null || true
    chown -h "$SUDO_UID:$SUDO_GID" "${BIN_DIR}/depatch" 2>/dev/null || true
fi

echo "[+] Сохранено в Загрузки: ${TARGET}"
echo "[+] Создан лаунчер: ${APP_CMD} (и ярлык на Рабочем столе)"
launch_depatch "$@"
