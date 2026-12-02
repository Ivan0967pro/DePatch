import os
import json
import urllib.request
import urllib.error
import webbrowser

from patcher.constants import VERSION, COLOR_CYAN, COLOR_GREEN, COLOR_YELLOW, COLOR_RED, COLOR_BOLD, COLOR_UNDERLINE
from patcher.utils.console import color, link, info, ok, warn, err, hint, _frame_border, _frame_row


GITHUB_REPO = os.environ.get("DEPATCH_REPO") or os.environ.get("OPEN_AG_PATCHER_REPO") or "Ivan0967pro/DePatch"
GITHUB_REPO = GITHUB_REPO.strip()
REPO_URL = f"https://github.com/{GITHUB_REPO}"
RELEASES_URL = f"{REPO_URL}/releases"
ISSUES_URL = f"{REPO_URL}/issues"
API_URL = f"https://api.github.com/repos/{GITHUB_REPO}/releases/latest"
GOIDA_VPN_URL = "https://github.com/AvenCores/goida-vpn-configs"

LAST_UPDATE_RESULT = None


def get_last_update_result():
    return LAST_UPDATE_RESULT


def set_last_update_result(result):
    global LAST_UPDATE_RESULT
    LAST_UPDATE_RESULT = result


def print_network_error_warning():
    """Печатает предупреждение об ошибке сети и совет по VPN при ручной проверке обновлений."""
    warn("Не удалось проверить обновления (ошибка сети).")
    vpn_link = link(GOIDA_VPN_URL, "goida-vpn-configs", COLOR_CYAN, COLOR_UNDERLINE)
    hint("Рекомендация: включите VPN для подключения к GitHub и проверки новых версий.")
    hint(f"Бесплатные VPN-конфиги: {vpn_link} (автообновляемые V2Ray/VLESS/Hysteria от AvenCores)")


def print_network_error_banner():
    """Печатает заметную рамку в главном меню при сетевой ошибке проверки обновлений."""
    vpn_link = link(GOIDA_VPN_URL, "goida-vpn-configs", COLOR_CYAN, COLOR_UNDERLINE)
    print(f"  {_frame_border('╔', '═', '╗', COLOR_YELLOW)}")
    print(f"  {_frame_row(color('ВНИМАНИЕ: ошибка проверки обновлений', COLOR_YELLOW, COLOR_BOLD), accent=COLOR_YELLOW)}")
    print(f"  {_frame_row(color('Включите VPN для доступа к GitHub', COLOR_CYAN, COLOR_BOLD), accent=COLOR_YELLOW)}")
    print(f"  {_frame_row(color(f'Бесплатный VPN: {vpn_link}', COLOR_CYAN), accent=COLOR_YELLOW)}")
    print(f"  {_frame_border('╚', '═', '╝', COLOR_YELLOW)}")
    print()


def print_update_status_notice():
    """Печатает статус обновлений или предупреждение о сетевой ошибке в главном меню."""
    if LAST_UPDATE_RESULT == "network_error":
        print_network_error_banner()
    elif isinstance(LAST_UPDATE_RESULT, tuple) and LAST_UPDATE_RESULT[0] == "update_available":
        _, tag, url = LAST_UPDATE_RESULT
        info(f"Доступна новая версия: {color(tag, COLOR_GREEN, COLOR_BOLD)} (текущая: {color(VERSION, COLOR_YELLOW)})")
        hint(f"Скачать: {color(url, COLOR_CYAN)}")
        print()
    elif LAST_UPDATE_RESULT == "up_to_date":
        ok(f"Установлена актуальная версия DePatch (v{VERSION})")
        print()


def _parse_version(v):
    """Parse a version string like '2.0.1' into a tuple of ints."""
    v = v.strip().lstrip("vV")
    parts = []
    for p in v.split("."):
        try:
            parts.append(int(p))
        except ValueError:
            break
    return tuple(parts)


def _fetch_latest_release(timeout=5):
    """Fetch latest release info from GitHub API. Returns (tag, html_url) or (None, None)."""
    req = urllib.request.Request(API_URL, headers={
        "Accept": "application/vnd.github.v3+json",
        "User-Agent": f"DePatch/{VERSION}",
    })
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            data = json.loads(resp.read().decode("utf-8"))
            tag = data.get("tag_name", "")
            html_url = data.get("html_url", "")
            return tag, html_url
    except Exception:
        return None, None


def check_for_updates(silent=True, timeout=5):
    """Проверяет наличие новой версии DePatch. Возвращает True, если доступно обновление."""
    global LAST_UPDATE_RESULT
    tag, url = _fetch_latest_release(timeout=timeout)

    if tag is None:
        LAST_UPDATE_RESULT = "network_error"
        if not silent:
            print_network_error_warning()
        return False

    current = _parse_version(VERSION)
    latest = _parse_version(tag)

    if latest > current:
        LAST_UPDATE_RESULT = ("update_available", tag, url)
        if not silent:
            info(f"Доступна новая версия: {color(tag, COLOR_GREEN, COLOR_BOLD)} (текущая: {color(VERSION, COLOR_YELLOW)})")
            hint(f"Скачать: {color(url, COLOR_CYAN)}")
        return True

    LAST_UPDATE_RESULT = "up_to_date"
    if not silent:
        ok(f"Уже установлена актуальная версия DePatch (v{VERSION})")
    return False


def open_releases_page():
    """Открывает страницу релизов GitHub в браузере по умолчанию."""
    webbrowser.open(RELEASES_URL)
    ok(f"Открываем: {color(RELEASES_URL, COLOR_CYAN)}")


def open_issues_page():
    """Открывает страницу GitHub Issues в браузере по умолчанию."""
    webbrowser.open(ISSUES_URL)
    ok(f"Открываем: {color(ISSUES_URL, COLOR_CYAN)}")


def handle_patch_failure():
    """Обработка ошибки патчинга или отсутствия сигнатуры."""
    from patcher.cli import confirmed

    print()
    info("Проверяем наличие обновлений DePatch...")
    has_update = check_for_updates(silent=True)

    if has_update and isinstance(LAST_UPDATE_RESULT, tuple) and LAST_UPDATE_RESULT[0] == "update_available":
        _, tag, url = LAST_UPDATE_RESULT
        info(f"Доступно обновление DePatch: {color(tag, COLOR_GREEN, COLOR_BOLD)} (текущая: {color(VERSION, COLOR_YELLOW)})")
        hint(f"Скачать: {color(url, COLOR_CYAN)}")
        if confirmed("Вышло обновление DePatch. Открыть страницу релизов для скачивания?"):
            webbrowser.open(url or RELEASES_URL)
            ok(f"Открываем: {color(url or RELEASES_URL, COLOR_CYAN)}")
    else:
        if LAST_UPDATE_RESULT == "up_to_date":
            ok(f"Вы используете последнюю версию DePatch (v{VERSION}).")

        hint(f"Трекер проблем: {color(ISSUES_URL, COLOR_CYAN)}")
        if confirmed("Открыть GitHub, чтобы сообщить о проблеме?"):
            webbrowser.open(ISSUES_URL)
            ok(f"Открываем: {color(ISSUES_URL, COLOR_CYAN)}")
