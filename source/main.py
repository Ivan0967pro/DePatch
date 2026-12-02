import sys
import os

from patcher.constants import APP_NAME, VERSION
from patcher.utils.admin import is_admin, run_as_admin
from patcher.utils.console import setup_console
from patcher.utils.update import ISSUES_URL


def _print_help():
    script_name = os.path.basename(sys.argv[0]) or "main.py"
    cmd = script_name if getattr(sys, "frozen", False) else f"python3 {script_name}"
    print(f"{APP_NAME} v{VERSION} — снятие региональных ограничений Google Antigravity и Gemini")
    print()
    print("Использование:")
    print(f"  {cmd} [параметры] [путь_к_цели]")
    print()
    print("Режимы запуска:")
    print("  --web                    Открыть красивый веб-интерфейс (по умолчанию на десктопе)")
    print("  --cli                    Открыть консольное меню в терминале")
    print("  --port PORT              Задать порт локального веб-интерфейса (по умолчанию авто)")
    print("  --no-open                Запустить Web UI без автооткрытия вкладки браузера")
    print("  --patch-all              Пропатчить все найденные компоненты без меню и выйти")
    print("  --status                 Показать найденные цели, статус патча и Update Guard")
    print("  --guard                  Запустить фоновый Update Guard (защита от обновлений)")
    print("  --guard-once             Однократно проверить и восстановить патч после обновлений")
    print("  --no-color               Отключить ANSI-цвета в консоли")
    print("  --skip-update-check      Не проверять обновления GitHub при запуске")
    print("  -v, --version            Показать версию")
    print("  -h, --help               Показать справку")


def _extract_port(argv):
    for i, a in enumerate(argv):
        if a == "--port" and i + 1 < len(argv):
            try:
                return int(argv[i + 1])
            except ValueError:
                return 0
        if a.startswith("--port="):
            try:
                return int(a.split("=", 1)[1])
            except ValueError:
                return 0
    return 0


def _maybe_elevate():
    if os.environ.get("SKIP_ELEVATION") == "1":
        return
    if os.name == "nt" and not is_admin():
        if run_as_admin():
            sys.exit(0)
        print("  [!] Не удалось получить права администратора — возможны ошибки записи.")
    elif os.name == "posix" and not is_admin():
        from patcher.cli import confirmed
        print("  [!] Для модификации системных каталогов (/usr, /opt, /Applications) может потребоваться sudo.")
        if confirmed("Перезапустить с sudo?"):
            try:
                if getattr(sys, "frozen", False):
                    args = ["sudo", "-E", sys.executable] + sys.argv[1:]
                else:
                    args = ["sudo", "-E", sys.executable] + sys.argv
                os.execvp("sudo", args)
            except Exception as e:
                print(f"  [!] Не удалось перезапустить через sudo: {e}")
                sys.exit(1)
        else:
            from patcher.constants import COLOR_YELLOW
            from patcher.utils.console import color
            print(color("  [!] Продолжаем без root-прав (для ~/.local и пользовательских папок их достаточно).", COLOR_YELLOW))
            print()


if __name__ == "__main__":
    argv = sys.argv[1:]

    if "-h" in argv or "--help" in argv:
        _print_help()
        sys.exit(0)

    if "-v" in argv or "--version" in argv:
        print(f"{APP_NAME} v{VERSION}")
        sys.exit(0)

    if "--guard" in argv:
        from patcher.core.guard import run_guard_loop
        run_guard_loop()
        sys.exit(0)

    if "--guard-once" in argv:
        from patcher.core.guard import run_guard_once
        res = run_guard_once(auto_close=False)
        sys.exit(0 if res.get("ok") else 1)

    setup_console()

    if "--status" in argv:
        from patcher.cli import run_status
        run_status()
        sys.exit(0)

    if "--patch-all" in argv:
        from patcher.core.engine import patch_all
        from patcher.utils.console import step, ok, warn
        res = patch_all(auto_close=True)
        for r in res.get("results", []):
            step(r["name"], r["ok"], r["message"])
        (ok if res.get("ok") else warn)(res.get("message", ""))
        sys.exit(0 if res.get("ok") else 1)

    force_cli = "--cli" in argv
    force_web = "--web" in argv
    skip_upd = "--skip-update-check" in argv or os.environ.get("SKIP_UPDATE_CHECK") == "1"

    from patcher.web.server import has_gui_session, run_web_ui

    use_web = force_web or (not force_cli and has_gui_session())

    # On desktop Windows, elevate before launching so Web UI & CLI can patch Program Files / system dirs
    if os.name == "nt":
        _maybe_elevate()
    elif not use_web:
        _maybe_elevate()

    try:
        if use_web:
            run_web_ui(
                port=_extract_port(argv),
                open_browser="--no-open" not in argv,
                skip_update_check=skip_upd,
            )
        else:
            from patcher.cli import run_cli
            run_cli()
    except KeyboardInterrupt:
        print("\n  [i] Выход...")
        sys.exit(0)
    except (PermissionError, OSError) as e:
        print(f"\n  [!] Ошибка файловой системы: {e}")
        if sys.platform == "darwin":
            print("  [i] macOS заблокировала запись внутри Antigravity.app.")
            print("  [i] Закройте Antigravity и запустите с sudo: sudo ./DePatch_macOS")
        else:
            print("  [i] Нет прав на запись — запустите от имени администратора/root и закройте Antigravity.")
        sys.exit(1)
    except Exception as e:
        print(f"\n  [!] Непредвиденная ошибка: {e}")
        print(f"  [i] Сообщить о проблеме: {ISSUES_URL}")
        sys.exit(1)
