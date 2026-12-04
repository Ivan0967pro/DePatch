"""Главная точка входа DePatch (`python -m patcher`, `depatch`, `source/main.py`)."""

import ctypes
import os
import sys

from patcher.constants import APP_NAME, VERSION
from patcher.utils.admin import (
    acquire_single_instance_lock,
    focus_existing_window,
    is_admin,
    release_single_instance_lock,
    run_as_admin,
)
from patcher.utils.console import setup_console
from patcher.utils.update import ISSUES_URL


def _attach_windows_console(allocate_if_missing=False):
    """Подключает консоль для frozen --windowed exe на Windows, если переданы CLI-флаги."""
    if os.name != "nt" or not getattr(sys, "frozen", False):
        return
    if sys.stdout is not None and hasattr(sys.stdout, "write"):
        return
    try:
        k32 = ctypes.windll.kernel32
        attached = bool(k32.AttachConsole(-1))  # ATTACH_PARENT_PROCESS
        if not attached and allocate_if_missing:
            attached = bool(k32.AllocConsole())
        if attached:
            sys.stdout = open("CONOUT$", "w", encoding="utf-8", errors="replace", buffering=1)
            sys.stderr = open("CONOUT$", "w", encoding="utf-8", errors="replace", buffering=1)
            sys.stdin = open("CONIN$", "r", encoding="utf-8", errors="replace")
    except Exception:
        pass


def _print_help():
    script_name = os.path.basename(sys.argv[0]) or "depatch"
    if script_name == "__main__.py":
        cmd = "python3 -m patcher"
    elif getattr(sys, "frozen", False) or script_name.lower().startswith("depatch"):
        cmd = script_name
    else:
        cmd = f"python3 {script_name}"
    print(f"{APP_NAME} v{VERSION} — снятие региональных ограничений Google Antigravity")
    print()
    print("Использование:")
    print(f"  {cmd} [параметры] [путь_к_цели]")
    print()
    print("Режимы запуска:")
    print("  --gui                    Открыть нативное десктопное окно (по умолчанию)")
    print("  --cli                    Открыть консольное меню в терминале")
    print("  --patch-all              Применить ко всем найденным компонентам без меню и выйти")
    print("  --status                 Показать найденные цели, статус и Update Guard")
    print("  --diagnose               Умная диагностика входа Antigravity (отчёт в файл и буфер)")
    print("  --fix-dns                Безопасно исправить сбой DNS/hosts (1.1.1.1 / 8.8.8.8, с бэкапом)")
    print("  --restore-dns            Вернуть прежние настройки DNS/hosts из бэкапа DePatch")
    print("  --watch-launch           Отслеживать запуск/вход Antigravity в реальном времени")
    print("  --clear-logs             Очистить локальный журнал и хронологию монитора")
    print("  --cleanup                Удалить следы прошлых патчеров, конфликты автозапуска и временные файлы")
    print("  --guard                  Запустить фоновый Update Guard (защита от обновлений)")
    print("  --guard-once             Однократно проверить и восстановить доступ после обновлений")
    print("  --uninstall              Полностью удалить DePatch с подтверждением")
    print("  --no-color               Отключить ANSI-цвета в консоли")
    print("  --skip-update-check      Не проверять обновления GitHub при запуске")
    print("  -v, --version            Показать версию")
    print("  -h, --help               Показать справку")


def _maybe_elevate(gui_mode=False):
    if os.environ.get("SKIP_ELEVATION") == "1":
        return
    if os.name == "nt" and not is_admin():
        if run_as_admin(gui_mode=gui_mode):
            sys.exit(0)
        if not gui_mode:
            print("  [!] Не удалось получить права администратора — возможны ошибки записи.")
    elif os.name == "posix" and not is_admin() and not gui_mode:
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


def _show_gui_error(title, text):
    try:
        import tkinter as tk
        from tkinter import messagebox
        r = tk.Tk()
        r.withdraw()
        messagebox.showerror(title, text)
        r.destroy()
    except Exception:
        if sys.stderr:
            print(f"[!] {title}: {text}", file=sys.stderr)


def main(argv=None):
    argv = list(sys.argv[1:] if argv is None else argv)

    if "-h" in argv or "--help" in argv:
        _attach_windows_console(allocate_if_missing=False)
        setup_console()
        _print_help()
        return 0

    if "-v" in argv or "--version" in argv:
        _attach_windows_console(allocate_if_missing=False)
        setup_console()
        print(f"{APP_NAME} v{VERSION}")
        return 0

    if "--guard" in argv:
        from patcher.core.guard import run_guard_loop
        run_guard_loop()
        return 0

    if "--guard-once" in argv:
        from patcher.core.guard import run_guard_once
        res = run_guard_once(auto_close=False)
        return 0 if res.get("ok") else 1

    if "--status" in argv:
        _attach_windows_console(allocate_if_missing=False)
        setup_console()
        from patcher.cli import run_status
        run_status()
        return 0

    if "--diagnose" in argv:
        _attach_windows_console(allocate_if_missing=False)
        setup_console()
        from patcher.cli import run_diagnose
        return run_diagnose()

    if "--fix-dns" in argv:
        _attach_windows_console(allocate_if_missing=False)
        setup_console()
        from patcher.core.engine import repair_network_dns
        from patcher.utils.console import ok, warn, info
        res = repair_network_dns()
        for act in res.get("actions") or []:
            info(act)
        (ok if res.get("ok") else warn)(res.get("message", ""))
        return 0 if res.get("ok") else 1

    if "--restore-dns" in argv:
        _attach_windows_console(allocate_if_missing=False)
        setup_console()
        from patcher.core.engine import restore_network_dns
        from patcher.utils.console import ok, warn
        res = restore_network_dns()
        (ok if res.get("ok") else warn)(res.get("message", ""))
        return 0 if res.get("ok") else 1

    if "--watch-launch" in argv:
        _attach_windows_console(allocate_if_missing=False)
        setup_console()
        from patcher.cli import run_watch_launch
        return run_watch_launch()

    if "--clear-logs" in argv:
        _attach_windows_console(allocate_if_missing=False)
        setup_console()
        from patcher.core.diagnostics import clear_diagnostic_logs
        from patcher.utils.console import ok
        res = clear_diagnostic_logs(remove_reports=False)
        ok(res["message"])
        return 0

    if "--cleanup" in argv:
        _attach_windows_console(allocate_if_missing=False)
        setup_console()
        from patcher.core.cleanup import cleanup_legacy_traces
        from patcher.core.engine import discover_all
        from patcher.utils.console import info, ok, warn
        targets = [t.get("path") for t in discover_all() if t.get("path")]
        res = cleanup_legacy_traces(
            target_paths=targets,
            remove_legacy_dirs=True,
            kill_legacy_processes=True,
            remove_legacy_autostart=True,
            clean_loopback_hosts=("--clean-hosts" in argv),
        )
        for act in res.get("actions") or []:
            info(act)
        for err_msg in res.get("errors") or []:
            warn(err_msg)
        if res.get("remaining_loopback_hosts"):
            warn("Обнаружены loopback-записи googleapis.com в hosts — запустите с --cleanup --clean-hosts или --fix-dns.")
        ok(f"Очистка завершена (удалено элементов: {res.get('count', 0)}).")
        return 0 if res.get("ok") else 1

    if "--uninstall" in argv:
        _attach_windows_console(allocate_if_missing=True)
        setup_console()
        from patcher.cli import confirmed
        from patcher.core.engine import has_dns_fix_backup
        from patcher.core.uninstall import perform_full_uninstall
        from patcher.utils.console import ok, warn, info
        warn("Будут удалены Update Guard, ярлыки, папка ~/.depatch и копии DePatch.")
        if not confirmed("Подтвердить полное удаление DePatch?"):
            info("Удаление отменено.")
            return 0
        do_restore_targets = confirmed("Откатить изменения Google Antigravity из резервных копий?")
        do_restore_dns = False
        if has_dns_fix_backup():
            do_restore_dns = confirmed("Вернуть прежние настройки DNS/hosts из бэкапа DePatch?")
        res = perform_full_uninstall(
            restore_targets=do_restore_targets,
            restore_dns=do_restore_dns,
        )
        for st in res.get("steps") or []:
            info(st)
        (ok if res.get("ok") else warn)(res.get("message", ""))
        return 0 if res.get("ok") else 1

    if "--patch-all" in argv:
        _attach_windows_console(allocate_if_missing=False)
        setup_console()
        from patcher.core.engine import patch_all
        from patcher.core.guard import ensure_guard_enabled_by_default
        from patcher.utils.console import step, ok, warn
        ensure_guard_enabled_by_default()
        res = patch_all(auto_close=True)
        for r in res.get("results", []):
            step(r["name"], r["ok"], r["message"])
        (ok if res.get("ok") else warn)(res.get("message", ""))
        return 0 if res.get("ok") else 1

    force_cli = "--cli" in argv
    force_gui = "--gui" in argv
    skip_upd = "--skip-update-check" in argv or os.environ.get("SKIP_UPDATE_CHECK") == "1"

    from patcher.gui.app import has_gui_support, run_gui

    use_gui = force_gui or (not force_cli and has_gui_support())

    if not use_gui:
        _attach_windows_console(allocate_if_missing=True)
        setup_console()

    if os.name == "nt":
        _maybe_elevate(gui_mode=use_gui)
    elif not use_gui:
        _maybe_elevate(gui_mode=False)

    try:
        if use_gui:
            wait_sec = 5.0 if os.environ.get("DEPATCH_RELAUNCH") == "1" else 0.0
            if not acquire_single_instance_lock("DePatch_GUI", wait_sec=wait_sec):
                focus_existing_window(APP_NAME)
                return 0
            try:
                run_gui(skip_update_check=skip_upd)
            finally:
                release_single_instance_lock("DePatch_GUI")
        else:
            from patcher.cli import run_cli
            run_cli()
    except KeyboardInterrupt:
        if not use_gui:
            print("\n  [i] Выход...")
        return 0
    except (PermissionError, OSError) as e:
        if use_gui:
            _show_gui_error(f"{APP_NAME} — Ошибка доступа", f"Ошибка файловой системы:\n{e}")
        else:
            print(f"\n  [!] Ошибка файловой системы: {e}")
            if sys.platform == "darwin":
                print("  [i] macOS заблокировала запись внутри Antigravity.app.")
                print("  [i] Закройте Antigravity и запустите с sudo: sudo ./DePatch_macOS")
            else:
                print("  [i] Нет прав на запись — запустите от имени администратора/root и закройте Antigravity.")
        return 1
    except Exception as e:
        if use_gui:
            _show_gui_error(f"{APP_NAME} — Ошибка", f"Непредвиденная ошибка:\n{e}\n\n{ISSUES_URL}")
        else:
            print(f"\n  [!] Непредвиденная ошибка: {e}")
            print(f"  [i] Сообщить о проблеме: {ISSUES_URL}")
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
