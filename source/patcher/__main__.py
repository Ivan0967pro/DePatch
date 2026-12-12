"""Главная точка входа DePatch (`python -m patcher`, `depatch`, `source/main.py`)."""

import ctypes
import os
import shutil
import sys

if not __package__:
    _pkg_parent = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    if _pkg_parent not in sys.path:
        sys.path.insert(0, _pkg_parent)

from patcher.constants import APP_NAME, VERSION
from patcher.utils.admin import (
    acquire_single_instance_lock,
    build_posix_elevation_cmd,
    focus_existing_window,
    is_admin,
    release_single_instance_lock,
    run_as_admin,
)
from patcher.utils.console import ensure_std_streams, safe_print, setup_console
from patcher.utils.update import ISSUES_URL

_KNOWN_CLI_FLAGS = {
    "--gui",
    "--cli",
    "--patch-all",
    "--rollback",
    "-r",
    "--status",
    "--diagnose",
    "--fix-dns",
    "--restore-dns",
    "--watch-launch",
    "--clear-logs",
    "--cleanup",
    "--clean-hosts",
    "--guard",
    "--guard-once",
    "--flow-install",
    "--flow-check",
    "--uninstall",
    "--no-color",
    "--skip-update-check",
    "-v",
    "--version",
    "-h",
    "--help",
}


def _has_interactive_stdin():
    return bool(
        sys.stdin is not None
        and not getattr(sys.stdin, "_is_depatch_null", False)
        and hasattr(sys.stdin, "isatty")
        and sys.stdin.isatty()
    )


def _attach_windows_console(allocate_if_missing=False):
    """Подключает консоль для frozen --windowed exe на Windows, если переданы CLI-флаги."""
    if os.name != "nt" or not getattr(sys, "frozen", False):
        return
    if (
        sys.stdout is not None
        and not getattr(sys.stdout, "_is_depatch_null", False)
        and hasattr(sys.stdout, "write")
    ):
        return
    try:
        k32 = ctypes.windll.kernel32
        k32.AttachConsole.argtypes = [ctypes.c_int]
        k32.AttachConsole.restype = ctypes.c_int
        k32.AllocConsole.argtypes = []
        k32.AllocConsole.restype = ctypes.c_int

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
    script_name = os.path.basename(sys.argv[0]) if (sys.argv and sys.argv[0]) else "depatch"
    if not script_name:
        script_name = "depatch"
    if script_name == "__main__.py":
        cmd = "python3 -m patcher"
    elif getattr(sys, "frozen", False) or script_name.lower().startswith("depatch"):
        cmd = script_name
    else:
        cmd = f"python3 {script_name}"
    safe_print(f"{APP_NAME} v{VERSION} — снятие региональных ограничений Google Antigravity")
    safe_print()
    safe_print("Использование:")
    safe_print(f"  {cmd} [параметры] [путь_к_цели]")
    safe_print()
    safe_print("Режимы запуска:")
    safe_print("  --gui                    Открыть нативное десктопное окно (по умолчанию)")
    safe_print("  --cli                    Открыть консольное меню в терминале")
    safe_print("  --patch-all              Применить ко всем найденным компонентам без меню и выйти")
    safe_print("  -r, --rollback           Восстановить все компоненты из резервных копий и выйти")
    safe_print("  --status                 Показать найденные цели, статус и Update Guard")
    safe_print("  --diagnose               Умная диагностика входа Antigravity (отчёт в файл и буфер)")
    safe_print("  --fix-dns                Безопасно исправить сбой DNS/hosts (1.1.1.1 / 8.8.8.8, с бэкапом)")
    safe_print("  --restore-dns            Вернуть прежние настройки DNS/hosts из бэкапа DePatch")
    safe_print("  --watch-launch           Отслеживать запуск/вход Antigravity в реальном времени")
    safe_print("  --clear-logs             Очистить локальный журнал и хронологию монитора")
    safe_print("  --cleanup                Удалить следы прошлых патчеров, конфликты автозапуска и временные файлы")
    safe_print("  --guard                  Запустить фоновый Update Guard (защита от обновлений)")
    safe_print("  --guard-once             Однократно проверить и восстановить доступ после обновлений")
    safe_print("  --uninstall              Полностью удалить DePatch с подтверждением")
    safe_print("  --no-color               Отключить ANSI-цвета в консоли")
    safe_print("  --skip-update-check      Не проверять обновления GitHub при запуске")
    safe_print("  -v, --version            Показать версию")
    safe_print("  -h, --help               Показать справку")


def _windows_targets_require_admin():
    """Возвращает True, только если хотя бы одна найденная цель лежит в системном каталоге Windows."""
    import ntpath

    sys_roots = []
    for var in ("ProgramFiles", "ProgramFiles(x86)", "ProgramW6432", "ProgramData", "WINDIR"):
        raw = os.environ.get(var, "").strip()
        if raw:
            norm = ntpath.normcase(ntpath.normpath(raw)).rstrip("\\/") + "\\"
            if norm not in sys_roots:
                sys_roots.append(norm)
    if not sys_roots:
        return False
    try:
        from patcher.core.engine import _resolve_target_paths
        paths = _resolve_target_paths()
    except Exception:
        return False
    for p in (paths or {}).values():
        if not p:
            continue
        np = ntpath.normcase(ntpath.normpath(str(p)))
        if any(np.startswith(root) for root in sys_roots):
            return True
    return False


def _maybe_elevate(gui_mode=False, argv=None):
    if os.environ.get("SKIP_ELEVATION") == "1":
        return
    if os.name == "nt" and not is_admin():
        # Принцип минимальных прав: Antigravity по умолчанию ставится в %LOCALAPPDATA%\Programs,
        # поэтому запрашиваем UAC только для системных каталогов (Program Files / ProgramData / Windows).
        if not _windows_targets_require_admin():
            return
        if run_as_admin(gui_mode=gui_mode):
            sys.exit(0)
        if not gui_mode:
            safe_print("  [!] Не удалось получить права администратора — возможны ошибки записи.")
    elif os.name == "posix" and not is_admin() and not gui_mode:
        if not _has_interactive_stdin() or not shutil.which("sudo"):
            return
        from patcher.cli import confirmed
        safe_print("  [!] Для модификации системных каталогов (/usr, /opt, /Applications) может потребоваться sudo.")
        if confirmed("Перезапустить с sudo?"):
            try:
                cmd = build_posix_elevation_cmd(argv=argv, gui_mode=False)
                os.execvp(cmd[0], cmd)
            except Exception as e:
                safe_print(f"  [!] Не удалось перезапустить через sudo: {e}")
                sys.exit(1)
        else:
            from patcher.constants import COLOR_YELLOW
            from patcher.utils.console import color
            safe_print(color("  [!] Продолжаем без root-прав (для ~/.local и пользовательских папок их достаточно).", COLOR_YELLOW))
            safe_print()


def _show_gui_error(title, text):
    ensure_std_streams()
    try:
        import tkinter as tk
        from tkinter import messagebox
        r = tk.Tk()
        r.withdraw()
        messagebox.showerror(title, text)
        r.destroy()
    except Exception:
        safe_print(f"[!] {title}: {text}", file=sys.stderr)


def _run_main_inner(argv):
    argv = [
        a for a in argv
        if not (sys.platform == "darwin" and a.startswith("-psn_"))
    ]
    no_color = "--no-color" in argv or os.environ.get("NO_COLOR") is not None

    if "-h" in argv or "--help" in argv:
        _attach_windows_console(allocate_if_missing=False)
        setup_console(no_color=no_color)
        _print_help()
        return 0

    if "-v" in argv or "--version" in argv:
        _attach_windows_console(allocate_if_missing=False)
        setup_console(no_color=no_color)
        safe_print(f"{APP_NAME} v{VERSION}")
        return 0

    unknown_flags = [a for a in argv if a.startswith("-") and len(a) > 1 and a not in _KNOWN_CLI_FLAGS]
    if unknown_flags:
        _attach_windows_console(allocate_if_missing=False)
        setup_console(no_color=no_color)
        from patcher.utils.console import err, hint
        err(f"Неизвестный параметр: {unknown_flags[0]}")
        hint("Используйте --help для просмотра списка поддерживаемых параметров.")
        return 2

    if "--flow-install" in argv:
        _attach_windows_console(allocate_if_missing=False)
        setup_console(no_color=no_color)
        from patcher.flow import install_flow_extension
        status = install_flow_extension()
        safe_print(f"FlowPass {status['installed_version']} installed to: {status['installed_path']}")
        return 0

    if "--flow-check" in argv:
        _attach_windows_console(allocate_if_missing=False)
        setup_console(no_color=no_color)
        from patcher.flow import check_flow_domains, get_flow_extension_status
        st = get_flow_extension_status()
        safe_print(f"FlowPass installed: {st['installed']} (version={st['installed_version']}, path={st['installed_path']})")
        for item in check_flow_domains():
            ok = "OK" if item["tcp_443_ok"] else f"FAIL ({item['error']})"
            safe_print(f"  {item['domain']} -> DNS={item['dns_ok']} ({item['ip']}), TCP:443={ok}")
        return 0

    if "--guard" in argv:
        ensure_std_streams()
        from patcher.core.guard import run_guard_loop
        run_guard_loop()
        return 0

    if "--guard-once" in argv:
        ensure_std_streams()
        from patcher.core.guard import run_guard_once
        res = run_guard_once(auto_close=False)
        return 0 if res.get("ok") else 1

    if "--status" in argv:
        _attach_windows_console(allocate_if_missing=False)
        setup_console(no_color=no_color)
        from patcher.cli import run_status
        run_status(cli_args=argv)
        return 0

    if "--diagnose" in argv:
        _attach_windows_console(allocate_if_missing=False)
        setup_console(no_color=no_color)
        from patcher.cli import run_diagnose
        return run_diagnose()

    def _log_cli(msg):
        try:
            from patcher.core.guard import append_guard_log
            append_guard_log(msg)
        except Exception:
            pass

    if "--fix-dns" in argv:
        _attach_windows_console(allocate_if_missing=False)
        setup_console(no_color=no_color)
        from patcher.core.engine import repair_network_dns
        from patcher.utils.console import ok, warn, info
        res = repair_network_dns()
        _log_cli(f"[CLI --fix-dns] {res.get('message', '')}")
        for act in res.get("actions") or []:
            info(act)
        (ok if res.get("ok") else warn)(res.get("message", ""))
        return 0 if res.get("ok") else 1

    if "--restore-dns" in argv:
        _attach_windows_console(allocate_if_missing=False)
        setup_console(no_color=no_color)
        from patcher.core.engine import restore_network_dns
        from patcher.utils.console import ok, warn
        res = restore_network_dns()
        _log_cli(f"[CLI --restore-dns] {res.get('message', '')}")
        (ok if res.get("ok") else warn)(res.get("message", ""))
        return 0 if res.get("ok") else 1

    if "--watch-launch" in argv:
        _attach_windows_console(allocate_if_missing=False)
        setup_console(no_color=no_color)
        from patcher.cli import run_watch_launch
        return run_watch_launch()

    if "--clear-logs" in argv:
        _attach_windows_console(allocate_if_missing=False)
        setup_console(no_color=no_color)
        from patcher.core.diagnostics import clear_diagnostic_logs
        from patcher.utils.console import ok
        res = clear_diagnostic_logs(remove_reports=False)
        ok(res["message"])
        return 0

    if "--cleanup" in argv:
        _attach_windows_console(allocate_if_missing=False)
        setup_console(no_color=no_color)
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
        _log_cli(f"[CLI --cleanup] Завершено (удалено элементов: {res.get('count', 0)}, ok={bool(res.get('ok'))}).")
        return 0 if res.get("ok") else 1

    if "--uninstall" in argv:
        _attach_windows_console(allocate_if_missing=True)
        setup_console(no_color=no_color)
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

    if "--rollback" in argv or "-r" in argv:
        _attach_windows_console(allocate_if_missing=False)
        setup_console(no_color=no_color)
        from patcher.core.engine import discover_all, restore_target
        from patcher.utils.console import info, ok, step, warn
        items = discover_all()
        backed_up = [
            it
            for it in items
            if it.get("found")
            and (
                it.get("has_backup")
                or (isinstance(it.get("extra"), dict) and it["extra"].get("agy_has_backup"))
            )
        ]
        if not backed_up:
            info("Резервные копии для отката не найдены.")
            _log_cli("[CLI --rollback] Резервные копии для отката не найдены.")
            return 0
        all_ok = True
        for it in backed_up:
            if it["id"] == "vscode":
                r = restore_target("vscode")
            else:
                r = restore_target(it["id"], path=it.get("path") or None)
            step(it["name"], r.get("ok"), r.get("message", ""))
            _log_cli(f"[CLI --rollback: {it['name']}] {r.get('message', '')}")
            if not r.get("ok"):
                all_ok = False
        (ok if all_ok else warn)(
            "Все изменения восстановлены из резервных копий."
            if all_ok
            else "Откат завершён с предупреждениями."
        )
        return 0 if all_ok else 1

    if "--patch-all" in argv:
        _attach_windows_console(allocate_if_missing=False)
        setup_console(no_color=no_color)
        from patcher.cli import _relaunch_closed_targets
        from patcher.core.engine import patch_all
        from patcher.core.guard import ensure_guard_enabled_by_default
        from patcher.utils.console import step, ok, warn
        ensure_guard_enabled_by_default()
        res = patch_all(auto_close=True)
        for r in res.get("results", []):
            step(r["name"], r["ok"], r["message"])
            _log_cli(f"[CLI --patch-all: {r['name']}] {r['message']}")
        _relaunch_closed_targets(res.get("results", []))
        _log_cli(f"[CLI --patch-all] {res.get('message', '')}")
        (ok if res.get("ok") else warn)(res.get("message", ""))
        return 0 if res.get("ok") else 1

    force_cli = "--cli" in argv
    force_gui = "--gui" in argv
    skip_upd = "--skip-update-check" in argv or os.environ.get("SKIP_UPDATE_CHECK") == "1"

    from patcher.gui.app import has_gui_support, run_gui

    gui_available = has_gui_support()
    want_gui = force_gui or not force_cli

    if want_gui and not gui_available:
        _attach_windows_console(allocate_if_missing=True)
        setup_console(no_color=no_color)
        from patcher.utils.console import warn, err, hint
        if force_gui and not _has_interactive_stdin():
            err("Графический интерфейс недоступен: не найдена сессия X11/Wayland ($DISPLAY) или модуль tkinter.")
            hint("Запустите с параметром --cli в интерактивном терминале или используйте --patch-all / --status.")
            return 1
        if force_gui:
            warn("Графический интерфейс недоступен (нет X11/Wayland $DISPLAY или python3-tk) — переход в консольный режим CLI.")
        use_gui = False
    else:
        use_gui = want_gui and gui_available
        if not use_gui:
            _attach_windows_console(allocate_if_missing=True)
            setup_console(no_color=no_color)

    if os.name == "nt":
        _maybe_elevate(gui_mode=use_gui, argv=argv)
    elif not use_gui:
        _maybe_elevate(gui_mode=False, argv=argv)

    ensure_std_streams()

    try:
        if use_gui:
            wait_sec = 5.0 if os.environ.get("DEPATCH_RELAUNCH") == "1" else 0.0
            if not acquire_single_instance_lock("DePatch_GUI", wait_sec=wait_sec):
                focus_existing_window(APP_NAME)
                return 0
            try:
                run_gui(skip_update_check=skip_upd)
            except Exception as gui_exc:
                # Если X11/Wayland дисплей отверг подключение при старте Tk — аккуратно переключаемся в CLI
                if gui_exc.__class__.__name__ in ("TclError", "ImportError", "ModuleNotFoundError"):
                    release_single_instance_lock("DePatch_GUI")
                    _attach_windows_console(allocate_if_missing=True)
                    setup_console(no_color=no_color)
                    from patcher.utils.console import warn, err
                    if _has_interactive_stdin():
                        warn(f"Не удалось инициализировать графическое окно ({gui_exc}) — запуск в режиме CLI.")
                        if os.name == "posix":
                            _maybe_elevate(gui_mode=False, argv=argv)
                        from patcher.cli import run_cli
                        run_cli(cli_args=argv, skip_update_check=skip_upd)
                        return 0
                    err(f"Графическое окно недоступно: {gui_exc}")
                    return 1
                raise
            finally:
                release_single_instance_lock("DePatch_GUI")
        else:
            from patcher.cli import run_cli
            run_cli(cli_args=argv, skip_update_check=skip_upd)
    except (PermissionError, OSError) as e:
        _log_cli(f"[Ошибка доступа] {e}")
        if use_gui:
            _show_gui_error(f"{APP_NAME} — Ошибка доступа", f"Ошибка файловой системы:\n{e}")
        else:
            safe_print(f"\n  [!] Ошибка файловой системы: {e}")
            if sys.platform == "darwin":
                safe_print("  [i] macOS заблокировала запись внутри Antigravity.app.")
                safe_print("  [i] Закройте Antigravity и запустите с sudo: sudo ./DePatch_macOS")
            else:
                safe_print("  [i] Нет прав на запись — запустите от имени администратора/root и закройте Antigravity.")
        return 1
    except Exception as e:
        _log_cli(f"[Непредвиденная ошибка] {type(e).__name__}: {e}")
        if use_gui:
            _show_gui_error(f"{APP_NAME} — Ошибка", f"Непредвиденная ошибка:\n{e}\n\n{ISSUES_URL}")
        else:
            safe_print(f"\n  [!] Непредвиденная ошибка: {e}")
            safe_print(f"  [i] Сообщить о проблеме: {ISSUES_URL}")
        return 1
    return 0


def main(argv=None):
    arg_list = list(sys.argv[1:] if argv is None else argv)
    try:
        return _run_main_inner(arg_list)
    except KeyboardInterrupt:
        safe_print("\n  [i] Выход...")
        return 0
    except BrokenPipeError:
        ensure_std_streams()
        return 0


if __name__ == "__main__":
    raise SystemExit(main())
