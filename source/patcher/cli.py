import os
import sys
import webbrowser
import locale

from patcher.constants import (
    APP_NAME,
    COLOR_CYAN,
    COLOR_GREEN,
    COLOR_YELLOW,
    COLOR_RED,
    COLOR_BOLD,
    COLOR_DIM,
    COLOR_WHITE,
    COLOR_UNDERLINE,
    DOWNLOAD_URL,
    VERSION,
)
from patcher.utils.console import (
    color,
    link,
    clear_screen,
    print_banner,
    print_menu_section,
    print_menu_row,
    print_menu_footer,
    safe_print,
    info,
    hint,
    ok,
    warn,
    err,
    cancel,
    step,
)
from patcher.utils.file import file_hash
from patcher.utils.update import (
    REPO_URL,
    check_for_updates,
    print_update_status_notice,
)
from patcher.ide.discovery import find_main_js, resolve_target_path
from patcher.ide.patcher import do_patch, do_restore
from patcher.agy.discovery import resolve_agy_path
from patcher.agy.patcher import do_patch_agy, do_restore_agy
from patcher.manager.discovery import resolve_manager_path
from patcher.manager.patcher import do_patch_manager, do_restore_manager
from patcher.vscode.discovery import (
    find_extension_js,
    resolve_extension_path,
    find_gemini_antigravity_binary,
    describe_gemini_binary_path,
)
from patcher.vscode.patcher import (
    do_patch_vscode,
    do_restore_vscode,
)
import patcher.core.engine as _engine_mod
from patcher.core.engine import (
    discover_all,
    patch_all,
    set_custom_path,
    mark_target_protected,
    unmark_target_protected,
)
from patcher.core.guard import (
    get_autostart_status,
    install_autostart,
    uninstall_autostart,
    ensure_guard_enabled_by_default,
    run_guard_once,
)
from patcher.core.diagnostics import (
    clear_diagnostic_logs,
    export_diagnostic_report,
    watch_antigravity_session,
)


def pause(prompt="  Нажмите Enter, чтобы вернуться в меню..."):
    safe_print(color(prompt, COLOR_DIM), end="", flush=True)
    if sys.stdin is None or getattr(sys.stdin, "_is_depatch_null", False):
        safe_print()
        return

    is_tty = bool(hasattr(sys.stdin, "isatty") and sys.stdin.isatty())
    if not is_tty:
        try:
            _read_console_line("", print_prompt=False)
        except (EOFError, OSError, RuntimeError):
            pass
        safe_print()
        return

    if os.name == "nt":
        import msvcrt
        try:
            while msvcrt.kbhit():
                msvcrt.getch()
            while True:
                ch = msvcrt.getch()
                if ch == b"\x03":
                    safe_print()
                    raise KeyboardInterrupt
                if ch in (b"\x00", b"\xe0"):
                    msvcrt.getch()
                    continue
                if ch in (b"\r", b"\n", b"\x04", b"\x1a", b""):
                    break
        except KeyboardInterrupt:
            raise
        except Exception:
            try:
                _read_console_line("", print_prompt=False)
            except (EOFError, OSError, RuntimeError):
                pass
    else:
        try:
            import tty
            import termios
            fd = sys.stdin.fileno()
            old_settings = termios.tcgetattr(fd)
            try:
                tty.setraw(fd)
                while True:
                    ch = sys.stdin.read(1)
                    if ch == "\x03":
                        safe_print()
                        raise KeyboardInterrupt
                    if ch in ("\r", "\n", "\x04", ""):
                        break
            finally:
                termios.tcsetattr(fd, termios.TCSADRAIN, old_settings)
        except KeyboardInterrupt:
            raise
        except Exception:
            try:
                _read_console_line("", print_prompt=False)
            except (EOFError, OSError, RuntimeError):
                pass
    safe_print()


def print_path_examples():
    windows_path = r"C:\Users\Name\AppData\Local\Programs\Antigravity"
    macos_path = "/Applications/Antigravity.app"
    linux_path = "/usr/share/antigravity"

    hint("Примеры путей:")
    safe_print(f"      Windows: {color(windows_path, COLOR_YELLOW)}")
    safe_print(f"      macOS:   {color(macos_path, COLOR_YELLOW)}")
    safe_print(f"      Ubuntu:  {color(linux_path, COLOR_YELLOW)}")


def _read_console_line(prompt="", print_prompt=True):
    if print_prompt and prompt:
        safe_print(prompt, end="", flush=True)
    if sys.stdin is None or getattr(sys.stdin, "_is_depatch_null", False):
        raise EOFError("stdin is unavailable")
    stdin_buffer = getattr(sys.stdin, "buffer", None)
    if stdin_buffer is None:
        if not hasattr(sys.stdin, "readline"):
            raise EOFError("stdin has no readline")
        line = sys.stdin.readline()
        if line == "":
            raise EOFError("EOF on stdin")
        return line.rstrip("\r\n")
    raw = stdin_buffer.readline()
    if not raw:
        raise EOFError("EOF on stdin")
    encodings = [
        getattr(sys.stdin, "encoding", None),
        "utf-8",
        locale.getpreferredencoding(False),
        "cp866",
        "cp1251",
        "latin-1",
    ]
    seen_enc = set()
    for encoding in encodings:
        if not encoding:
            continue
        norm_enc = encoding.lower()
        if norm_enc in seen_enc:
            continue
        seen_enc.add(norm_enc)
        try:
            return raw.decode(encoding).rstrip("\r\n")
        except (UnicodeDecodeError, LookupError):
            pass
    return raw.decode("utf-8", errors="replace").rstrip("\r\n")


def prompt_yn(question):
    question = question.rstrip()
    prompt = f"  [?] {question} ({color('д', COLOR_GREEN)}/{color('н', COLOR_RED)}): "
    try:
        return _read_console_line(prompt).strip().lower()
    except (EOFError, OSError, RuntimeError):
        safe_print()
        return ""


def confirmed(question):
    """Возвращает True, если пользователь ответил 'y' или 'да'."""
    return prompt_yn(question) in ("y", "yes", "\u0434", "\u0434\u0430")


def offer_download_and_block(software_name="Antigravity 2.0", target_type=None):
    err(f"Путь к {software_name} не найден.")
    hint(f"Страница загрузки: {color(DOWNLOAD_URL, COLOR_CYAN)}")
    safe_print()
    print_menu_row("1", "Открыть страницу загрузки Antigravity", DOWNLOAD_URL, COLOR_GREEN)
    print_menu_row("2", f"Указать путь к {software_name} вручную", "", COLOR_CYAN)
    print_menu_row("0", "Назад в меню", "", COLOR_RED)
    safe_print()

    try:
        action = _read_console_line(color("  Выбор > ", COLOR_CYAN, COLOR_BOLD)).strip()
    except (EOFError, OSError, RuntimeError):
        safe_print()
        return None
    if action == "1":
        webbrowser.open(DOWNLOAD_URL)
        ok(f"Открыто: {color(DOWNLOAD_URL, COLOR_CYAN)}")
        return None
    if action == "2":
        safe_print()
        print_path_examples()
        try:
            raw = _read_console_line(color(f"\n  Путь к {software_name} > ", COLOR_CYAN, COLOR_BOLD)).strip()
        except (EOFError, OSError, RuntimeError):
            safe_print()
            return None
        if raw:
            tid = target_type or (
                "manager" if "2.0" in software_name else ("ide" if "IDE" in software_name else "agy")
            )
            res = set_custom_path(tid, raw)
            if res.get("ok") and res.get("path"):
                ok(res["message"])
                return res["path"]
            err(res.get("message", "Некорректный путь."))
        return None
    cancel("Отменено.")
    return None


def _kv(label, value_text, value_color):
    safe_print(f"      {label:<11}{color(value_text, value_color)}")


def _status_ru(status):
    if status == "patched":
        return "пропатчен", COLOR_GREEN
    if status == "unpatched":
        return "требуется патч", COLOR_YELLOW
    if status == "locked":
        return "файл занят", COLOR_YELLOW
    if status == "not_found":
        return "не найден", COLOR_DIM
    return "неизвестно", COLOR_RED


def print_target_info(
    manager_path="",
    main_js_path="",
    agy_path="",
    vscode_path="",
    vscode_agy_path="",
    show_search_line=False,
):
    if show_search_line:
        info("Сканирование установленных продуктов Antigravity...")

    overrides = {}
    if manager_path:
        overrides["manager"] = manager_path
    if main_js_path:
        overrides["ide"] = main_js_path
    if agy_path:
        overrides["agy"] = agy_path
    if vscode_path:
        overrides["vscode"] = vscode_path
    if vscode_agy_path:
        overrides["vscode_agy"] = vscode_agy_path

    items = discover_all(overrides=overrides)
    for item in items:
        badge = " ★ #1" if item["id"] == "manager" else ""
        print_menu_section(f"{item['name'].upper()}{badge}")
        st_text, st_col = _status_ru(item["status"])
        _kv("Статус:", st_text, st_col)
        if item["found"]:
            _kv("Файл:", item["path"], COLOR_CYAN)
            if item["version"]:
                _kv("Версия:", item["version"], COLOR_GREEN)
            _kv("Размер:", item["size_human"], COLOR_WHITE)
        if item["id"] == "vscode" and item.get("extra"):
            ex = item["extra"]
            ast_text, ast_col = _status_ru(ex["agy_status"])
            _kv("AGY бин:", ex["agy_path"] or "не найден (~/.gemini/bin)", COLOR_CYAN if ex["agy_found"] else COLOR_DIM)
            if ex["agy_found"]:
                _kv("Статус AGY:", ast_text, ast_col)
        safe_print()

    guard = get_autostart_status()
    print_menu_section("ЗАЩИТА ОТ ОБНОВЛЕНИЙ (UPDATE GUARD)")
    if guard["enabled"]:
        _kv("Статус:", f"АКТИВНА ({guard['method']})", COLOR_GREEN)
    else:
        _kv("Статус:", "выключена (включите в меню, чтобы патч не слетал при обновах)", COLOR_YELLOW)


def show_about():
    clear_screen()
    print_banner()
    print_menu_section(f"О ПРОГРАММЕ {APP_NAME.upper()}")
    safe_print()
    safe_print(f"  {color(APP_NAME, COLOR_BOLD, COLOR_CYAN)} v{VERSION}")
    safe_print("  Кроссплатформенный инструмент снятия региональных ограничений")
    safe_print("  для Google Antigravity 2.0, Antigravity IDE, Antigravity CLI (agy) и расширения VS Code.")
    safe_print()
    hint("Возможности:")
    safe_print(f"   • {color('Нативный GUI', COLOR_GREEN)}                — аккуратное десктопное окно без браузера")
    safe_print(f"   • {color('Antigravity 2.0 (#1)', COLOR_GREEN)}        — бинарный патч language_server (x64 & ARM64)")
    safe_print(f"   • {color('Antigravity IDE', COLOR_GREEN)}             — патч main.js + автоочистка кэша")
    safe_print(f"   • {color('Antigravity CLI & VS Code', COLOR_GREEN)}   — патч agy и расширения google.google-antigravity")
    safe_print(f"   • {color('Update Guard', COLOR_GREEN)}                — авто-защита от обновлений (включена по умолчанию)")
    safe_print()
    hint("Ссылки и лицензия:")
    repo_link = link(REPO_URL, REPO_URL.replace("https://", ""), COLOR_CYAN, COLOR_UNDERLINE)
    attr_link = link("https://github.com/QNIX-Dev/eligibility-antigravity-patcher", "eligibility-antigravity-patcher", COLOR_CYAN, COLOR_UNDERLINE)
    safe_print(f"   • Репозиторий: {repo_link}")
    safe_print(f"   • Лицензия:    GPL-3.0 (атрибуция: AvenCores / {attr_link} MIT)")


def redraw_main_screen(
    manager_path="",
    main_js_path="",
    agy_path="",
    vscode_path="",
    vscode_agy_path="",
    show_search_line=False,
):
    clear_screen()
    print_banner()
    print_target_info(
        manager_path=manager_path,
        main_js_path=main_js_path,
        agy_path=agy_path,
        vscode_path=vscode_path,
        vscode_agy_path=vscode_agy_path,
        show_search_line=show_search_line,
    )
    safe_print()
    print_update_status_notice()


def _relaunch_closed_targets(results):
    """Перезапускает приложения, закрытые во время патчинга (Antigravity IDE), если автозапуск включён."""
    closed_items = [r for r in (results or []) if r.get("closed_for_restart")]
    if not closed_items or not _engine_mod.get_auto_launch_enabled():
        return []
    relaunched = []
    for r in closed_items:
        tid = r.get("id") or "ide"
        lres = _engine_mod.launch_target_app(tid, target_path=r.get("path", ""), skip_if_running=False)
        if lres.get("launched"):
            name = r.get("name") or tid
            relaunched.append(name)
            ok(f"Перезапущен {name}.")
    return relaunched


def _run_cli_ide_patch(target_js_path, show_search_line=False):
    """Выполняет интерактивный патч Antigravity IDE и перезапускает открытую IDE после очистки V8-кэша."""
    before_hash = file_hash(target_js_path) if (target_js_path and os.path.isfile(target_js_path)) else ""
    patch_res = do_patch(target_js_path, show_search_line=show_search_line)
    if not target_js_path or not os.path.isfile(target_js_path):
        return False
    after_hash = file_hash(target_js_path)
    succeeded = patch_res if isinstance(patch_res, bool) else bool(after_hash and after_hash != before_hash)
    if not succeeded:
        return False
    mark_target_protected("ide")
    _engine_mod.invalidate_scan_cache(target_js_path)
    if _engine_mod.is_target_app_running("ide"):
        close_res = _engine_mod.close_target_app("ide", target_path=target_js_path)
        was_closed = bool(close_res.get("closed") if isinstance(close_res, dict) else close_res)
        if was_closed:
            _engine_mod._clear_ide_v8_caches()
            if _engine_mod.get_auto_launch_enabled():
                lres = _engine_mod.launch_target_app("ide", target_path=target_js_path, skip_if_running=False)
                if lres.get("launched"):
                    ok("Antigravity IDE автоматически перезапущен.")
    return True


def do_patch_vscode_flow(vscode_path, vscode_agy_path, set_js_cb=None, set_agy_cb=None):
    if not vscode_path or not os.path.isfile(vscode_path):
        vscode_path = find_extension_js()
        if vscode_path and set_js_cb:
            set_js_cb(vscode_path)
    if not vscode_agy_path or not os.path.isfile(vscode_agy_path):
        vscode_agy_path = find_gemini_antigravity_binary()
        if vscode_agy_path and set_agy_cb:
            set_agy_cb(vscode_agy_path)

    missing = []
    if not vscode_path or not os.path.isfile(vscode_path):
        missing.append("extension.js (расширение VS Code 'google.google-antigravity')")
    if not vscode_agy_path or not os.path.isfile(vscode_agy_path):
        missing.append(f"бинарь agy ({describe_gemini_binary_path()})")

    if missing:
        err("Патч VS Code остановлен — не найдены файлы:")
        for m in missing:
            err(f"  - {m}")
        hint("Установите расширение 'Google Antigravity' в VS Code и запустите его один раз.")
        return False, vscode_path, vscode_agy_path

    if not do_patch_vscode(vscode_path):
        return False, vscode_path, vscode_agy_path

    safe_print()
    info(f"Найден бинарь: {color(vscode_agy_path, COLOR_CYAN)}")
    do_patch_agy(vscode_agy_path)
    return True, vscode_path, vscode_agy_path


_CLI_FLAGS = {
    "--rollback", "-r",
    "--status",
    "--diagnose",
    "--fix-dns",
    "--restore-dns",
    "--watch-launch",
    "--clear-logs",
    "--cleanup",
    "--clean-hosts",
    "--uninstall",
    "--no-color",
    "--skip-update-check",
    "--help", "-h",
    "--version", "-v",
    "--cli", "--gui",
    "--guard", "--guard-once", "--patch-all",
}


def _discover_targets(cli_args=None):
    if cli_args is None:
        cli_args = sys.argv[1:]

    args = [
        a for a in cli_args
        if a not in _CLI_FLAGS and not a.startswith("-")
    ]

    overrides = {}
    if args:
        arg = " ".join(args)
        mgr_path = resolve_manager_path(arg)
        if mgr_path and os.path.isfile(mgr_path):
            overrides["manager"] = mgr_path
        else:
            ide_path = resolve_target_path(arg)
            if ide_path and os.path.isdir(ide_path):
                ide_path = find_main_js(ide_path)
            if ide_path and os.path.isfile(ide_path) and ide_path.endswith("main.js"):
                overrides["ide"] = ide_path
            else:
                agy_p = resolve_agy_path(arg)
                if agy_p and os.path.isfile(agy_p):
                    overrides["agy"] = agy_p
                else:
                    vs_p = resolve_extension_path(arg)
                    if vs_p and os.path.isfile(vs_p):
                        overrides["vscode"] = vs_p
                    else:
                        err(f"Указанный путь не найден: {arg}")

    items = {it["id"]: it for it in discover_all(overrides=overrides)}
    manager_path = items["manager"]["path"]
    main_js_path = items["ide"]["path"]
    agy_path = items["agy"]["path"]
    vscode_path = items["vscode"]["path"]
    vscode_agy_path = (items["vscode"].get("extra") or {}).get("agy_path", "")
    return manager_path, main_js_path, agy_path, vscode_path, vscode_agy_path, not bool(overrides)


def run_status(cli_args=None):
    manager_path, main_js_path, agy_path, vscode_path, vscode_agy_path, _ = _discover_targets(cli_args=cli_args)
    print_banner()
    print_target_info(
        manager_path=manager_path,
        main_js_path=main_js_path,
        agy_path=agy_path,
        vscode_path=vscode_path,
        vscode_agy_path=vscode_agy_path,
        show_search_line=False,
    )
    safe_print()


def run_diagnose():
    """Запускает умную диагностику этапов запуска/входа Antigravity, сохраняет и копирует отчёт."""
    print_banner()
    info("Запуск умной диагностики Antigravity и сборки отчёта...")
    rep = export_diagnostic_report(trigger_reason="Ручной запуск диагностики (--diagnose)", copy_clipboard=True)
    an = rep["analysis"]

    safe_print()
    print_menu_section("ЭТАПЫ ЗАПУСКА И ВХОДА ANTIGRAVITY")
    st_map = {
        "ok": ("OK", COLOR_GREEN),
        "warn": ("WARN", COLOR_YELLOW),
        "error": ("ERR", COLOR_RED),
        "pending": ("--", COLOR_DIM),
    }
    if an["ag2_stages"]:
        info("Antigravity 2.0:")
        for s in an["ag2_stages"]:
            lbl, col = st_map.get(s["status"], ("--", COLOR_DIM))
            tail = f" — {s['detail']}" if s.get("detail") else ""
            safe_print(f"    [{color(lbl, col)}] {s['label']}{tail}")
    else:
        hint("Логи Antigravity 2.0 не найдены.")

    if an["ide_stages"]:
        info("Antigravity IDE:")
        for s in an["ide_stages"]:
            lbl, col = st_map.get(s["status"], ("--", COLOR_DIM))
            tail = f" — {s['detail']}" if s.get("detail") else ""
            safe_print(f"    [{color(lbl, col)}] {s['label']}{tail}")

    safe_print()
    print_menu_section("ОБНАРУЖЕННЫЕ ПРОБЛЕМЫ")
    if an["problems"]:
        for p in an["problems"]:
            (err if p["severity"] == "error" else warn)(f"[{p['code']}] {p['title']}")
            if p.get("hint"):
                hint(f"  -> {p['hint']}")
    else:
        ok("Критических проблем не обнаружено.")

    safe_print()
    if rep["copied"]:
        ok("Умный отчёт скопирован в буфер обмена (можно сразу вставить Ctrl+V).")
    if rep["saved"]:
        ok(f"Отчёт сохранён в файл: {color(rep['report_path'], COLOR_CYAN)}")
    hint("Все токены, e-mail и имя пользователя ОС автоматически скрыты в отчёте.")
    return 0 if an["ok"] else 1


def run_watch_launch():
    """В реальном времени отслеживает запуск/вход Antigravity и авто-копирует отчёт при ошибке."""
    print_banner()
    info("Монитор запуска и входа Antigravity активен. Запустите Antigravity и войдите в аккаунт.")
    hint("Нажмите Ctrl+C, чтобы остановить мониторинг. При любой ошибке отчёт скопируется сам.")
    safe_print()

    def _on_event(ev):
        if ev["kind"] == "error":
            err(f"[{ev['source']}] {ev['title']}: {ev['line']}")
        else:
            ok(f"[{ev['source']}] {ev['title']}")

    def _on_report(rep, _ev):
        safe_print()
        warn("Обнаружена проблема при запуске/входе — автоматически сформирован умный отчёт!")
        if rep.get("copied"):
            ok("Отчёт скопирован в буфер обмена (Ctrl+V).")
        if rep.get("saved"):
            ok(f"Файл отчёта: {color(rep['report_path'], COLOR_CYAN)}")
        safe_print()

    try:
        wres = watch_antigravity_session(on_event=_on_event, on_error_report=_on_report)
        if isinstance(wres, dict) and wres.get("already_running"):
            info("Фоновый монитор DePatch уже активен — подключаюсь в режиме чтения без дублирования логов.")
            watch_antigravity_session(
                on_event=_on_event,
                on_error_report=_on_report,
                use_lock=False,
                read_only=True,
                auto_report_errors=False,
            )
    except KeyboardInterrupt:
        safe_print()
        info("Мониторинг запуска остановлен.")
    return 0


def run_cli(cli_args=None, skip_update_check=None):
    effective_args = sys.argv[1:] if cli_args is None else list(cli_args)
    if "--flow-install" in effective_args:
        from .flow import install_flow_extension
        status = install_flow_extension()
        print(f"FlowPass {status['installed_version']} installed to: {status['installed_path']}")
        return
    if "--flow-check" in effective_args:
        from .flow import check_flow_domains, get_flow_extension_status
        st = get_flow_extension_status()
        print(f"FlowPass installed: {st['installed']} (version={st['installed_version']}, path={st['installed_path']})")
        for item in check_flow_domains():
            ok = "OK" if item["tcp_443_ok"] else f"FAIL ({item['error']})"
            print(f"  {item['domain']} -> DNS={item['dns_ok']} ({item['ip']}), TCP:443={ok}")
        return
    ensure_guard_enabled_by_default()
    manager_path, main_js_path, agy_path, vscode_path, vscode_agy_path, searched = _discover_targets(cli_args=effective_args)

    if skip_update_check is None:
        skip_update_check = "--skip-update-check" in effective_args or os.environ.get("SKIP_UPDATE_CHECK") == "1"
    if not skip_update_check:
        check_for_updates(silent=True)

    redraw_main_screen(
        manager_path, main_js_path, agy_path, vscode_path, vscode_agy_path, show_search_line=searched
    )

    while True:
        print_menu_section("ПАТЧИНГ (ANTIGRAVITY 2.0 НА 1-М МЕСТЕ)")
        print_menu_row("1", "★ Antigravity 2.0", "главный патч (language_server)", COLOR_GREEN)
        print_menu_row("2", "Antigravity IDE", "патч main.js + очистка кэша", COLOR_GREEN)
        print_menu_row("3", "Antigravity CLI (agy)", "снятие экрана eligibility", COLOR_GREEN)
        print_menu_row("4", "Antigravity VS Code", "extension.js + бинарь ~/.gemini/bin", COLOR_GREEN)
        print_menu_row("5", "⚡ Пропатчить всё", "автоматически все найденные цели", COLOR_CYAN)

        print_menu_section("ОТКАТ ИЗ БЭКАПА")
        print_menu_row("6", "Откатить Antigravity 2.0", "восстановить language_server", COLOR_YELLOW)
        print_menu_row("7", "Откатить Antigravity IDE", "восстановить main.js", COLOR_YELLOW)
        print_menu_row("8", "Откатить Antigravity CLI", "восстановить agy", COLOR_YELLOW)
        print_menu_row("9", "Откатить VS Code расширение", "восстановить extension.js + agy", COLOR_YELLOW)

        print_menu_section("АВТО-ЗАЩИТА И ИНСТРУМЕНТЫ")
        guard_st = get_autostart_status()
        g_label = "Отключить Update Guard" if guard_st["enabled"] else "Включить Update Guard"
        print_menu_row("10", g_label, "авто-восстановление после обнов Antigravity", COLOR_CYAN)
        print_menu_row("11", "Открыть графический интерфейс", "нативное десктопное окно", COLOR_CYAN)
        print_menu_row("12", "Указать путь вручную", "Antigravity 2.0 / IDE / CLI / VS Code", COLOR_CYAN)
        print_menu_row("13", "Проверить обновления DePatch", "GitHub Releases", COLOR_CYAN)
        print_menu_row("14", "О программе", "информация и GitHub", COLOR_CYAN)
        print_menu_row("15", "Умная диагностика и отчёт", "этапы входа + копирование в файл и буфер", COLOR_GREEN)
        print_menu_row("16", "Отследить вход Antigravity", "живой монитор логов (авто-отчёт при сбое)", COLOR_CYAN)
        print_menu_row("17", "Очистить журнал DePatch", "сбросить guard.log и session_trace.log", COLOR_YELLOW)

        safe_print()
        print_menu_row("0", "Выход", "закрыть DePatch", COLOR_RED)
        print_menu_footer("Совет: пункт [15] соберёт и скопирует умный отчёт, если возникла проблема.")

        try:
            choice = _read_console_line(color("\n  Выберите пункт > ", COLOR_CYAN, COLOR_BOLD)).strip()
        except (EOFError, OSError, RuntimeError):
            safe_print()
            return
        safe_print()

        if choice == "0":
            return

        if choice == "":
            redraw_main_screen(manager_path, main_js_path, agy_path, vscode_path, vscode_agy_path, show_search_line=searched)
            continue

        valid = {str(i) for i in range(1, 18)}
        if choice not in valid:
            err("Некорректный выбор")
            safe_print()
            pause()
            redraw_main_screen(manager_path, main_js_path, agy_path, vscode_path, vscode_agy_path, show_search_line=searched)
            continue

        handled = True
        clear_screen()
        print_banner()

        def _log_interactive(msg):
            try:
                from patcher.core.guard import append_guard_log
                append_guard_log(msg)
            except Exception:
                pass

        if choice == "1":
            if manager_path and os.path.isfile(manager_path):
                do_patch_manager(manager_path)
                _engine_mod.invalidate_scan_cache(manager_path)
                st_mgr, _ = _engine_mod._scan_manager_fast(manager_path)
                if st_mgr == "patched":
                    mark_target_protected("manager")
                    _log_interactive("[CLI: Antigravity 2.0] Патч применён (status=patched).")
                else:
                    _log_interactive(f"[CLI: Antigravity 2.0] Патч не завершён/отменён (status={st_mgr}).")
            else:
                new_p = offer_download_and_block("Antigravity 2.0", target_type="manager")
                if new_p:
                    manager_path = new_p
                    searched = False
                    do_patch_manager(manager_path)
                    _engine_mod.invalidate_scan_cache(manager_path)
                    st_mgr, _ = _engine_mod._scan_manager_fast(manager_path)
                    if st_mgr == "patched":
                        mark_target_protected("manager")
                        _log_interactive("[CLI: Antigravity 2.0] Патч применён (status=patched).")
                    else:
                        _log_interactive(f"[CLI: Antigravity 2.0] Патч не завершён/отменён (status={st_mgr}).")
        elif choice == "2":
            if main_js_path and os.path.isfile(main_js_path):
                _run_cli_ide_patch(main_js_path, show_search_line=searched)
                _log_interactive("[CLI: Antigravity IDE] Выполнена обработка (пункт 2).")
            else:
                new_p = offer_download_and_block("Antigravity IDE", target_type="ide")
                if new_p:
                    main_js_path = new_p
                    searched = False
                    _run_cli_ide_patch(main_js_path, show_search_line=searched)
                    _log_interactive("[CLI: Antigravity IDE] Выполнена обработка (пункт 2).")
        elif choice == "3":
            if agy_path and os.path.isfile(agy_path):
                do_patch_agy(agy_path)
                _engine_mod.invalidate_scan_cache(agy_path)
                st_agy, _ = _engine_mod._scan_agy_fast(agy_path)
                if st_agy == "patched":
                    mark_target_protected("agy")
                    _log_interactive("[CLI: Antigravity CLI] Патч применён (status=patched).")
                else:
                    _log_interactive(f"[CLI: Antigravity CLI] Патч не завершён/отменён (status={st_agy}).")
            else:
                new_p = offer_download_and_block("Antigravity CLI", target_type="agy")
                if new_p:
                    agy_path = new_p
                    searched = False
                    do_patch_agy(agy_path)
                    _engine_mod.invalidate_scan_cache(agy_path)
                    st_agy, _ = _engine_mod._scan_agy_fast(agy_path)
                    if st_agy == "patched":
                        mark_target_protected("agy")
                        _log_interactive("[CLI: Antigravity CLI] Патч применён (status=patched).")
                    else:
                        _log_interactive(f"[CLI: Antigravity CLI] Патч не завершён/отменён (status={st_agy}).")
        elif choice == "4":
            ok_vs, vscode_path, vscode_agy_path = do_patch_vscode_flow(vscode_path, vscode_agy_path)
            if ok_vs:
                mark_target_protected("vscode")
                _log_interactive("[CLI: VS Code] Патч применён.")
            else:
                _log_interactive("[CLI: VS Code] Патч отменён или завершился с ошибкой.")
        elif choice == "5":
            res = patch_all(auto_close=True)
            for r in res.get("results", []):
                step(r["name"], r["ok"], r["message"])
                _log_interactive(f"[CLI: {r['name']}] {r['message']}")
            _relaunch_closed_targets(res.get("results", []))
            safe_print()
            _log_interactive(f"[CLI: Все компоненты] {res.get('message', '')}")
            (ok if res.get("ok") else warn)(res.get("message", ""))
        elif choice == "6":
            if manager_path:
                unmark_target_protected("manager")
                do_restore_manager(manager_path)
                _engine_mod.invalidate_scan_cache(manager_path)
                _log_interactive("[CLI: Откат Antigravity 2.0] Выполнен запрос восстановления.")
            else:
                err("Путь к Antigravity 2.0 не задан (используйте пункт 12).")
        elif choice == "7":
            if main_js_path:
                unmark_target_protected("ide")
                do_restore(main_js_path, show_search_line=searched)
                _engine_mod.invalidate_scan_cache(main_js_path)
                _log_interactive("[CLI: Откат Antigravity IDE] Выполнен запрос восстановления.")
            else:
                err("Путь к Antigravity IDE не задан (используйте пункт 12).")
        elif choice == "8":
            if agy_path:
                unmark_target_protected("agy")
                do_restore_agy(agy_path)
                _engine_mod.invalidate_scan_cache(agy_path)
                _log_interactive("[CLI: Откат Antigravity CLI] Выполнен запрос восстановления.")
            else:
                err("Путь к Antigravity CLI не задан (используйте пункт 12).")
        elif choice == "9":
            if vscode_path:
                unmark_target_protected("vscode")
                do_restore_vscode(vscode_path)
                _engine_mod.invalidate_scan_cache(vscode_path)
                _log_interactive("[CLI: Откат VS Code] Выполнен запрос восстановления.")
            else:
                err("Путь к VS Code расширению не задан (используйте пункт 12).")
        elif choice == "10":
            if guard_st["enabled"]:
                r = uninstall_autostart()
                (ok if r["ok"] else err)(r["message"])
            else:
                r = install_autostart()
                (ok if r["ok"] else err)(r["message"])
                run_guard_once(auto_close=False)
        elif choice == "11":
            from patcher.gui.app import has_gui_support, run_gui
            if not has_gui_support():
                err("Графический интерфейс недоступен: не найдена сессия X11/Wayland ($DISPLAY) или модуль tkinter.")
                hint("На сервере или по SSH используйте текущее консольное меню.")
            else:
                try:
                    run_gui(skip_update_check=True)
                    handled = False
                except Exception as e:
                    err(f"Не удалось открыть графическое окно: {e}")
                    hint("Продолжаем работу в консольном режиме.")
        elif choice == "12":
            print_menu_section("ВЫБОР ПУТИ ВРУЧНУЮ")
            print_menu_row("1", "Antigravity 2.0 (language_server)", "", COLOR_GREEN)
            print_menu_row("2", "Antigravity IDE (main.js)", "", COLOR_GREEN)
            print_menu_row("3", "Antigravity CLI (agy)", "", COLOR_GREEN)
            print_menu_row("4", "VS Code extension.js", "", COLOR_GREEN)
            print_menu_row("5", "VS Code бинарь (~/.gemini/bin)", "", COLOR_GREEN)
            print_menu_row("0", "Назад", "", COLOR_RED)
            try:
                sub = _read_console_line(color("\n  Выберите цель > ", COLOR_CYAN, COLOR_BOLD)).strip()
            except (EOFError, OSError, RuntimeError):
                safe_print()
                sub = ""
            tmap = {"1": "manager", "2": "ide", "3": "agy", "4": "vscode", "5": "vscode_agy"}
            if sub in tmap:
                safe_print()
                print_path_examples()
                try:
                    raw = _read_console_line(
                        color("\n  Введите путь (пусто = сбросить на автопоиск) > ", COLOR_CYAN, COLOR_BOLD)
                    ).strip()
                except (EOFError, OSError, RuntimeError):
                    safe_print()
                    handled = False
                else:
                    res = set_custom_path(tmap[sub], raw)
                    (ok if res["ok"] else err)(res["message"])
                    manager_path, main_js_path, agy_path, vscode_path, vscode_agy_path, searched = _discover_targets([])
            else:
                handled = False
        elif choice == "13":
            check_for_updates(silent=False)
        elif choice == "14":
            show_about()
        elif choice == "15":
            run_diagnose()
        elif choice == "16":
            run_watch_launch()
        elif choice == "17":
            r = clear_diagnostic_logs(remove_reports=False)
            ok(r["message"])

        safe_print()
        if handled:
            pause()
        redraw_main_screen(manager_path, main_js_path, agy_path, vscode_path, vscode_agy_path, show_search_line=searched)
