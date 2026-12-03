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
    info,
    hint,
    ok,
    warn,
    err,
    cancel,
    step,
)
from patcher.utils.file import file_size, format_bytes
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
    print(color(prompt, COLOR_DIM), end="", flush=True)
    if os.name == "nt":
        import msvcrt
        try:
            while msvcrt.kbhit():
                msvcrt.getch()
            while True:
                ch = msvcrt.getch()
                if ch in (b"\r", b"\n"):
                    break
        except Exception:
            input()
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
                    if ch in ("\r", "\n"):
                        break
            finally:
                termios.tcsetattr(fd, termios.TCSADRAIN, old_settings)
        except Exception:
            input()
    print()


def print_path_examples():
    windows_path = r"C:\Users\Name\AppData\Local\Programs\Antigravity"
    macos_path = "/Applications/Antigravity.app"
    linux_path = "/usr/share/antigravity"

    hint("Примеры путей:")
    print(f"      Windows: {color(windows_path, COLOR_YELLOW)}")
    print(f"      macOS:   {color(macos_path, COLOR_YELLOW)}")
    print(f"      Ubuntu:  {color(linux_path, COLOR_YELLOW)}")


def _read_console_line(prompt):
    print(prompt, end="", flush=True)
    stdin_buffer = getattr(sys.stdin, "buffer", None)
    if stdin_buffer is None:
        return sys.stdin.readline().rstrip("\r\n")
    raw = stdin_buffer.readline()
    if not raw:
        return ""
    encodings = [sys.stdin.encoding, locale.getpreferredencoding(False), "utf-8", "cp1251", "latin-1"]
    for encoding in [e for e in encodings if e]:
        try:
            return raw.decode(encoding).rstrip("\r\n")
        except UnicodeDecodeError:
            pass
    return raw.decode("utf-8", errors="replace").rstrip("\r\n")


def prompt_yn(question):
    question = question.rstrip()
    prompt = f"  [?] {question} ({color('д', COLOR_GREEN)}/{color('н', COLOR_RED)}): "
    return _read_console_line(prompt).strip().lower()


def confirmed(question):
    """Возвращает True, если пользователь ответил 'y' или 'да'."""
    return prompt_yn(question) in ("y", "yes", "\u0434", "\u0434\u0430")


def offer_download_and_block(software_name="Antigravity 2.0", target_type=None):
    err(f"Путь к {software_name} не найден.")
    hint(f"Страница загрузки: {color(DOWNLOAD_URL, COLOR_CYAN)}")
    print()
    print_menu_row("1", "Открыть страницу загрузки Antigravity", DOWNLOAD_URL, COLOR_GREEN)
    print_menu_row("2", f"Указать путь к {software_name} вручную", "", COLOR_CYAN)
    print_menu_row("0", "Назад в меню", "", COLOR_RED)
    print()

    action = input(color("  Выбор > ", COLOR_CYAN, COLOR_BOLD)).strip()
    if action == "1":
        webbrowser.open(DOWNLOAD_URL)
        ok(f"Открыто: {color(DOWNLOAD_URL, COLOR_CYAN)}")
        return None
    if action == "2":
        print()
        print_path_examples()
        raw = input(color(f"\n  Путь к {software_name} > ", COLOR_CYAN, COLOR_BOLD)).strip()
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
    print(f"      {label:<11}{color(value_text, value_color)}")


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
        print()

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
    print()
    print(f"  {color(APP_NAME, COLOR_BOLD, COLOR_CYAN)} v{VERSION}")
    print("  Кроссплатформенный инструмент снятия региональных ограничений")
    print("  для Google Antigravity 2.0, Antigravity IDE, Antigravity CLI (agy) и расширения VS Code.")
    print()
    hint("Возможности:")
    print(f"   • {color('Нативный GUI', COLOR_GREEN)}                — аккуратное десктопное окно без браузера")
    print(f"   • {color('Antigravity 2.0 (#1)', COLOR_GREEN)}        — бинарный патч language_server (x64 & ARM64)")
    print(f"   • {color('Antigravity IDE', COLOR_GREEN)}             — патч main.js + автоочистка кэша")
    print(f"   • {color('Antigravity CLI & VS Code', COLOR_GREEN)}   — патч agy и расширения google.google-antigravity")
    print(f"   • {color('Update Guard', COLOR_GREEN)}                — авто-защита от обновлений (включена по умолчанию)")
    print()
    hint("Ссылки и лицензия:")
    repo_link = link(REPO_URL, REPO_URL.replace("https://", ""), COLOR_CYAN, COLOR_UNDERLINE)
    attr_link = link("https://github.com/QNIX-Dev/eligibility-antigravity-patcher", "eligibility-antigravity-patcher", COLOR_CYAN, COLOR_UNDERLINE)
    print(f"   • Репозиторий: {repo_link}")
    print(f"   • Лицензия:    GPL-3.0 (атрибуция: AvenCores / {attr_link} MIT)")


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
    print()
    print_update_status_notice()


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

    print()
    info(f"Найден бинарь: {color(vscode_agy_path, COLOR_CYAN)}")
    do_patch_agy(vscode_agy_path)
    return True, vscode_path, vscode_agy_path


_CLI_FLAGS = {
    "--rollback", "-r",
    "--status",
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

    args = [a for a in cli_args if a not in _CLI_FLAGS]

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


def run_status():
    manager_path, main_js_path, agy_path, vscode_path, vscode_agy_path, _ = _discover_targets()
    print_banner()
    print_target_info(
        manager_path=manager_path,
        main_js_path=main_js_path,
        agy_path=agy_path,
        vscode_path=vscode_path,
        vscode_agy_path=vscode_agy_path,
        show_search_line=False,
    )
    print()


def run_diagnose():
    """Запускает умную диагностику этапов запуска/входа Antigravity, сохраняет и копирует отчёт."""
    print_banner()
    info("Запуск умной диагностики Antigravity и сборки отчёта...")
    rep = export_diagnostic_report(trigger_reason="Ручной запуск диагностики (--diagnose)", copy_clipboard=True)
    an = rep["analysis"]

    print()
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
            print(f"    [{color(lbl, col)}] {s['label']}{tail}")
    else:
        hint("Логи Antigravity 2.0 не найдены.")

    if an["ide_stages"]:
        info("Antigravity IDE:")
        for s in an["ide_stages"]:
            lbl, col = st_map.get(s["status"], ("--", COLOR_DIM))
            tail = f" — {s['detail']}" if s.get("detail") else ""
            print(f"    [{color(lbl, col)}] {s['label']}{tail}")

    print()
    print_menu_section("ОБНАРУЖЕННЫЕ ПРОБЛЕМЫ")
    if an["problems"]:
        for p in an["problems"]:
            (err if p["severity"] == "error" else warn)(f"[{p['code']}] {p['title']}")
            if p.get("hint"):
                hint(f"  -> {p['hint']}")
    else:
        ok("Критических проблем не обнаружено.")

    print()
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
    print()

    def _on_event(ev):
        if ev["kind"] == "error":
            err(f"[{ev['source']}] {ev['title']}: {ev['line']}")
        else:
            ok(f"[{ev['source']}] {ev['title']}")

    def _on_report(rep, _ev):
        print()
        warn("Обнаружена проблема при запуске/входе — автоматически сформирован умный отчёт!")
        if rep.get("copied"):
            ok("Отчёт скопирован в буфер обмена (Ctrl+V).")
        if rep.get("saved"):
            ok(f"Файл отчёта: {color(rep['report_path'], COLOR_CYAN)}")
        print()

    try:
        watch_antigravity_session(on_event=_on_event, on_error_report=_on_report)
    except KeyboardInterrupt:
        print()
        info("Мониторинг запуска остановлен.")
    return 0


def run_cli():
    ensure_guard_enabled_by_default()
    manager_path, main_js_path, agy_path, vscode_path, vscode_agy_path, searched = _discover_targets()

    if "--skip-update-check" not in sys.argv and os.environ.get("SKIP_UPDATE_CHECK") != "1":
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

        print()
        print_menu_row("0", "Выход", "закрыть DePatch", COLOR_RED)
        print_menu_footer("Совет: пункт [15] соберёт и скопирует умный отчёт, если возникла проблема.")

        choice = input(color("\n  Выберите пункт > ", COLOR_CYAN, COLOR_BOLD)).strip()
        print()

        if choice == "0":
            return

        if choice == "":
            redraw_main_screen(manager_path, main_js_path, agy_path, vscode_path, vscode_agy_path, show_search_line=searched)
            continue

        valid = {str(i) for i in range(1, 18)}
        if choice not in valid:
            err("Некорректный выбор")
            print()
            pause()
            redraw_main_screen(manager_path, main_js_path, agy_path, vscode_path, vscode_agy_path, show_search_line=searched)
            continue

        handled = True
        clear_screen()
        print_banner()

        if choice == "1":
            if manager_path and os.path.isfile(manager_path):
                do_patch_manager(manager_path)
                mark_target_protected("manager")
            else:
                new_p = offer_download_and_block("Antigravity 2.0", target_type="manager")
                if new_p:
                    manager_path = new_p
                    searched = False
                    do_patch_manager(manager_path)
                    mark_target_protected("manager")
        elif choice == "2":
            if main_js_path and os.path.isfile(main_js_path):
                do_patch(main_js_path, show_search_line=searched)
                mark_target_protected("ide")
            else:
                new_p = offer_download_and_block("Antigravity IDE", target_type="ide")
                if new_p:
                    main_js_path = new_p
                    searched = False
                    do_patch(main_js_path, show_search_line=searched)
                    mark_target_protected("ide")
        elif choice == "3":
            if agy_path and os.path.isfile(agy_path):
                do_patch_agy(agy_path)
                mark_target_protected("agy")
            else:
                new_p = offer_download_and_block("Antigravity CLI", target_type="agy")
                if new_p:
                    agy_path = new_p
                    searched = False
                    do_patch_agy(agy_path)
                    mark_target_protected("agy")
        elif choice == "4":
            ok_vs, vscode_path, vscode_agy_path = do_patch_vscode_flow(vscode_path, vscode_agy_path)
            if ok_vs:
                mark_target_protected("vscode")
        elif choice == "5":
            res = patch_all(auto_close=True)
            for r in res.get("results", []):
                step(r["name"], r["ok"], r["message"])
            print()
            (ok if res.get("ok") else warn)(res.get("message", ""))
        elif choice == "6":
            if manager_path:
                unmark_target_protected("manager")
                do_restore_manager(manager_path)
            else:
                err("Путь к Antigravity 2.0 не задан (используйте пункт 12).")
        elif choice == "7":
            if main_js_path:
                unmark_target_protected("ide")
                do_restore(main_js_path, show_search_line=searched)
            else:
                err("Путь к Antigravity IDE не задан (используйте пункт 12).")
        elif choice == "8":
            if agy_path:
                unmark_target_protected("agy")
                do_restore_agy(agy_path)
            else:
                err("Путь к Antigravity CLI не задан (используйте пункт 12).")
        elif choice == "9":
            if vscode_path:
                unmark_target_protected("vscode")
                do_restore_vscode(vscode_path)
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
            from patcher.gui.app import run_gui
            run_gui(skip_update_check=True)
            handled = False
        elif choice == "12":
            print_menu_section("ВЫБОР ПУТИ ВРУЧНУЮ")
            print_menu_row("1", "Antigravity 2.0 (language_server)", "", COLOR_GREEN)
            print_menu_row("2", "Antigravity IDE (main.js)", "", COLOR_GREEN)
            print_menu_row("3", "Antigravity CLI (agy)", "", COLOR_GREEN)
            print_menu_row("4", "VS Code extension.js", "", COLOR_GREEN)
            print_menu_row("5", "VS Code бинарь (~/.gemini/bin)", "", COLOR_GREEN)
            print_menu_row("0", "Назад", "", COLOR_RED)
            sub = input(color("\n  Выберите цель > ", COLOR_CYAN, COLOR_BOLD)).strip()
            tmap = {"1": "manager", "2": "ide", "3": "agy", "4": "vscode", "5": "vscode_agy"}
            if sub in tmap:
                print()
                print_path_examples()
                raw = input(color("\n  Введите путь (пусто = сбросить на автопоиск) > ", COLOR_CYAN, COLOR_BOLD)).strip()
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

        print()
        if handled:
            pause()
        redraw_main_screen(manager_path, main_js_path, agy_path, vscode_path, vscode_agy_path, show_search_line=searched)
