import os
import sys
import re
import time
import shutil

from patcher.constants import MIN_AG_VERSION
from patcher.utils.console import (
    info,
    hint,
    ok,
    warn,
    err,
    step,
    print_panel,
)
from patcher.utils.update import handle_patch_failure
from patcher.utils.admin import terminate_processes
from patcher.utils.atomic import atomic_replace_posix
from patcher.utils.file import (
    file_hash,
    file_size,
    format_bytes,
    fix_posix_permissions,
    get_posix_invoking_user_home,
    resign_macos_bundle,
    ensure_macos_writable,
)
from patcher.ide.discovery import (
    check_ag_version,
    parse_version_safe,
    VersionStatus,
)

IDE_RE = re.compile(
    r"(resetIsTierGCPTos\s*\(\s*\)\s*,\s*)(?:this(?:\.[A-Za-z_$0-9]+)+|[A-Za-z_$][A-Za-z_$0-9]*(?:\.[A-Za-z_$0-9]+)*)\.isGoogleInternal\b(?!\s*=(?!=))"
)
IDE_DONE = "resetIsTierGCPTos(),true"
IDE_DONE_RE = re.compile(r"resetIsTierGCPTos\s*\(\s*\)\s*,\s*true\b")


def _ide_cache_dirs():
    """VS Code CachedData / Code Cache dirs to drop after patching main.js, so the IDE
    recompiles the patched bytes instead of replaying a stale compile cache."""
    if os.name == "nt":
        bases = [
            os.path.expandvars(p)
            for p in (
                r"%USERPROFILE%\scoop\persist\antigravity-ide\data\user-data",
                r"%APPDATA%\Antigravity IDE",
            )
        ]
    elif sys.platform == "darwin":
        home = get_posix_invoking_user_home() or os.path.expanduser("~")
        bases = [os.path.join(home, "Library", "Application Support", "Antigravity IDE")]
    else:
        # Linux / Ubuntu: use invoking user's home even when running under sudo
        home = get_posix_invoking_user_home() or os.path.expanduser("~")
        xdg_cfg = os.environ.get("XDG_CONFIG_HOME")
        if os.getuid() == 0 and os.environ.get("SUDO_USER") and xdg_cfg and xdg_cfg.startswith("/root"):
            xdg_cfg = ""
        cfg = xdg_cfg or os.path.join(home, ".config")
        bases = [os.path.join(cfg, "Antigravity IDE")]

    dirs = []
    for base in bases:
        dirs += [
            os.path.join(base, "CachedData"),
            os.path.join(base, "CachedProfilesData"),
            os.path.join(base, "Code Cache", "js"),
        ]
    return dirs


def apply_patches(content, ag_version=None):
    """Применяет патч isGoogleInternal для IDE."""
    results = []
    already = is_already_patched(content)
    matches = [m.group(0) for m in IDE_RE.finditer(content)]
    new_content = IDE_RE.sub(r"\1true", content)
    applied = new_content != content

    if applied:
        detail = f"заменено вхождений: {len(matches)}"
    elif already:
        detail = "уже пропатчен"
    else:
        detail = "паттерн не найден"

    results.append({
        "Name": "isGoogleInternal -> true (авторизация)",
        "Applied": bool(applied or already),
        "Detail": detail,
    })
    return new_content, results


def is_already_patched(content):
    return bool(IDE_DONE_RE.search(content)) and not IDE_RE.search(content)


def warn_about_unsafe_backup(main_js_path, installed_version_str=None, current_content=None):
    backup_path = main_js_path + ".bak"
    if not os.path.exists(backup_path):
        return True, False

    backup_size = file_size(backup_path)
    current_size = file_size(main_js_path)
    warnings = []

    if backup_size <= 2048:
        try:
            with open(backup_path, "r", encoding="utf-8") as f:
                backup_content = f.read()
            if len(backup_content.strip()) <= 512:
                warnings.append(
                    f"размер бэкапа всего {format_bytes(backup_size)} — файл выглядит почти пустым"
                )
        except Exception as e:
            warn(f"Ошибка проверки бэкапа: {e}")
            return False, False
    elif backup_size < 4096 or (current_size > 0 and backup_size < current_size // 10):
        warnings.append(
            f"бэкап намного меньше ожидаемого "
            f"({format_bytes(backup_size)} против {format_bytes(current_size)})"
        )

    if not warnings:
        return True, False

    for warning in warnings:
        warn(f"Предупреждение о бэкапе: {warning}")
    warn("Восстановление такого бэкапа может повредить Antigravity IDE.")
    warn(f"Бэкап сохранён: {os.path.basename(backup_path)}")
    return True, True


def do_patch(main_js_path, show_search_line=False):
    from patcher.cli import confirmed
    from patcher.utils.captcha import confirm_with_captcha

    if not main_js_path or not os.path.isfile(main_js_path):
        from patcher.cli import offer_download_and_block
        offer_download_and_block("Antigravity IDE")
        return False

    ver_status, ver_str = check_ag_version(main_js_path)
    parsed_version = parse_version_safe(ver_str)

    if ver_status == VersionStatus.TOO_OLD:
        err(f"Неподдерживаемая версия: {ver_str}")
        err(f"Минимально требуемая: {MIN_AG_VERSION}")
        hint("Обновите Antigravity IDE и попробуйте снова.")
        if not confirmed("Продолжить всё равно?"):
            return False
    elif ver_status == VersionStatus.NOT_FOUND:
        source_hint = "ключ реестра" if os.name == "nt" else "метаданные пакета"
        warn(f"Не удалось определить версию Antigravity IDE ({source_hint} не найден).")
        if not confirmed("Продолжить без проверки версии?"):
            return False
    elif ver_status == VersionStatus.PARSE_ERROR:
        warn(f"Не удалось разобрать строку версии: {ver_str}")
        if not confirmed("Продолжить всё равно?"):
            return False

    try:
        with open(main_js_path, "r", encoding="utf-8") as f:
            content = f.read()
    except Exception as e:
        err(f"Ошибка чтения: {e}")
        return False

    current_is_patched = is_already_patched(content)

    if current_is_patched:
        hint("Файл уже выглядит пропатченным.")
        if not confirm_with_captcha("Применить патч к main.js повторно?"):
            return False

    # --- БЭКАП ---
    backup_path = main_js_path + ".bak"

    if not os.path.exists(backup_path) and not current_is_patched:
        info("Создаём бэкап...")
        if sys.platform == "darwin":
            ensure_macos_writable(main_js_path)
        try:
            shutil.copy2(main_js_path, backup_path)
            fix_posix_permissions(backup_path)
            ok(
                f"Бэкап: {os.path.basename(backup_path)} "
                f"({format_bytes(file_size(backup_path))})"
            )
        except PermissionError as e:
            if sys.platform == "darwin":
                warn("Нет доступа, повторяем после снятия флагов macOS...")
                ensure_macos_writable(main_js_path)
                try:
                    shutil.copy2(main_js_path, backup_path)
                    fix_posix_permissions(backup_path)
                    ok(
                        f"Бэкап: {os.path.basename(backup_path)} "
                        f"({format_bytes(file_size(backup_path))})"
                    )
                except Exception as e2:
                    err(f"Ошибка создания бэкапа: {e2}")
                    return False
            else:
                err(f"Ошибка создания бэкапа: {e}")
                return False
        except Exception as e:
            err(f"Ошибка создания бэкапа: {e}")
            return False
    elif os.path.exists(backup_path):
        hint("Бэкап уже существует — пропускаем")
    elif current_is_patched:
        warn("main.js уже пропатчен — бэкап не требуется")

    hash_before = file_hash(main_js_path)

    info("Применяем патчи...")
    print()

    new_content, results = apply_patches(content, ag_version=parsed_version)

    applied = 0
    for r in results:
        if r.get("Applied"):
            applied += 1
        step(r["Name"], r.get("Applied", False), r.get("Detail", ""))
    print()

    if applied == 0:
        err("Патчи не применены.")
        handle_patch_failure()
        return False

    if new_content == content and current_is_patched:
        ok("Файл main.js уже пропатчен — обновляем кэш и сопутствующие компоненты IDE.")
    else:
        write_success = False
        for attempt in range(2):
            try:
                if os.name == "nt":
                    with open(main_js_path, "w", encoding="utf-8", newline="") as f:
                        f.write(new_content)
                else:
                    if sys.platform == "darwin":
                        ensure_macos_writable(main_js_path)
                    atomic_replace_posix(main_js_path, new_content.encode("utf-8"))
                write_success = True
                break
            except PermissionError as e:
                if attempt == 0:
                    if sys.platform == "darwin":
                        warn("Нет доступа, повторяем после снятия флагов macOS...")
                        ensure_macos_writable(main_js_path)
                        time.sleep(0.5)
                        continue
                    warn(f"Нет доступа на запись (файл занят): {e}")
                    if confirmed("Закрыть запущенные процессы Antigravity IDE автоматически и повторить?"):
                        terminate_processes(["Antigravity IDE", "antigravity-ide"])
                        time.sleep(1.5)
                        continue
                err(f"Ошибка записи (нет доступа): {e}")
                handle_patch_failure()
                return False
            except Exception as e:
                err(f"Ошибка записи: {e}")
                handle_patch_failure()
                return False

        if not write_success:
            handle_patch_failure()
            return False

    # Очистка кэша скомпилированных JS файлов VS Code (CachedData / Code Cache)
    info("Очищаем кэш компиляции IDE...")
    for c in _ide_cache_dirs():
        try:
            if os.path.isdir(c):
                shutil.rmtree(c, ignore_errors=True)
        except Exception:
            pass

    # Для Antigravity IDE v2.8+/v2.9+/v2.10+ дополнительно обрабатываем встроенное расширение extensions/agy,
    # предзагруженное обновление InnoSetup (_/) и бинарь ~/.gemini/bin/agy (--hub) ДО переподписи .app-бандла.
    comp_ok = True
    try:
        from patcher.core.engine import _patch_ide_companions
        comp_res = _patch_ide_companions(main_js_path, force=current_is_patched, auto_close=False)
        comp_ok = bool(comp_res.get("ok", True))
        for d_line in comp_res.get("details") or []:
            info(f"[IDE v2.8+] {d_line}")
    except Exception as e:
        comp_ok = False
        warn(f"Дополнительные компоненты IDE v2.8+ не обработаны: {e}")

    resign_macos_bundle(main_js_path)
    hash_after = file_hash(main_js_path)

    panel_rows = [
        ("Цель", os.path.basename(main_js_path)),
        ("Патчи", f"{applied}/{len(results)} применено"),
    ]
    if os.path.exists(backup_path):
        panel_rows.append(
            ("Бэкап", f"{os.path.basename(backup_path)} ({format_bytes(file_size(backup_path))})")
        )
    if hash_before and hash_after:
        panel_rows.append(("До", f"{hash_before[:8]}...{hash_before[56:]}"))
        panel_rows.append(("После", f"{hash_after[:8]}...{hash_after[56:]}"))
    panel_rows.append(("Время", time.strftime("%H:%M:%S")))
    print_panel("ПАТЧ ЗАВЕРШЁН", panel_rows)
    hint("Перезапустите Antigravity IDE и войдите в аккаунт.")
    return comp_ok


def do_restore(main_js_path, show_search_line=False):
    from patcher.cli import confirmed

    current_content = None
    try:
        with open(main_js_path, "r", encoding="utf-8") as f:
            current_content = f.read()
    except Exception:
        pass

    backup_ok, backup_has_warnings = warn_about_unsafe_backup(
        main_js_path, current_content=current_content
    )
    if not backup_ok:
        return

    backup_path = main_js_path + ".bak"

    if not os.path.exists(backup_path):
        err(f"Файл бэкапа не найден: {backup_path}")
        return
    try:
        with open(backup_path, "r", encoding="utf-8") as f:
            data = f.read()
    except Exception as e:
        err(f"Не удалось прочитать бэкап: {e}")
        return

    backup_size = file_size(backup_path)
    if backup_size <= 2048:
        err("Бэкап слишком мал — возможно, файл повреждён!")
        if not confirmed("Восстановить всё равно?"):
            hint("Восстановление отменено.")
            return

    if is_already_patched(data):
        warn("Сам бэкап уже выглядит пропатченным!")
        if not confirmed("Восстановить этот пропатченный бэкап?"):
            hint("Восстановление отменено.")
            return

    restore_question = "Восстановить этот бэкап всё равно?" if backup_has_warnings else "Восстановить файл из бэкапа?"
    if not confirmed(restore_question):
        hint("Восстановление отменено.")
        return

    hash_before = file_hash(main_js_path)

    tmp_path = main_js_path + ".tmp"
    try:
        if os.name == "nt":
            with open(tmp_path, "w", encoding="utf-8", newline="") as f:
                f.write(data)
            os.replace(tmp_path, main_js_path)
        else:
            if sys.platform == "darwin":
                ensure_macos_writable(main_js_path)
            atomic_replace_posix(main_js_path, data.encode("utf-8"), meta_source=backup_path)
    except Exception as e:
        if sys.platform == "darwin":
            warn("Восстановление не удалось, повторяем после снятия флагов macOS...")
            ensure_macos_writable(main_js_path)
            try:
                atomic_replace_posix(main_js_path, data.encode("utf-8"), meta_source=backup_path)
            except Exception as e2:
                err(f"Ошибка восстановления: {e2}")
                return
        else:
            err(f"Ошибка восстановления: {e}")
            if os.path.exists(tmp_path):
                try:
                    os.remove(tmp_path)
                except Exception:
                    pass
            return

    try:
        from patcher.core.engine import _restore_ide_companions
        for d_line in _restore_ide_companions(main_js_path):
            info(f"[IDE откат] {d_line}")
    except Exception as e:
        warn(f"Не удалось откатить дополнительные компоненты IDE: {e}")

    for c in _ide_cache_dirs():
        try:
            if os.path.isdir(c):
                shutil.rmtree(c, ignore_errors=True)
        except Exception:
            pass

    resign_macos_bundle(main_js_path)
    hash_after = file_hash(main_js_path)

    panel_rows = [("Цель", os.path.basename(main_js_path))]
    if hash_before and hash_after and hash_before != hash_after:
        panel_rows.append(("До", f"{hash_before[:8]}...{hash_before[56:]}"))
        panel_rows.append(("После", f"{hash_after[:8]}...{hash_after[56:]}"))
    panel_rows.append(("Время", time.strftime("%H:%M:%S")))
    print_panel("ОТКАТ ЗАВЕРШЁН", panel_rows)
