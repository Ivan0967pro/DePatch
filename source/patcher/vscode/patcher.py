import os
import re
import shutil
import filecmp

from patcher.constants import COLOR_CYAN, COLOR_GREEN, COLOR_YELLOW
from patcher.utils.console import (
    color,
    info,
    hint,
    ok,
    warn,
    err,
    step,
    print_panel,
)
from patcher.utils.file import (
    file_hash,
    file_size,
    format_bytes,
    fix_posix_permissions,
)
from patcher.utils.update import handle_patch_failure

BAK_EXT = ".vscodebak"

PART1_ANCHOR = "outputChannel.appendLine('[INSTALL] Checking Antigravity releases...');"

PART1_ANCHOR_RE = re.compile(
    r"""(outputChannel\s*\.\s*appendLine\s*\(\s*(['"])\[INSTALL\]\s*Checking Antigravity releases[^'"]*\2\s*\)\s*;?)"""
)

PART1_INJECT = (
    "{const __primary=options.targetPathOverride||getInstalledTargetPath();"
    "const __candidates=[__primary,(0,path_1.join)((0,path_1.dirname)(__primary),'antigravity'+((0,path_1.extname)(__primary)||''))];"
    "for(const __p of __candidates){if(__p&&await pathExists(__p)){"
    "outputChannel.appendLine('[INSTALL] Existing binary found at '+__p+'. Skipping version check and re-download.');"
    "return __p;}}}"
)

PART2_RE = re.compile(
    r"const\s+isChannelChanged\s*=\s*manifestFetched\s*&&\s*lastInstalledUrl\s*!==\s*releaseBaseUrl\s*;"
)
PART2_DONE_RE = re.compile(r"const\s+isChannelChanged\s*=\s*false\s*;")
PART2_REPLACEMENT = "const isChannelChanged = false;"


def is_already_patched(content):
    return (PART1_INJECT in content) and (PART2_REPLACEMENT in content)


def _apply_part1(content):
    if PART1_INJECT in content:
        return content, "already"

    m = PART1_ANCHOR_RE.search(content)
    if m:
        insert_at = m.end(1)
        new_content = content[:insert_at] + PART1_INJECT + content[insert_at:]
        return new_content, "applied"

    idx = content.find(PART1_ANCHOR)
    if idx == -1:
        return content, "not-found"

    insert_at = idx + len(PART1_ANCHOR)
    new_content = content[:insert_at] + PART1_INJECT + content[insert_at:]
    return new_content, "applied"


def _apply_part2(content):
    if PART2_DONE_RE.search(content):
        new_content, n = PART2_RE.subn(PART2_REPLACEMENT, content)
        if n:
            return new_content, "applied"
        return content, "already"

    new_content, n = PART2_RE.subn(PART2_REPLACEMENT, content)
    if not n:
        return content, "not-found"
    return new_content, "applied"


def _make_backup(path):
    bak = path + BAK_EXT
    if os.path.exists(bak):
        if filecmp.cmp(path, bak, shallow=False):
            return
        info(f"Бэкап устарел (расширение обновилось) — обновляем {os.path.basename(path)}{BAK_EXT}")
    else:
        info(f"Создаём бэкап -> {os.path.basename(path)}{BAK_EXT}")

    shutil.copy2(path, bak)
    fix_posix_permissions(bak)
    ok(f"Бэкап: {os.path.basename(bak)} ({format_bytes(file_size(bak))})")


def do_patch_vscode(extension_js_path):
    from patcher.cli import confirmed

    if not extension_js_path or not os.path.isfile(extension_js_path):
        err("Файл extension.js расширения Antigravity для VS Code не найден.")
        hint("Установите расширение 'Google Antigravity' в VS Code и запустите его один раз.")
        return False

    path = extension_js_path
    info(f"Цель: {color(path, COLOR_CYAN)}")
    hint(f"Размер: {color(format_bytes(file_size(path)), COLOR_CYAN)}")
    print()

    try:
        with open(path, "r", encoding="utf-8") as f:
            content = f.read()
    except Exception as e:
        err(f"Ошибка чтения: {e}")
        handle_patch_failure()
        return False

    already = is_already_patched(content)
    new_content, s1 = _apply_part1(content)
    new_content, s2 = _apply_part2(new_content)
    statuses = [s1, s2]

    if all(s == "not-found" for s in statuses):
        err("Паттерны не найдены в extension.js (возможно, неподдерживаемая версия расширения).")
        handle_patch_failure()
        return False

    if all(s in ("already", "not-found") for s in statuses) and already:
        hint("extension.js уже пропатчен (обе части).")
        if not confirmed("Применить патч повторно?"):
            return True
        bak = path + BAK_EXT
        if os.path.isfile(bak):
            try:
                with open(bak, "r", encoding="utf-8") as f:
                    new_content = f.read()
            except Exception as e:
                err(f"Ошибка чтения бэкапа: {e}")
                return False
            new_content, s1 = _apply_part1(new_content)
            new_content, s2 = _apply_part2(new_content)
            statuses = [s1, s2]

    changed = new_content != content
    if changed:
        try:
            _make_backup(path)
        except Exception as e:
            err(f"Ошибка создания бэкапа: {e}")
            hint("Закройте окна VS Code и повторите. При установке от root запустите с sudo.")
            handle_patch_failure()
            return False

        try:
            with open(path, "w", encoding="utf-8", newline="") as f:
                f.write(new_content)
        except PermissionError as e:
            err(f"Ошибка записи (файл занят?): {e}")
            hint("Закройте окна VS Code и повторите.")
            handle_patch_failure()
            return False
        except Exception as e:
            err(f"Ошибка записи: {e}")
            handle_patch_failure()
            return False

    applied_parts = sum(1 for s in statuses if s in ("applied", "already"))
    print()
    step(
        "Патч расширения Antigravity для VS Code",
        bool(changed or already),
        f"{applied_parts}/2 части",
    )
    print()

    part1_labels = {
        "applied": "защита от перезагрузки бинаря добавлена",
        "already": "уже пропатчен",
        "not-found": "паттерн не найден",
    }
    part2_labels = {
        "applied": "isChannelChanged -> false",
        "already": "уже пропатчен",
        "not-found": "паттерн не найден",
    }
    panel_rows = [
        ("Цель", os.path.basename(os.path.dirname(path))),
        ("Файл", os.path.basename(path)),
        ("Часть 1", part1_labels[s1]),
        ("Часть 2", part2_labels[s2]),
    ]
    hash_after = file_hash(path)
    panel_rows.append(("Хэш", f"{hash_after[:8]}...{hash_after[56:]}" if hash_after else "н/д"))
    print_panel("ПАТЧ ЗАВЕРШЁН" if (changed or already) else "ПАТЧ ПРОПУЩЕН", panel_rows)

    if changed:
        hint("Перезагрузите окно VS Code (Developer: Reload Window), чтобы изменения вступили в силу.")
    return True


def do_restore_vscode(extension_js_path):
    from patcher.cli import confirmed

    if not extension_js_path or not os.path.isfile(extension_js_path):
        err("Файл extension.js расширения Antigravity для VS Code не найден.")
        return

    path = extension_js_path
    bak = path + BAK_EXT
    if not os.path.exists(bak):
        warn(f"Нет бэкапа для {os.path.basename(path)} (восстанавливать нечего).")
        return

    try:
        with open(path, "r", encoding="utf-8") as f:
            content = f.read()
    except Exception as e:
        err(f"Ошибка чтения: {e}")
        return

    if not is_already_patched(content):
        warn("extension.js не пропатчен — откат пропущен (бэкап может быть от другой сборки).")
        if not confirmed("Восстановить из бэкапа всё равно?"):
            hint("Восстановление отменено.")
            return

    if not confirmed("Восстановить extension.js расширения VS Code из бэкапа?"):
        hint("Восстановление отменено.")
        return

    hash_before = file_hash(path)
    try:
        shutil.copy2(bak, path)
        fix_posix_permissions(path)
    except PermissionError as e:
        err(f"Ошибка восстановления (файл занят?): {e}")
        hint("Закройте окна VS Code и повторите.")
        return
    except Exception as e:
        err(f"Ошибка восстановления: {e}")
        return

    hash_after = file_hash(path)
    print()
    panel_rows = [("Цель", os.path.basename(path))]
    if hash_before and hash_after and hash_before != hash_after:
        panel_rows.append(("До", f"{hash_before[:8]}...{hash_before[56:]}"))
        panel_rows.append(("После", f"{hash_after[:8]}...{hash_after[56:]}"))
    print_panel("ОТКАТ ЗАВЕРШЁН", panel_rows)
    hint("Перезагрузите окно VS Code (Developer: Reload Window), чтобы изменения вступили в силу.")

    from patcher.vscode.discovery import find_gemini_antigravity_binary
    from patcher.agy.patcher import do_restore_agy

    gemini_bin = find_gemini_antigravity_binary()
    if gemini_bin and os.path.exists(gemini_bin + ".agybak"):
        print()
        info(f"Найден бэкап бинаря: {color(gemini_bin, COLOR_CYAN)}")
        do_restore_agy(gemini_bin)
    elif gemini_bin:
        hint(f"Для бинаря {os.path.basename(gemini_bin)} в ~/.gemini/bin бэкап не найден — восстанавливать нечего.")
