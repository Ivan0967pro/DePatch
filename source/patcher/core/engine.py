import os
import sys
import json
import time
import errno
import socket
import shutil
import filecmp

from patcher.utils.file import (
    file_hash,
    file_size,
    format_bytes,
    fix_posix_permissions,
    get_posix_invoking_user_home,
    ensure_macos_writable,
    resign_macos_bundle,
    resign_macos_binary,
)
from patcher.utils.atomic import atomic_replace_posix, apply_patches_to_data
from patcher.utils.admin import terminate_processes

from patcher.manager.discovery import (
    find_manager_binary,
    resolve_manager_path,
    get_antigravity_version,
)
from patcher.manager.patcher import (
    BAK_EXT as MGR_BAK_EXT,
    MANAGER_GATE,
    _mapped as _mgr_mapped,
    get_status as get_mgr_status,
    is_locked as is_mgr_locked,
)

from patcher.ide.discovery import (
    find_install_root,
    find_main_js,
    get_ag_version,
    resolve_target_path,
)
from patcher.ide.patcher import (
    apply_patches as apply_ide_patches,
    is_already_patched as is_ide_patched,
    _ide_cache_dirs,
)

from patcher.agy.discovery import find_agy_binary, resolve_agy_path
from patcher.agy.patcher import (
    BAK_EXT as AGY_BAK_EXT,
    ALL_GATES as AGY_ALL_GATES,
    _mapped as _agy_mapped,
    get_status as get_agy_status,
    is_locked as is_agy_locked,
    _copy_to_user_bin,
)

from patcher.vscode.discovery import (
    find_extension_js,
    resolve_extension_path,
    find_gemini_antigravity_binary,
    describe_gemini_binary_path,
)
from patcher.vscode.patcher import (
    BAK_EXT as VSCODE_BAK_EXT,
    is_already_patched as is_vscode_patched,
    _apply_part1 as _vs_apply_part1,
    _apply_part2 as _vs_apply_part2,
)

# Priority order: Antigravity 2.0 FIRST!
TARGET_ORDER = ("manager", "ide", "agy", "vscode")


def _real_user_home():
    if os.name == "posix":
        h = get_posix_invoking_user_home()
        if h:
            return h
    return os.path.expanduser("~")


def get_state_dir():
    d = os.path.join(_real_user_home(), ".depatch")
    os.makedirs(d, exist_ok=True)
    fix_posix_permissions(d)
    return d


def _config_path():
    return os.path.join(get_state_dir(), "config.json")


def load_config():
    p = _config_path()
    default = {"paths": {}, "guard_interval_sec": 15, "guard_opt_out": False, "monitor_opt_out": False}
    if not os.path.isfile(p):
        return dict(default, paths={})
    try:
        with open(p, "r", encoding="utf-8") as f:
            data = json.load(f)
        if not isinstance(data, dict):
            return dict(default, paths={})
        data.setdefault("paths", {})
        data.setdefault("guard_interval_sec", 15)
        data.setdefault("guard_opt_out", False)
        data.setdefault("monitor_opt_out", False)
        return data
    except Exception:
        return dict(default, paths={})


def save_config(cfg):
    p = _config_path()
    try:
        with open(p, "w", encoding="utf-8") as f:
            json.dump(cfg, f, indent=2, ensure_ascii=False)
        fix_posix_permissions(p)
        return True
    except Exception:
        return False


def get_protected_targets():
    """Возвращает список ID целей, защищённых Update Guard, или None если ещё не инициализирован."""
    cfg = load_config()
    raw = cfg.get("protected_targets", None)
    if raw is None or not isinstance(raw, list):
        return None
    valid = set(TARGET_ORDER)
    return [t for t in TARGET_ORDER if t in raw and t in valid]


def set_protected_targets(target_ids):
    cfg = load_config()
    valid = set(TARGET_ORDER)
    ordered = [t for t in TARGET_ORDER if t in target_ids and t in valid]
    cfg["protected_targets"] = ordered
    save_config(cfg)
    return ordered


def mark_target_protected(target_id):
    """Добавляет конкретную цель в список защиты Update Guard (не затрагивая остальные)."""
    if target_id not in TARGET_ORDER:
        return []
    cur = get_protected_targets()
    items = list(cur) if cur is not None else []
    if target_id not in items:
        items.append(target_id)
    return set_protected_targets(items)


def unmark_target_protected(target_id):
    """Убирает цель из защиты Update Guard (например, при откате), чтобы сторож не перепатчивал её."""
    cur = get_protected_targets()
    items = [t for t in (cur or []) if t != target_id]
    return set_protected_targets(items)


def ensure_protected_targets_initialized(items=None):
    """Однократно переносит уже пропатченные цели в protected_targets, не трогая непатченные."""
    cur = get_protected_targets()
    if cur is not None:
        return cur
    if items is None:
        items = discover_all()
    already_patched = [it["id"] for it in items if it.get("found") and it.get("status") == "patched"]
    return set_protected_targets(already_patched)


def _backup_if_needed(path, bak_ext):
    bak = path + bak_ext
    if os.path.exists(bak):
        if filecmp.cmp(path, bak, shallow=False):
            return bak, False
    if sys.platform == "darwin":
        ensure_macos_writable(path)
    try:
        shutil.copy2(path, bak)
    except (PermissionError, OSError) as e:
        if sys.platform == "darwin" and isinstance(e, OSError) and e.errno in (errno.EPERM, errno.EACCES):
            ensure_macos_writable(path)
            shutil.copy2(path, bak)
        else:
            raise
    fix_posix_permissions(bak)
    return bak, True


def _write_binary_patches(path, patches):
    """Применяет бинарные правки безопасно: на Windows точечная запись по смещению (<2 мс),
    на POSIX атомарная замена файла."""
    if os.name == "nt":
        file_len = os.path.getsize(path)
        for off, g in patches:
            if off < 0 or off + len(g.fix) > file_len:
                raise ValueError(f"Смещение за пределами файла: 0x{off:x}")
        with open(path, "r+b") as f:
            for off, g in patches:
                f.seek(off)
                f.write(g.fix)
            f.flush()
            os.fsync(f.fileno())
    else:
        with open(path, "rb") as f:
            bdata = bytearray(f.read())
        bdata = apply_patches_to_data(bdata, patches)
        if sys.platform == "darwin":
            ensure_macos_writable(path)
        atomic_replace_posix(path, bytes(bdata))


def _write_text_atomic(path, text):
    if os.name == "nt":
        with open(path, "w", encoding="utf-8", newline="") as f:
            f.write(text)
    else:
        if sys.platform == "darwin":
            ensure_macos_writable(path)
        atomic_replace_posix(path, text.encode("utf-8"))


def _resolve_target_paths(overrides=None):
    cfg = load_config()
    saved = cfg.get("paths", {})
    ov = overrides or {}

    def _pick(key, finder):
        val = ov.get(key) or saved.get(key) or ""
        if val and os.path.isfile(val):
            return val
        return finder() or ""

    def _find_ide_js():
        local = os.path.join(os.getcwd(), "main.js")
        if os.path.isfile(local):
            return local
        root = find_install_root()
        return find_main_js(root) if root else ""

    return {
        "manager": _pick("manager", find_manager_binary),
        "ide": _pick("ide", _find_ide_js),
        "agy": _pick("agy", find_agy_binary),
        "vscode": _pick("vscode", find_extension_js),
        "vscode_agy": _pick("vscode_agy", find_gemini_antigravity_binary),
    }


def resolve_watch_paths(overrides=None, only_targets=None):
    """Быстро возвращает список путей целевых файлов без чтения и сканирования их содержимого."""
    paths = _resolve_target_paths(overrides=overrides)
    if only_targets is not None:
        allowed_keys = set(only_targets)
        if "vscode" in allowed_keys:
            allowed_keys.add("vscode_agy")
        items = [paths[k] for k in paths if k in allowed_keys]
    else:
        items = list(paths.values())
    seen = set()
    result = []
    for p in items:
        if p and p not in seen and os.path.isfile(p):
            seen.add(p)
            result.append(p)
    return result


def discover_all(overrides=None):
    """Detects all Antigravity targets in priority order (Antigravity 2.0 first)."""
    paths = _resolve_target_paths(overrides=overrides)
    items = []

    # 1. Antigravity 2.0 (PRIMARY)
    mgr_path = paths["manager"]
    mgr_found = bool(mgr_path and os.path.isfile(mgr_path))
    mgr_status = "not_found"
    mgr_gate = ""
    mgr_ver = None
    mgr_size = 0
    if mgr_found:
        st, g = get_mgr_status(mgr_path)
        mgr_status = st
        mgr_gate = g.desc if g else ""
        mgr_ver = get_antigravity_version(mgr_path)
        mgr_size = file_size(mgr_path)
    items.append({
        "id": "manager",
        "priority": 1,
        "featured": True,
        "name": "Antigravity 2.0",
        "subtitle": "Главное приложение (language_server / hasValidAuth)",
        "path": mgr_path,
        "found": mgr_found,
        "status": mgr_status,
        "version": mgr_ver or "",
        "size_bytes": mgr_size,
        "size_human": format_bytes(mgr_size) if mgr_size else "—",
        "has_backup": bool(mgr_found and os.path.isfile(mgr_path + MGR_BAK_EXT)),
        "gate": mgr_gate,
    })

    # 2. Antigravity IDE
    ide_path = paths["ide"]
    ide_found = bool(ide_path and os.path.isfile(ide_path))
    ide_status = "not_found"
    ide_ver = None
    ide_size = 0
    if ide_found:
        try:
            with open(ide_path, "r", encoding="utf-8") as f:
                content = f.read()
            ide_status = "patched" if is_ide_patched(content) else "unpatched"
        except Exception:
            ide_status = "unknown"
        ide_ver, _ = get_ag_version(ide_path)
        ide_size = file_size(ide_path)
    items.append({
        "id": "ide",
        "priority": 2,
        "featured": False,
        "name": "Antigravity IDE",
        "subtitle": "Редактор кода (main.js / isGoogleInternal + кэш)",
        "path": ide_path,
        "found": ide_found,
        "status": ide_status,
        "version": ide_ver or "",
        "size_bytes": ide_size,
        "size_human": format_bytes(ide_size) if ide_size else "—",
        "has_backup": bool(ide_found and os.path.isfile(ide_path + ".bak")),
        "gate": "isGoogleInternal -> true",
    })

    # 3. Antigravity CLI (agy)
    agy_path = paths["agy"]
    agy_found = bool(agy_path and os.path.isfile(agy_path))
    agy_status = "not_found"
    agy_size = 0
    if agy_found:
        st, _ = get_agy_status(agy_path)
        agy_status = st
        agy_size = file_size(agy_path)
    items.append({
        "id": "agy",
        "priority": 3,
        "featured": False,
        "name": "Antigravity CLI (agy)",
        "subtitle": "Консольная утилита Antigravity CLI / agy (x64 & ARM64)",
        "path": agy_path,
        "found": agy_found,
        "status": agy_status,
        "version": "",
        "size_bytes": agy_size,
        "size_human": format_bytes(agy_size) if agy_size else "—",
        "has_backup": bool(agy_found and os.path.isfile(agy_path + AGY_BAK_EXT)),
        "gate": "снятие экрана eligibility",
    })

    # 4. Antigravity VS Code Extension + ~/.gemini/bin binary
    vs_path = paths["vscode"]
    vs_agy = paths["vscode_agy"]
    vs_found = bool(vs_path and os.path.isfile(vs_path))
    vs_agy_found = bool(vs_agy and os.path.isfile(vs_agy))
    vs_js_status = "not_found"
    vs_agy_status = "not_found"
    vs_size = 0
    if vs_found:
        try:
            with open(vs_path, "r", encoding="utf-8") as f:
                c = f.read()
            vs_js_status = "patched" if is_vscode_patched(c) else "unpatched"
        except Exception:
            vs_js_status = "unknown"
        vs_size = file_size(vs_path)
    if vs_agy_found:
        vs_agy_status, _ = get_agy_status(vs_agy)

    if vs_found and vs_agy_found:
        if vs_js_status == "patched" and vs_agy_status == "patched":
            vs_overall = "patched"
        elif "unknown" in (vs_js_status, vs_agy_status):
            vs_overall = "unknown"
        else:
            vs_overall = "unpatched"
    elif vs_found:
        vs_overall = vs_js_status
    else:
        vs_overall = "not_found"

    items.append({
        "id": "vscode",
        "priority": 4,
        "featured": False,
        "name": "Antigravity для VS Code",
        "subtitle": f"Расширение google.google-antigravity + {describe_gemini_binary_path()}",
        "path": vs_path,
        "found": vs_found,
        "status": vs_overall,
        "version": "",
        "size_bytes": vs_size,
        "size_human": format_bytes(vs_size) if vs_size else "—",
        "has_backup": bool(vs_found and os.path.isfile(vs_path + VSCODE_BAK_EXT)),
        "gate": "extension.js + бинарь ~/.gemini/bin",
        "extra": {
            "js_status": vs_js_status,
            "agy_path": vs_agy,
            "agy_found": vs_agy_found,
            "agy_status": vs_agy_status,
            "agy_size": format_bytes(file_size(vs_agy)) if vs_agy_found else "—",
            "agy_has_backup": bool(vs_agy_found and os.path.isfile(vs_agy + AGY_BAK_EXT)),
        },
    })

    return items


def set_custom_path(target_id, raw_path):
    """Validates and saves a custom target path into ~/.depatch/config.json."""
    cfg = load_config()
    if not raw_path or not raw_path.strip():
        cfg.get("paths", {}).pop(target_id, None)
        save_config(cfg)
        return {"ok": True, "path": "", "message": "Пользовательский путь сброшен (включён автопоиск)."}

    resolved = ""
    if target_id == "manager":
        resolved = resolve_manager_path(raw_path)
    elif target_id == "ide":
        p = resolve_target_path(raw_path)
        if p and os.path.isdir(p):
            p = find_main_js(p)
        if p and os.path.isfile(p) and p.endswith("main.js"):
            resolved = p
    elif target_id in ("agy", "vscode_agy"):
        resolved = resolve_agy_path(raw_path)
    elif target_id == "vscode":
        resolved = resolve_extension_path(raw_path)
    else:
        return {"ok": False, "path": "", "message": f"Неизвестная цель: {target_id}"}

    if not resolved or not os.path.isfile(resolved):
        return {"ok": False, "path": "", "message": "Не удалось найти целевой файл по указанному пути."}

    cfg.setdefault("paths", {})[target_id] = resolved
    save_config(cfg)
    return {"ok": True, "path": resolved, "message": f"Путь сохранён: {resolved}"}


def _patch_manager_core(path, force=False, auto_close=False):
    if not path or not os.path.isfile(path):
        return {"ok": False, "changed": False, "status": "not_found", "message": "Файл language_server не найден."}

    # Сначала читаем состояние в read-only режиме (не закрывая Antigravity, если уже пропатчен!)
    try:
        with _mgr_mapped(path) as d:
            try:
                kind, off, matched_gate = MANAGER_GATE.resolve(d)
            except LookupError as e:
                return {
                    "ok": False,
                    "changed": False,
                    "status": "unknown",
                    "message": f"Сигнатура не найдена ({e}). Возможно, вышла новая несовместимая сборка.",
                }
    except OSError as e:
        return {"ok": False, "changed": False, "status": "error", "message": f"Ошибка чтения: {e}"}

    if kind == "patched" and not force:
        return {
            "ok": True,
            "changed": False,
            "status": "patched",
            "message": f"Antigravity 2.0 уже пропатчен ({matched_gate.desc} @ 0x{off:x}).",
            "details": [f"{matched_gate.desc} @ 0x{off:x}"],
        }

    hash_before = file_hash(path)
    for attempt in range(2):
        if is_mgr_locked(path):
            if attempt == 0 and auto_close:
                terminate_processes(["Antigravity", "Antigravity IDE", "antigravity", "antigravity-ide", "language_server"])
                time.sleep(1.5)
                continue
            return {
                "ok": False,
                "changed": False,
                "status": "locked",
                "message": "Файл занят запущенным Antigravity 2.0. Закройте приложение или включите авто-закрытие.",
            }

        try:
            with _mgr_mapped(path) as d:
                try:
                    kind, off, matched_gate = MANAGER_GATE.resolve(d)
                except LookupError as e:
                    return {
                        "ok": False,
                        "changed": False,
                        "status": "unknown",
                        "message": f"Сигнатура не найдена ({e}). Возможно, вышла новая несовместимая сборка.",
                    }
        except OSError as e:
            return {"ok": False, "changed": False, "status": "error", "message": f"Ошибка чтения: {e}"}

        if kind == "patched" and not force:
            return {
                "ok": True,
                "changed": False,
                "status": "patched",
                "message": f"Antigravity 2.0 уже пропатчен ({matched_gate.desc} @ 0x{off:x}).",
                "details": [f"{matched_gate.desc} @ 0x{off:x}"],
            }

        try:
            if kind == "unpatched":
                _backup_if_needed(path, MGR_BAK_EXT)
        except Exception as e:
            return {"ok": False, "changed": False, "status": "error", "message": f"Ошибка создания бэкапа: {e}"}

        try:
            _write_binary_patches(path, [(off, matched_gate)])
            break
        except PermissionError as e:
            if attempt == 0:
                if sys.platform == "darwin":
                    ensure_macos_writable(path)
                    time.sleep(0.5)
                    continue
                if auto_close:
                    terminate_processes(["Antigravity", "Antigravity IDE", "antigravity", "antigravity-ide", "language_server"])
                    time.sleep(1.5)
                    continue
            return {"ok": False, "changed": False, "status": "error", "message": f"Нет доступа на запись: {e}"}
        except Exception as e:
            return {"ok": False, "changed": False, "status": "error", "message": f"Ошибка записи: {e}"}

    resign_macos_bundle(path)
    resign_macos_binary(path)
    hash_after = file_hash(path)
    return {
        "ok": True,
        "changed": True,
        "status": "patched",
        "message": f"Antigravity 2.0 успешно пропатчен ({matched_gate.desc} @ 0x{off:x}).",
        "details": [f"{matched_gate.desc} @ 0x{off:x}"],
        "hash_before": hash_before,
        "hash_after": hash_after,
    }


def _patch_ide_core(path, force=False, auto_close=False):
    if not path or not os.path.isfile(path):
        return {"ok": False, "changed": False, "status": "not_found", "message": "Файл main.js (Antigravity IDE) не найден."}

    hash_before = file_hash(path)
    try:
        with open(path, "r", encoding="utf-8") as f:
            content = f.read()
    except Exception as e:
        return {"ok": False, "changed": False, "status": "error", "message": f"Ошибка чтения main.js: {e}"}

    already = is_ide_patched(content)
    if already and not force:
        return {
            "ok": True,
            "changed": False,
            "status": "patched",
            "message": "Antigravity IDE уже пропатчен.",
            "details": ["isGoogleInternal -> true (уже пропатчен)"],
        }

    new_content, results = apply_ide_patches(content)
    if not any(r.get("Applied") for r in results):
        return {
            "ok": False,
            "changed": False,
            "status": "unknown",
            "message": "Паттерн isGoogleInternal не найден в main.js.",
        }

    if new_content == content:
        return {
            "ok": True,
            "changed": False,
            "status": "patched",
            "message": "Изменений не требуется — файл уже пропатчен.",
        }

    try:
        if not already:
            _backup_if_needed(path, ".bak")
    except Exception as e:
        return {"ok": False, "changed": False, "status": "error", "message": f"Ошибка бэкапа: {e}"}

    for attempt in range(2):
        try:
            _write_text_atomic(path, new_content)
            break
        except PermissionError as e:
            if attempt == 0:
                if sys.platform == "darwin":
                    ensure_macos_writable(path)
                    time.sleep(0.5)
                    continue
                if auto_close:
                    terminate_processes(["Antigravity", "Antigravity IDE", "antigravity", "antigravity-ide"])
                    time.sleep(1.5)
                    continue
            return {"ok": False, "changed": False, "status": "error", "message": f"Нет доступа на запись: {e}"}
        except Exception as e:
            return {"ok": False, "changed": False, "status": "error", "message": f"Ошибка записи: {e}"}

    cleared = 0
    for c in _ide_cache_dirs():
        try:
            if os.path.isdir(c):
                shutil.rmtree(c, ignore_errors=True)
                cleared += 1
        except Exception:
            pass

    resign_macos_bundle(path)
    hash_after = file_hash(path)
    details = [f"{r['Name']}: {r['Detail']}" for r in results]
    if cleared:
        details.append(f"Очищено папок кэша IDE: {cleared}")
    return {
        "ok": True,
        "changed": True,
        "status": "patched",
        "message": "Antigravity IDE успешно пропатчен, кэш очищен.",
        "details": details,
        "hash_before": hash_before,
        "hash_after": hash_after,
    }


def _patch_agy_core(path, force=False, auto_close=False, copy_user_bin=True):
    if not path or not os.path.isfile(path):
        return {"ok": False, "changed": False, "status": "not_found", "message": "Бинарь agy не найден."}

    hash_before = file_hash(path)
    for attempt in range(2):
        if is_agy_locked(path):
            if attempt == 0 and auto_close:
                terminate_processes(["agy"])
                time.sleep(1.5)
                continue
            return {
                "ok": False,
                "changed": False,
                "status": "locked",
                "message": "Бинарь agy занят запущенным процессом.",
            }

        patches = []
        try:
            with _agy_mapped(path) as d:
                all_patched = True
                for gate_obj, gate_label in AGY_ALL_GATES:
                    try:
                        matches = gate_obj.resolve_all(d)
                    except LookupError as e:
                        return {"ok": False, "changed": False, "status": "unknown", "message": f"{gate_label}: {e}"}
                    for kind, offsets, g in matches:
                        if kind == "unpatched":
                            all_patched = False
                            for off in offsets:
                                patches.append((off, g))
                if all_patched:
                    if not force:
                        return {
                            "ok": True,
                            "changed": False,
                            "status": "patched",
                            "message": "Antigravity CLI (agy) уже пропатчен.",
                        }
                    for gate_obj, _ in AGY_ALL_GATES:
                        for _kind, offsets, g in gate_obj.resolve_all(d):
                            for off in offsets:
                                patches.append((off, g))
        except OSError as e:
            return {"ok": False, "changed": False, "status": "error", "message": f"Ошибка чтения: {e}"}

        if not patches:
            return {"ok": True, "changed": False, "status": "patched", "message": "Патч уже применён."}

        try:
            _backup_if_needed(path, AGY_BAK_EXT)
        except Exception as e:
            return {"ok": False, "changed": False, "status": "error", "message": f"Ошибка бэкапа: {e}"}

        try:
            _write_binary_patches(path, patches)
            break
        except PermissionError as e:
            if attempt == 0:
                if sys.platform == "darwin":
                    ensure_macos_writable(path)
                    time.sleep(0.5)
                    continue
                if auto_close:
                    terminate_processes(["agy"])
                    time.sleep(1.5)
                    continue
            return {"ok": False, "changed": False, "status": "error", "message": f"Нет доступа на запись: {e}"}
        except Exception as e:
            return {"ok": False, "changed": False, "status": "error", "message": f"Ошибка записи: {e}"}

    resign_macos_bundle(path)
    resign_macos_binary(path)
    if copy_user_bin and os.name == "posix":
        _copy_to_user_bin(path)
    hash_after = file_hash(path)
    return {
        "ok": True,
        "changed": True,
        "status": "patched",
        "message": f"Бинарь {os.path.basename(path)} успешно пропатчен (сигнатур: {len(patches)}).",
        "details": [f"{g.desc} @ 0x{off:x}" for off, g in patches],
        "hash_before": hash_before,
        "hash_after": hash_after,
    }


def _patch_vscode_core(js_path, agy_path, force=False, auto_close=False):
    if not js_path or not os.path.isfile(js_path):
        return {
            "ok": False,
            "changed": False,
            "status": "not_found",
            "message": "Файл extension.js расширения Google Antigravity для VS Code не найден.",
        }

    hash_before = file_hash(js_path)
    try:
        with open(js_path, "r", encoding="utf-8") as f:
            content = f.read()
    except Exception as e:
        return {"ok": False, "changed": False, "status": "error", "message": f"Ошибка чтения extension.js: {e}"}

    new_content, s1 = _vs_apply_part1(content)
    new_content, s2 = _vs_apply_part2(new_content)
    if s1 == "not-found" and s2 == "not-found":
        return {"ok": False, "changed": False, "status": "unknown", "message": "Паттерны не найдены в extension.js."}

    js_changed = new_content != content
    if js_changed:
        try:
            _backup_if_needed(js_path, VSCODE_BAK_EXT)
            _write_text_atomic(js_path, new_content)
        except Exception as e:
            return {"ok": False, "changed": False, "status": "error", "message": f"Ошибка записи extension.js: {e}"}

    st_ru = {"applied": "применён", "already": "уже применён", "not-found": "не найден"}
    details = [
        f"extension.js Часть 1: {st_ru.get(s1, s1)}",
        f"extension.js Часть 2: {st_ru.get(s2, s2)}",
    ]
    agy_changed = False
    if agy_path and os.path.isfile(agy_path):
        agy_res = _patch_agy_core(agy_path, force=force, auto_close=auto_close, copy_user_bin=False)
        details.append(f"~/.gemini/bin: {agy_res['message']}")
        agy_changed = agy_res.get("changed", False)
        if not agy_res.get("ok"):
            return {
                "ok": False,
                "changed": js_changed,
                "status": "error",
                "message": f"extension.js обработан, но ошибка патча бинаря: {agy_res['message']}",
                "details": details,
            }
    else:
        details.append(f"Бинарь {describe_gemini_binary_path()} ещё не скачан расширением (запустите расширение в VS Code один раз).")

    hash_after = file_hash(js_path)
    return {
        "ok": True,
        "changed": bool(js_changed or agy_changed),
        "status": "patched",
        "message": "Расширение Antigravity для VS Code успешно пропатчено." if (js_changed or agy_changed) else "VS Code расширение уже пропатчено.",
        "details": details,
        "hash_before": hash_before,
        "hash_after": hash_after,
    }


def patch_target(target_id, path=None, force=False, auto_close=False):
    """Non-interactive patch entry point for GUI, Guard, and CLI."""
    paths = _resolve_target_paths({target_id: path} if path else None)
    if target_id == "manager":
        res = _patch_manager_core(paths["manager"], force=force, auto_close=auto_close)
    elif target_id == "ide":
        res = _patch_ide_core(paths["ide"], force=force, auto_close=auto_close)
    elif target_id == "agy":
        res = _patch_agy_core(paths["agy"], force=force, auto_close=auto_close)
    elif target_id == "vscode":
        res = _patch_vscode_core(paths["vscode"], paths["vscode_agy"], force=force, auto_close=auto_close)
    else:
        return {"ok": False, "changed": False, "status": "error", "message": f"Неизвестная цель: {target_id}"}

    if res.get("ok"):
        mark_target_protected(target_id)
    return res


def restore_target(target_id, path=None):
    """Non-interactive restore from backup for GUI and CLI."""
    if target_id in TARGET_ORDER:
        # Убираем цель из защиты ДО отката, чтобы Update Guard не перепатчил её обратно
        unmark_target_protected(target_id)
    paths = _resolve_target_paths({target_id: path} if path else None)

    def _restore_file(target_path, bak_ext, resign_bin=False, resign_app=False):
        if not target_path or not os.path.isfile(target_path):
            return {"ok": False, "changed": False, "message": "Целевой файл не найден."}
        bak = target_path + bak_ext
        if not os.path.isfile(bak):
            return {"ok": False, "changed": False, "message": f"Бэкап {os.path.basename(bak)} не найден."}
        hash_before = file_hash(target_path)
        try:
            if os.name == "nt":
                shutil.copy2(bak, target_path)
            else:
                with open(bak, "rb") as f:
                    raw = f.read()
                if sys.platform == "darwin":
                    ensure_macos_writable(target_path)
                atomic_replace_posix(target_path, raw, meta_source=bak)
            fix_posix_permissions(target_path)
        except Exception as e:
            return {"ok": False, "changed": False, "message": f"Ошибка восстановления: {e}"}
        if resign_app:
            resign_macos_bundle(target_path)
        if resign_bin:
            resign_macos_binary(target_path)
        hash_after = file_hash(target_path)
        return {
            "ok": True,
            "changed": hash_before != hash_after,
            "message": f"Файл {os.path.basename(target_path)} восстановлен из бэкапа.",
            "hash_before": hash_before,
            "hash_after": hash_after,
        }

    if target_id == "manager":
        return _restore_file(paths["manager"], MGR_BAK_EXT, resign_bin=True, resign_app=True)
    if target_id == "ide":
        return _restore_file(paths["ide"], ".bak", resign_app=True)
    if target_id == "agy":
        res = _restore_file(paths["agy"], AGY_BAK_EXT, resign_bin=True, resign_app=True)
        if res.get("ok") and os.name == "posix" and paths["agy"]:
            _copy_to_user_bin(paths["agy"])
        return res
    if target_id == "vscode":
        res_js = _restore_file(paths["vscode"], VSCODE_BAK_EXT)
        if paths["vscode_agy"] and os.path.isfile(paths["vscode_agy"] + AGY_BAK_EXT):
            res_bin = _restore_file(paths["vscode_agy"], AGY_BAK_EXT, resign_bin=True, resign_app=True)
            res_js["details"] = [res_js["message"], res_bin["message"]]
        return res_js
    return {"ok": False, "changed": False, "message": f"Неизвестная цель: {target_id}"}


def patch_all(auto_close=False):
    """Patches every detected unpatched target in priority order (Antigravity 2.0 first)."""
    targets = discover_all()
    results = []
    patched_count = 0
    for item in targets:
        if not item["found"]:
            continue
        if item["status"] == "patched":
            results.append({
                "id": item["id"],
                "name": item["name"],
                "ok": True,
                "changed": False,
                "message": "Уже пропатчен",
            })
            continue
        r = patch_target(item["id"], auto_close=auto_close)
        if r.get("ok") and r.get("changed"):
            patched_count += 1
        results.append({
            "id": item["id"],
            "name": item["name"],
            "ok": r.get("ok", False),
            "changed": r.get("changed", False),
            "message": r.get("message", ""),
        })
    return {
        "ok": all(r["ok"] for r in results) if results else False,
        "patched_count": patched_count,
        "results": results,
        "message": (
            f"Готово: обновлено компонентов — {patched_count}."
            if results else "Установленные продукты Antigravity не найдены."
        ),
    }


def check_network_diagnostics(timeout=3.5):
    """Быстрая диагностика DNS и TCP:443 для хостов Google Antigravity (cloudcode-pa)."""
    hosts = [
        "cloudcode-pa.googleapis.com",
        "daily-cloudcode-pa.googleapis.com",
        "generativelanguage.googleapis.com",
    ]
    dns_failed = []
    tcp_failed = []
    details = []

    for host in hosts:
        try:
            infos = socket.getaddrinfo(host, 443, type=socket.SOCK_STREAM)
            ip = infos[0][4][0] if infos else ""
        except socket.gaierror:
            dns_failed.append(host)
            details.append(f"{host}: ошибка DNS (no such host)")
            continue
        except Exception as e:
            dns_failed.append(host)
            details.append(f"{host}: ошибка резолва ({e})")
            continue

        try:
            with socket.create_connection((host, 443), timeout=timeout):
                details.append(f"{host} ({ip}): OK")
        except Exception as e:
            tcp_failed.append(host)
            details.append(f"{host} ({ip}): нет соединения по TCP:443 ({e})")

    if dns_failed:
        return {
            "ok": False,
            "details": details,
            "message": (
                f"Ошибка DNS (no such host) для {', '.join(dns_failed)}. "
                "Проверьте VPN или смените DNS (1.1.1.1 / 8.8.8.8 / Xbox DNS / dns.malw.link)."
            ),
        }
    if tcp_failed:
        return {
            "ok": False,
            "details": details,
            "message": (
                f"Нет TCP-соединения с {', '.join(tcp_failed)} (порт 443). "
                "Проверьте VPN / прокси или перезапустите Antigravity."
            ),
        }
    return {
        "ok": True,
        "details": details,
        "message": "Сеть и DNS в порядке: все серверы Google Antigravity доступны.",
    }
