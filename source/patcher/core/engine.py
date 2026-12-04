import os
import sys
import json
import time
import errno
import socket
import shutil
import filecmp
import threading
import subprocess
from concurrent.futures import ThreadPoolExecutor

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
from patcher.utils.atomic import (
    atomic_patch_file_posix,
    atomic_replace_posix,
    apply_patches_to_data,
)
from patcher.utils.admin import is_admin, terminate_processes

from patcher.manager.discovery import (
    find_manager_binary,
    resolve_manager_path,
    get_antigravity_version,
)
from patcher.manager.patcher import (
    BAK_EXT as MGR_BAK_EXT,
    MANAGER_GATE,
    resolve_manager_gates,
    verify_manager_gate_hints,
    get_detailed_status as get_mgr_detailed_status,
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

# Кэш результатов сканирования бинарей/JS по (kind, abspath, size, mtime_ns) для мгновенного повторного опроса
_SCAN_CACHE = {}
_SCAN_CACHE_LOCK = threading.Lock()
_DISK_CACHE_SCHEMA = 2


def _disk_scan_cache_path():
    return os.path.join(get_state_dir(), "scan_cache.json")


def _load_disk_scan_cache():
    p = _disk_scan_cache_path()
    if not os.path.isfile(p):
        return {}
    try:
        with open(p, "r", encoding="utf-8") as f:
            data = json.load(f)
        if isinstance(data, dict) and data.get("schema") == _DISK_CACHE_SCHEMA:
            entries = data.get("entries")
            if isinstance(entries, dict):
                return entries
    except Exception:
        pass
    return {}


def _save_disk_scan_cache(entries):
    p = _disk_scan_cache_path()
    tmp = p + ".tmp"
    try:
        if len(entries) > 32:
            keys = list(entries.keys())[-32:]
            entries = {k: entries[k] for k in keys}
        payload = {"schema": _DISK_CACHE_SCHEMA, "entries": entries}
        with open(tmp, "w", encoding="utf-8", newline="\n") as f:
            json.dump(payload, f, indent=2, ensure_ascii=False)
        os.replace(tmp, p)
        fix_posix_permissions(p)
    except Exception:
        try:
            if os.path.isfile(tmp):
                os.remove(tmp)
        except OSError:
            pass


def _scan_manager_fast(path):
    """Сканирует language_server с проверенным дисковым кэшем смещений (<0.5 мс при повторном запуске).

    Даже при попадании в дисковый кэш всегда читает и проверяет реальные байты вокруг сохранённых смещений.
    """
    if not path or not os.path.isfile(path):
        return ("unknown", "")
    norm = os.path.normcase(os.path.abspath(path))
    try:
        st = os.stat(path)
        sig_size, sig_mtime = st.st_size, int(st.st_mtime_ns)
    except OSError:
        return ("unknown", "")

    # 1. Пробуем проверенный дисковый кэш смещений (чтение 64 байт без mmap 210 МБ)
    with _SCAN_CACHE_LOCK:
        entries = _load_disk_scan_cache()
        entry = entries.get(norm)
    if (
        isinstance(entry, dict)
        and entry.get("size") == sig_size
        and entry.get("mtime_ns") == sig_mtime
        and entry.get("hints")
    ):
        verified = verify_manager_gate_hints(path, entry["hints"])
        if verified is not None:
            overall, _pg, full_desc, _vhints = verified
            return (overall, full_desc)

    # 2. Полный быстрый скан секции .text (PE/ELF/Mach-O + Go pclntab при коллизии)
    overall, _pg, full_desc, hints = get_mgr_detailed_status(path)
    if hints:
        with _SCAN_CACHE_LOCK:
            entries = _load_disk_scan_cache()
            entries[norm] = {
                "size": sig_size,
                "mtime_ns": sig_mtime,
                "hints": hints,
            }
            _save_disk_scan_cache(entries)
    return (overall, full_desc)


def invalidate_scan_cache(path=None):
    """Сбрасывает кэш сканирования (в памяти и на диске) для конкретного файла или целиком."""
    with _SCAN_CACHE_LOCK:
        if path is None:
            _SCAN_CACHE.clear()
            try:
                p = _disk_scan_cache_path()
                if os.path.isfile(p):
                    os.remove(p)
            except OSError:
                pass
            return
        norm = os.path.normcase(os.path.abspath(path))
        stale = [k for k in _SCAN_CACHE if k[1] == norm]
        for k in stale:
            _SCAN_CACHE.pop(k, None)
        entries = _load_disk_scan_cache()
        if norm in entries:
            entries.pop(norm, None)
            _save_disk_scan_cache(entries)


def _cached_target_scan(kind, path, scanner):
    """Кэширует сканирование файла по (size, mtime_ns); при любом изменении файла мгновенно пересканирует."""
    if not path or not os.path.isfile(path):
        return scanner(path)
    try:
        st = os.stat(path)
        key = (kind, os.path.normcase(os.path.abspath(path)), st.st_size, int(st.st_mtime_ns))
    except OSError:
        return scanner(path)
    with _SCAN_CACHE_LOCK:
        if key in _SCAN_CACHE:
            return _SCAN_CACHE[key]
    res = scanner(path)
    with _SCAN_CACHE_LOCK:
        if len(_SCAN_CACHE) > 64:
            _SCAN_CACHE.clear()
        _SCAN_CACHE[key] = res
    return res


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


def mark_hotswap_restart():
    """Ставит короткую метку времени плановой горячей замены language_server, чтобы монитор не считал её сбоем."""
    try:
        p = os.path.join(get_state_dir(), "hotswap.ts")
        with open(p, "w", encoding="utf-8") as f:
            f.write(f"{time.time():.3f}")
        fix_posix_permissions(p)
    except OSError:
        pass


def is_hotswap_window(grace_sec=8.0):
    """Возвращает True, если в последние grace_sec секунд выполнялась плановая горячая замена language_server."""
    try:
        p = os.path.join(get_state_dir(), "hotswap.ts")
        if not os.path.isfile(p):
            return False
        with open(p, "r", encoding="utf-8") as f:
            ts = float((f.read() or "0").strip())
        return (time.time() - ts) <= float(grace_sec)
    except Exception:
        return False


def _config_path():
    return os.path.join(get_state_dir(), "config.json")


def load_config():
    p = _config_path()
    default = {
        "paths": {},
        "guard_interval_sec": 3,
        "guard_opt_out": False,
        "monitor_opt_out": False,
        "auto_launch_after_patch": True,
    }
    if not os.path.isfile(p):
        return dict(default, paths={})
    try:
        with open(p, "r", encoding="utf-8") as f:
            data = json.load(f)
        if not isinstance(data, dict):
            return dict(default, paths={})
        data.setdefault("paths", {})
        data.setdefault("guard_interval_sec", 3)
        data.setdefault("guard_opt_out", False)
        data.setdefault("monitor_opt_out", False)
        data.setdefault("auto_launch_after_patch", True)
        return data
    except Exception:
        return dict(default, paths={})


def get_auto_launch_enabled():
    """Возвращает True, если включён автозапуск Antigravity после обработки."""
    return bool(load_config().get("auto_launch_after_patch", True))


def set_auto_launch_enabled(enabled):
    cfg = load_config()
    cfg["auto_launch_after_patch"] = bool(enabled)
    save_config(cfg)
    return bool(enabled)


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


def _files_differ_fast(path_a, path_b):
    """Быстро проверяет, различаются ли два файла, без полного чтения 400+ МБ при очевидном несовпадении."""
    try:
        sa = os.path.getsize(path_a)
        sb = os.path.getsize(path_b)
        if sa != sb:
            return True
        if sa > 256 * 1024:
            # Сравниваем 3 сэмпла по 64 КБ (начало, середина, конец) за <1 мс
            sample_sz = 65536
            offsets = (0, max(0, (sa // 2) - (sample_sz // 2)), max(0, sa - sample_sz))
            with open(path_a, "rb") as fa, open(path_b, "rb") as fb:
                for off in offsets:
                    fa.seek(off)
                    fb.seek(off)
                    if fa.read(sample_sz) != fb.read(sample_sz):
                        return True
        return not filecmp.cmp(path_a, path_b, shallow=False)
    except OSError:
        return True


def _backup_if_needed(path, bak_ext):
    bak = path + bak_ext
    if os.path.exists(bak):
        if not _files_differ_fast(path, bak):
            return bak, False
    if sys.platform == "darwin":
        ensure_macos_writable(path)
    tmp_bak = f"{bak}.tmp"

    def _copy_atomic():
        try:
            shutil.copy2(path, tmp_bak)
            os.replace(tmp_bak, bak)
        finally:
            if os.path.isfile(tmp_bak):
                try:
                    os.remove(tmp_bak)
                except OSError:
                    pass

    try:
        _copy_atomic()
    except (PermissionError, OSError) as e:
        if sys.platform == "darwin" and isinstance(e, OSError) and e.errno in (errno.EPERM, errno.EACCES):
            ensure_macos_writable(path)
            _copy_atomic()
        else:
            raise
    fix_posix_permissions(bak)
    return bak, True


def cleanup_stale_swap_files(path):
    """Удаляет оставшиеся после горячей замены или сбоя временные файлы рядом с целевым файлом."""
    if not path:
        return 0
    parent = os.path.dirname(path)
    base = os.path.basename(path)
    if not parent or not os.path.isdir(parent):
        return 0
    removed = 0
    prefixes = (
        base + ".depatch_old",
        base + ".depatch_new",
        base + ".old.",
        base + ".agybak.tmp",
        base + ".bak.tmp",
        base + ".vscodebak.tmp",
    )
    try:
        for name in os.listdir(parent):
            if any(name.startswith(pref) for pref in prefixes):
                fp = os.path.join(parent, name)
                try:
                    os.remove(fp)
                    removed += 1
                except OSError:
                    pass
    except OSError:
        pass
    return removed


def _remove_old_swap_with_wait(old_swap, max_wait=2.0):
    """Удаляет переименованный старый .exe сразу, как только завершённый процесс освободит файловый хэндл."""
    if not old_swap or not os.path.isfile(old_swap):
        return True
    deadline = time.monotonic() + max(0.2, float(max_wait))
    while True:
        try:
            os.remove(old_swap)
            return True
        except OSError:
            if time.monotonic() >= deadline:
                return False
            time.sleep(0.1)


def _swap_locked_windows_binary(path, patches):
    """Горячая замена занятого .exe на Windows (NTFS разрешает rename запущенного образа):
    копирует -> правит копию -> переименовывает старый в .depatch_old -> ставит новый на место."""
    file_len = os.path.getsize(path)
    for off, g in patches:
        if off < 0 or off + len(g.fix) > file_len:
            raise ValueError(f"Смещение за пределами файла: 0x{off:x}")

    stamp = f"{os.getpid()}_{int(time.time() * 1000) % 100000}"
    new_path = f"{path}.depatch_new.{stamp}"
    old_path = f"{path}.depatch_old.{stamp}"

    try:
        shutil.copy2(path, new_path)
        with open(new_path, "r+b") as f:
            for off, g in patches:
                f.seek(off)
                f.write(g.fix)
            f.flush()
            os.fsync(f.fileno())

        os.rename(path, old_path)
        try:
            os.rename(new_path, path)
        except Exception:
            try:
                os.rename(old_path, path)
            except OSError:
                pass
            raise
        return old_path
    finally:
        if os.path.isfile(new_path):
            try:
                os.remove(new_path)
            except OSError:
                pass


def _write_binary_patches(path, patches):
    """Применяет бинарные правки безопасно: на Windows точечная запись по смещению (<2 мс),
    на POSIX потоковая атомарная замена файла (пик RAM ~4 МБ)."""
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
        if sys.platform == "darwin":
            ensure_macos_writable(path)
        atomic_patch_file_posix(path, patches)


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
        st, gate_desc = _cached_target_scan(
            "manager",
            mgr_path,
            _scan_manager_fast,
        )
        mgr_status = st
        mgr_gate = gate_desc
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
        def _scan_ide(p):
            try:
                with open(p, "r", encoding="utf-8") as f:
                    content = f.read()
                return "patched" if is_ide_patched(content) else "unpatched"
            except Exception:
                return "unknown"
        ide_status = _cached_target_scan("ide", ide_path, _scan_ide)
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
        agy_status = _cached_target_scan("agy", agy_path, lambda p: get_agy_status(p)[0])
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
        def _scan_vs(p):
            try:
                with open(p, "r", encoding="utf-8") as f:
                    c = f.read()
                return "patched" if is_vscode_patched(c) else "unpatched"
            except Exception:
                return "unknown"
        vs_js_status = _cached_target_scan("vscode", vs_path, _scan_vs)
        vs_size = file_size(vs_path)
    if vs_agy_found:
        vs_agy_status = _cached_target_scan("vscode_agy", vs_agy, lambda p: get_agy_status(p)[0])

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


def _patch_manager_core(path, force=False, auto_close=False, compute_hash=False):
    if not path or not os.path.isfile(path):
        return {"ok": False, "changed": False, "status": "not_found", "message": "Файл language_server не найден."}

    # Сначала читаем состояние в read-only режиме (не закрывая Antigravity, если уже пропатчен!)
    try:
        with _mgr_mapped(path) as d:
            try:
                overall, primary_kind, matches = resolve_manager_gates(d)
            except LookupError as e:
                return {
                    "ok": False,
                    "changed": False,
                    "status": "unknown",
                    "message": f"Сигнатура не найдена ({e}). Возможно, вышла новая несовместимая сборка.",
                }
    except OSError as e:
        return {"ok": False, "changed": False, "status": "error", "message": f"Ошибка чтения: {e}"}

    all_desc = " + ".join(f"{g.desc} @ 0x{o:x}" for _k, o, g in matches)
    if overall == "patched" and not force:
        return {
            "ok": True,
            "changed": False,
            "status": "patched",
            "message": f"Antigravity 2.0 уже пропатчен ({all_desc}).",
            "details": [f"{g.desc} @ 0x{o:x}" for _k, o, g in matches],
        }

    patches_to_write = [(o, g) for _k, o, g in matches] if force else [(o, g) for k, o, g in matches if k == "unpatched"]
    cleanup_stale_swap_files(path)
    hash_before = file_hash(path) if compute_hash else ""
    hot_swapped = False
    for attempt in range(2):
        locked = is_mgr_locked(path)
        if locked and os.name == "nt":
            # На Windows занятый language_server.exe можно атомарно подменить через rename + мягкий перезапуск
            # только language_server (Electron [Auto-Restart] сам поднимет его обратно без закрытия окна!).
            try:
                if primary_kind == "unpatched" or not os.path.isfile(path + MGR_BAK_EXT):
                    _backup_if_needed(path, MGR_BAK_EXT)
                old_swap = _swap_locked_windows_binary(path, patches_to_write)
                hot_swapped = True
                mark_hotswap_restart()
                terminate_processes(["language_server"])
                _remove_old_swap_with_wait(old_swap, max_wait=2.0)
                break
            except Exception:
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
        elif locked:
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

        if attempt > 0:
            try:
                with _mgr_mapped(path) as d:
                    try:
                        overall, primary_kind, matches = resolve_manager_gates(d)
                    except LookupError as e:
                        return {
                            "ok": False,
                            "changed": False,
                            "status": "unknown",
                            "message": f"Сигнатура не найдена ({e}). Возможно, вышла новая несовместимая сборка.",
                        }
            except OSError as e:
                return {"ok": False, "changed": False, "status": "error", "message": f"Ошибка чтения: {e}"}

            all_desc = " + ".join(f"{g.desc} @ 0x{o:x}" for _k, o, g in matches)
            if overall == "patched" and not force:
                return {
                    "ok": True,
                    "changed": False,
                    "status": "patched",
                    "message": f"Antigravity 2.0 уже пропатчен ({all_desc}).",
                    "details": [f"{g.desc} @ 0x{o:x}" for _k, o, g in matches],
                }
            patches_to_write = [(o, g) for _k, o, g in matches] if force else [(o, g) for k, o, g in matches if k == "unpatched"]

        try:
            if primary_kind == "unpatched" or not os.path.isfile(path + MGR_BAK_EXT):
                _backup_if_needed(path, MGR_BAK_EXT)
        except Exception as e:
            return {"ok": False, "changed": False, "status": "error", "message": f"Ошибка создания бэкапа: {e}"}

        try:
            _write_binary_patches(path, patches_to_write)
            break
        except PermissionError as e:
            if attempt == 0:
                if sys.platform == "darwin":
                    ensure_macos_writable(path)
                    time.sleep(0.5)
                    continue
                if os.name == "nt":
                    try:
                        old_swap = _swap_locked_windows_binary(path, patches_to_write)
                        hot_swapped = True
                        mark_hotswap_restart()
                        terminate_processes(["language_server"])
                        _remove_old_swap_with_wait(old_swap, max_wait=2.0)
                        break
                    except Exception:
                        pass
                if auto_close:
                    terminate_processes(["Antigravity", "Antigravity IDE", "antigravity", "antigravity-ide", "language_server"])
                    time.sleep(1.5)
                    continue
            return {"ok": False, "changed": False, "status": "error", "message": f"Нет доступа на запись: {e}"}
        except Exception as e:
            return {"ok": False, "changed": False, "status": "error", "message": f"Ошибка записи: {e}"}

    resign_macos_bundle(path)
    resign_macos_binary(path)
    invalidate_scan_cache(path)
    hash_after = file_hash(path) if compute_hash else ""
    applied_desc = " + ".join(f"{g.desc} @ 0x{o:x}" for o, g in patches_to_write)
    swap_note = ", горячая замена + перезапуск language_server" if hot_swapped else ""
    return {
        "ok": True,
        "changed": True,
        "hot_swapped": hot_swapped,
        "status": "patched",
        "message": f"Antigravity 2.0 успешно пропатчен ({applied_desc}{swap_note}).",
        "details": [f"{g.desc} @ 0x{o:x}" for o, g in patches_to_write],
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
        if target_id in paths and paths[target_id]:
            invalidate_scan_cache(paths[target_id])
        if target_id == "vscode" and paths.get("vscode_agy"):
            invalidate_scan_cache(paths["vscode_agy"])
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
        invalidate_scan_cache(target_path)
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
    try:
        from patcher.core.cleanup import cleanup_legacy_traces
        cleanup_legacy_traces(
            target_paths=[t.get("path") for t in targets if t.get("path")],
            remove_legacy_dirs=False,
            kill_legacy_processes=True,
            remove_legacy_autostart=True,
            clean_loopback_hosts=False,
        )
    except Exception:
        pass
    results = []
    patched_count = 0
    for item in targets:
        if not item["found"]:
            continue
        if item["status"] == "patched":
            results.append({
                "id": item["id"],
                "name": item["name"],
                "path": item.get("path", ""),
                "ok": True,
                "changed": False,
                "hot_swapped": False,
                "message": "Уже пропатчен",
            })
            continue
        r = patch_target(item["id"], auto_close=auto_close)
        if r.get("ok") and r.get("changed"):
            patched_count += 1
        results.append({
            "id": item["id"],
            "name": item["name"],
            "path": item.get("path", ""),
            "ok": r.get("ok", False),
            "changed": r.get("changed", False),
            "hot_swapped": bool(r.get("hot_swapped", False)),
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


def find_target_app_executable(target_id, target_path=""):
    """Находит исполняемый файл (или .app на macOS) для автозапуска указанного компонента Antigravity."""
    if target_id == "agy":
        return ""

    if not target_path:
        target_path = _resolve_target_paths().get(target_id, "")

    def _walk_parents(start_path, depth=5):
        if not start_path:
            return []
        cur = os.path.abspath(start_path)
        if os.path.isfile(cur):
            cur = os.path.dirname(cur)
        dirs = []
        for _ in range(depth):
            if not cur:
                break
            dirs.append(cur)
            nxt = os.path.dirname(cur)
            if nxt == cur:
                break
            cur = nxt
        return dirs

    parents = _walk_parents(target_path, depth=5)

    if sys.platform == "darwin":
        for d in parents:
            if d.lower().endswith(".app") and os.path.isdir(d):
                return d
        if target_id == "manager":
            for cand in ("/Applications/Antigravity.app", os.path.expanduser("~/Applications/Antigravity.app")):
                if os.path.isdir(cand):
                    return cand
        elif target_id == "ide":
            for cand in ("/Applications/Antigravity IDE.app", os.path.expanduser("~/Applications/Antigravity IDE.app")):
                if os.path.isdir(cand):
                    return cand
        elif target_id == "vscode":
            if os.path.isdir("/Applications/Visual Studio Code.app"):
                return "/Applications/Visual Studio Code.app"
            return shutil.which("code") or ""
        return ""

    if os.name == "nt":
        names_map = {
            "manager": ("Antigravity.exe", "antigravity.exe"),
            "ide": ("Antigravity IDE.exe", "Antigravity.exe"),
            "vscode": ("Code.exe",),
        }
        names = names_map.get(target_id, ())
        for d in parents:
            for nm in names:
                cand = os.path.join(d, nm)
                if os.path.isfile(cand):
                    return cand
        local_app = os.environ.get("LOCALAPPDATA", "")
        if target_id == "manager" and local_app:
            cand = os.path.join(local_app, "Programs", "antigravity", "Antigravity.exe")
            if os.path.isfile(cand):
                return cand
        elif target_id == "ide" and local_app:
            cand = os.path.join(local_app, "Programs", "Antigravity IDE", "Antigravity IDE.exe")
            if os.path.isfile(cand):
                return cand
        elif target_id == "vscode":
            if local_app:
                cand = os.path.join(local_app, "Programs", "Microsoft VS Code", "Code.exe")
                if os.path.isfile(cand):
                    return cand
            return shutil.which("code") or ""
        return ""

    # Linux / POSIX
    bin_map = {
        "manager": ("antigravity", "Antigravity"),
        "ide": ("antigravity-ide", "Antigravity IDE"),
        "vscode": ("code",),
    }
    names = bin_map.get(target_id, ())
    for d in parents:
        for nm in names:
            cand = os.path.join(d, nm)
            if os.path.isfile(cand) and os.access(cand, os.X_OK):
                return cand
    for nm in names:
        w = shutil.which(nm)
        if w:
            return w
    return ""


def is_target_app_running(target_id):
    """Проверяет, запущен ли уже GUI-процесс целевого приложения."""
    if target_id == "agy":
        return False
    if os.name == "nt":
        proc_map = {
            "manager": ("antigravity.exe",),
            "ide": ("antigravity ide.exe",),
            "vscode": ("code.exe",),
        }
        wanted = proc_map.get(target_id, ())
        if not wanted:
            return False
        try:
            r = subprocess.run(
                ["tasklist", "/FO", "CSV", "/NH"],
                capture_output=True,
                text=True,
                errors="replace",
                timeout=6,
                creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0x08000000),
            )
            if r.returncode != 0:
                return False
            for line in (r.stdout or "").splitlines():
                line = line.strip()
                if not line.startswith('"'):
                    continue
                img = line.split('"', 2)[1].lower()
                if img in wanted:
                    return True
        except Exception:
            return False
        return False

    proc_map = {
        "manager": ("Antigravity", "antigravity"),
        "ide": ("Antigravity IDE", "antigravity-ide"),
        "vscode": ("code",),
    }
    for nm in proc_map.get(target_id, ()):
        try:
            r = subprocess.run(["pgrep", "-x", nm], capture_output=True, timeout=4)
            if r.returncode == 0 and (r.stdout or b"").strip():
                return True
        except Exception:
            pass
    return False


def launch_target_app(target_id, target_path="", skip_if_running=True):
    """Запускает целевое приложение Antigravity после обработки (без прав root/admin, где это возможно)."""
    if target_id == "agy":
        return {"ok": False, "launched": False, "skipped": True, "message": "CLI-утилита запускается из терминала."}

    if skip_if_running and is_target_app_running(target_id):
        return {"ok": True, "launched": False, "already_running": True, "message": "Приложение уже запущено."}

    app_path = find_target_app_executable(target_id, target_path=target_path)
    if not app_path:
        return {"ok": False, "launched": False, "message": "Исполняемый файл приложения не найден."}

    try:
        if os.name == "nt":
            if is_admin() and app_path.lower().endswith(".exe") and os.path.isfile(app_path):
                # explorer.exe запускает приложение с обычным Medium IL токеном пользователя, а не от имени админа
                try:
                    subprocess.Popen(
                        ["explorer.exe", app_path],
                        stdout=subprocess.DEVNULL,
                        stderr=subprocess.DEVNULL,
                    )
                    return {
                        "ok": True,
                        "launched": True,
                        "path": app_path,
                        "message": f"Запущен {os.path.basename(app_path)}.",
                    }
                except Exception:
                    pass
            flags = (
                getattr(subprocess, "DETACHED_PROCESS", 0x00000008)
                | getattr(subprocess, "CREATE_NEW_PROCESS_GROUP", 0x00000200)
            )
            wd = os.path.dirname(app_path) if os.path.isfile(app_path) else None
            subprocess.Popen(
                [app_path],
                cwd=wd,
                creationflags=flags,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
            )
            return {
                "ok": True,
                "launched": True,
                "path": app_path,
                "message": f"Запущен {os.path.basename(app_path)}.",
            }

        cmd = ["open", "-a", app_path] if (sys.platform == "darwin" and app_path.endswith(".app")) else [app_path]
        sudo_user = os.environ.get("SUDO_USER")
        if hasattr(os, "geteuid") and os.geteuid() == 0 and sudo_user:
            cmd = ["sudo", "-u", sudo_user] + cmd
        wd = os.path.dirname(app_path) if os.path.isfile(app_path) else None
        subprocess.Popen(
            cmd,
            cwd=wd,
            start_new_session=True,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        return {
            "ok": True,
            "launched": True,
            "path": app_path,
            "message": f"Запущен {os.path.basename(app_path)}.",
        }
    except Exception as e:
        return {"ok": False, "launched": False, "path": app_path, "message": f"Не удалось запустить приложение: {e}"}


_GOOGLE_IP_PREFIXES = (
    "142.250.", "142.251.", "172.217.", "172.253.",
    "216.58.", "74.125.", "64.233.", "209.85.", "108.177.",
    "2607:f8b0:", "2a00:1450:", "2800:3f0:",
)


def _is_likely_google_ip(ip):
    """Проверяет, принадлежит ли IP-адрес известным диапазонам Google API."""
    s = (ip or "").strip().lower()
    return any(s.startswith(p) for p in _GOOGLE_IP_PREFIXES)


def _is_loopback_or_bogon_ip(ip):
    """Возвращает True, если хост Google API перенаправлен на локальный loopback/0.0.0.0 (след стороннего прокси/патчера)."""
    s = (ip or "").strip().lower()
    if not s:
        return False
    return s.startswith("127.") or s in ("0.0.0.0", "::1", "::")


def _inspect_hosts_file_overrides(hosts_path=None):
    """Ищет активные (незакомментированные) записи для хостов Antigravity/Google API в файле hosts."""
    if hosts_path is None:
        if os.name == "nt":
            sysroot = os.environ.get("SystemRoot") or r"C:\Windows"
            hosts_path = os.path.join(sysroot, "System32", "drivers", "etc", "hosts")
        else:
            hosts_path = "/etc/hosts"
    if not hosts_path or not os.path.isfile(hosts_path):
        return []
    needles = ("cloudcode-pa.googleapis.com", "generativelanguage.googleapis.com", "antigravity.google")
    found = []
    try:
        with open(hosts_path, "r", encoding="utf-8", errors="replace") as f:
            for raw in f:
                line = raw.split("#", 1)[0].strip()
                if not line:
                    continue
                low = line.lower()
                if any(n in low for n in needles):
                    found.append(" ".join(line.split()))
    except OSError:
        pass
    return found[:10]


def _get_system_dns_servers():
    """Возвращает список текущих системных DNS-серверов (только IP, анонимно, без cold-start PowerShell)."""
    servers = []
    seen = set()

    def _add_raw(raw_val):
        if not raw_val:
            return
        for tok in str(raw_val).replace(";", ",").replace(" ", ",").split(","):
            ip = tok.strip()
            if not ip or ip in seen:
                continue
            if ip.startswith("fec0:") or ip in ("0.0.0.0", "::"):
                continue
            seen.add(ip)
            servers.append(ip)

    try:
        if os.name == "nt":
            # Мгновенное чтение из реестра (<1 мс) вместо холодного старта PowerShell (~400 мс)
            try:
                import winreg
                base = r"SYSTEM\CurrentControlSet\Services\Tcpip\Parameters\Interfaces"
                with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, base) as root_k:
                    sub_cnt = winreg.QueryInfoKey(root_k)[0]
                    for i in range(sub_cnt):
                        sub_name = winreg.EnumKey(root_k, i)
                        try:
                            with winreg.OpenKey(root_k, sub_name) as if_k:
                                for val_name in ("NameServer", "DhcpNameServer"):
                                    try:
                                        v, _ = winreg.QueryValueEx(if_k, val_name)
                                        _add_raw(v)
                                    except OSError:
                                        pass
                        except OSError:
                            continue
            except Exception:
                pass
            if not servers:
                r = subprocess.run(
                    [
                        "powershell", "-NoProfile", "-Command",
                        "(Get-DnsClientServerAddress -AddressFamily IPv4 -ErrorAction SilentlyContinue "
                        "| Where-Object { $_.ServerAddresses } | Select-Object -ExpandProperty ServerAddresses) -join ','",
                    ],
                    capture_output=True,
                    text=True,
                    errors="replace",
                    timeout=4,
                    creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0x08000000),
                )
                if r.returncode == 0 and r.stdout:
                    _add_raw(r.stdout.strip())
        elif os.path.isfile("/etc/resolv.conf"):
            with open("/etc/resolv.conf", "r", encoding="utf-8", errors="replace") as f:
                for raw in f:
                    ln = raw.split("#", 1)[0].strip()
                    if ln.lower().startswith("nameserver "):
                        parts = ln.split()
                        if len(parts) >= 2:
                            _add_raw(parts[1])
    except Exception:
        pass
    return servers[:6]


def _probe_single_host(host, timeout=3.5):
    """Проверяет DNS-резолв и TCP:443 для одного хоста (выполняется параллельно в пуле)."""
    try:
        infos = socket.getaddrinfo(host, 443, type=socket.SOCK_STREAM)
        ip = infos[0][4][0] if infos else ""
    except socket.gaierror:
        return {"host": host, "state": "dns_fail", "ip": "", "detail": f"{host}: ошибка DNS (no such host)"}
    except Exception as e:
        return {"host": host, "state": "dns_fail", "ip": "", "detail": f"{host}: ошибка резолва ({e})"}

    is_loopback = _is_loopback_or_bogon_ip(ip)
    if is_loopback:
        proxy_tag = " [перехват loopback 127.x — след прошлого патчера/прокси]"
    elif ip and not _is_likely_google_ip(ip):
        proxy_tag = " [сторонний прокси-DNS / hosts]"
    else:
        proxy_tag = ""
    try:
        with socket.create_connection((host, 443), timeout=timeout):
            return {"host": host, "state": "ok", "ip": ip, "loopback": is_loopback, "detail": f"{host} ({ip}){proxy_tag}: OK"}
    except Exception as e:
        return {
            "host": host,
            "state": "tcp_fail",
            "ip": ip,
            "loopback": is_loopback,
            "detail": f"{host} ({ip}){proxy_tag}: нет соединения по TCP:443 ({e})",
        }


def check_network_diagnostics(timeout=3.5):
    """Быстрая параллельная диагностика DNS, файла hosts и TCP:443 для хостов Google Antigravity."""
    hosts = [
        "cloudcode-pa.googleapis.com",
        "daily-cloudcode-pa.googleapis.com",
        "generativelanguage.googleapis.com",
    ]
    dns_failed = []
    tcp_failed = []
    loopback_hijack = []
    details = []
    resolved = {}

    with ThreadPoolExecutor(max_workers=4) as pool:
        host_futs = [pool.submit(_probe_single_host, h, timeout) for h in hosts]
        hosts_ov_fut = pool.submit(_inspect_hosts_file_overrides)
        dns_srv_fut = pool.submit(_get_system_dns_servers)

        for fut in host_futs:
            r = fut.result()
            details.append(r["detail"])
            if r["state"] == "dns_fail":
                dns_failed.append(r["host"])
            else:
                resolved[r["host"]] = r["ip"]
                if r.get("loopback"):
                    loopback_hijack.append(f"{r['host']} -> {r['ip']}")
                if r["state"] == "tcp_fail":
                    tcp_failed.append(r["host"])

        hosts_overrides = hosts_ov_fut.result()
        dns_servers = dns_srv_fut.result()
    if dns_servers:
        details.append(f"Системные DNS: {', '.join(dns_servers)}")
    if hosts_overrides:
        details.append(f"Записи в hosts: {'; '.join(hosts_overrides)}")

    cc_ip = resolved.get("cloudcode-pa.googleapis.com", "")
    suspected_proxy_dns = bool(
        cc_ip
        and not _is_likely_google_ip(cc_ip)
        and "daily-cloudcode-pa.googleapis.com" in dns_failed
    )

    if dns_failed:
        if suspected_proxy_dns:
            msg = (
                f"Сторонний DNS-прокси/hosts подменяет cloudcode-pa.googleapis.com ({cc_ip}), "
                "но не резолвит daily-cloudcode-pa.googleapis.com (no such host — нужен Antigravity 2.0). "
                "Уберите проблемный DNS/запись в hosts или смените DNS на 1.1.1.1 / 8.8.8.8 и выполните ipconfig /flushdns."
            )
        else:
            msg = (
                f"Ошибка DNS (no such host) для {', '.join(dns_failed)}. "
                "Проверьте VPN, файл hosts или смените DNS (1.1.1.1 / 8.8.8.8)."
            )
        return {
            "ok": False,
            "details": details,
            "resolved": resolved,
            "dns_failed": dns_failed,
            "tcp_failed": tcp_failed,
            "loopback_hijack": loopback_hijack,
            "dns_servers": dns_servers,
            "hosts_overrides": hosts_overrides,
            "suspected_proxy_dns": suspected_proxy_dns,
            "message": msg,
        }
    if loopback_hijack:
        return {
            "ok": False,
            "details": details,
            "resolved": resolved,
            "dns_failed": dns_failed,
            "tcp_failed": tcp_failed,
            "loopback_hijack": loopback_hijack,
            "dns_servers": dns_servers,
            "hosts_overrides": hosts_overrides,
            "suspected_proxy_dns": True,
            "message": (
                f"Обнаружен локальный перехват доменов Google API ({', '.join(loopback_hijack)}) — "
                "вероятно, остался сторонний прокси-патчер или запись в hosts (из-за этого возможны EOF / HTTP 403). "
                "Нажмите «Починить DNS» или удалите конфликтующий локальный прокси."
            ),
        }
    if tcp_failed:
        return {
            "ok": False,
            "details": details,
            "resolved": resolved,
            "dns_failed": dns_failed,
            "tcp_failed": tcp_failed,
            "loopback_hijack": loopback_hijack,
            "dns_servers": dns_servers,
            "hosts_overrides": hosts_overrides,
            "suspected_proxy_dns": False,
            "message": (
                f"Нет TCP-соединения с {', '.join(tcp_failed)} (порт 443). "
                "Проверьте VPN / прокси или перезапустите Antigravity."
            ),
        }
    return {
        "ok": True,
        "details": details,
        "resolved": resolved,
        "dns_failed": [],
        "tcp_failed": [],
        "loopback_hijack": [],
        "dns_servers": dns_servers,
        "hosts_overrides": hosts_overrides,
        "suspected_proxy_dns": False,
        "message": "Сеть и DNS в порядке: все серверы Google Antigravity доступны.",
    }


def _dns_backup_path():
    return os.path.join(get_state_dir(), "dns_backup.json")


def _hosts_backup_path():
    return os.path.join(get_state_dir(), "hosts.depatch.bak")


def has_dns_fix_backup():
    """Возвращает True, если сохранена резервная копия DNS или hosts для отката."""
    return os.path.isfile(_dns_backup_path()) or os.path.isfile(_hosts_backup_path())


def _default_hosts_path():
    if os.name == "nt":
        sysroot = os.environ.get("SystemRoot") or r"C:\Windows"
        return os.path.join(sysroot, "System32", "drivers", "etc", "hosts")
    return "/etc/hosts"


def _flush_dns_cache():
    """Безопасно очищает системный DNS-кэш."""
    no_win = getattr(subprocess, "CREATE_NO_WINDOW", 0x08000000) if os.name == "nt" else 0
    if os.name == "nt":
        try:
            r = subprocess.run(["ipconfig", "/flushdns"], capture_output=True, timeout=8, creationflags=no_win)
            return r.returncode == 0
        except Exception:
            return False
    if sys.platform == "darwin":
        ok_any = False
        for cmd in (["dscacheutil", "-flushcache"], ["killall", "-HUP", "mDNSResponder"]):
            try:
                r = subprocess.run(cmd, capture_output=True, timeout=6)
                if r.returncode == 0:
                    ok_any = True
            except Exception:
                pass
        return ok_any
    for cmd in (["resolvectl", "flush-caches"], ["systemd-resolve", "--flush-caches"]):
        try:
            r = subprocess.run(cmd, capture_output=True, timeout=6)
            if r.returncode == 0:
                return True
        except Exception:
            pass
    return False


def _comment_hosts_google_overrides(hosts_path=None, backup_path=None):
    """Комментирует только конфликтующие строки googleapis.com/antigravity в файле hosts (с бэкапом)."""
    hp = hosts_path or _default_hosts_path()
    bp = backup_path or _hosts_backup_path()
    if not hp or not os.path.isfile(hp):
        return []

    needles = ("cloudcode-pa.googleapis.com", "generativelanguage.googleapis.com", "antigravity.google")
    with open(hp, "r", encoding="utf-8", errors="replace") as f:
        orig_text = f.read()

    new_lines = []
    commented = []
    for raw in orig_text.splitlines(keepends=True):
        code_part = raw.split("#", 1)[0].strip()
        if code_part and any(n in code_part.lower() for n in needles):
            commented.append(" ".join(code_part.split()))
            new_lines.append("# [DePatch] " + raw)
        else:
            new_lines.append(raw)

    if not commented:
        return []

    if not os.path.isfile(bp):
        os.makedirs(os.path.dirname(bp), exist_ok=True)
        shutil.copy2(hp, bp)
        fix_posix_permissions(bp)

    with open(hp, "w", encoding="utf-8", newline="") as f:
        f.write("".join(new_lines))
    return commented


def _snapshot_windows_active_dns():
    """Снимает снимок текущих DNS только для активных физических интернет-адаптеров (маршрут 0.0.0.0/0)."""
    if os.name != "nt":
        return []
    ps = (
        "[Console]::OutputEncoding = [System.Text.Encoding]::UTF8\n"
        "$idxs = @(Get-NetRoute -DestinationPrefix '0.0.0.0/0' -AddressFamily IPv4 -ErrorAction SilentlyContinue "
        "| Select-Object -ExpandProperty InterfaceIndex -Unique)\n"
        "$phys = @()\n"
        "$allUp = @()\n"
        "foreach ($idx in $idxs) {\n"
        "  $ad = Get-NetAdapter -InterfaceIndex $idx -ErrorAction SilentlyContinue\n"
        "  if (-not $ad -or $ad.Status -ne 'Up') { continue }\n"
        "  $guid = $ad.InterfaceGuid\n"
        "  $regPath = \"HKLM:\\SYSTEM\\CurrentControlSet\\Services\\Tcpip\\Parameters\\Interfaces\\$guid\"\n"
        "  $ns = ''\n"
        "  try { $ns = [string](Get-ItemProperty -Path $regPath -Name NameServer -ErrorAction Stop).NameServer } catch {}\n"
        "  $staticList = @()\n"
        "  if ($ns.Trim()) { $staticList = @($ns -split '[,\\s]+' | Where-Object { $_.Trim() }) }\n"
        "  $cur = @(Get-DnsClientServerAddress -InterfaceIndex $idx -AddressFamily IPv4 -ErrorAction SilentlyContinue "
        "    | Select-Object -ExpandProperty ServerAddresses)\n"
        "  $desc = (\"$($ad.Name) $($ad.InterfaceDescription)\").ToLower()\n"
        "  $isVirt = ($desc -match 'wintun|wireguard|tap-windows|openvpn|xray|v2ray|sing-box|clash|amnezia|tailscale|zerotier|hyper-v|wsl|virtualbox|vmware|loopback')\n"
        "  $obj = [PSCustomObject]@{\n"
        "    index = [int]$idx\n"
        "    alias = [string]$ad.Name\n"
        "    is_dhcp = ($staticList.Count -eq 0)\n"
        "    static_servers = $staticList\n"
        "    current_servers = $cur\n"
        "  }\n"
        "  $allUp += $obj\n"
        "  if (-not $isVirt) { $phys += $obj }\n"
        "}\n"
        "$res = if ($phys.Count -gt 0) { $phys } else { $allUp }\n"
        "if ($res.Count -eq 0) { '[]' } else { ConvertTo-Json -InputObject @($res) -Compress }\n"
    )
    try:
        r = subprocess.run(
            ["powershell", "-NoProfile", "-Command", ps],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=10,
            creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0x08000000),
        )
        if r.returncode != 0 or not (r.stdout or "").strip():
            return []
        parsed = json.loads(r.stdout.strip())
        if isinstance(parsed, dict):
            return [parsed]
        return parsed if isinstance(parsed, list) else []
    except Exception:
        return []


def _apply_windows_dns(adapters, dns_servers=("1.1.1.1", "8.8.8.8")):
    """Устанавливает указанные IPv4 DNS-серверы на выбранные интерфейсы Windows."""
    if os.name != "nt" or not adapters:
        return False
    servers_ps = ",".join(f"'{s}'" for s in dns_servers)
    cmds = []
    for ad in adapters:
        idx = int(ad["index"])
        cmds.append(f"Set-DnsClientServerAddress -InterfaceIndex {idx} -ServerAddresses @({servers_ps}) -ErrorAction Stop")
    ps = "\n".join(cmds)
    try:
        r = subprocess.run(
            ["powershell", "-NoProfile", "-Command", ps],
            capture_output=True,
            text=True,
            errors="replace",
            timeout=12,
            creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0x08000000),
        )
        return r.returncode == 0
    except Exception:
        return False


def _restore_windows_dns(adapters):
    """Возвращает исходные DNS-настройки (DHCP или прежние статические IP) на интерфейсы Windows."""
    if os.name != "nt" or not adapters:
        return False
    cmds = []
    for ad in adapters:
        idx = int(ad["index"])
        if ad.get("is_dhcp") or not ad.get("static_servers"):
            cmds.append(f"Set-DnsClientServerAddress -InterfaceIndex {idx} -ResetServerAddresses -ErrorAction SilentlyContinue")
        else:
            servers_ps = ",".join(f"'{s}'" for s in ad["static_servers"])
            cmds.append(f"Set-DnsClientServerAddress -InterfaceIndex {idx} -ServerAddresses @({servers_ps}) -ErrorAction SilentlyContinue")
    ps = "\n".join(cmds)
    try:
        r = subprocess.run(
            ["powershell", "-NoProfile", "-Command", ps],
            capture_output=True,
            text=True,
            errors="replace",
            timeout=12,
            creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0x08000000),
        )
        return r.returncode == 0
    except Exception:
        return False


def _save_dns_backup(payload):
    bp = _dns_backup_path()
    if os.path.isfile(bp):
        # Не перезатираем исходный пользовательский бэкап при повторных вызовах
        return bp
    with open(bp, "w", encoding="utf-8") as f:
        json.dump(payload, f, indent=2, ensure_ascii=False)
    fix_posix_permissions(bp)
    return bp


def repair_network_dns(prefer_dns=("1.1.1.1", "8.8.8.8"), restart_ls=True):
    """Безопасное поэтапное исправление сбоя DNS для Google Antigravity (с бэкапом и автооткатом при неудаче)."""
    before = check_network_diagnostics(timeout=3.0)
    if before.get("ok"):
        return {
            "ok": True,
            "changed": False,
            "rolled_back": False,
            "actions": [],
            "network": before,
            "message": "Сеть и DNS уже в порядке — исправление не требуется.",
        }

    if not before.get("dns_failed") and not before.get("loopback_hijack"):
        return {
            "ok": False,
            "changed": False,
            "rolled_back": False,
            "actions": [],
            "network": before,
            "message": "DNS резолвится, но нет TCP:443 до Google API (проверьте VPN / фаервол).",
        }

    actions = []
    hosts_changed = False
    dns_changed = False

    # Шаг 1: Если в файле hosts есть переопределения googleapis.com — комментируем только их (с бэкапом)
    if before.get("hosts_overrides"):
        try:
            commented = _comment_hosts_google_overrides()
            if commented:
                hosts_changed = True
                actions.append(f"Закомментированы записи в hosts (бэкап создан): {len(commented)} шт.")
                _flush_dns_cache()
                actions.append("DNS-кэш системы очищен.")
                after_hosts = check_network_diagnostics(timeout=3.0)
                if after_hosts.get("ok"):
                    if restart_ls and os.name == "nt" and is_target_app_running("manager"):
                        mark_hotswap_restart()
                        terminate_processes(["language_server"])
                        actions.append("Перезапущен language_server для обновления списка моделей.")
                    return {
                        "ok": True,
                        "changed": True,
                        "rolled_back": False,
                        "actions": actions,
                        "network": after_hosts,
                        "message": "DNS восстановлен после очистки конфликтующих записей в hosts (бэкап сохранён).",
                    }
        except PermissionError:
            return {
                "ok": False,
                "changed": False,
                "rolled_back": False,
                "actions": actions,
                "network": before,
                "message": "Нет прав администратора для правки файла hosts.",
            }
        except Exception as e:
            actions.append(f"Не удалось изменить hosts: {e}")

    # Шаг 2: Безопасный сброс DNS-кэша (без смены настроек адаптера)
    if _flush_dns_cache():
        actions.append("DNS-кэш системы очищен (flushdns).")
        after_flush = check_network_diagnostics(timeout=3.0)
        if after_flush.get("ok"):
            if restart_ls and os.name == "nt" and is_target_app_running("manager"):
                mark_hotswap_restart()
                terminate_processes(["language_server"])
                actions.append("Перезапущен language_server для обновления списка моделей.")
            return {
                "ok": True,
                "changed": True,
                "rolled_back": False,
                "actions": actions,
                "network": after_flush,
                "message": "DNS восстановлен после очистки системного DNS-кэша.",
            }

    # Шаг 3: Смена проблемного DNS на активном интернет-адаптере Windows (с сохранением бэкапа и автооткатом)
    if os.name == "nt":
        if not is_admin():
            return {
                "ok": False,
                "changed": hosts_changed,
                "rolled_back": False,
                "actions": actions,
                "network": before,
                "message": "Для смены DNS адаптера нужны права администратора.",
            }
        adapters = _snapshot_windows_active_dns()
        if not adapters:
            return {
                "ok": False,
                "changed": hosts_changed,
                "rolled_back": False,
                "actions": actions,
                "network": before,
                "message": "Не удалось определить активный сетевой адаптер Windows.",
            }

        _save_dns_backup({
            "platform": "windows",
            "saved_at": time.strftime("%Y-%m-%d %H:%M:%S"),
            "adapters": adapters,
        })
        if not _apply_windows_dns(adapters, dns_servers=prefer_dns):
            return {
                "ok": False,
                "changed": hosts_changed,
                "rolled_back": False,
                "actions": actions,
                "network": before,
                "message": "Не удалось применить DNS-серверы на сетевой адаптер.",
            }

        dns_changed = True
        _flush_dns_cache()
        time.sleep(0.5)
        after_dns = check_network_diagnostics(timeout=3.5)

        if after_dns.get("dns_failed") or after_dns.get("loopback_hijack"):
            # Безопасность прежде всего: если смена DNS не устранила сбой — откатываем назад!
            _restore_windows_dns(adapters)
            _flush_dns_cache()
            try:
                if os.path.isfile(_dns_backup_path()):
                    os.remove(_dns_backup_path())
            except OSError:
                pass
            actions.append("Смена DNS не устранила сбой — прежние настройки DNS автоматически возвращены.")
            return {
                "ok": False,
                "changed": hosts_changed,
                "rolled_back": True,
                "actions": actions,
                "network": after_dns,
                "message": "Провайдер или VPN перехватывает DNS (автооткат выполнен). Включите другой VPN или проверьте роутер.",
            }

        adapter_names = ", ".join(a.get("alias", "?") for a in adapters)
        actions.append(f"Установлен DNS {', '.join(prefer_dns)} на адаптер: {adapter_names} (бэкап сохранён).")
        if restart_ls and is_target_app_running("manager"):
            mark_hotswap_restart()
            terminate_processes(["language_server"])
            actions.append("Перезапущен language_server — модели в Antigravity подгрузятся автоматически.")
        return {
            "ok": bool(after_dns.get("ok")),
            "changed": True,
            "rolled_back": False,
            "actions": actions,
            "network": after_dns,
            "message": (
                f"DNS успешно исправлен ({', '.join(prefer_dns)}) — все серверы Google доступны! "
                "Можно откатить кнопкой «Вернуть мой DNS»."
                if after_dns.get("ok")
                else "DNS заработал (домены резолвятся), но TCP:443 ограничен — проверьте VPN."
            ),
        }

    return {
        "ok": False,
        "changed": hosts_changed or dns_changed,
        "rolled_back": False,
        "actions": actions,
        "network": check_network_diagnostics(timeout=3.0),
        "message": "Смените DNS системы на 1.1.1.1 / 8.8.8.8 вручную и перезапустите Antigravity.",
    }


def restore_network_dns():
    """Возвращает сохранённые настройки DNS и файла hosts из резервной копии DePatch."""
    bp = _dns_backup_path()
    hp_bak = _hosts_backup_path()
    restored = []

    if os.path.isfile(hp_bak):
        try:
            shutil.copy2(hp_bak, _default_hosts_path())
            os.remove(hp_bak)
            restored.append("файл hosts")
        except Exception as e:
            return {"ok": False, "message": f"Не удалось восстановить файл hosts: {e}"}

    if os.path.isfile(bp):
        try:
            with open(bp, "r", encoding="utf-8") as f:
                data = json.load(f)
            if os.name == "nt" and data.get("platform") == "windows":
                if not is_admin():
                    return {"ok": False, "message": "Для возврата DNS адаптера нужны права администратора."}
                if _restore_windows_dns(data.get("adapters") or []):
                    restored.append("DNS адаптера")
            os.remove(bp)
        except Exception as e:
            return {"ok": False, "message": f"Не удалось восстановить DNS: {e}"}

    if not restored:
        return {"ok": False, "message": "Резервная копия DNS/hosts не найдена."}

    _flush_dns_cache()
    return {
        "ok": True,
        "restored": restored,
        "message": f"Прежние сетевые настройки восстановлены ({', '.join(restored)}).",
    }
