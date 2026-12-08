import os
import sys
import ssl
import json
import time
import errno
import ntpath
import socket
import shutil
import filecmp
import threading
import subprocess
from concurrent.futures import ThreadPoolExecutor

from patcher.constants import VERSION
from patcher.core.config import (
    interprocess_config_lock,
    load_config_from_dir,
    save_config_to_dir,
)
from patcher.core import network as _network_mod
from patcher.utils.file import (
    file_hash,
    file_size,
    format_bytes,
    fix_posix_permissions,
    ensure_macos_writable,
    resign_macos_bundle,
    resign_macos_binary,
)
from patcher.utils.atomic import (
    _normalize_and_check_overlaps,
    atomic_copy_file_posix,
    atomic_patch_file_posix,
    atomic_replace_posix,
)
from patcher.utils.binary import inspect_binary_layout
from patcher.utils.admin import (
    get_real_user_home,
    is_admin,
    terminate_processes,
    _win32_find_pids_by_name,
)

from patcher.manager.discovery import (
    find_manager_binary,
    resolve_manager_path,
    get_antigravity_version,
)
from patcher.manager.patcher import (
    BAK_EXT as MGR_BAK_EXT,
    resolve_manager_gates,
    verify_manager_gate_hints,
    get_detailed_status as get_mgr_detailed_status,
    _mapped as _mgr_mapped,
    is_locked as is_mgr_locked,
)
from patcher.manager.remote_patcher import (
    get_ag2_remote_watch_paths,
    get_ag2_ssh_status,
    has_ag2_ssh_backup,
    patch_ag2_ssh_remote,
    restore_ag2_ssh_remote,
)

from patcher.ide.discovery import (
    find_install_root,
    find_main_js,
    find_ide_companion_files,
    get_ag_version,
    resolve_target_path,
)
from patcher.ide.patcher import (
    apply_patches as apply_ide_patches,
    is_already_patched as is_ide_patched,
    _ide_cache_dirs,
)

from patcher.agy.discovery import (
    find_agy_binary,
    resolve_agy_path,
    default_gemini_agy_path,
)
from patcher.agy.patcher import (
    BAK_EXT as AGY_BAK_EXT,
    resolve_agy_gates,
    verify_agy_gate_hints,
    get_detailed_status as get_agy_detailed_status,
    _mapped as _agy_mapped,
    is_locked as is_agy_locked,
    _copy_to_user_bin,
)

from patcher.vscode.discovery import (
    find_extension_js,
    find_all_extension_js,
    resolve_extension_path,
    find_gemini_antigravity_binary,
    describe_gemini_binary_path,
)
from patcher.vscode.patcher import (
    BAK_EXT as VSCODE_BAK_EXT,
    is_already_patched as is_vscode_patched,
    has_any_depatch_marker as has_vscode_depatch_marker,
    strip_legacy_depatch_markers,
    is_remote_bootstrap_patched,
    can_patch_remote_bootstrap_js,
    patch_remote_bootstrap_js,
    _apply_part1 as _vs_apply_part1,
    _apply_part2 as _vs_apply_part2,
)

# Priority order: Antigravity 2.0 FIRST!
TARGET_ORDER = ("manager", "ide", "agy", "vscode")

# Кэш результатов сканирования бинарей/JS по (kind, abspath, size, mtime_ns) для мгновенного повторного опроса
_SCAN_CACHE = {}
_SCAN_CACHE_LOCK = threading.Lock()
_DISK_CACHE_SCHEMA = 2
_DISK_SCAN_CACHE_MEM = {"sig": None, "entries": {}}


def _unique_tmp_path(base_path, tag="tmp"):
    return f"{base_path}.{os.getpid()}.{threading.get_ident()}.{tag}"


def _replace_with_retry(src, dst, retries=5):
    """Выполняет os.replace с короткими повторами при кратковременной блокировке антивирусом на Windows."""
    last_err = None
    for i in range(max(1, int(retries))):
        try:
            os.replace(src, dst)
            return
        except PermissionError as e:
            last_err = e
            if os.name != "nt" or i + 1 >= retries:
                raise
            time.sleep(0.04 * (i + 1))
    if last_err is not None:
        raise last_err


def _resolve_manager_gates_multiarch(data):
    """Разрешает гейты language_server, поддерживая оба среза (x64 + arm64) в macOS fat/universal2 бинарях."""
    layout = inspect_binary_layout(data)
    slices = layout.get("slices") or []
    if layout.get("format") == "macho_fat" and len(slices) > 1:
        combined_matches = []
        primary_kinds = []
        last_err = None
        for sl in slices:
            s_off = sl["slice_offset"]
            s_end = s_off + sl["slice_size"]
            try:
                _ov, pk, sl_matches = resolve_manager_gates(data[s_off:s_end])
                primary_kinds.append(pk)
                for k, off, g in sl_matches:
                    combined_matches.append((k, s_off + off, g))
            except LookupError as e:
                last_err = e
        if not combined_matches:
            raise last_err or LookupError("сигнатура гейта не найдена в universal2 бинаре")
        overall = "patched" if all(k == "patched" for k, _, _ in combined_matches) else "unpatched"
        p_kind = "unpatched" if all(pk == "unpatched" for pk in primary_kinds) else "patched"
        return overall, p_kind, combined_matches
    return resolve_manager_gates(data)


def _resolve_agy_gates_multiarch(data):
    """Разрешает гейты agy (CLI + --hub), поддерживая оба среза (x64 + arm64) в macOS fat/universal2 бинарях."""
    layout = inspect_binary_layout(data)
    slices = layout.get("slices") or []
    if layout.get("format") == "macho_fat" and len(slices) > 1:
        combined = []
        seen = set()
        last_err = None
        for sl in slices:
            s_off = sl["slice_offset"]
            s_end = s_off + sl["slice_size"]
            try:
                _ov, sl_matches = resolve_agy_gates(data[s_off:s_end])
                for k, off, g in sl_matches:
                    abs_off = s_off + off
                    key = (abs_off, g.desc)
                    if key not in seen:
                        seen.add(key)
                        combined.append((k, abs_off, g))
            except LookupError as e:
                last_err = e
        if not combined:
            raise last_err or LookupError("сигнатура гейта не найдена в universal2 бинаре")
        overall = "patched" if all(k == "patched" for k, _, _ in combined) else "unpatched"
        return overall, combined
    return resolve_agy_gates(data)


def _mgr_detailed_status_multiarch(path):
    """Возвращает (overall, primary_gate, full_desc, hints) с поддержкой fat/universal2 Mach-O."""
    if not path or not os.path.isfile(path):
        return ("unknown", None, "", [])
    try:
        with open(path, "rb") as f:
            head4 = f.read(4)
        if head4 in (b"\xca\xfe\xba\xbe", b"\xbe\xba\xfe\xca", b"\xca\xfe\xba\xbf", b"\xbf\xba\xfe\xca"):
            with _mgr_mapped(path) as d:
                try:
                    overall, _pk, matches = _resolve_manager_gates_multiarch(d)
                    descs = []
                    for _, _, g in matches:
                        if g.desc not in descs:
                            descs.append(g.desc)
                    hints = [{"desc": g.desc, "offset": o} for _, o, g in matches]
                    return (overall, matches[0][2], " + ".join(descs), hints)
                except LookupError:
                    return ("unknown", None, "", [])
    except OSError:
        return ("unknown", None, "", [])
    return get_mgr_detailed_status(path)


def _agy_detailed_status_multiarch(path):
    """Возвращает (overall, full_desc, hints) с поддержкой fat/universal2 Mach-O."""
    if not path or not os.path.isfile(path):
        return ("unknown", "", [])
    try:
        with open(path, "rb") as f:
            head4 = f.read(4)
        if head4 in (b"\xca\xfe\xba\xbe", b"\xbe\xba\xfe\xca", b"\xca\xfe\xba\xbf", b"\xbf\xba\xfe\xca"):
            with _agy_mapped(path) as d:
                try:
                    overall, matches = _resolve_agy_gates_multiarch(d)
                    descs = []
                    for _, _, g in matches:
                        if g.desc not in descs:
                            descs.append(g.desc)
                    hints = [{"desc": g.desc, "offset": o} for _, o, g in matches]
                    return (overall, " + ".join(descs), hints)
                except LookupError:
                    return ("unknown", "", [])
    except OSError:
        return ("unknown", "", [])
    return get_agy_detailed_status(path)


def _disk_scan_cache_path():
    return os.path.join(get_state_dir(), "scan_cache.json")


def _load_disk_scan_cache():
    p = _disk_scan_cache_path()
    try:
        st = os.stat(p)
    except OSError:
        _DISK_SCAN_CACHE_MEM["sig"] = None
        _DISK_SCAN_CACHE_MEM["entries"] = {}
        return {}
    sig = (st.st_size, int(st.st_mtime_ns))
    if _DISK_SCAN_CACHE_MEM["sig"] == sig:
        return dict(_DISK_SCAN_CACHE_MEM["entries"])
    try:
        with open(p, "r", encoding="utf-8") as f:
            data = json.load(f)
        if isinstance(data, dict) and data.get("schema") == _DISK_CACHE_SCHEMA:
            entries = data.get("entries")
            if isinstance(entries, dict):
                _DISK_SCAN_CACHE_MEM["sig"] = sig
                _DISK_SCAN_CACHE_MEM["entries"] = dict(entries)
                return dict(entries)
    except Exception:
        pass
    return {}


def _save_disk_scan_cache(entries):
    p = _disk_scan_cache_path()
    tmp = _unique_tmp_path(p, "tmp")
    try:
        if len(entries) > 32:
            keys = list(entries.keys())[-32:]
            entries = {k: entries[k] for k in keys}
        payload = {"schema": _DISK_CACHE_SCHEMA, "entries": entries}
        with open(tmp, "w", encoding="utf-8", newline="\n") as f:
            json.dump(payload, f, indent=2, ensure_ascii=False)
            f.flush()
            try:
                os.fsync(f.fileno())
            except OSError:
                pass
        _replace_with_retry(tmp, p)
        fix_posix_permissions(p)
        try:
            st = os.stat(p)
            _DISK_SCAN_CACHE_MEM["sig"] = (st.st_size, int(st.st_mtime_ns))
            _DISK_SCAN_CACHE_MEM["entries"] = dict(entries)
        except OSError:
            _DISK_SCAN_CACHE_MEM["sig"] = None
    except Exception:
        try:
            if os.path.isfile(tmp):
                os.remove(tmp)
        except OSError:
            pass


def _apply_ag2_ssh_overlay(path, overall, full_desc):
    if overall == "patched":
        ssh_st = get_ag2_ssh_status(path)
        if ssh_st == "unpatched":
            return ("unpatched", f"{full_desc} + SSH Host (не пропатчен)")
        if ssh_st == "patched":
            return ("patched", f"{full_desc} + SSH Host")
    return (overall, full_desc)


def _scan_manager_binary_fast(path):
    """Сканирует только бинарь language_server с проверенным дисковым кэшем смещений (<0.5 мс)."""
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

    # 2. Полный быстрый скан секции .text (PE/ELF/Mach-O/universal2 + Go pclntab при коллизии)
    overall, _pg, full_desc, hints = _mgr_detailed_status_multiarch(path)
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


def _scan_manager_fast(path):
    """Сканирует language_server + актуальный статус SSH Host (app.asar / dist/remote)."""
    overall, full_desc = _scan_manager_binary_fast(path)
    return _apply_ag2_ssh_overlay(path, overall, full_desc)


def _scan_agy_fast(path):
    """Сканирует agy (CLI + --hub) с проверенным дисковым кэшем смещений (<0.5 мс при повторном запуске)."""
    if not path or not os.path.isfile(path):
        return ("unknown", "")
    norm = os.path.normcase(os.path.abspath(path))
    cache_key = f"agy::{norm}"
    try:
        st = os.stat(path)
        sig_size, sig_mtime = st.st_size, int(st.st_mtime_ns)
    except OSError:
        return ("unknown", "")

    with _SCAN_CACHE_LOCK:
        entries = _load_disk_scan_cache()
        entry = entries.get(cache_key)
    if (
        isinstance(entry, dict)
        and entry.get("size") == sig_size
        and entry.get("mtime_ns") == sig_mtime
        and entry.get("hints")
    ):
        verified = verify_agy_gate_hints(path, entry["hints"])
        if verified is not None:
            overall, full_desc, _vhints = verified
            return (overall, full_desc)

    overall, full_desc, hints = _agy_detailed_status_multiarch(path)
    if hints:
        with _SCAN_CACHE_LOCK:
            entries = _load_disk_scan_cache()
            entries[cache_key] = {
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
            _DISK_SCAN_CACHE_MEM["sig"] = None
            _DISK_SCAN_CACHE_MEM["entries"] = {}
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
        removed_any = False
        for ck in (norm, f"agy::{norm}"):
            if ck in entries:
                entries.pop(ck, None)
                removed_any = True
        if removed_any:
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
    return get_real_user_home()


def get_state_dir():
    d = os.path.join(_real_user_home(), ".depatch")
    existed = os.path.isdir(d)
    os.makedirs(d, exist_ok=True)
    if not existed:
        fix_posix_permissions(d)
    elif os.name == "posix":
        geteuid = getattr(os, "geteuid", None)
        if geteuid and geteuid() == 0:
            raw_uid = os.environ.get("SUDO_UID") or os.environ.get("PKEXEC_UID") or ""
            try:
                want_uid = int(raw_uid) if raw_uid else None
                if want_uid is not None and os.lstat(d).st_uid != want_uid:
                    fix_posix_permissions(d)
            except (OSError, ValueError):
                pass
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
        delta = time.time() - ts
        # Небольшой допуск -0.05с компенсирует округление `:.3f` в mark_hotswap_restart()
        return -0.05 <= delta <= float(grace_sec)
    except Exception:
        return False


def _config_path():
    return os.path.join(get_state_dir(), "config.json")


def load_config():
    return load_config_from_dir(get_state_dir())


def get_auto_launch_enabled():
    """Возвращает True, если включён автозапуск Antigravity после обработки."""
    return bool(load_config().get("auto_launch_after_patch", True))


def set_auto_launch_enabled(enabled):
    with interprocess_config_lock(get_state_dir()):
        cfg = load_config()
        cfg["auto_launch_after_patch"] = bool(enabled)
        save_config(cfg)
        return bool(enabled)


def save_config(cfg):
    return save_config_to_dir(get_state_dir(), cfg)


def get_protected_targets():
    """Возвращает список ID целей, защищённых Update Guard, или None если ещё не инициализирован."""
    cfg = load_config()
    raw = cfg.get("protected_targets", None)
    if raw is None or not isinstance(raw, list):
        return None
    valid = set(TARGET_ORDER)
    return [t for t in TARGET_ORDER if t in raw and t in valid]


def set_protected_targets(target_ids):
    with interprocess_config_lock(get_state_dir()):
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
    with interprocess_config_lock(get_state_dir()):
        cur = get_protected_targets()
        items = list(cur) if cur is not None else []
        if target_id not in items:
            items.append(target_id)
        return set_protected_targets(items)


def unmark_target_protected(target_id):
    """Убирает цель из защиты Update Guard (например, при откате), чтобы сторож не перепатчивал её."""
    with interprocess_config_lock(get_state_dir()):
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
    tmp_bak = _unique_tmp_path(bak, "tmp")

    def _copy_atomic():
        try:
            shutil.copy2(path, tmp_bak)
            _replace_with_retry(tmp_bak, bak)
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


def _swap_file_belongs_to_live_pid(name, base):
    suffix = name[len(base):]
    if not suffix.startswith("."):
        return False
    my_pid = os.getpid()
    for token in suffix.split("."):
        if not token.isdigit() or len(token) < 2 or len(token) > 7:
            continue
        pid = int(token)
        if pid <= 4:
            continue
        if pid == my_pid:
            return True
        if os.name == "posix":
            try:
                os.kill(pid, 0)
                return True
            except PermissionError:
                return True
            except OSError:
                pass
        elif os.name == "nt":
            try:
                import ctypes
                from patcher.utils.admin import _win32_kernel32

                k32 = _win32_kernel32()
                SYNCHRONIZE = 0x00100000
                h = k32.OpenProcess(SYNCHRONIZE, False, pid)
                if h:
                    k32.CloseHandle(h)
                    return True
                if ctypes.get_last_error() == 5:
                    return True
            except Exception:
                pass
    return False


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
        base + ".depatch_tmp.",
        base + ".depatch_restore",
        base + ".depatch_restore.",
        base + ".depatchbak.tmp.",
        base + ".old.",
        base + ".agybak.tmp",
        base + ".bak.tmp",
        base + ".vscodebak.tmp",
    )
    tmp_bak_prefixes = (
        base + ".",
        base + ".agybak.",
        base + ".bak.",
        base + ".vscodebak.",
        base + ".depatchbak.",
    )
    try:
        for name in os.listdir(parent):
            is_stale = any(name.startswith(pref) for pref in prefixes) or (
                any(name.startswith(pref) for pref in tmp_bak_prefixes)
                and (name.endswith(".tmp") or name.endswith(".depatch.tmp"))
            )
            if is_stale and not _swap_file_belongs_to_live_pid(name, base):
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


def _verify_and_write_nt_patches(f, file_len, patches):
    """Валидирует смещения и актуальность байтов в открытом файле Windows перед записью (с авто-откатом при сбое)."""
    dedup_patches = _normalize_and_check_overlaps(file_len, patches)
    saved_orig = []
    for off, g in dedup_patches:
        if hasattr(g, "orig"):
            f.seek(off)
            cur = f.read(len(g.orig))
            if cur != g.orig:
                raise ValueError(f"Original bytes mismatch at offset 0x{off:x}")
            saved_orig.append((off, cur))
        else:
            if callable(getattr(g, "verify_at_offset", None)):
                if g.verify_at_offset(f, off) is None:
                    raise ValueError(f"Сигнатура изменилась до записи по смещению 0x{off:x}")
            f.seek(off)
            saved_orig.append((off, f.read(len(g.fix))))

    try:
        for off, g in dedup_patches:
            f.seek(off)
            f.write(g.fix)
        f.flush()
        os.fsync(f.fileno())
    except Exception:
        for off, orig_bytes in saved_orig:
            try:
                f.seek(off)
                f.write(orig_bytes)
            except OSError:
                pass
        try:
            f.flush()
        except OSError:
            pass
        raise


def _swap_locked_windows_binary(path, patches):
    """Горячая замена занятого .exe на Windows (NTFS разрешает rename запущенного образа):
    копирует -> правит копию -> переименовывает старый в .depatch_old -> ставит новый на место."""
    file_len = os.path.getsize(path)
    dedup_patches = _normalize_and_check_overlaps(file_len, patches)

    stamp = f"{os.getpid()}_{threading.get_ident()}_{int(time.time() * 1000) % 100000}"
    new_path = f"{path}.depatch_new.{stamp}"
    old_path = f"{path}.depatch_old.{stamp}"

    try:
        shutil.copy2(path, new_path)
        new_len = os.path.getsize(new_path)
        if new_len != file_len:
            raise ValueError(f"Размер файла изменился во время копирования ({file_len} -> {new_len})")
        with open(new_path, "r+b") as f:
            _verify_and_write_nt_patches(f, new_len, dedup_patches)

        os.replace(path, old_path)
        try:
            _replace_with_retry(new_path, path)
        except Exception:
            try:
                os.replace(old_path, path)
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
        if os.path.islink(path):
            raise ValueError("Refusing to patch symlink")
        file_len = os.path.getsize(path)
        dedup_patches = _normalize_and_check_overlaps(file_len, patches)
        with open(path, "r+b") as f:
            actual_len = os.fstat(f.fileno()).st_size
            if actual_len != file_len:
                raise ValueError(f"Размер файла изменился до записи ({file_len} -> {actual_len})")
            _verify_and_write_nt_patches(f, actual_len, dedup_patches)
    else:
        if sys.platform == "darwin":
            ensure_macos_writable(path)
        atomic_patch_file_posix(path, patches)


def _write_text_atomic(path, text):
    if os.name == "nt":
        if os.path.islink(path):
            raise ValueError("Refusing to patch symlink")
        tmp = _unique_tmp_path(path, "depatch.tmp")
        try:
            with open(tmp, "w", encoding="utf-8", newline="") as f:
                f.write(text)
                f.flush()
                try:
                    os.fsync(f.fileno())
                except OSError:
                    pass
            _replace_with_retry(tmp, path)
            return
        except PermissionError:
            try:
                if os.path.isfile(tmp):
                    os.remove(tmp)
            except OSError:
                pass
            with open(path, "w", encoding="utf-8", newline="") as f:
                f.write(text)
                f.flush()
        finally:
            if os.path.isfile(tmp):
                try:
                    os.remove(tmp)
                except OSError:
                    pass
    else:
        if sys.platform == "darwin":
            ensure_macos_writable(path)
        atomic_replace_posix(path, text.encode("utf-8"))


def _restore_file_from_backup(bak_path, target_path):
    """Атомарно и без всплесков RAM восстанавливает target_path из bak_path на Windows и POSIX."""
    if os.name == "nt":
        stamp = f"{os.getpid()}_{threading.get_ident()}_{int(time.time() * 1000) % 100000}"
        tmp_restore = f"{target_path}.depatch_restore.{stamp}.tmp"
        old_swap = f"{target_path}.depatch_old.{stamp}"
        try:
            shutil.copy2(bak_path, tmp_restore)
            try:
                _replace_with_retry(tmp_restore, target_path)
            except PermissionError:
                os.replace(target_path, old_swap)
                try:
                    _replace_with_retry(tmp_restore, target_path)
                except Exception:
                    try:
                        os.replace(old_swap, target_path)
                    except OSError:
                        pass
                    raise
                _remove_old_swap_with_wait(old_swap, max_wait=1.0)
        finally:
            if os.path.isfile(tmp_restore):
                try:
                    os.remove(tmp_restore)
                except OSError:
                    pass
    else:
        if sys.platform == "darwin":
            ensure_macos_writable(target_path)
        atomic_copy_file_posix(bak_path, target_path, meta_source=bak_path)
    fix_posix_permissions(target_path)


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
        if "vscode" in allowed_keys or "ide" in allowed_keys:
            allowed_keys.add("vscode_agy")
        items = [paths[k] for k in paths if k in allowed_keys]
    else:
        allowed_keys = set(paths.keys())
        items = list(paths.values())

    if "manager" in allowed_keys and paths.get("manager"):
        try:
            items.extend(get_ag2_remote_watch_paths(paths["manager"]))
        except Exception:
            pass

    if "ide" in allowed_keys and paths.get("ide") and os.path.isfile(paths["ide"]):
        comp = find_ide_companion_files(paths["ide"])
        for cp in (
            comp.get("builtin_agy_js"),
            comp.get("builtin_openssh_js"),
            comp.get("builtin_wsl_js"),
            comp.get("staged_main_js"),
            comp.get("staged_agy_js"),
            comp.get("staged_openssh_js"),
            comp.get("staged_wsl_js"),
        ):
            if cp:
                items.append(cp)

    if "vscode" in allowed_keys:
        try:
            items.extend(find_all_extension_js())
        except Exception:
            pass

    if "ide" in allowed_keys or "vscode" in allowed_keys or "agy" in allowed_keys:
        def_agy = default_gemini_agy_path()
        if def_agy and os.path.isfile(def_agy):
            items.append(def_agy)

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
            _scan_manager_binary_fast,
        )
        # SSH Host (app.asar / dist/remote/*.js) проверяем вне кэша language_server,
        # чтобы изменение JS/ASAR при неизменном бинаре никогда не маскировалось.
        mgr_status, mgr_gate = _apply_ag2_ssh_overlay(mgr_path, st, gate_desc)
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
        "has_backup": bool(mgr_found and (os.path.isfile(mgr_path + MGR_BAK_EXT) or has_ag2_ssh_backup(mgr_path))),
        "gate": mgr_gate,
    })

    def _scan_ide_js(p):
        try:
            with open(p, "r", encoding="utf-8") as f:
                content = f.read()
            return "patched" if is_ide_patched(content) else "unpatched"
        except Exception:
            return "unknown"

    def _scan_vs_js(p):
        try:
            with open(p, "r", encoding="utf-8") as f:
                c = f.read()
            return "patched" if is_vscode_patched(c) else "unpatched"
        except Exception:
            return "unknown"

    def _scan_remote_js(p):
        try:
            with open(p, "r", encoding="utf-8") as f:
                c = f.read()
            if is_remote_bootstrap_patched(c):
                return "patched"
            return "unpatched" if can_patch_remote_bootstrap_js(c) else "skipped"
        except Exception:
            return "unknown"

    # 2. Antigravity IDE
    ide_path = paths["ide"]
    ide_found = bool(ide_path and os.path.isfile(ide_path))
    ide_status = "not_found"
    ide_ver = None
    ide_size = 0
    ide_gate = "isGoogleInternal -> true"
    ide_extra = {}
    if ide_found:
        main_status = _cached_target_scan("ide", ide_path, _scan_ide_js)
        comp = find_ide_companion_files(ide_path)
        builtin_agy_js = comp.get("builtin_agy_js", "")
        builtin_openssh_js = comp.get("builtin_openssh_js", "")
        builtin_wsl_js = comp.get("builtin_wsl_js", "")
        staged_main_js = comp.get("staged_main_js", "")
        staged_agy_js = comp.get("staged_agy_js", "")
        staged_openssh_js = comp.get("staged_openssh_js", "")
        staged_wsl_js = comp.get("staged_wsl_js", "")

        staged_main_status = _cached_target_scan("ide", staged_main_js, _scan_ide_js) if staged_main_js else ""
        staged_agy_status = _cached_target_scan("vscode", staged_agy_js, _scan_vs_js) if staged_agy_js else ""
        openssh_status = _cached_target_scan("remote_js", builtin_openssh_js, _scan_remote_js) if builtin_openssh_js else ""
        wsl_status = _cached_target_scan("remote_js", builtin_wsl_js, _scan_remote_js) if builtin_wsl_js else ""
        staged_openssh_status = _cached_target_scan("remote_js", staged_openssh_js, _scan_remote_js) if staged_openssh_js else ""
        staged_wsl_status = _cached_target_scan("remote_js", staged_wsl_js, _scan_remote_js) if staged_wsl_js else ""

        remote_ok = (
            (not builtin_openssh_js or openssh_status in ("patched", "skipped"))
            and (not builtin_wsl_js or wsl_status in ("patched", "skipped"))
            and (not staged_openssh_js or staged_openssh_status in ("patched", "skipped"))
            and (not staged_wsl_js or staged_wsl_status in ("patched", "skipped"))
        )
        remote_unknown = any(
            st == "unknown"
            for p, st in (
                (builtin_openssh_js, openssh_status),
                (builtin_wsl_js, wsl_status),
                (staged_openssh_js, staged_openssh_status),
                (staged_wsl_js, staged_wsl_status),
            )
            if p
        )
        staged_ok = (
            (not staged_main_js or staged_main_status == "patched")
            and (not staged_agy_js or staged_agy_status == "patched")
        )

        if builtin_agy_js:
            builtin_js_status = _cached_target_scan("vscode", builtin_agy_js, _scan_vs_js)
            gemini_agy = paths["vscode_agy"]
            gemini_agy_found = bool(gemini_agy and os.path.isfile(gemini_agy))
            gemini_agy_status = "not_found"
            gemini_agy_gate = ""
            if gemini_agy_found:
                gemini_agy_status, gemini_agy_gate = _cached_target_scan("vscode_agy", gemini_agy, _scan_agy_fast)

            js_parts_ok = (
                main_status == "patched"
                and builtin_js_status == "patched"
                and remote_ok
                and staged_ok
            )
            if (
                main_status == "unknown"
                or builtin_js_status == "unknown"
                or remote_unknown
                or (gemini_agy_found and gemini_agy_status == "unknown")
            ):
                ide_status = "unknown"
            elif js_parts_ok and (not gemini_agy_found or gemini_agy_status == "patched"):
                ide_status = "patched"
            else:
                ide_status = "unpatched"

            gate_parts = ["main.js", "extensions/agy"]
            if builtin_openssh_js or builtin_wsl_js:
                rem_tags = []
                if builtin_openssh_js:
                    rem_tags.append("SSH")
                if builtin_wsl_js:
                    rem_tags.append("WSL")
                gate_parts.append("/".join(rem_tags) + " Remote")
            if gemini_agy_found:
                gate_parts.append(f"agy ({gemini_agy_gate or gemini_agy_status})")
            if staged_main_js:
                gate_parts.append("staged _/" + ("OK" if staged_main_status == "patched" else "не пропатчен"))
            ide_gate = " + ".join(gate_parts)
            ide_extra = {
                "main_status": main_status,
                "builtin_agy_js": builtin_agy_js,
                "builtin_agy_js_status": builtin_js_status,
                "builtin_openssh_js": builtin_openssh_js,
                "openssh_status": openssh_status,
                "builtin_wsl_js": builtin_wsl_js,
                "wsl_status": wsl_status,
                "agy_bin_path": gemini_agy,
                "agy_bin_found": gemini_agy_found,
                "agy_bin_status": gemini_agy_status,
                "staged_main_js": staged_main_js,
                "staged_main_status": staged_main_status,
            }
        else:
            if main_status == "unknown" or remote_unknown:
                ide_status = "unknown"
            elif main_status == "patched" and (not remote_ok or not staged_ok):
                ide_status = "unpatched"
            else:
                ide_status = main_status
            gate_parts = ["isGoogleInternal -> true"]
            if builtin_openssh_js or builtin_wsl_js:
                rem_tags = []
                if builtin_openssh_js:
                    rem_tags.append("SSH")
                if builtin_wsl_js:
                    rem_tags.append("WSL")
                gate_parts.append("/".join(rem_tags) + " Remote")
            if staged_main_js:
                gate_parts.append("staged _/ " + ("(OK)" if staged_main_status == "patched" else "(не пропатчен)"))
            elif staged_agy_js:
                gate_parts.append("staged _/agy " + ("(OK)" if staged_agy_status == "patched" else "(не пропатчен)"))
            ide_gate = " + ".join(gate_parts)
            if staged_main_js or staged_agy_js or builtin_openssh_js or builtin_wsl_js:
                ide_extra = {
                    "main_status": main_status,
                    "builtin_openssh_js": builtin_openssh_js,
                    "openssh_status": openssh_status,
                    "builtin_wsl_js": builtin_wsl_js,
                    "wsl_status": wsl_status,
                    "staged_main_js": staged_main_js,
                    "staged_main_status": staged_main_status,
                    "staged_agy_js": staged_agy_js,
                    "staged_agy_status": staged_agy_status,
                }

        ide_ver, _ = get_ag_version(ide_path)
        ide_size = file_size(ide_path)
    items.append({
        "id": "ide",
        "priority": 2,
        "featured": False,
        "name": "Antigravity IDE",
        "subtitle": "Редактор кода (main.js + extensions/agy + --hub кэш)",
        "path": ide_path,
        "found": ide_found,
        "status": ide_status,
        "version": ide_ver or "",
        "size_bytes": ide_size,
        "size_human": format_bytes(ide_size) if ide_size else "—",
        "has_backup": bool(ide_found and os.path.isfile(ide_path + ".bak")),
        "gate": ide_gate,
        "extra": ide_extra,
    })

    # 3. Antigravity CLI (agy)
    agy_path = paths["agy"]
    agy_found = bool(agy_path and os.path.isfile(agy_path))
    agy_status = "not_found"
    agy_gate = "CLI + --hub (hasValidAuth + onboardUser)"
    agy_size = 0
    if agy_found:
        agy_status, detected_agy_gate = _cached_target_scan("agy", agy_path, _scan_agy_fast)
        if detected_agy_gate:
            agy_gate = detected_agy_gate
        agy_size = file_size(agy_path)
    items.append({
        "id": "agy",
        "priority": 3,
        "featured": False,
        "name": "Antigravity CLI (agy)",
        "subtitle": "Бинарь Antigravity CLI / --hub (x64 & ARM64)",
        "path": agy_path,
        "found": agy_found,
        "status": agy_status,
        "version": "",
        "size_bytes": agy_size,
        "size_human": format_bytes(agy_size) if agy_size else "—",
        "has_backup": bool(agy_found and os.path.isfile(agy_path + AGY_BAK_EXT)),
        "gate": agy_gate,
    })

    # 4. Antigravity VS Code Extension / Remote Server + ~/.gemini/bin binary
    vs_path = paths["vscode"]
    vs_agy = paths["vscode_agy"]
    vs_found = bool(vs_path and os.path.isfile(vs_path))
    vs_agy_found = bool(vs_agy and os.path.isfile(vs_agy))
    vs_js_status = "not_found"
    vs_agy_status = "not_found"
    vs_size = 0
    if vs_found:
        js_files_to_check = [vs_path]
        if not (overrides or {}).get("vscode"):
            for extra_js in find_all_extension_js():
                if extra_js not in js_files_to_check:
                    js_files_to_check.append(extra_js)
        js_states = [_cached_target_scan("vscode", p, _scan_vs_js) for p in js_files_to_check]
        if all(s == "patched" for s in js_states):
            vs_js_status = "patched"
        elif any(s == "unknown" for s in js_states):
            vs_js_status = "unknown"
        else:
            vs_js_status = "unpatched"
        vs_size = file_size(vs_path)
    if vs_agy_found:
        vs_agy_status, _vs_agy_gate = _cached_target_scan("vscode_agy", vs_agy, _scan_agy_fast)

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
    if not raw_path or not raw_path.strip():
        with interprocess_config_lock(get_state_dir()):
            cfg = load_config()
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

    with interprocess_config_lock(get_state_dir()):
        cfg = load_config()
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
                overall, primary_kind, matches = _resolve_manager_gates_multiarch(d)
            except LookupError as e:
                return {
                    "ok": False,
                    "changed": False,
                    "status": "unknown",
                    "message": f"Сигнатура не найдена ({e}). Возможно, вышла новая несовместимая сборка.",
                }
    except OSError as e:
        return {"ok": False, "changed": False, "status": "error", "message": f"Ошибка чтения: {e}"}

    def _try_patch_ssh():
        for ssh_attempt in range(2):
            try:
                return patch_ag2_ssh_remote(path), None
            except PermissionError as e:
                if ssh_attempt == 0 and auto_close:
                    # Изолированно закрываем только Antigravity 2.0 (без Antigravity IDE)
                    terminate_processes(["Antigravity", "antigravity", "language_server"])
                    time.sleep(1.5)
                    continue
                return None, {
                    "ok": False,
                    "changed": False,
                    "status": "locked",
                    "message": (
                        f"Файлы SSH Host (app.asar / dist/remote) заняты запущенным Antigravity 2.0 ({e}). "
                        "Закройте Antigravity 2.0 или включите авто-закрытие."
                    ),
                }
            except OSError as e:
                return None, {
                    "ok": False,
                    "changed": False,
                    "status": "error",
                    "message": f"Ошибка патча SSH Host Antigravity 2.0: {e}",
                }
        return None, {
            "ok": False,
            "changed": False,
            "status": "locked",
            "message": "Файлы SSH Host заняты запущенным Antigravity 2.0.",
        }

    all_desc = " + ".join(f"{g.desc} @ 0x{o:x}" for _k, o, g in matches)
    if overall == "patched" and not force:
        ssh_res, ssh_err = _try_patch_ssh()
        if ssh_err is not None:
            return ssh_err
        if ssh_res.get("changed"):
            if sys.platform == "darwin" and not resign_macos_bundle(path):
                rolled_back = False
                try:
                    rolled_back = bool(restore_ag2_ssh_remote(path))
                    resign_macos_bundle(path)
                except Exception:
                    pass
                invalidate_scan_cache(path)
                rb_note = (
                    "выполнен автоматический откат SSH Host из бэкапа."
                    if rolled_back
                    else "не удалось откатить SSH Host автоматически — проверьте резервную копию."
                )
                return {
                    "ok": False,
                    "changed": False,
                    "rolled_back": rolled_back,
                    "status": "error",
                    "message": f"Ошибка переподписи codesign на macOS — {rb_note}",
                }
            invalidate_scan_cache(path)
            restart_required = bool(is_target_app_running("manager"))
            restart_note = " Перезапустите Antigravity 2.0 для активации SSH-хоста." if restart_required else ""
            return {
                "ok": True,
                "changed": True,
                "ssh_changed": True,
                "restart_required": restart_required,
                "status": "patched",
                "message": f"Antigravity 2.0 + SSH Host пропатчены ({all_desc}).{restart_note}",
                "details": [f"{g.desc} @ 0x{o:x}" for _k, o, g in matches] + [ssh_res.get("detail") or "SSH Host"],
            }
        ssh_suffix = " + SSH Host" if ssh_res.get("applicable") else ""
        return {
            "ok": True,
            "changed": False,
            "ssh_changed": False,
            "restart_required": False,
            "status": "patched",
            "message": f"Antigravity 2.0 уже пропатчен ({all_desc}{ssh_suffix}).",
            "details": [f"{g.desc} @ 0x{o:x}" for _k, o, g in matches],
        }

    all_unpatched = all(k == "unpatched" for k, _, _ in matches)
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
                if all_unpatched:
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
                        overall, primary_kind, matches = _resolve_manager_gates_multiarch(d)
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
                ssh_res, ssh_err = _try_patch_ssh()
                if ssh_err is not None:
                    return ssh_err
                if ssh_res.get("changed"):
                    if sys.platform == "darwin" and not resign_macos_bundle(path):
                        rolled_back = False
                        try:
                            rolled_back = bool(restore_ag2_ssh_remote(path))
                            resign_macos_bundle(path)
                        except Exception:
                            pass
                        invalidate_scan_cache(path)
                        rb_note = (
                            "выполнен автоматический откат SSH Host из бэкапа."
                            if rolled_back
                            else "не удалось откатить SSH Host автоматически — проверьте резервную копию."
                        )
                        return {
                            "ok": False,
                            "changed": False,
                            "rolled_back": rolled_back,
                            "status": "error",
                            "message": f"Ошибка переподписи codesign на macOS — {rb_note}",
                        }
                    invalidate_scan_cache(path)
                    restart_required = bool(is_target_app_running("manager"))
                    restart_note = " Перезапустите Antigravity 2.0 для активации SSH-хоста." if restart_required else ""
                    return {
                        "ok": True,
                        "changed": True,
                        "ssh_changed": True,
                        "restart_required": restart_required,
                        "status": "patched",
                        "message": f"Antigravity 2.0 + SSH Host пропатчены ({all_desc}).{restart_note}",
                        "details": [f"{g.desc} @ 0x{o:x}" for _k, o, g in matches] + [ssh_res.get("detail") or "SSH Host"],
                    }
                ssh_suffix = " + SSH Host" if ssh_res.get("applicable") else ""
                return {
                    "ok": True,
                    "changed": False,
                    "ssh_changed": False,
                    "restart_required": False,
                    "status": "patched",
                    "message": f"Antigravity 2.0 уже пропатчен ({all_desc}{ssh_suffix}).",
                    "details": [f"{g.desc} @ 0x{o:x}" for _k, o, g in matches],
                }
            all_unpatched = all(k == "unpatched" for k, _, _ in matches)
            patches_to_write = [(o, g) for _k, o, g in matches] if force else [(o, g) for k, o, g in matches if k == "unpatched"]

        try:
            # Перезаписываем/создаём .agybak ТОЛЬКО когда все найденные гейты ещё чистые (all_unpatched),
            # чтобы никогда не затереть эталонный бэкап частично или полностью пропатченным бинарём.
            if all_unpatched:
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

    ssh_res, ssh_err = _try_patch_ssh()
    if ssh_err is not None:
        # language_server уже пропатчен, но на macOS нужно корректно переподписать бинарь/бандл
        if sys.platform == "darwin":
            resign_macos_binary(path)
            resign_macos_bundle(path)
        invalidate_scan_cache(path)
        return ssh_err

    ssh_changed = bool(ssh_res.get("changed"))
    # На macOS сначала переподписываем сам вложенный Mach-O бинарь, и затем внешний .app-бандл ровно один раз
    # (уже после патча app.asar / Info.plist SSH Host).
    sig_bin_ok = resign_macos_binary(path)
    sig_app_ok = resign_macos_bundle(path)
    if sys.platform == "darwin" and (not sig_bin_ok or not sig_app_ok):
        bak = path + MGR_BAK_EXT
        rolled_back = False
        if os.path.isfile(bak):
            try:
                _restore_file_from_backup(bak, path)
                rolled_back = True
            except Exception:
                pass
        if ssh_changed:
            try:
                restore_ag2_ssh_remote(path)
            except Exception:
                pass
        if rolled_back or ssh_changed:
            try:
                resign_macos_bundle(path)
            except Exception:
                pass
        invalidate_scan_cache(path)
        rb_note = (
            "выполнен автоматический откат бинаря из бэкапа."
            if rolled_back
            else "автоматический откат не выполнен (нет бэкапа или ошибка записи)."
        )
        return {
            "ok": False,
            "changed": False,
            "rolled_back": rolled_back,
            "status": "error",
            "message": f"Ошибка переподписи codesign на macOS — {rb_note}",
        }

    invalidate_scan_cache(path)
    hash_after = file_hash(path) if compute_hash else ""
    applied_desc = " + ".join(f"{g.desc} @ 0x{o:x}" for o, g in patches_to_write)
    ssh_note = f" + {ssh_res.get('detail') or 'SSH Host'}" if ssh_changed else ""
    swap_note = ", горячая замена + перезапуск language_server" if hot_swapped else ""
    restart_required = bool(ssh_changed and is_target_app_running("manager"))
    restart_note = " Перезапустите Antigravity 2.0 для активации SSH-хоста." if restart_required else ""
    details = [f"{g.desc} @ 0x{o:x}" for o, g in patches_to_write]
    if ssh_changed:
        details.append(ssh_res.get("detail") or "SSH Host")
    return {
        "ok": True,
        "changed": True,
        "hot_swapped": hot_swapped,
        "ssh_changed": ssh_changed,
        "restart_required": restart_required,
        "status": "patched",
        "message": f"Antigravity 2.0 успешно пропатчен ({applied_desc}{ssh_note}{swap_note}).{restart_note}",
        "details": details,
        "hash_before": hash_before,
        "hash_after": hash_after,
    }


def _patch_ide_single_main_js(path, force=False, auto_close=False):
    """Патчит один файл out/main.js Antigravity IDE (`isGoogleInternal -> true`)."""
    try:
        with open(path, "r", encoding="utf-8") as f:
            content = f.read()
    except Exception as e:
        return {"ok": False, "changed": False, "status": "error", "message": f"Ошибка чтения {os.path.basename(path)}: {e}"}

    already = is_ide_patched(content)
    if already and not force:
        return {
            "ok": True,
            "changed": False,
            "status": "patched",
            "message": "main.js уже пропатчен.",
            "details": ["isGoogleInternal -> true (уже пропатчен)"],
        }

    new_content, results = apply_ide_patches(content)
    if not any(r.get("Applied") for r in results):
        return {
            "ok": False,
            "changed": False,
            "status": "unknown",
            "message": f"Паттерн isGoogleInternal не найден в {path}.",
        }

    if new_content == content:
        return {
            "ok": True,
            "changed": False,
            "status": "patched",
            "message": "main.js уже пропатчен.",
            "details": [f"{r['Name']}: {r['Detail']}" for r in results],
        }

    try:
        if not already:
            _backup_if_needed(path, ".bak")
    except Exception as e:
        return {"ok": False, "changed": False, "status": "error", "message": f"Ошибка бэкапа: {e}"}

    closed_on_retry = False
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
                    terminate_processes(["Antigravity IDE", "antigravity-ide"])
                    closed_on_retry = True
                    time.sleep(1.5)
                    continue
            return {"ok": False, "changed": False, "status": "error", "message": f"Нет доступа на запись: {e}"}
        except Exception as e:
            return {"ok": False, "changed": False, "status": "error", "message": f"Ошибка записи: {e}"}

    invalidate_scan_cache(path)
    return {
        "ok": True,
        "changed": True,
        "closed_on_retry": closed_on_retry,
        "status": "patched",
        "message": "main.js пропатчен.",
        "details": [f"{r['Name']}: {r['Detail']}" for r in results],
    }


def _patch_extension_js_file(js_path):
    """Патчит один файл extensions/agy/vscode/extension.js (V3: защита от SHA-512 + pre-spawn agy, или legacy).

    Никогда не перезаписывает чистый `.vscodebak` файлом с устаревшими маркерами DePatch (например, V2 -> V3).
    """
    try:
        with open(js_path, "r", encoding="utf-8") as f:
            content = f.read()
    except Exception as e:
        return {"ok": False, "changed": False, "status": "error", "message": f"Ошибка чтения extension.js: {e}"}

    had_marker = has_vscode_depatch_marker(content)
    bak_path = js_path + VSCODE_BAK_EXT
    base_content = content
    if os.path.isfile(bak_path):
        try:
            with open(bak_path, "r", encoding="utf-8") as f:
                bak_txt = f.read()
            if has_vscode_depatch_marker(bak_txt):
                # Если устаревший фоновый --guard ранее перезаписал .vscodebak патченым файлом — очищаем бэкап
                cleaned_bak = strip_legacy_depatch_markers(bak_txt)
                if cleaned_bak != bak_txt and not has_vscode_depatch_marker(cleaned_bak):
                    _write_text_atomic(bak_path, cleaned_bak)
                    bak_txt = cleaned_bak
            if had_marker and not is_vscode_patched(content) and not has_vscode_depatch_marker(bak_txt):
                base_content = bak_txt
        except Exception:
            pass

    new_content, s1 = _vs_apply_part1(base_content)
    new_content, s2 = _vs_apply_part2(new_content)
    if s1 == "not-found" and s2 == "not-found":
        return {"ok": False, "changed": False, "status": "unknown", "message": "Паттерны не найдены в extension.js."}

    changed = new_content != content
    if changed:
        try:
            if not had_marker:
                _backup_if_needed(js_path, VSCODE_BAK_EXT)
            _write_text_atomic(js_path, new_content)
            invalidate_scan_cache(js_path)
        except Exception as e:
            return {"ok": False, "changed": False, "status": "error", "message": f"Ошибка записи extension.js: {e}"}

    return {"ok": True, "changed": changed, "status": "patched", "s1": s1, "s2": s2}


def _patch_remote_bootstrap_file(js_path):
    """Патчит bootstrap-скрипт antigravity-remote-openssh / antigravity-remote-wsl для автопатча удалённых серверов."""
    try:
        with open(js_path, "r", encoding="utf-8") as f:
            content = f.read()
    except Exception as e:
        return {"ok": False, "changed": False, "status": "error", "message": f"Ошибка чтения {os.path.basename(js_path)}: {e}"}

    had_marker = has_vscode_depatch_marker(content)
    bak_path = js_path + VSCODE_BAK_EXT
    base_content = content
    if had_marker and not is_remote_bootstrap_patched(content) and os.path.isfile(bak_path):
        try:
            with open(bak_path, "r", encoding="utf-8") as f:
                bak_txt = f.read()
            if not has_vscode_depatch_marker(bak_txt):
                base_content = bak_txt
        except Exception:
            pass

    new_content, st = patch_remote_bootstrap_js(base_content)
    if st == "not-found":
        return {"ok": True, "changed": False, "status": "skipped", "message": "Якорь bootstrap-скрипта не найден (пропущено)."}

    changed = new_content != content
    if changed:
        try:
            if not had_marker:
                _backup_if_needed(js_path, VSCODE_BAK_EXT)
            _write_text_atomic(js_path, new_content)
            invalidate_scan_cache(js_path)
        except Exception as e:
            return {"ok": False, "changed": False, "status": "error", "message": f"Ошибка записи {os.path.basename(js_path)}: {e}"}

    return {"ok": True, "changed": changed, "status": "patched", "detail": st}


def _patch_ide_companions(main_js_path, force=False, auto_close=False):
    """Обрабатывает сопутствующие компоненты Antigravity IDE v2.8+/v2.9+:
    1) предзагруженное обновление InnoSetup (`_/resources/app/out/main.js`, `extensions/agy`, `SSH/WSL`),
    2) встроенное расширение `resources/app/extensions/agy/vscode/extension.js` (V3 + pre-spawn agy),
    3) встроенные расширения `antigravity-remote-openssh` и `antigravity-remote-wsl` (автопатч удалённого сервера),
    4) бинарь `~/.gemini/bin/agy[.exe]` (ТОЛЬКО если IDE уже скачала его на диск; ничего лишнего не скачиваем).
    """
    comp = find_ide_companion_files(main_js_path)
    details = []
    any_changed = False
    ok_all = True

    staged_main = comp.get("staged_main_js", "")
    if staged_main:
        sm_res = _patch_ide_single_main_js(staged_main, force=force, auto_close=auto_close)
        if sm_res.get("changed"):
            any_changed = True
            details.append("staged _/out/main.js: пропатчен заранее до перезапуска IDE")
        elif sm_res.get("ok"):
            details.append("staged _/out/main.js: уже пропатчен")
        else:
            details.append(f"staged _/out/main.js: {sm_res.get('message', 'ошибка')}")

    builtin_agy_js = comp.get("builtin_agy_js", "")
    staged_agy_js = comp.get("staged_agy_js", "")
    has_remote_patched = False

    if builtin_agy_js:
        b_res = _patch_extension_js_file(builtin_agy_js)
        if b_res.get("changed"):
            any_changed = True
            details.append("extensions/agy/vscode/extension.js: V3 (защита SHA-512 + pre-spawn agy) применён")
        elif b_res.get("ok"):
            details.append("extensions/agy/vscode/extension.js: уже защищён (V3)")
        else:
            ok_all = False
            details.append(f"extensions/agy/vscode/extension.js: {b_res.get('message', 'ошибка')}")

    if staged_agy_js:
        sa_res = _patch_extension_js_file(staged_agy_js)
        if sa_res.get("changed"):
            any_changed = True
            details.append("staged _/extensions/agy: защита V3 применена")
        elif sa_res.get("ok"):
            details.append("staged _/extensions/agy: уже защищён")
        else:
            ok_all = False
            details.append(f"staged _/extensions/agy: {sa_res.get('message', 'ошибка')}")

    for r_key, r_label in (
        ("builtin_openssh_js", "extensions/antigravity-remote-openssh"),
        ("builtin_wsl_js", "extensions/antigravity-remote-wsl"),
        ("staged_openssh_js", "staged _/antigravity-remote-openssh"),
        ("staged_wsl_js", "staged _/antigravity-remote-wsl"),
    ):
        r_path = comp.get(r_key, "")
        if not r_path:
            continue
        r_res = _patch_remote_bootstrap_file(r_path)
        if r_res.get("status") == "patched":
            has_remote_patched = True
        if r_res.get("changed"):
            any_changed = True
            details.append(f"{r_label}: автопатч удалённого сервера (SSH/WSL) применён")
        elif r_res.get("ok"):
            if r_res.get("status") == "patched":
                details.append(f"{r_label}: уже защищён")
        else:
            ok_all = False
            details.append(f"{r_label}: {r_res.get('message', 'ошибка')}")

    if builtin_agy_js:
        agy_bin = find_gemini_antigravity_binary()
        if agy_bin and os.path.isfile(agy_bin):
            agy_res = _patch_agy_core(agy_bin, force=force, auto_close=auto_close, copy_user_bin=False)
            if agy_res.get("changed"):
                any_changed = True
            details.append(f"~/.gemini/bin/agy (--hub): {agy_res.get('message', '')}")
            if not agy_res.get("ok"):
                ok_all = False

    return {
        "ok": ok_all,
        "changed": any_changed,
        "details": details,
        "has_builtin_agy": bool(builtin_agy_js),
        "has_remote_patched": has_remote_patched,
    }


def _restore_ide_companions(main_js_path):
    """Откатывает встроенные расширения (agy, SSH/WSL Remote) и staged-файлы Antigravity IDE из бэкапов."""
    msgs = []
    comp = find_ide_companion_files(main_js_path)

    def _restore_one(target_path, bak_ext):
        if not target_path or not os.path.isfile(target_path):
            return
        bak = target_path + bak_ext
        if not os.path.isfile(bak):
            return
        try:
            _restore_file_from_backup(bak, target_path)
            invalidate_scan_cache(target_path)
            msgs.append(f"Восстановлен {os.path.basename(target_path)}")
        except Exception as e:
            msgs.append(f"Ошибка отката {os.path.basename(target_path)}: {e}")

    _restore_one(comp.get("builtin_agy_js", ""), VSCODE_BAK_EXT)
    _restore_one(comp.get("builtin_openssh_js", ""), VSCODE_BAK_EXT)
    _restore_one(comp.get("builtin_wsl_js", ""), VSCODE_BAK_EXT)
    _restore_one(comp.get("staged_main_js", ""), ".bak")
    _restore_one(comp.get("staged_agy_js", ""), VSCODE_BAK_EXT)
    _restore_one(comp.get("staged_openssh_js", ""), VSCODE_BAK_EXT)
    _restore_one(comp.get("staged_wsl_js", ""), VSCODE_BAK_EXT)

    # Откатываем ~/.gemini/bin/agy только если agy и vscode не стоят отдельно под защитой Update Guard
    protected = set(get_protected_targets() or [])
    if "agy" not in protected and "vscode" not in protected:
        agy_bin = find_gemini_antigravity_binary()
        if agy_bin and os.path.isfile(agy_bin + AGY_BAK_EXT):
            _restore_one(agy_bin, AGY_BAK_EXT)
            resign_macos_binary(agy_bin)
    return msgs


def _clear_ide_v8_caches():
    cleared = 0
    for c in _ide_cache_dirs():
        try:
            if os.path.isdir(c):
                shutil.rmtree(c, ignore_errors=True)
                cleared += 1
        except Exception:
            pass
    return cleared


def _patch_ide_core(path, force=False, auto_close=False):
    if not path or not os.path.isfile(path):
        return {"ok": False, "changed": False, "status": "not_found", "message": "Файл main.js (Antigravity IDE) не найден."}

    hash_before = file_hash(path)
    main_res = _patch_ide_single_main_js(path, force=force, auto_close=auto_close)
    if not main_res.get("ok"):
        return main_res

    comp_res = _patch_ide_companions(path, force=force, auto_close=auto_close)
    any_changed = bool(main_res.get("changed") or comp_res.get("changed"))

    closed_for_restart = False
    cleared = 0
    if any_changed or force:
        if auto_close:
            if is_target_app_running("ide"):
                close_res = close_target_app("ide", target_path=path)
                closed_for_restart = bool(close_res.get("closed") if isinstance(close_res, dict) else close_res)
            elif main_res.get("closed_on_retry"):
                closed_for_restart = True
        cleared = _clear_ide_v8_caches()
        if not resign_macos_bundle(path) and sys.platform == "darwin":
            rolled_back = False
            bak = path + ".bak"
            if os.path.isfile(bak):
                try:
                    _restore_file_from_backup(bak, path)
                    invalidate_scan_cache(path)
                    rolled_back = True
                except Exception:
                    pass
            _restore_ide_companions(path)
            rb_note = (
                "выполнен автоматический откат IDE из бэкапа."
                if rolled_back
                else "автоматический откат main.js не выполнен (нет бэкапа или ошибка записи)."
            )
            return {
                "ok": False,
                "changed": False,
                "closed_for_restart": closed_for_restart,
                "rolled_back": rolled_back,
                "status": "error",
                "message": f"Ошибка переподписи codesign на macOS — {rb_note}",
            }

    hash_after = file_hash(path)
    details = list(main_res.get("details") or []) + list(comp_res.get("details") or [])
    if closed_for_restart:
        details.append("Antigravity IDE закрыт перед очисткой V8-кэша для перезапуска")
    if cleared:
        details.append(f"Очищено папок кэша IDE: {cleared}")

    if not comp_res.get("ok"):
        return {
            "ok": False,
            "changed": any_changed,
            "closed_for_restart": closed_for_restart,
            "status": "error",
            "message": "main.js обработан, но не удалось пропатчить встроенные компоненты Antigravity IDE v2.8+.",
            "details": details,
            "hash_before": hash_before,
            "hash_after": hash_after,
        }

    if any_changed:
        if comp_res.get("has_builtin_agy") and comp_res.get("has_remote_patched"):
            msg = "Antigravity IDE успешно пропатчен (main.js + extensions/agy + SSH/WSL Remote), кэш очищен."
        elif comp_res.get("has_builtin_agy"):
            msg = "Antigravity IDE успешно пропатчен (main.js + extensions/agy), кэш очищен."
        else:
            msg = "Antigravity IDE успешно пропатчен, кэш очищен."
    else:
        msg = "Antigravity IDE уже пропатчен."

    return {
        "ok": True,
        "changed": any_changed,
        "closed_for_restart": closed_for_restart,
        "status": "patched",
        "message": msg,
        "details": details,
        "hash_before": hash_before,
        "hash_after": hash_after,
    }


def _patch_agy_core(path, force=False, auto_close=False, copy_user_bin=True):
    if not path or not os.path.isfile(path):
        return {"ok": False, "changed": False, "status": "not_found", "message": "Бинарь agy не найден."}

    # Сначала сканируем в read-only режиме, чтобы не закрывать запущенный agy, если он уже пропатчен
    try:
        with _agy_mapped(path) as d:
            try:
                overall, matches = _resolve_agy_gates_multiarch(d)
            except LookupError as e:
                return {"ok": False, "changed": False, "status": "unknown", "message": f"agy: {e}"}
    except OSError as e:
        return {"ok": False, "changed": False, "status": "error", "message": f"Ошибка чтения: {e}"}

    if overall == "patched" and not force:
        return {
            "ok": True,
            "changed": False,
            "status": "patched",
            "message": "Antigravity CLI (agy) уже пропатчен (CLI + --hub).",
            "details": [f"{g.desc} @ 0x{off:x}" for _k, off, g in matches],
        }

    all_unpatched = all(k == "unpatched" for k, _, _ in matches)
    patches = [(off, g) for _k, off, g in matches] if force else [(off, g) for k, off, g in matches if k == "unpatched"]
    if not patches:
        return {"ok": True, "changed": False, "status": "patched", "message": "Патч уже применён."}

    cleanup_stale_swap_files(path)
    hash_before = file_hash(path)
    hot_swapped = False
    proc_name = os.path.basename(path)

    for attempt in range(2):
        locked = is_agy_locked(path)
        if locked and os.name == "nt":
            # Горячая NTFS-замена запущенного agy.exe (--hub): IDE/VS Code сам перезапустит agy --hub (AUTO_RECOVER_MAX_ATTEMPTS=3)
            try:
                if all_unpatched:
                    _backup_if_needed(path, AGY_BAK_EXT)
                old_swap = _swap_locked_windows_binary(path, patches)
                hot_swapped = True
                mark_hotswap_restart()
                terminate_processes([proc_name])
                _remove_old_swap_with_wait(old_swap, max_wait=2.0)
                break
            except Exception:
                if attempt == 0 and auto_close:
                    terminate_processes([proc_name, "agy"])
                    time.sleep(1.5)
                    continue
                return {
                    "ok": False,
                    "changed": False,
                    "status": "locked",
                    "message": "Бинарь agy занят запущенным процессом.",
                }
        elif locked:
            if attempt == 0 and auto_close:
                terminate_processes([proc_name, "agy"])
                time.sleep(1.5)
                continue
            return {
                "ok": False,
                "changed": False,
                "status": "locked",
                "message": "Бинарь agy занят запущенным процессом.",
            }

        if attempt > 0:
            try:
                with _agy_mapped(path) as d:
                    try:
                        overall, matches = _resolve_agy_gates_multiarch(d)
                    except LookupError as e:
                        return {"ok": False, "changed": False, "status": "unknown", "message": f"agy: {e}"}
            except OSError as e:
                return {"ok": False, "changed": False, "status": "error", "message": f"Ошибка чтения: {e}"}
            if overall == "patched" and not force:
                return {
                    "ok": True,
                    "changed": False,
                    "status": "patched",
                    "message": "Antigravity CLI (agy) уже пропатчен (CLI + --hub).",
                    "details": [f"{g.desc} @ 0x{off:x}" for _k, off, g in matches],
                }
            all_unpatched = all(k == "unpatched" for k, _, _ in matches)
            patches = [(off, g) for _k, off, g in matches] if force else [(off, g) for k, off, g in matches if k == "unpatched"]
            if not patches:
                return {"ok": True, "changed": False, "status": "patched", "message": "Патч уже применён."}

        try:
            # Перезаписываем .agybak только если все гейты в текущем бинаре чистые (all_unpatched),
            # защищая чистый бэкап при до-патче частично обновлённого бинаря (например, v1.0.2 -> v1.0.3).
            if all_unpatched:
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
                if os.name == "nt":
                    try:
                        old_swap = _swap_locked_windows_binary(path, patches)
                        hot_swapped = True
                        mark_hotswap_restart()
                        terminate_processes([proc_name])
                        _remove_old_swap_with_wait(old_swap, max_wait=2.0)
                        break
                    except Exception:
                        pass
                if auto_close:
                    terminate_processes([proc_name, "agy"])
                    time.sleep(1.5)
                    continue
            return {"ok": False, "changed": False, "status": "error", "message": f"Нет доступа на запись: {e}"}
        except Exception as e:
            return {"ok": False, "changed": False, "status": "error", "message": f"Ошибка записи: {e}"}

    sig_bin_ok = resign_macos_binary(path)
    sig_app_ok = resign_macos_bundle(path)
    if sys.platform == "darwin" and (not sig_bin_ok or not sig_app_ok):
        bak = path + AGY_BAK_EXT
        rolled_back = False
        if os.path.isfile(bak):
            try:
                _restore_file_from_backup(bak, path)
                resign_macos_bundle(path)
                rolled_back = True
            except Exception:
                pass
        invalidate_scan_cache(path)
        rb_note = (
            "выполнен автоматический откат agy из бэкапа."
            if rolled_back
            else "автоматический откат не выполнен (нет бэкапа или ошибка записи)."
        )
        return {
            "ok": False,
            "changed": False,
            "rolled_back": rolled_back,
            "status": "error",
            "message": f"Ошибка переподписи codesign на macOS — {rb_note}",
        }

    invalidate_scan_cache(path)
    if copy_user_bin and os.name == "posix":
        _copy_to_user_bin(path)
    hash_after = file_hash(path)
    swap_note = ", горячая замена + перезапуск agy" if hot_swapped else ""
    return {
        "ok": True,
        "changed": True,
        "hot_swapped": hot_swapped,
        "status": "patched",
        "message": f"Бинарь {os.path.basename(path)} успешно пропатчен (гейтов: {len(patches)}{swap_note}).",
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
            "message": "Файл extension.js расширения Google Antigravity для VS Code / Remote Server не найден.",
        }

    hash_before = file_hash(js_path)
    primary_res = _patch_extension_js_file(js_path)
    if not primary_res.get("ok"):
        return primary_res

    js_changed = bool(primary_res.get("changed"))
    s1 = primary_res.get("s1", "already")
    s2 = primary_res.get("s2", "already")

    st_ru = {"applied": "применён", "already": "уже применён", "not-found": "не найден"}
    details = [
        f"extension.js Часть 1: {st_ru.get(s1, s1)}",
        f"extension.js Часть 2: {st_ru.get(s2, s2)}",
    ]

    # Дополнительно патчим все остальные установленные коммиты ~/.antigravity-ide-server/bin/* и VS Code
    extra_patched = 0
    for other_js in find_all_extension_js():
        if os.path.normcase(os.path.realpath(other_js)) == os.path.normcase(os.path.realpath(js_path)):
            continue
        ores = _patch_extension_js_file(other_js)
        if ores.get("ok") and ores.get("changed"):
            js_changed = True
            extra_patched += 1
    if extra_patched:
        details.append(f"Дополнительные копии extension.js (SSH-сервер / VS Code): пропатчено {extra_patched}")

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
        details.append(f"Бинарь {describe_gemini_binary_path()} ещё не скачан расширением (запустите расширение один раз).")

    hash_after = file_hash(js_path)
    return {
        "ok": True,
        "changed": bool(js_changed or agy_changed),
        "status": "patched",
        "message": "Расширение Antigravity для VS Code / SSH Server успешно пропатчено." if (js_changed or agy_changed) else "VS Code / SSH Server расширение уже пропатчено.",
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
    was_protected = False
    if target_id in TARGET_ORDER:
        was_protected = target_id in (get_protected_targets() or [])
        # Убираем цель из защиты ДО отката, чтобы Update Guard не перепатчил её обратно
        unmark_target_protected(target_id)
    paths = _resolve_target_paths({target_id: path} if path else None)

    def _finish(result):
        if target_id in TARGET_ORDER and was_protected and not result.get("ok"):
            mark_target_protected(target_id)
        return result

    def _restore_file(target_path, bak_ext, resign_bin=False, resign_app=False):
        if not target_path or not os.path.isfile(target_path):
            return {"ok": False, "changed": False, "message": "Целевой файл не найден."}
        bak = target_path + bak_ext
        if not os.path.isfile(bak):
            return {"ok": False, "changed": False, "message": f"Бэкап {os.path.basename(bak)} не найден."}
        hash_before = file_hash(target_path)
        try:
            _restore_file_from_backup(bak, target_path)
        except Exception as e:
            return {"ok": False, "changed": False, "message": f"Ошибка восстановления: {e}"}
        if resign_bin:
            resign_macos_binary(target_path)
        if resign_app:
            resign_macos_bundle(target_path)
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
        res = _restore_file(paths["manager"], MGR_BAK_EXT, resign_bin=True, resign_app=False)
        ssh_restored = False
        ssh_restore_err = ""
        try:
            ssh_restored = bool(restore_ag2_ssh_remote(paths["manager"]))
        except (PermissionError, OSError) as e:
            ssh_restore_err = str(e)
        if ssh_restored or res.get("ok"):
            resign_macos_bundle(paths["manager"])
            invalidate_scan_cache(paths["manager"])
        if ssh_restore_err:
            if res.get("ok"):
                res["ok"] = False
                res["message"] = (
                    f"{res['message']} Однако не удалось восстановить SSH Host: {ssh_restore_err}"
                )
            else:
                res["message"] = f"{res['message']} Ошибка восстановления SSH Host: {ssh_restore_err}"
            return _finish(res)
        if ssh_restored and not res.get("ok"):
            return _finish({
                "ok": True,
                "changed": True,
                "message": "SSH Host Antigravity 2.0 восстановлен из бэкапа.",
            })
        if ssh_restored:
            res["message"] = "Antigravity 2.0 (+ SSH Host) восстановлен из бэкапа."
        return _finish(res)
    if target_id == "ide":
        # Сначала откатываем main.js и вложенные расширения без промежуточной подписи, затем чистим V8-кэш и переподписываем .app один раз
        res = _restore_file(paths["ide"], ".bak", resign_app=False)
        comp_msgs = _restore_ide_companions(paths["ide"])
        if res.get("ok") or comp_msgs:
            _clear_ide_v8_caches()
            if paths["ide"]:
                resign_macos_bundle(paths["ide"])
        if comp_msgs:
            res["details"] = [res["message"]] + comp_msgs
        return _finish(res)
    if target_id == "agy":
        res = _restore_file(paths["agy"], AGY_BAK_EXT, resign_bin=True, resign_app=True)
        if res.get("ok") and os.name == "posix" and paths["agy"]:
            _copy_to_user_bin(paths["agy"])
        return _finish(res)
    if target_id == "vscode":
        res_js = _restore_file(paths["vscode"], VSCODE_BAK_EXT)
        extra_msgs = []
        if not path and paths["vscode"]:
            primary_norm = os.path.normcase(os.path.realpath(paths["vscode"]))
            for other_js in find_all_extension_js():
                if os.path.normcase(os.path.realpath(other_js)) == primary_norm:
                    continue
                if os.path.isfile(other_js + VSCODE_BAK_EXT):
                    ores = _restore_file(other_js, VSCODE_BAK_EXT)
                    if ores.get("ok"):
                        extra_msgs.append(ores["message"])
        protected = set(get_protected_targets() or [])
        if (
            "ide" not in protected
            and "agy" not in protected
            and paths["vscode_agy"]
            and os.path.isfile(paths["vscode_agy"] + AGY_BAK_EXT)
        ):
            res_bin = _restore_file(paths["vscode_agy"], AGY_BAK_EXT, resign_bin=True, resign_app=True)
            extra_msgs.append(res_bin["message"])
        if extra_msgs:
            res_js["details"] = [res_js["message"]] + extra_msgs
        return _finish(res_js)
    return _finish({"ok": False, "changed": False, "message": f"Неизвестная цель: {target_id}"})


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
                "closed_for_restart": False,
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
            "closed_for_restart": bool(r.get("closed_for_restart", False)),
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
            "ide": ("Antigravity IDE.exe",),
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
            return bool(_win32_find_pids_by_name(wanted))
        except Exception:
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


def close_target_app(target_id, target_path="", timeout=4.0):
    """Корректно закрывает целевое приложение Antigravity IDE без затрагивания Antigravity 2.0 (Antigravity.exe)."""
    if target_id != "ide":
        return {
            "ok": False,
            "closed": False,
            "was_running": False,
            "message": f"Авто-закрытие не поддерживается для цели '{target_id}'.",
        }

    total_timeout = max(0.5, float(timeout))
    if not is_target_app_running("ide"):
        return {
            "ok": True,
            "closed": False,
            "was_running": False,
            "message": "Antigravity IDE не запущен.",
        }

    t0 = time.monotonic()
    grace_sec = min(1.8, total_timeout)
    grace_steps = max(1, int(round(grace_sec / 0.15)))
    grace_deadline = t0 + grace_sec

    if os.name == "nt":
        image_names = ["Antigravity IDE.exe"]
        if target_path:
            exe_cand = find_target_app_executable("ide", target_path=target_path)
            if exe_cand:
                base_exe = ntpath.basename(exe_cand)
                low_base = base_exe.lower()
                # СТРОГАЯ ИЗОЛЯЦИЯ: НИКОГДА не закрываем Antigravity.exe (принадлежит Antigravity 2.0 / manager)!
                forbidden = {
                    "antigravity.exe",
                    "antigravity ide.exe",
                    "code.exe",
                    "explorer.exe",
                    "python.exe",
                    "pythonw.exe",
                }
                if (
                    low_base.endswith(".exe")
                    and low_base not in forbidden
                    and not low_base.startswith("depatch")
                ):
                    image_names.append(base_exe)

        no_win = getattr(subprocess, "CREATE_NO_WINDOW", 0x08000000)

        # 1. Мягкое закрытие без /F, чтобы Electron штатно сбросил состояние воркспейса на диск
        for img in image_names:
            try:
                subprocess.run(
                    ["taskkill", "/IM", img],
                    capture_output=True,
                    timeout=5,
                    creationflags=no_win,
                )
            except Exception:
                pass

        for _ in range(grace_steps):
            time.sleep(0.15)
            if not is_target_app_running("ide"):
                time.sleep(0.25)
                return {
                    "ok": True,
                    "closed": True,
                    "was_running": True,
                    "forced": False,
                    "message": "Antigravity IDE корректно закрыт.",
                }
            if time.monotonic() >= grace_deadline:
                break

        # 2. Принудительное завершение всего дерева Electron (/F /T),
        # чтобы дочерние процессы не удерживали SingletonLock и файлы V8 CachedData
        for img in image_names:
            try:
                subprocess.run(
                    ["taskkill", "/F", "/T", "/IM", img],
                    capture_output=True,
                    timeout=6,
                    creationflags=no_win,
                )
            except Exception:
                pass

        rem_sec = max(0.45, total_timeout - min(grace_sec, time.monotonic() - t0))
        force_steps = max(1, int(round(rem_sec / 0.15)))
        force_deadline = t0 + total_timeout
        exited = False
        for _ in range(force_steps):
            time.sleep(0.15)
            if not is_target_app_running("ide"):
                exited = True
                break
            if time.monotonic() >= force_deadline:
                break
        if not exited:
            exited = not is_target_app_running("ide")
        time.sleep(0.25)
        return {
            "ok": exited,
            "closed": exited,
            "was_running": True,
            "forced": True,
            "message": (
                "Antigravity IDE принудительно закрыт."
                if exited
                else "Не удалось дождаться завершения Antigravity IDE."
            ),
        }

    if sys.platform == "darwin":
        try:
            subprocess.run(
                ["osascript", "-e", 'tell application "Antigravity IDE" to quit'],
                capture_output=True,
                timeout=4,
            )
        except Exception:
            pass

        for _ in range(grace_steps):
            time.sleep(0.15)
            if not is_target_app_running("ide"):
                time.sleep(0.2)
                return {
                    "ok": True,
                    "closed": True,
                    "was_running": True,
                    "forced": False,
                    "message": "Antigravity IDE корректно закрыт.",
                }
            if time.monotonic() >= grace_deadline:
                break

        for exact_nm in ("Antigravity IDE", "antigravity-ide"):
            try:
                subprocess.run(["pkill", "-x", exact_nm], capture_output=True, timeout=4)
            except Exception:
                pass
    else:
        for exact_nm in ("antigravity-ide", "Antigravity IDE"):
            try:
                subprocess.run(["pkill", "-x", exact_nm], capture_output=True, timeout=4)
            except Exception:
                pass

        for _ in range(grace_steps):
            time.sleep(0.15)
            if not is_target_app_running("ide"):
                time.sleep(0.2)
                return {
                    "ok": True,
                    "closed": True,
                    "was_running": True,
                    "forced": False,
                    "message": "Antigravity IDE корректно закрыт.",
                }
            if time.monotonic() >= grace_deadline:
                break

        for exact_nm in ("antigravity-ide", "Antigravity IDE"):
            try:
                subprocess.run(["pkill", "-9", "-x", exact_nm], capture_output=True, timeout=4)
            except Exception:
                pass

    rem_sec = max(0.45, total_timeout - min(grace_sec, time.monotonic() - t0))
    force_steps = max(1, int(round(rem_sec / 0.15)))
    force_deadline = t0 + total_timeout
    exited = False
    for _ in range(force_steps):
        time.sleep(0.15)
        if not is_target_app_running("ide"):
            exited = True
            break
        if time.monotonic() >= force_deadline:
            break
    if not exited:
        exited = not is_target_app_running("ide")
    time.sleep(0.2)
    return {
        "ok": exited,
        "closed": exited,
        "was_running": True,
        "forced": True,
        "message": (
            "Antigravity IDE закрыт."
            if exited
            else "Не удалось дождаться завершения Antigravity IDE."
        ),
    }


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
                # explorer.exe запускает приложение с обычным Medium IL токеном пользователя, а не от имени админа.
                # На части конфигураций Windows 11 / UAC explorer.exe может молча проигнорировать запуск — проверяем старт процесса.
                try:
                    subprocess.Popen(
                        ["explorer.exe", app_path],
                        stdout=subprocess.DEVNULL,
                        stderr=subprocess.DEVNULL,
                    )
                    spawned = False
                    deadline = time.monotonic() + 2.0
                    for _ in range(10):
                        time.sleep(0.2)
                        if is_target_app_running(target_id):
                            spawned = True
                            break
                        if time.monotonic() >= deadline:
                            break
                    if spawned:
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
    "173.194.", "192.178.", "216.58.", "74.125.",
    "64.233.", "209.85.", "108.177.", "108.170.",
    "2607:f8b0:", "2a00:1450:", "2800:3f0:", "2404:6800:",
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
    return (
        s.startswith("127.")
        or s.startswith("::ffff:127.")
        or s in ("0.0.0.0", "::1", "::", "::ffff:0.0.0.0")
    )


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


def _probe_tls_handshake(sock, host, timeout=3.5):
    """Выполняет реальный TLS handshake поверх уже открытого TCP-сокета (ловит DPI/SNI таймауты).

    Пропускает обёртку только для mock-объектов в автотестах, не являющихся socket.socket.
    """
    if not isinstance(sock, socket.socket):
        return
    ctx = ssl.create_default_context()
    sock.settimeout(timeout)
    with ctx.wrap_socket(sock, server_hostname=host, do_handshake_on_connect=True):
        return


def _probe_single_host(host, timeout=3.5):
    """Проверяет DNS-резолв, TCP:443 и TLS handshake для одного хоста (выполняется параллельно в пуле)."""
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
        with socket.create_connection((host, 443), timeout=timeout) as sock:
            try:
                _probe_tls_handshake(sock, host, timeout=timeout)
            except (TimeoutError, socket.timeout) as te:
                return {
                    "host": host,
                    "state": "tls_fail",
                    "tls_timeout": True,
                    "ip": ip,
                    "loopback": is_loopback,
                    "detail": f"{host} ({ip}){proxy_tag}: TLS handshake timeout ({te})",
                }
            except (ssl.SSLError, OSError) as se:
                return {
                    "host": host,
                    "state": "tls_fail",
                    "tls_timeout": "timed out" in str(se).lower(),
                    "ip": ip,
                    "loopback": is_loopback,
                    "detail": f"{host} ({ip}){proxy_tag}: ошибка TLS handshake ({se})",
                }
            return {"host": host, "state": "ok", "ip": ip, "loopback": is_loopback, "detail": f"{host} ({ip}){proxy_tag}: OK"}
    except Exception as e:
        return {
            "host": host,
            "state": "tcp_fail",
            "ip": ip,
            "loopback": is_loopback,
            "detail": f"{host} ({ip}){proxy_tag}: нет соединения по TCP:443 ({e})",
        }


def _probe_google_api_geo(timeout=2.5):
    """Быстрая (<=2.5с) проверка региональной блокировки Google AI по текущему исходящему IP.

    Проверяет 301/302-редирект `https://notebooklm.google.com/` без следования за редиректами:
    - заблокированный регион (РФ/РБ и др.): `302 -> https://notebooklm.google/?location=unsupported` -> 'blocked';
    - поддерживаемый регион (VPN активен): `301 -> https://notebook.google.com/` или `accounts.google.com` -> 'ok';
    - любая неоднозначность/таймаут -> 'unknown' (без ложного 'ok').
    """
    import urllib.error
    import urllib.request

    class _NoRedirect(urllib.request.HTTPRedirectHandler):
        def redirect_request(self, req, fp, code, msg, headers, newurl):
            return None

    url = "https://notebooklm.google.com/"
    opener = urllib.request.build_opener(_NoRedirect)
    req = urllib.request.Request(url, headers={"User-Agent": f"DePatch/{VERSION}"})
    loc = ""
    body = ""
    try:
        with opener.open(req, timeout=max(0.8, min(float(timeout), 2.5))) as resp:
            loc = resp.headers.get("Location", "") if getattr(resp, "headers", None) else ""
            body = resp.read(1024).decode("utf-8", errors="replace")
    except urllib.error.HTTPError as e:
        try:
            loc = e.headers.get("Location", "") if getattr(e, "headers", None) else ""
            try:
                body = e.read(1024).decode("utf-8", errors="replace")
            except Exception:
                body = ""
        finally:
            try:
                e.close()
            except Exception:
                pass
    except Exception:
        return "unknown"

    low_loc = (loc or "").lower()
    low_body = (body or "").lower()
    if any(k in low_loc for k in ("location=unsupported", "available-regions", "available_regions", "region_not_supported", "unsupported")):
        return "blocked"
    if "user location is not supported" in low_body or "location=unsupported" in low_body:
        return "blocked"
    if any(k in low_loc for k in ("notebook.google.com", "accounts.google.com", "aistudio.google.com/welcome")):
        return "ok"
    return "unknown"


def check_network_diagnostics(timeout=3.5):
    """Быстрая параллельная диагностика DNS, файла hosts и TCP:443 для хостов Google Antigravity."""
    hosts = [
        "cloudcode-pa.googleapis.com",
        "daily-cloudcode-pa.googleapis.com",
        "generativelanguage.googleapis.com",
    ]
    dns_failed = []
    tcp_failed = []
    tls_failed = []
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
                elif r["state"] == "tls_fail":
                    tls_failed.append(r["host"])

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
            "tls_failed": tls_failed,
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
            "tls_failed": tls_failed,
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
            "tls_failed": tls_failed,
            "loopback_hijack": loopback_hijack,
            "dns_servers": dns_servers,
            "hosts_overrides": hosts_overrides,
            "suspected_proxy_dns": False,
            "message": (
                f"Нет TCP-соединения с {', '.join(tcp_failed)} (порт 443). "
                "Проверьте VPN / прокси или перезапустите Antigravity."
            ),
        }
    if tls_failed:
        return {
            "ok": False,
            "details": details,
            "resolved": resolved,
            "dns_failed": [],
            "tcp_failed": [],
            "tls_failed": tls_failed,
            "loopback_hijack": loopback_hijack,
            "dns_servers": dns_servers,
            "hosts_overrides": hosts_overrides,
            "suspected_proxy_dns": False,
            "message": (
                f"TCP:443 доступен, но зависает или рвётся TLS handshake до {', '.join(tls_failed)} "
                "(возможна блокировка SNI/DPI провайдером, проблема VPN или MTU). "
                "Включите/переподключите VPN для *.googleapis.com или смените протокол VPN."
            ),
        }
    geo_state = _probe_google_api_geo(timeout=min(timeout, 2.5))
    if geo_state == "blocked":
        details.append("Регион IP для Google AI API: ЗАБЛОКИРОВАН (User location is not supported — включите VPN или маршрутизацию *.googleapis.com)")
        return {
            "ok": False,
            "details": details,
            "resolved": resolved,
            "dns_failed": [],
            "tcp_failed": [],
            "tls_failed": [],
            "loopback_hijack": [],
            "dns_servers": dns_servers,
            "hosts_overrides": hosts_overrides,
            "suspected_proxy_dns": False,
            "geo_blocked": True,
            "message": (
                "Google AI API блокирует текущий IP по региону (User location is not supported). "
                "TCP:443 доступен, но VPN выключен или не маршрутизирует домены *.googleapis.com."
            ),
        }
    if geo_state == "ok":
        details.append("Регион IP для Google AI API: OK (поддерживаемый регион / VPN активен)")
    else:
        details.append("Регион IP для Google AI API: не удалось определить (таймаут или нестандартный ответ)")

    return {
        "ok": True,
        "details": details,
        "resolved": resolved,
        "dns_failed": [],
        "tcp_failed": [],
        "tls_failed": [],
        "loopback_hijack": [],
        "dns_servers": dns_servers,
        "hosts_overrides": hosts_overrides,
        "suspected_proxy_dns": False,
        "geo_blocked": False,
        "message": "Сеть и DNS в порядке: все серверы Google Antigravity доступны.",
    }


def _dns_backup_path():
    return _network_mod.dns_backup_path(get_state_dir())


def _hosts_backup_path():
    return _network_mod.hosts_backup_path(get_state_dir())


def has_dns_fix_backup():
    """Возвращает True, если сохранена резервная копия DNS или hosts для отката."""
    return _network_mod.has_dns_fix_backup(get_state_dir())


def _default_hosts_path():
    return _network_mod.default_hosts_path()


def _flush_dns_cache():
    return _network_mod.flush_dns_cache()


def _comment_hosts_google_overrides(hosts_path=None, backup_path=None):
    return _network_mod.comment_hosts_google_overrides(
        hosts_path=hosts_path,
        backup_path=backup_path,
        state_dir=get_state_dir(),
    )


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
    return _network_mod.save_dns_backup(get_state_dir(), payload)


def repair_network_dns(prefer_dns=("1.1.1.1", "8.8.8.8"), restart_ls=True):
    """Безопасное поэтапное исправление сбоя DNS для Google Antigravity (с бэкапом и автооткатом при неудаче)."""
    return _network_mod.repair_network_dns(
        state_dir_fn=get_state_dir,
        check_fn=check_network_diagnostics,
        is_running_fn=is_target_app_running,
        mark_hotswap_fn=mark_hotswap_restart,
        comment_hosts_fn=_comment_hosts_google_overrides,
        flush_fn=_flush_dns_cache,
        snapshot_dns_fn=_snapshot_windows_active_dns,
        apply_dns_fn=_apply_windows_dns,
        restore_dns_fn=_restore_windows_dns,
        terminate_fn=terminate_processes,
        is_admin_fn=is_admin,
        prefer_dns=prefer_dns,
        restart_ls=restart_ls,
    )


def restore_network_dns():
    """Возвращает сохранённые настройки DNS и файла hosts из резервной копии DePatch."""
    return _network_mod.restore_network_dns(
        get_state_dir(),
        restore_dns_fn=_restore_windows_dns,
        flush_fn=_flush_dns_cache,
        hosts_path_fn=_default_hosts_path,
        is_admin_fn=is_admin,
    )
