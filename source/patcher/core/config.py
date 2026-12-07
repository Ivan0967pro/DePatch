"""Единое потоко- и межпроцессно-безопасное хранилище конфигурации ~/.depatch/config.json."""

import contextlib
import json
import os
import threading
import time

from patcher.utils.file import fix_posix_permissions

try:
    import msvcrt
except ImportError:
    msvcrt = None

try:
    import fcntl
except ImportError:
    fcntl = None

_CONFIG_IO_LOCK = threading.RLock()
_THREAD_LOCK_DEPTH = threading.local()


def atomic_write_small_text(path, content):
    """Атомарно записывает небольшой служебный файл (PID / IPC-сигнал / конфиг) без окна пустого файла."""
    parent = os.path.dirname(os.path.abspath(path))
    os.makedirs(parent, exist_ok=True)
    stamp = f"{os.getpid()}.{threading.get_ident()}"
    tmp = f"{path}.{stamp}.tmp"
    try:
        with open(tmp, "w", encoding="utf-8", newline="\n") as f:
            f.write(content)
            f.flush()
            try:
                os.fsync(f.fileno())
            except OSError:
                pass
        for attempt in range(4):
            try:
                os.replace(tmp, path)
                tmp = ""
                break
            except PermissionError:
                if attempt == 3:
                    raise
                time.sleep(0.015 * (attempt + 1))
        fix_posix_permissions(path)
        return True
    except OSError:
        return False
    finally:
        if tmp and os.path.isfile(tmp):
            try:
                os.remove(tmp)
            except OSError:
                pass


def default_config_dict():
    return {
        "paths": {},
        "guard_interval_sec": 3,
        "guard_opt_out": False,
        "monitor_opt_out": False,
        "auto_launch_after_patch": True,
    }


def normalize_config_dict(data):
    base = default_config_dict()
    if not isinstance(data, dict):
        return base
    out = dict(data)
    if not isinstance(out.get("paths"), dict):
        out["paths"] = {}
    else:
        out["paths"] = dict(out["paths"])
    out.setdefault("guard_interval_sec", 3)
    out.setdefault("guard_opt_out", False)
    out.setdefault("monitor_opt_out", False)
    out.setdefault("auto_launch_after_patch", True)
    return out


@contextlib.contextmanager
def interprocess_config_lock(state_dir):
    """Реентерабельная внутри потока межпроцессная блокировка config.json (GUI + Update Guard)."""
    norm_key = os.path.normcase(os.path.abspath(state_dir)) if state_dir else ""
    with _CONFIG_IO_LOCK:
        depths = getattr(_THREAD_LOCK_DEPTH, "depths", None)
        if depths is None:
            depths = {}
            _THREAD_LOCK_DEPTH.depths = depths
        cur_depth = depths.get(norm_key, 0)
        if cur_depth > 0:
            depths[norm_key] = cur_depth + 1
            try:
                yield
            finally:
                depths[norm_key] = cur_depth
            return

        lock_file = None
        locked = False
        depths[norm_key] = 1
        try:
            try:
                os.makedirs(state_dir, exist_ok=True)
                lock_path = os.path.join(state_dir, "config.lock")
                lock_file = open(lock_path, "a+b")
                fix_posix_permissions(lock_path)
                if os.name == "nt" and msvcrt is not None:
                    lock_file.seek(0)
                    if os.path.getsize(lock_path) == 0:
                        lock_file.write(b"1")
                        lock_file.flush()
                    for attempt in range(20):
                        try:
                            lock_file.seek(0)
                            msvcrt.locking(lock_file.fileno(), msvcrt.LK_NBLCK, 1)
                            locked = True
                            break
                        except OSError:
                            if attempt < 19:
                                time.sleep(0.015)
                elif os.name != "nt" and fcntl is not None:
                    fcntl.flock(lock_file.fileno(), fcntl.LOCK_EX)
                    locked = True
            except OSError:
                pass
            yield
        finally:
            depths.pop(norm_key, None)
            if lock_file is not None:
                if locked:
                    try:
                        if os.name == "nt" and msvcrt is not None:
                            lock_file.seek(0)
                            msvcrt.locking(lock_file.fileno(), msvcrt.LK_UNLCK, 1)
                        elif os.name != "nt" and fcntl is not None:
                            fcntl.flock(lock_file.fileno(), fcntl.LOCK_UN)
                    except OSError:
                        pass
                try:
                    lock_file.close()
                except OSError:
                    pass


def load_config_from_dir(state_dir):
    """Читает config.json из state_dir с защитой от гонок и восстановлением из .bak."""
    p = os.path.join(state_dir, "config.json")
    bak = f"{p}.bak"
    with interprocess_config_lock(state_dir):
        if not os.path.isfile(p) and not os.path.isfile(bak):
            return default_config_dict()

        for attempt in range(3):
            if not os.path.isfile(p):
                break
            try:
                with open(p, "r", encoding="utf-8") as f:
                    raw = f.read()
                if not raw.strip():
                    raise ValueError("empty config.json")
                data = json.loads(raw)
                if isinstance(data, dict):
                    return normalize_config_dict(data)
                raise ValueError("config root is not a JSON object")
            except PermissionError:
                if attempt < 2:
                    time.sleep(0.015 * (attempt + 1))
                    continue
            except Exception:
                if attempt == 0:
                    time.sleep(0.01)
                    continue
                break

        if os.path.isfile(bak):
            try:
                with open(bak, "r", encoding="utf-8") as f:
                    bak_data = json.load(f)
                if isinstance(bak_data, dict):
                    norm = normalize_config_dict(bak_data)
                    atomic_write_small_text(p, json.dumps(norm, indent=2, ensure_ascii=False) + "\n")
                    return norm
            except Exception:
                pass
    return default_config_dict()


def save_config_to_dir(state_dir, cfg):
    """Атомарно сохраняет config.json и резервную копию config.json.bak в state_dir."""
    if not isinstance(cfg, dict):
        return False
    p = os.path.join(state_dir, "config.json")
    bak = f"{p}.bak"
    payload = json.dumps(cfg, indent=2, ensure_ascii=False) + "\n"
    with interprocess_config_lock(state_dir):
        ok_main = atomic_write_small_text(p, payload)
        if ok_main:
            atomic_write_small_text(bak, payload)
        return ok_main
