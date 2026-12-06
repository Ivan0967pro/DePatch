import os
import sys
import csv
import io
import json
import time
import re
import ctypes
import locale
import plistlib
import signal
import tempfile
import threading
import subprocess
from xml.sax.saxutils import escape as _xml_escape, unescape as _xml_unescape

import patcher.core.engine as _engine_mod
from patcher.constants import VERSION
from patcher.core.engine import (
    cleanup_stale_swap_files,
    get_state_dir,
    discover_all,
    resolve_watch_paths,
    patch_target,
    load_config as _engine_load_config,
    save_config as _engine_save_config,
    get_protected_targets,
    ensure_protected_targets_initialized,
)
from patcher.utils.admin import (
    acquire_single_instance_lock,
    clean_pyinstaller_env,
    is_admin,
    release_single_instance_lock,
    _posix_protected_pids,
)
from patcher.utils.file import fix_posix_permissions, get_posix_invoking_user_home

WINDOWS_TASK_NAME = "DePatchUpdateGuard"
WINDOWS_RUN_KEY = r"Software\Microsoft\Windows\CurrentVersion\Run"
LINUX_SERVICE_NAME = "depatch-guard.service"
MACOS_LABEL = "com.ivan0967pro.depatch.guard"

_ORIG_GET_STATE_DIR = get_state_dir
_ORIG_ENGINE_LOAD_CONFIG = _engine_load_config
_ORIG_ENGINE_SAVE_CONFIG = _engine_save_config
_ORIG_SUBPROCESS_RUN = subprocess.run
_CONFIG_IO_LOCK = threading.Lock()


def _active_state_dir():
    if get_state_dir is not _ORIG_GET_STATE_DIR:
        return get_state_dir()
    return _engine_mod.get_state_dir()


def _decode_subprocess_out(raw):
    """Декодирует вывод системных утилит (включая русскую консоль Windows cp866/cp1251 и UTF-8)."""
    if not raw:
        return ""
    if isinstance(raw, str):
        return raw
    try:
        return raw.decode("utf-8")
    except UnicodeDecodeError:
        pass
    encodings = []
    if os.name == "nt":
        try:
            oem_cp = ctypes.windll.kernel32.GetOEMCP()
            if oem_cp:
                encodings.append(f"cp{int(oem_cp)}")
        except Exception:
            encodings.append("cp866")
        try:
            ansi_cp = ctypes.windll.kernel32.GetACP()
            if ansi_cp:
                encodings.append(f"cp{int(ansi_cp)}")
        except Exception:
            encodings.append("cp1251")
    pref = locale.getpreferredencoding(False)
    if pref:
        encodings.append(pref)
    encodings.extend(["cp866", "cp1251"])
    seen = set()
    for enc in encodings:
        key = enc.lower()
        if key in seen:
            continue
        seen.add(key)
        try:
            return raw.decode(enc)
        except (LookupError, UnicodeDecodeError):
            continue
    return raw.decode("utf-8", errors="replace")


def _atomic_write_small_text(path, content):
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


def _default_config_dict():
    return {
        "paths": {},
        "guard_interval_sec": 3,
        "guard_opt_out": False,
        "monitor_opt_out": False,
        "auto_launch_after_patch": True,
    }


def _normalize_config_dict(data):
    base = _default_config_dict()
    if not isinstance(data, dict):
        return base
    out = dict(data)
    if not isinstance(out.get("paths"), dict):
        out["paths"] = {}
    out.setdefault("guard_interval_sec", 3)
    out.setdefault("guard_opt_out", False)
    out.setdefault("monitor_opt_out", False)
    out.setdefault("auto_launch_after_patch", True)
    return out


def load_config():
    """Читает ~/.depatch/config.json с защитой от гонок записи и авто-восстановлением из .bak при сбое."""
    if _engine_mod.load_config is not _ORIG_ENGINE_LOAD_CONFIG:
        return _engine_mod.load_config()
    p = os.path.join(_active_state_dir(), "config.json")
    bak = p + ".bak"
    with _CONFIG_IO_LOCK:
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
                    return _normalize_config_dict(data)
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
                    norm = _normalize_config_dict(bak_data)
                    _atomic_write_small_text(p, json.dumps(norm, indent=2, ensure_ascii=False) + "\n")
                    return norm
            except Exception:
                pass
    return _default_config_dict()


def save_config(cfg):
    """Атомарно сохраняет ~/.depatch/config.json (через временный файл + os.replace и резервную копию .bak)."""
    if _engine_mod.save_config is not _ORIG_ENGINE_SAVE_CONFIG:
        return _engine_mod.save_config(cfg)
    if not isinstance(cfg, dict):
        return False
    p = os.path.join(_active_state_dir(), "config.json")
    bak = p + ".bak"
    payload = json.dumps(cfg, indent=2, ensure_ascii=False) + "\n"
    with _CONFIG_IO_LOCK:
        ok_main = _atomic_write_small_text(p, payload)
        if ok_main:
            _atomic_write_small_text(bak, payload)
        return ok_main


def _log_path():
    return os.path.join(get_state_dir(), "guard.log")


def _pid_path():
    return os.path.join(get_state_dir(), "guard.pid")


def _stop_signal_path():
    return os.path.join(get_state_dir(), "guard.stop")


def _write_guard_stop_signal():
    """Записывает метку плановой остановки Update Guard (чистый файловый IPC без powershell/taskkill)."""
    return _atomic_write_small_text(_stop_signal_path(), f"{time.time():.6f}")


def _clear_guard_stop_signal():
    p = _stop_signal_path()
    if os.path.isfile(p):
        try:
            os.remove(p)
        except OSError:
            pass


def _is_stop_requested(since_ts):
    p = _stop_signal_path()
    try:
        st = os.stat(p)
        if st.st_size <= 0:
            return False
    except OSError:
        return False
    try:
        with open(p, "r", encoding="utf-8") as f:
            ts = float((f.read() or "0").strip())
        return ts >= float(since_ts)
    except Exception:
        return False


class _WIN32_FILETIME(ctypes.Structure):
    _fields_ = [("dwLowDateTime", ctypes.c_uint32), ("dwHighDateTime", ctypes.c_uint32)]


def _win32_k32():
    k32 = ctypes.windll.kernel32
    k32.OpenProcess.argtypes = [ctypes.c_uint, ctypes.c_int, ctypes.c_uint]
    k32.OpenProcess.restype = ctypes.c_void_p
    k32.WaitForSingleObject.argtypes = [ctypes.c_void_p, ctypes.c_uint]
    k32.WaitForSingleObject.restype = ctypes.c_uint
    k32.TerminateProcess.argtypes = [ctypes.c_void_p, ctypes.c_uint]
    k32.TerminateProcess.restype = ctypes.c_int
    k32.CloseHandle.argtypes = [ctypes.c_void_p]
    k32.CloseHandle.restype = ctypes.c_int
    return k32


def _windows_pid_alive(pid):
    if os.name != "nt" or not pid or pid <= 4:
        return False
    try:
        k32 = _win32_k32()
        SYNCHRONIZE = 0x00100000
        h = k32.OpenProcess(SYNCHRONIZE, 0, int(pid))
        if not h:
            return False
        try:
            WAIT_TIMEOUT = 0x00000102
            return k32.WaitForSingleObject(h, 0) == WAIT_TIMEOUT
        finally:
            k32.CloseHandle(h)
    except Exception:
        return False


def _query_windows_process_info(pid):
    """Быстро (<0.05 мс) читает путь к образу процесса и время его старта через Win32 API (UTF-16, без консоли)."""
    if os.name != "nt" or not pid or pid <= 4:
        return "", 0.0
    try:
        k32 = _win32_k32()
        k32.QueryFullProcessImageNameW.argtypes = [
            ctypes.c_void_p,
            ctypes.c_uint,
            ctypes.c_wchar_p,
            ctypes.POINTER(ctypes.c_uint),
        ]
        k32.QueryFullProcessImageNameW.restype = ctypes.c_int
        k32.GetProcessTimes.argtypes = [
            ctypes.c_void_p,
            ctypes.POINTER(_WIN32_FILETIME),
            ctypes.POINTER(_WIN32_FILETIME),
            ctypes.POINTER(_WIN32_FILETIME),
            ctypes.POINTER(_WIN32_FILETIME),
        ]
        k32.GetProcessTimes.restype = ctypes.c_int

        PROCESS_QUERY_LIMITED_INFORMATION = 0x1000
        h = k32.OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, int(pid))
        if not h:
            return "", 0.0
        try:
            exe_path = ""
            buf_len = ctypes.c_uint(2048)
            buf = ctypes.create_unicode_buffer(2048)
            if k32.QueryFullProcessImageNameW(h, 0, buf, ctypes.byref(buf_len)):
                exe_path = buf.value or ""

            create_ts = 0.0
            ft_create = _WIN32_FILETIME()
            ft_exit = _WIN32_FILETIME()
            ft_kernel = _WIN32_FILETIME()
            ft_user = _WIN32_FILETIME()
            if k32.GetProcessTimes(
                h,
                ctypes.byref(ft_create),
                ctypes.byref(ft_exit),
                ctypes.byref(ft_kernel),
                ctypes.byref(ft_user),
            ):
                raw_100ns = (int(ft_create.dwHighDateTime) << 32) | int(ft_create.dwLowDateTime)
                if raw_100ns > 116444736000000000:
                    create_ts = (raw_100ns - 116444736000000000) / 10_000_000.0
            return exe_path, create_ts
        finally:
            k32.CloseHandle(h)
    except Exception:
        return "", 0.0


def _windows_guard_mutex_exists():
    """Проверяет, удерживает ли какой-либо процесс мьютекс Local\\DePatch_Guard."""
    if os.name != "nt":
        return False
    try:
        k32 = _win32_k32()
        k32.OpenMutexW.argtypes = [ctypes.c_uint, ctypes.c_int, ctypes.c_wchar_p]
        k32.OpenMutexW.restype = ctypes.c_void_p
        SYNCHRONIZE = 0x00100000
        h = k32.OpenMutexW(SYNCHRONIZE, 0, "Local\\DePatch_Guard")
        if h:
            k32.CloseHandle(h)
            return True
    except Exception:
        pass
    return False


def _terminate_windows_pid_native(pid):
    """Завершает конкретный PID через Win32 TerminateProcess (без запуска powershell.exe или taskkill.exe)."""
    if os.name != "nt" or not pid or pid <= 4 or pid == os.getpid():
        return False
    try:
        k32 = _win32_k32()
        PROCESS_TERMINATE = 0x0001
        h = k32.OpenProcess(PROCESS_TERMINATE, 0, int(pid))
        if not h:
            return False
        try:
            return bool(k32.TerminateProcess(h, 0))
        finally:
            k32.CloseHandle(h)
    except Exception:
        return False


def _write_guard_pid(pid=None):
    val = str(os.getpid() if pid is None else int(pid))
    _atomic_write_small_text(_pid_path(), val)


def _read_guard_pid():
    p = _pid_path()
    if not os.path.isfile(p):
        return None
    try:
        with open(p, "r", encoding="utf-8") as f:
            raw = f.read().strip()
        return int(raw) if raw.isdigit() else None
    except OSError:
        return None


def _clear_guard_pid(expected_pid=None):
    p = _pid_path()
    if not os.path.isfile(p):
        return
    if expected_pid is not None:
        cur = _read_guard_pid()
        if cur is not None and cur != expected_pid:
            return
    try:
        os.remove(p)
    except OSError:
        pass


def _is_guard_image_name(name):
    low = os.path.basename(name or "").lower()
    if not low:
        return False
    if low.startswith("depatch"):
        return True
    return low in ("python", "python3", "python.exe", "pythonw.exe", "py.exe", "pyw.exe") or low.startswith("python3.")


def _is_guard_process(pid):
    """Проверяет, что указанный PID принадлежит именно живому процессу DePatch Update Guard (а не переиспользованному PID ОС)."""
    if not pid or pid <= (4 if os.name == "nt" else 1) or pid == os.getpid():
        return False
    if os.name == "nt":
        pid_file = _pid_path()
        pid_file_mtime = 0.0
        if os.path.isfile(pid_file):
            try:
                pid_file_mtime = os.path.getmtime(pid_file)
            except OSError:
                pid_file_mtime = 0.0

        exe_path, create_ts = (
            _query_windows_process_info(pid)
            if subprocess.run is _ORIG_SUBPROCESS_RUN
            else ("", 0.0)
        )
        if pid_file_mtime > 0.0 and create_ts > 0.0 and create_ts > (pid_file_mtime + 10.0):
            # Процесс создан ПОСЛЕ записи guard.pid (перезагрузка ПК / рециклинг PID ядром Windows)
            return False

        if exe_path:
            base = os.path.basename(exe_path).lower()
            if not _is_guard_image_name(base):
                return False
            if not base.startswith("depatch") and pid_file_mtime <= 0.0 and not _windows_guard_mutex_exists():
                # Сторонний python.exe при отсутствии guard.pid и мьютекса DePatch_Guard
                return False
            return True

        try:
            r = subprocess.run(
                ["tasklist", "/FI", f"PID eq {int(pid)}", "/FO", "CSV", "/NH"],
                capture_output=True,
                timeout=8,
                creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0x08000000),
            )
            out = _decode_subprocess_out(r.stdout)
            for row in csv.reader(io.StringIO(out)):
                if len(row) >= 2 and row[1].strip() == str(int(pid)):
                    img = row[0].strip().lower()
                    if img.startswith("depatch"):
                        return True
                    if _is_guard_image_name(img) and (pid_file_mtime > 0.0 or _windows_guard_mutex_exists()):
                        return True
            return False
        except Exception:
            return False

    if pid in _posix_protected_pids():
        return False

    proc_cmd = f"/proc/{int(pid)}/cmdline"
    if os.path.isfile(proc_cmd):
        try:
            with open(proc_cmd, "rb") as f:
                raw_bytes = f.read(65536)
            parts = [p.decode("utf-8", errors="ignore") for p in raw_bytes.split(b"\x00") if p]
            if "--guard" not in parts:
                return False
            joined = " ".join(parts).lower()
            return any(k in joined for k in ("depatch", "patcher", "main.py", "python"))
        except OSError:
            return False

    try:
        r = subprocess.run(["ps", "-p", str(int(pid)), "-o", "args="], capture_output=True, timeout=5)
        out = _decode_subprocess_out(r.stdout).strip()
        if r.returncode != 0 or not re.search(r"(?:^|\s)--guard(?:\s|$)", out):
            return False
        low = out.lower()
        return any(k in low for k in ("depatch", "patcher", "main.py", "python"))
    except Exception:
        return False


def _current_exe_signature():
    """Возвращает сигнатуру текущего бинаря (`size:mtime_ns`) для обнаружения пересборки той же версии."""
    if not getattr(sys, "frozen", False):
        return ""
    try:
        st = os.stat(os.path.abspath(sys.executable))
        return f"{st.st_size}:{int(st.st_mtime_ns)}"
    except OSError:
        return ""


def _stop_legacy_guard_processes():
    """Останавливает фоновые процессы --guard на POSIX или через IPC-сигнал на Windows (без powershell/taskkill)."""
    if os.name == "nt":
        return _write_guard_stop_signal()

    stopped = False
    protected = _posix_protected_pids()
    try:
        r = subprocess.run(["pgrep", "-f", "--", "--guard"], capture_output=True, timeout=5)
        out = _decode_subprocess_out(r.stdout)
        if r.returncode == 0:
            for line in out.splitlines():
                line = line.strip()
                if line.isdigit():
                    pid = int(line)
                    if pid not in protected and _is_guard_process(pid):
                        try:
                            os.kill(pid, signal.SIGTERM)
                            stopped = True
                        except OSError:
                            pass
    except Exception:
        pass
    return stopped


def _stop_running_guard():
    """Мягко останавливает фоновый процесс Update Guard через ~/.depatch/guard.stop, затем при необходимости по проверенному PID."""
    pid = _read_guard_pid()
    stopped = _write_guard_stop_signal()

    if pid and pid != os.getpid():
        if os.name == "nt":
            if _windows_pid_alive(pid) and _is_guard_process(pid):
                # Даём проверенному процессу --guard до 1.5 сек чисто завершиться по файловому сигналу
                deadline = time.monotonic() + 1.5
                for _ in range(15):
                    if time.monotonic() >= deadline or not _windows_pid_alive(pid):
                        break
                    time.sleep(0.1)
                if _windows_pid_alive(pid) and _is_guard_process(pid):
                    if _terminate_windows_pid_native(pid):
                        stopped = True
        else:
            if _is_guard_process(pid):
                try:
                    os.kill(pid, signal.SIGTERM)
                    stopped = True
                except OSError:
                    pass
    if os.name != "nt" and _stop_legacy_guard_processes():
        stopped = True
    _clear_guard_pid()
    return stopped


def append_guard_log(message):
    ts = time.strftime("%Y-%m-%d %H:%M:%S")
    line = f"[{ts}] {message}\n"
    p = _log_path()
    try:
        if os.path.isfile(p) and os.path.getsize(p) > 256 * 1024:
            size = os.path.getsize(p)
            with open(p, "rb") as f:
                if size > 65536:
                    f.seek(size - 65536)
                    raw = f.read()
                    nl = raw.find(b"\n")
                    if nl != -1:
                        raw = raw[nl + 1:]
                else:
                    raw = f.read()
            tail = raw.decode("utf-8", errors="replace").splitlines()[-200:]
            rotated = "".join(f"{ln}\n" for ln in tail) + line
            if _atomic_write_small_text(p, rotated):
                return line.strip()
        with open(p, "a", encoding="utf-8", newline="\n") as f:
            f.write(line)
        fix_posix_permissions(p)
    except Exception:
        pass
    return line.strip()


def read_guard_logs(limit=60):
    p = _log_path()
    if not os.path.isfile(p):
        return []
    try:
        with open(p, "r", encoding="utf-8", errors="replace") as f:
            lines = [ln.rstrip("\r\n") for ln in f.readlines()]
        return lines[-limit:]
    except Exception:
        return []


def _guard_launch_command():
    """Возвращает argv-список для тихого запуска DePatch в фоне (--guard)."""
    if getattr(sys, "frozen", False):
        return [os.path.abspath(sys.executable), "--guard"]
    main_py = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "..", "main.py"))
    py = sys.executable
    if os.name == "nt":
        pyw = os.path.join(os.path.dirname(py), "pythonw.exe")
        if os.path.isfile(pyw):
            py = pyw
    if os.path.isfile(main_py):
        return [py, main_py, "--guard"]
    return [py, "-m", "patcher", "--guard"]


def _quote_windows_arg(arg):
    s = str(arg or "")
    if not s:
        return '""'
    if not any(ch in s for ch in (' ', '\t', '"')):
        return s
    escaped = re.sub(r'(\\*)"', r'\1\1\\"', s)
    escaped = re.sub(r'(\\+)$', r'\1\1', escaped)
    return f'"{escaped}"'


def _format_systemd_exec(cmd):
    """Экранирует командную строку по спецификации systemd.service(5) (пробелы, кавычки, %, $ и \\)."""
    parts = []
    for raw in cmd:
        s = str(raw)
        s = s.replace("\\", "\\\\").replace('"', '\\"').replace("%", "%%").replace("$", "$$")
        parts.append(f'"{s}"')
    return " ".join(parts)


def _format_xdg_desktop_exec(cmd):
    """Экранирует Exec= по спецификации freedesktop Desktop Entry (пробелы, кавычки, `, $, % и \\)."""
    parts = []
    for raw in cmd:
        s = str(raw)
        s = s.replace("\\", "\\\\").replace('"', '\\"').replace("`", "\\`").replace("$", "\\$").replace("%", "%%")
        parts.append(f'"{s}"')
    return " ".join(parts)


def _build_windows_task_xml(cmd):
    """Формирует XML-задачу Планировщика Windows с запуском HighestAvailable без UAC-запросов."""
    exe = _xml_escape(str(cmd[0]).strip().strip('"'))
    args_list = [_quote_windows_arg(a) for a in cmd[1:]]
    args = _xml_escape(" ".join(args_list))
    return (
        '<?xml version="1.0" encoding="UTF-16"?>\r\n'
        '<Task version="1.2" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">\r\n'
        '  <RegistrationInfo>\r\n'
        '    <Description>DePatch Update Guard — авто-защита от обновлений Google Antigravity</Description>\r\n'
        '  </RegistrationInfo>\r\n'
        '  <Triggers>\r\n'
        '    <LogonTrigger>\r\n'
        '      <Enabled>true</Enabled>\r\n'
        '    </LogonTrigger>\r\n'
        '  </Triggers>\r\n'
        '  <Principals>\r\n'
        '    <Principal id="Author">\r\n'
        '      <LogonType>InteractiveToken</LogonType>\r\n'
        '      <RunLevel>HighestAvailable</RunLevel>\r\n'
        '    </Principal>\r\n'
        '  </Principals>\r\n'
        '  <Settings>\r\n'
        '    <MultipleInstancesPolicy>IgnoreNew</MultipleInstancesPolicy>\r\n'
        '    <DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries>\r\n'
        '    <StopIfGoingOnBatteries>false</StopIfGoingOnBatteries>\r\n'
        '    <AllowHardTerminate>true</AllowHardTerminate>\r\n'
        '    <StartWhenAvailable>true</StartWhenAvailable>\r\n'
        '    <RunOnlyIfNetworkAvailable>false</RunOnlyIfNetworkAvailable>\r\n'
        '    <Enabled>true</Enabled>\r\n'
        '    <Hidden>false</Hidden>\r\n'
        '    <ExecutionTimeLimit>PT0S</ExecutionTimeLimit>\r\n'
        '  </Settings>\r\n'
        '  <Actions Context="Author">\r\n'
        '    <Exec>\r\n'
        f'      <Command>{exe}</Command>\r\n'
        f'      <Arguments>{args}</Arguments>\r\n'
        '    </Exec>\r\n'
        '  </Actions>\r\n'
        '</Task>\r\n'
    )


def _record_update_trace(msg):
    try:
        from patcher.core.diagnostics import append_session_trace
        append_session_trace(msg)
    except Exception:
        pass


def run_guard_once(auto_close=False, quiet_errors=False):
    """Проверяет ТОЛЬКО защищённые пользователем цели и восстанавливает их после обновлений."""
    targets = discover_all()
    protected = get_protected_targets()
    if protected is None:
        protected = ensure_protected_targets_initialized(targets)

    protected_set = set(protected)
    repatched = []
    errors = []

    if not protected_set:
        if not quiet_errors:
            append_guard_log("Проверка Update Guard: нет выбранных целей под защитой.")
        return {
            "ok": True,
            "repatched": [],
            "errors": [],
            "protected": [],
            "checked_at": time.strftime("%H:%M:%S"),
        }

    cfg = load_config()
    known_versions = dict(cfg.get("last_versions") or {})
    versions_changed = False

    for item in targets:
        if not item.get("found") or item["id"] not in protected_set:
            continue
        t_path = item.get("path")
        if t_path:
            cleanup_stale_swap_files(t_path)

        ver = item.get("version") or ""
        prev_ver = known_versions.get(item["id"], "")
        if ver and prev_ver and ver != prev_ver:
            upd_msg = f"[Обновление] {item['name']} обновился: v{prev_ver} → v{ver}"
            append_guard_log(upd_msg)
            _record_update_trace(f"[UPDATE · Guard] {upd_msg}")
            known_versions[item["id"]] = ver
            versions_changed = True
        elif ver and not prev_ver:
            known_versions[item["id"]] = ver
            versions_changed = True

        if item["status"] in ("unknown", "locked"):
            # Файл может быть в процессе перезаписи установщиком обновления — отметим на повторную проверку
            errors.append({"id": item["id"], "name": item["name"], "message": f"временное состояние: {item['status']}"})
        elif item["status"] == "unpatched":
            ver_note = f" (v{ver})" if ver else ""
            append_guard_log(f"[Обновление] {item['name']}{ver_note} сброшен после обновления — восстанавливаю доступ...")
            _record_update_trace(f"[UPDATE · Guard] Обнаружен сброс {item['name']}{ver_note} — авто-восстановление")
            res = patch_target(item["id"], auto_close=auto_close)
            if res.get("ok") and res.get("changed"):
                msg = f"Авто-восстановление после обновления: {item['name']}{ver_note} — {res['message']}"
                append_guard_log(msg)
                _record_update_trace(f"[STAGE · Guard] {msg}")
                repatched.append({
                    "id": item["id"],
                    "name": item["name"],
                    "path": t_path or "",
                    "closed_for_restart": bool(res.get("closed_for_restart", False)),
                    "message": res["message"],
                })
            elif not res.get("ok"):
                msg = f"Не удалось авто-обновить {item['name']}: {res.get('message', '')}"
                if not quiet_errors:
                    append_guard_log(msg)
                    _record_update_trace(f"[ERROR · Guard] {msg}")
                errors.append({
                    "id": item["id"],
                    "name": item["name"],
                    "path": t_path or "",
                    "closed_for_restart": bool(res.get("closed_for_restart", False)),
                    "message": res.get("message", ""),
                })

    if versions_changed:
        fresh_cfg = load_config()
        merged_versions = dict(fresh_cfg.get("last_versions") or {})
        merged_versions.update(known_versions)
        fresh_cfg["last_versions"] = merged_versions
        save_config(fresh_cfg)

    if not repatched and not errors and not quiet_errors:
        append_guard_log("Проверка Update Guard: защищённые компоненты актуальны.")

    return {
        "ok": len(errors) == 0,
        "repatched": repatched,
        "errors": errors,
        "protected": list(protected),
        "checked_at": time.strftime("%H:%M:%S"),
    }


def _stat_fingerprint(paths):
    fp = {}
    for p in paths:
        if p and os.path.isfile(p):
            try:
                st = os.stat(p)
                fp[p] = (st.st_size, int(st.st_mtime_ns))
            except OSError:
                fp[p] = None
    return fp


def _start_bg_log_monitor(stop_event):
    """Запускает фоновый сборщик умных логов внутри Update Guard (работает даже при закрытом GUI)."""
    def _worker():
        from patcher.core.diagnostics import is_monitor_enabled, watch_antigravity_session

        while not stop_event.is_set():
            try:
                if not is_monitor_enabled():
                    stop_event.wait(3.0)
                    continue

                # Создаём локальный стоп-флаг, который также срабатывает при выключении логов пользователем
                session_stop = threading.Event()

                def _cfg_watcher():
                    while not stop_event.is_set() and not session_stop.is_set():
                        if not is_monitor_enabled():
                            session_stop.set()
                            return
                        if session_stop.wait(2.5):
                            return
                    session_stop.set()

                cfg_t = threading.Thread(target=_cfg_watcher, daemon=True)
                cfg_t.start()

                res = watch_antigravity_session(
                    stop_event=session_stop,
                    poll_interval=1.0,
                    use_lock=True,
                    quiet_lifecycle=True,
                    auto_report_errors=False,
                )
                session_stop.set()
                cfg_t.join(timeout=0.5)
                if res.get("already_running"):
                    # Окно GUI уже держит monitor.lock — спокойно ждём, пока GUI закроется
                    stop_event.wait(3.0)
                else:
                    stop_event.wait(1.0)
            except Exception:
                stop_event.wait(5.0)

    t = threading.Thread(target=_worker, daemon=True, name="depatch-bg-monitor")
    t.start()
    return t


def _wait_files_stable(paths, max_wait_sec=6.0, step_sec=0.3):
    """Адаптивно ждёт, пока установщик обновления закончит запись целевых файлов (быстро на SSD, надёжно на HDD)."""
    if not paths:
        return
    step_sec = max(0.05, float(step_sec))
    max_wait_sec = max(step_sec, float(max_wait_sec))
    max_steps = max(2, int(round(max_wait_sec / step_sec)))
    prev = _stat_fingerprint(paths)
    deadline = time.monotonic() + max_wait_sec
    stable_ticks = 0
    for _ in range(max_steps):
        if time.monotonic() >= deadline:
            break
        time.sleep(step_sec)
        now = _stat_fingerprint(paths)
        all_readable = True
        for p in paths:
            if not p or not os.path.isfile(p):
                continue
            try:
                if os.path.getsize(p) <= 0:
                    all_readable = False
                    break
                with open(p, "rb") as f:
                    f.read(4)
            except OSError:
                all_readable = False
                break
        if now == prev and all_readable:
            stable_ticks += 1
            if stable_ticks >= 2:
                return
        else:
            stable_ticks = 0
            prev = now


def run_guard_loop(interval=None, max_iterations=None, enable_bg_monitor=None):
    """Лёгкий фоновый сторож: отслеживает защищённые цели через os.stat() и ведёт умные логи 24/7."""
    if interval is None:
        cfg = load_config()
        try:
            raw_interval = int(cfg.get("guard_interval_sec", 3))
        except (TypeError, ValueError):
            raw_interval = 3
        if raw_interval == 15:
            # Мигрируем старое медленное значение по умолчанию (15 сек) на быстрое (3 сек)
            raw_interval = 3
            cfg["guard_interval_sec"] = 3
            save_config(cfg)
        interval = max(2, raw_interval)
    else:
        try:
            interval = max(0.01, float(interval))
        except (TypeError, ValueError):
            interval = 3

    if enable_bg_monitor is None:
        enable_bg_monitor = max_iterations is None

    # Межпроцессная блокировка: исключает одновременную работу двух копий Update Guard
    use_instance_lock = max_iterations is None
    if use_instance_lock:
        if not acquire_single_instance_lock("DePatch_Guard", wait_sec=1.5):
            return

    _clear_guard_stop_signal()
    my_pid = os.getpid()
    start_ts = time.time()
    start_exe_sig = _current_exe_signature()
    _write_guard_pid(my_pid)
    append_guard_log(f"DePatch Update Guard v{VERSION} запущен (PID {my_pid}, интервал проверки: {interval} сек).")

    bg_mon_stop = threading.Event()
    bg_mon_thread = _start_bg_log_monitor(bg_mon_stop) if enable_bg_monitor else None

    try:
        init_res = run_guard_once(auto_close=False)
        pending_retry = not bool(init_res and init_res.get("ok", True))
        cur_protected = get_protected_targets() or []
        last_fp = _stat_fingerprint(resolve_watch_paths(only_targets=cur_protected)) if cur_protected else {}
        iterations = 0
        last_attempt_ts = time.monotonic() if pending_retry else 0.0
        retry_waited_sec = 0.0
        retry_count = 1 if pending_retry else 0

        while max_iterations is None or iterations < max_iterations:
            if max_iterations is not None:
                time.sleep(interval)
            else:
                slept = 0.0
                stop_now = False
                while slept < interval:
                    step = min(0.4, interval - slept)
                    time.sleep(step)
                    slept += step
                    if _is_stop_requested(start_ts):
                        append_guard_log("Получен сигнал плановой остановки Update Guard.")
                        stop_now = True
                        break
                if stop_now:
                    break
            iterations += 1
            retry_waited_sec += float(interval)
            if _is_stop_requested(start_ts):
                break
            if start_exe_sig and _current_exe_signature() not in ("", start_exe_sig):
                append_guard_log("Обнаружено обновление бинаря DePatch на диске — завершение старого Update Guard.")
                break
            try:
                next_protected = get_protected_targets()
                if next_protected is None:
                    next_protected = cur_protected
                watch_paths = resolve_watch_paths(only_targets=next_protected) if next_protected else []
                cur_fp = _stat_fingerprint(watch_paths) if watch_paths else {}
                changed = (cur_fp != last_fp) or (next_protected != cur_protected)
                if next_protected and (changed or pending_retry):
                    if cur_fp != last_fp and watch_paths:
                        _wait_files_stable(watch_paths, max_wait_sec=6.0, step_sec=0.3)
                    if changed:
                        retry_count = 0
                        retry_waited_sec = 0.0
                    # Защита от лимита MAX_RESTARTS=3 в Electron и экспоненциальный backoff (15с -> 30с -> 60с) при заблокированном файле
                    if not changed and pending_retry:
                        backoff_sec = min(60.0, 15.0 * (2 ** max(0, retry_count - 1)))
                        real_elapsed = (time.monotonic() - last_attempt_ts) if last_attempt_ts > 0.0 else 0.0
                        if max(real_elapsed, retry_waited_sec) < backoff_sec:
                            cur_protected = next_protected
                            last_fp = cur_fp
                            continue
                    res = run_guard_once(auto_close=False, quiet_errors=(pending_retry and not changed))
                    last_attempt_ts = time.monotonic()
                    retry_waited_sec = 0.0
                    pending_retry = not bool(res and res.get("ok", True))
                    retry_count = min(retry_count + 1, 4) if pending_retry else 0
                    refreshed_prot = get_protected_targets()
                    next_protected = next_protected if refreshed_prot is None else refreshed_prot
                    cur_fp = _stat_fingerprint(resolve_watch_paths(only_targets=next_protected)) if next_protected else {}
                elif not next_protected:
                    pending_retry = False
                    retry_count = 0
                    retry_waited_sec = 0.0
                cur_protected = next_protected
                last_fp = cur_fp
            except KeyboardInterrupt:
                append_guard_log("DePatch Update Guard остановлен пользователем.")
                break
            except Exception as e:
                append_guard_log(f"Ошибка в цикле Update Guard: {e}")
    except KeyboardInterrupt:
        append_guard_log("DePatch Update Guard остановлен пользователем.")
    finally:
        bg_mon_stop.set()
        if bg_mon_thread is not None:
            bg_mon_thread.join(timeout=1.5)
        _clear_guard_pid(expected_pid=my_pid)
        if use_instance_lock:
            release_single_instance_lock("DePatch_Guard")


def _real_home():
    if os.name == "posix":
        h = get_posix_invoking_user_home()
        if h:
            return h
    return os.path.expanduser("~")


def _windows_startup_vbs():
    appdata = os.environ.get("APPDATA", "")
    if not appdata:
        return ""
    return os.path.join(
        appdata, "Microsoft", "Windows", "Start Menu", "Programs", "Startup", "DePatchUpdateGuard.vbs"
    )


def _windows_task_file_path():
    windir = os.environ.get("WINDIR") or r"C:\Windows"
    sysnative_task = os.path.join(windir, "Sysnative", "Tasks", WINDOWS_TASK_NAME)
    if os.path.isfile(sysnative_task):
        return sysnative_task
    return os.path.join(windir, "System32", "Tasks", WINDOWS_TASK_NAME)


def _get_windows_run_entry():
    if os.name != "nt":
        return ""
    try:
        import winreg
        with winreg.OpenKey(winreg.HKEY_CURRENT_USER, WINDOWS_RUN_KEY, 0, winreg.KEY_READ) as k:
            val, _ = winreg.QueryValueEx(k, WINDOWS_TASK_NAME)
            return str(val or "").strip()
    except Exception:
        return ""


def _set_windows_run_entry(cmd_line):
    if os.name != "nt":
        return False
    try:
        import winreg
        with winreg.CreateKeyEx(winreg.HKEY_CURRENT_USER, WINDOWS_RUN_KEY, 0, winreg.KEY_SET_VALUE) as k:
            winreg.SetValueEx(k, WINDOWS_TASK_NAME, 0, winreg.REG_SZ, cmd_line)
        return True
    except Exception:
        return False


def _delete_windows_run_entry():
    if os.name != "nt":
        return
    try:
        import winreg
        with winreg.OpenKey(winreg.HKEY_CURRENT_USER, WINDOWS_RUN_KEY, 0, winreg.KEY_SET_VALUE) as k:
            winreg.DeleteValue(k, WINDOWS_TASK_NAME)
    except Exception:
        pass


def get_autostart_status():
    """Проверяет, включена ли авто-защита Update Guard в текущей ОС (без запуска лишних процессов)."""
    if os.name == "nt":
        vbs = _windows_startup_vbs()
        has_vbs = bool(vbs and os.path.isfile(vbs))
        has_run = bool(_get_windows_run_entry())
        has_task = os.path.isfile(_windows_task_file_path())
        enabled = has_task or has_run or has_vbs
        if has_task:
            method = "Планировщик задач Windows (без UAC)"
        elif has_run:
            method = "Автозапуск пользователя (Реестр Windows)"
        elif has_vbs:
            method = "Папка автозагрузки Windows"
        else:
            method = "не настроено"
        return {"enabled": enabled, "platform": "windows", "method": method}

    home = _real_home()
    if sys.platform == "darwin":
        plist = os.path.join(home, "Library", "LaunchAgents", f"{MACOS_LABEL}.plist")
        enabled = os.path.isfile(plist)
        return {"enabled": enabled, "platform": "macos", "method": "macOS LaunchAgent" if enabled else "не настроено"}

    unit = os.path.join(home, ".config", "systemd", "user", LINUX_SERVICE_NAME)
    desktop = os.path.join(home, ".config", "autostart", "depatch-guard.desktop")
    if os.path.isfile(unit):
        return {"enabled": True, "platform": "linux", "method": "systemd --user (Ubuntu/Linux)"}
    if os.path.isfile(desktop):
        return {"enabled": True, "platform": "linux", "method": "XDG Autostart (Linux)"}
    return {"enabled": False, "platform": "linux", "method": "не настроено"}


def _set_guard_opt_out(opted_out):
    cfg = load_config()
    cfg["guard_opt_out"] = bool(opted_out)
    save_config(cfg)


def _get_windows_task_command():
    """Читает путь исполняемого файла из XML-задачи Планировщика или HKCU\\...\\Run без запуска schtasks."""
    if os.name != "nt":
        return ""
    task_file = _windows_task_file_path()
    if os.path.isfile(task_file):
        try:
            with open(task_file, "rb") as f:
                raw = f.read()
            text = (
                raw.decode("utf-16", errors="ignore")
                if raw.startswith((b"\xff\xfe", b"\xfe\xff")) or b"\x00<\x00" in raw[:64]
                else raw.decode("utf-8", errors="ignore")
            )
            m = re.search(r"<Command>(.*?)</Command>", text, re.DOTALL)
            if m:
                return _xml_unescape(m.group(1)).strip().strip('"')
        except OSError:
            pass
    run_val = _get_windows_run_entry()
    if run_val:
        if run_val.startswith('"'):
            end_q = run_val.find('"', 1)
            if end_q > 1:
                return run_val[1:end_q]
        return run_val.split()[0]
    return ""


def _get_posix_autostart_command():
    """Читает путь исполняемого файла из LaunchAgent (.plist) или systemd/XDG autostart на POSIX."""
    home = _real_home()
    if sys.platform == "darwin":
        plist_path = os.path.join(home, "Library", "LaunchAgents", f"{MACOS_LABEL}.plist")
        if os.path.isfile(plist_path):
            try:
                with open(plist_path, "rb") as f:
                    data = plistlib.load(f)
                args = data.get("ProgramArguments") if isinstance(data, dict) else None
                if isinstance(args, list) and args and isinstance(args[0], str):
                    return args[0]
            except Exception:
                pass
        return ""

    unit_path = os.path.join(home, ".config", "systemd", "user", LINUX_SERVICE_NAME)
    desktop_path = os.path.join(home, ".config", "autostart", "depatch-guard.desktop")
    for p, key_prefix, is_systemd in (
        (unit_path, "ExecStart=", True),
        (desktop_path, "Exec=", False),
    ):
        if not os.path.isfile(p):
            continue
        try:
            with open(p, "r", encoding="utf-8", errors="replace") as f:
                for ln in f:
                    s = ln.strip()
                    if s.startswith(key_prefix):
                        val = s[len(key_prefix):].strip()
                        if val.startswith('"'):
                            m = re.match(r'^"((?:\\.|[^"\\])*)"', val)
                            if m:
                                raw_exe = m.group(1)
                                raw_exe = raw_exe.replace('\\"', '"').replace("\\\\", "\\")
                                if is_systemd:
                                    raw_exe = raw_exe.replace("%%", "%").replace("$$", "$")
                                else:
                                    raw_exe = raw_exe.replace("\\`", "`").replace("\\$", "$").replace("%%", "%")
                                return raw_exe
                        return val.split()[0] if val else ""
        except OSError:
            pass
    return ""


def _needs_autostart_upgrade(status):
    """Проверяет, устарела ли запись автозапуска: старый .vbs, перемещённый бинарник или старая версия Guard."""
    if not status.get("enabled"):
        return False
    cfg = load_config()
    cur_cmd = _guard_launch_command()
    cur_exe = os.path.abspath(cur_cmd[0]) if cur_cmd else ""

    if os.name == "nt":
        vbs = _windows_startup_vbs()
        if vbs and os.path.isfile(vbs):
            return True
        task_exe = _get_windows_task_command()
        if task_exe:
            if not os.path.isfile(task_exe):
                return True
            if getattr(sys, "frozen", False) and cur_exe:
                if os.path.normcase(os.path.abspath(task_exe)) != os.path.normcase(cur_exe):
                    return True
    else:
        posix_exe = _get_posix_autostart_command()
        if posix_exe:
            if not os.path.isfile(posix_exe):
                return True
            if getattr(sys, "frozen", False) and cur_exe:
                if os.path.abspath(posix_exe) != cur_exe:
                    return True

    if getattr(sys, "frozen", False):
        if cfg.get("guard_version") != VERSION:
            return True
        cur_sig = _current_exe_signature()
        if cur_sig and cfg.get("guard_exe_sig") != cur_sig:
            return True
    return False


def _is_existing_guard_newer():
    """True, если в системе уже настроен Update Guard от более новой версии DePatch (защита от отката при клике по старой копии)."""
    try:
        from patcher.utils.update import _parse_version, read_windows_exe_version
        cur_v = _parse_version(VERSION)[:3]
        cfg = load_config()
        reg_v = _parse_version(str(cfg.get("guard_version") or ""))[:3]
        if reg_v and cur_v and reg_v > cur_v:
            return True
        if os.name == "nt":
            task_exe = _get_windows_task_command()
            if task_exe and os.path.isfile(task_exe):
                exe_v = read_windows_exe_version(task_exe)[:3]
                if exe_v and cur_v and exe_v > cur_v:
                    return True
    except Exception:
        pass
    return False


def ensure_guard_enabled_by_default(allow_silent_install=None):
    """Инициализирует protected_targets; обновляет уже включённый Update Guard, а на Windows не ставит
    скрытый автозапуск молча без явного клика пользователя (предотвращает ложные срабатывания Persistence ML)."""
    cfg = load_config()
    if cfg.get("guard_opt_out", False):
        return {"auto_installed": False, "status": get_autostart_status()}

    # Инициализируем protected_targets только уже пропатченными целями (никогда не трогаем unpatched)
    ensure_protected_targets_initialized()

    st = get_autostart_status()
    if allow_silent_install is None:
        # На Windows автозапуск включается только по явному действию пользователя (кнопка «Включить» / --enable-guard)
        allow_silent_install = os.name != "nt"

    if not st.get("enabled") and not allow_silent_install:
        return {"auto_installed": False, "status": st}

    if st.get("enabled") and (_is_existing_guard_newer() or not _needs_autostart_upgrade(st)):
        return {"auto_installed": False, "status": st}

    was_upgrade = bool(st.get("enabled"))
    res = install_autostart()
    if res.get("ok"):
        if was_upgrade:
            append_guard_log("Авто-защита обновлена до актуальной версии Update Guard.")
        else:
            append_guard_log("Авто-защита от обновлений включена по умолчанию.")
    return {"auto_installed": bool(res.get("ok")), "result": res, "status": get_autostart_status()}


def _run_posix_user_cmd(args, timeout=8):
    """Выполняет пользовательскую команду (systemctl --user / launchctl) от имени реального пользователя даже под sudo."""
    if os.name == "posix" and os.getuid() == 0:
        sudo_user = os.environ.get("SUDO_USER", "").strip()
        sudo_uid = os.environ.get("SUDO_UID", "").strip()
        if sudo_user and sudo_user != "root":
            env_vars = []
            if sudo_uid.isdigit():
                runtime_dir = f"/run/user/{sudo_uid}"
                if os.path.isdir(runtime_dir):
                    env_vars.extend([f"XDG_RUNTIME_DIR={runtime_dir}", f"DBUS_SESSION_BUS_ADDRESS=unix:path={runtime_dir}/bus"])
            sudo_cmd = ["sudo", "-u", sudo_user]
            if env_vars:
                sudo_cmd.extend(["env"] + env_vars)
            sudo_cmd.extend(args)
            return subprocess.run(sudo_cmd, capture_output=True, timeout=timeout)
    return subprocess.run(args, capture_output=True, timeout=timeout)


def _makedirs_user_owned(target_dir, stop_at_home):
    """Создаёт цепочку пользовательских каталогов и сохраняет владельца реального пользователя при запуске с sudo."""
    os.makedirs(target_dir, exist_ok=True)
    if os.name != "posix" or os.getuid() != 0:
        return
    cur = os.path.abspath(target_dir)
    home_abs = os.path.abspath(stop_at_home) if stop_at_home else ""
    while cur and cur != os.path.dirname(cur) and cur != home_abs:
        fix_posix_permissions(cur)
        if not home_abs or not cur.startswith(home_abs + os.sep):
            break
        cur = os.path.dirname(cur)


def install_autostart():
    """Включает фоновую авто-защиту Update Guard для Windows, Ubuntu/Linux или macOS."""
    cfg = load_config()
    cfg["guard_opt_out"] = False
    cfg["guard_version"] = VERSION
    cur_sig = _current_exe_signature()
    if cur_sig:
        cfg["guard_exe_sig"] = cur_sig
    if cfg.get("guard_interval_sec") == 15:
        cfg["guard_interval_sec"] = 3
    save_config(cfg)
    cmd = _guard_launch_command()

    if os.name == "nt":
        _stop_running_guard()
        _clear_guard_stop_signal()
        no_win = getattr(subprocess, "CREATE_NO_WINDOW", 0x08000000)

        # Если есть права администратора (включая --uac-admin exe) — ставим задачу в Планировщик Windows
        # с RunLevel=HighestAvailable, чтобы сторож тихо стартовал при входе без запросов UAC.
        if is_admin():
            tmp_xml = ""
            try:
                xml_body = _build_windows_task_xml(cmd)
                fd, tmp_xml = tempfile.mkstemp(prefix="depatch_task_", suffix=".xml")
                with os.fdopen(fd, "w", encoding="utf-16", newline="") as f:
                    f.write(xml_body)
                r = subprocess.run(
                    ["schtasks", "/Create", "/F", "/TN", WINDOWS_TASK_NAME, "/XML", tmp_xml],
                    capture_output=True,
                    timeout=12,
                    creationflags=no_win,
                )
                if r.returncode == 0:
                    _delete_windows_run_entry()
                    vbs = _windows_startup_vbs()
                    if vbs and os.path.isfile(vbs):
                        try:
                            os.remove(vbs)
                        except OSError:
                            pass
                    run_r = subprocess.run(
                        ["schtasks", "/Run", "/TN", WINDOWS_TASK_NAME],
                        capture_output=True,
                        timeout=8,
                        creationflags=no_win,
                    )
                    if run_r.returncode != 0:
                        subprocess.Popen(
                            cmd,
                            env=clean_pyinstaller_env(),
                            creationflags=no_win,
                            stdout=subprocess.DEVNULL,
                            stderr=subprocess.DEVNULL,
                        )
                    append_guard_log("Установлена авто-защита от обновлений (Планировщик задач Windows).")
                    return {
                        "ok": True,
                        "message": "Авто-защита включена (Планировщик задач Windows, тихий запуск без UAC).",
                    }
            except Exception:
                pass
            finally:
                if tmp_xml and os.path.isfile(tmp_xml):
                    try:
                        os.remove(tmp_xml)
                    except OSError:
                        pass

        # Запасной вариант без прав администратора: стандартный HKCU\...\Run в реестре Windows (без .vbs-скриптов)
        quoted = " ".join(_quote_windows_arg(c) for c in cmd)
        vbs = _windows_startup_vbs()
        if vbs and os.path.isfile(vbs):
            try:
                os.remove(vbs)
            except OSError:
                pass
        try:
            if not _set_windows_run_entry(quoted):
                return {"ok": False, "message": "Не удалось записать автозапуск в HKCU\\...\\Run."}
            subprocess.Popen(
                cmd,
                env=clean_pyinstaller_env(),
                creationflags=no_win,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
            )
            append_guard_log("Установлена авто-защита от обновлений (Автозапуск пользователя Windows).")
            return {"ok": True, "message": "Авто-защита включена (автозапуск Windows) и запущена в фоне."}
        except Exception as e:
            return {"ok": False, "message": f"Не удалось установить авто-защиту: {e}"}

    home = _real_home()
    if sys.platform == "darwin":
        _stop_running_guard()
        _clear_guard_stop_signal()
        agents_dir = os.path.join(home, "Library", "LaunchAgents")
        plist = os.path.join(agents_dir, f"{MACOS_LABEL}.plist")
        try:
            _makedirs_user_owned(agents_dir, home)
            plist_data = {
                "Label": MACOS_LABEL,
                "ProgramArguments": [str(a) for a in cmd],
                "RunAtLoad": True,
                "KeepAlive": True,
            }
            plist_bytes = plistlib.dumps(plist_data, fmt=plistlib.FMT_XML)
            _atomic_write_small_text(plist, plist_bytes.decode("utf-8"))
            _run_posix_user_cmd(["launchctl", "unload", plist], timeout=8)
            load_r = _run_posix_user_cmd(["launchctl", "load", plist], timeout=8)
            if load_r.returncode != 0:
                subprocess.Popen(
                    cmd,
                    env=clean_pyinstaller_env(),
                    stdout=subprocess.DEVNULL,
                    stderr=subprocess.DEVNULL,
                    start_new_session=True,
                )
            append_guard_log("Установлена авто-защита от обновлений (macOS LaunchAgent).")
            return {"ok": True, "message": "Авто-защита включена (macOS LaunchAgent) и запущена."}
        except Exception as e:
            return {"ok": False, "message": f"Не удалось создать LaunchAgent: {e}"}

    # Ubuntu / Linux: systemd --user + XDG autostart fallback
    _stop_running_guard()
    _clear_guard_stop_signal()
    systemd_exec = _format_systemd_exec(cmd)
    xdg_exec = _format_xdg_desktop_exec(cmd)
    systemd_dir = os.path.join(home, ".config", "systemd", "user")
    unit_path = os.path.join(systemd_dir, LINUX_SERVICE_NAME)
    desktop_path = os.path.join(home, ".config", "autostart", "depatch-guard.desktop")
    try:
        _makedirs_user_owned(systemd_dir, home)
        unit_body = (
            "[Unit]\n"
            "Description=DePatch Update Guard for Google Antigravity\n"
            "After=default.target\n\n"
            "[Service]\n"
            f"ExecStart={systemd_exec}\n"
            "Restart=always\n"
            "RestartSec=10\n\n"
            "[Install]\n"
            "WantedBy=default.target\n"
        )
        _atomic_write_small_text(unit_path, unit_body)

        systemctl_ok = False
        try:
            _run_posix_user_cmd(["systemctl", "--user", "daemon-reload"], timeout=8)
            r = _run_posix_user_cmd(["systemctl", "--user", "enable", "--now", LINUX_SERVICE_NAME], timeout=10)
            systemctl_ok = r.returncode == 0
        except Exception:
            pass

        if systemctl_ok:
            if os.path.isfile(desktop_path):
                try:
                    os.remove(desktop_path)
                except OSError:
                    pass
        else:
            autostart_dir = os.path.join(home, ".config", "autostart")
            _makedirs_user_owned(autostart_dir, home)
            desktop_body = (
                "[Desktop Entry]\n"
                "Type=Application\n"
                "Name=DePatch Update Guard\n"
                f"Exec={xdg_exec}\n"
                "Hidden=false\n"
                "NoDisplay=true\n"
                "X-GNOME-Autostart-enabled=true\n"
            )
            _atomic_write_small_text(desktop_path, desktop_body)
            subprocess.Popen(
                cmd,
                env=clean_pyinstaller_env(),
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                start_new_session=True,
            )

        append_guard_log("Установлена авто-защита от обновлений (Ubuntu/Linux).")
        return {"ok": True, "message": "Авто-защита включена (Ubuntu/Linux) и запущена в фоне."}
    except Exception as e:
        return {"ok": False, "message": f"Не удалось установить авто-защиту: {e}"}


def uninstall_autostart():
    """Отключает авто-защиту Update Guard и останавливает фоновый процесс."""
    _set_guard_opt_out(True)
    if os.name == "nt":
        no_win = getattr(subprocess, "CREATE_NO_WINDOW", 0x08000000)
        _delete_windows_run_entry()
        vbs = _windows_startup_vbs()
        if vbs and os.path.isfile(vbs):
            try:
                os.remove(vbs)
            except OSError:
                pass
        if os.path.isfile(_windows_task_file_path()):
            try:
                subprocess.run(
                    ["schtasks", "/End", "/TN", WINDOWS_TASK_NAME],
                    capture_output=True,
                    timeout=8,
                    creationflags=no_win,
                )
                subprocess.run(
                    ["schtasks", "/Delete", "/TN", WINDOWS_TASK_NAME, "/F"],
                    capture_output=True,
                    timeout=8,
                    creationflags=no_win,
                )
            except Exception:
                pass
        _stop_running_guard()
        append_guard_log("Авто-защита от обновлений отключена и остановлена (Windows).")
        return {"ok": True, "message": "Авто-защита отключена и фоновый процесс остановлен."}

    home = _real_home()
    if sys.platform == "darwin":
        plist = os.path.join(home, "Library", "LaunchAgents", f"{MACOS_LABEL}.plist")
        if os.path.isfile(plist):
            try:
                _run_posix_user_cmd(["launchctl", "unload", plist], timeout=8)
                os.remove(plist)
            except Exception:
                pass
        _stop_running_guard()
        append_guard_log("Авто-защита от обновлений отключена (macOS).")
        return {"ok": True, "message": "Авто-защита отключена и фоновый процесс остановлен."}

    unit_path = os.path.join(home, ".config", "systemd", "user", LINUX_SERVICE_NAME)
    desktop_path = os.path.join(home, ".config", "autostart", "depatch-guard.desktop")
    try:
        _run_posix_user_cmd(["systemctl", "--user", "disable", "--now", LINUX_SERVICE_NAME], timeout=8)
    except Exception:
        pass
    for p in (unit_path, desktop_path):
        if os.path.isfile(p):
            try:
                os.remove(p)
            except OSError:
                pass
    try:
        _run_posix_user_cmd(["systemctl", "--user", "daemon-reload"], timeout=5)
    except Exception:
        pass
    _stop_running_guard()
    append_guard_log("Авто-защита от обновлений отключена (Ubuntu/Linux).")
    return {"ok": True, "message": "Авто-защита отключена и фоновый процесс остановлен."}
