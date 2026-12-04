"""Умная диагностика, анонимный профиль устройства, отслеживание этапов входа Antigravity и экспорт отчётов."""

import ctypes
import glob
import locale
import os
import platform
import re
import subprocess
import sys
import time
from concurrent.futures import ThreadPoolExecutor

from patcher.constants import VERSION
from patcher.core.engine import (
    check_network_diagnostics,
    discover_all,
    get_protected_targets,
    get_state_dir,
    is_hotswap_window,
    load_config,
    save_config,
)
from patcher.core.guard import (
    append_guard_log,
    get_autostart_status,
    read_guard_logs,
)
from patcher.utils.admin import is_admin
from patcher.utils.file import fix_posix_permissions, get_posix_invoking_user_home


_EMAIL_RE = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")
_JWT_RE = re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b")
_SECRET_KV_RE = re.compile(
    r"(?i)((?:bearer\s+|ya29\.|AIza|#t=|"
    r"[?&](?:token|access_token|refresh_token|id_token|code|key|auth)=|"
    r"(?<![a-z0-9_])(?:access_token|refresh_token|id_token|authorization|cookie|x-goog-api-key|api_key)\s*[:=]\s*[\"']?))"
    r"[A-Za-z0-9._\-/+=]{6,}"
)
_CONV_ID_RE = re.compile(r"(?i)((?:conversationId|cascade_id)[=:])[0-9a-f-]{8,}")
_WIN_USER_RE = re.compile(r"(?i)([A-Z]:\\Users\\)([^\\/\s\"']+)")
_MAC_USER_RE = re.compile(r"(/Users/)([^/\s\"']+)")
_LINUX_USER_RE = re.compile(r"(/home/)([^/\s\"']+)")

_ALLOWED_PATH_PLACEHOLDERS = {"user", "name", "username", "example", "public", "default", "<user>"}

_GLOG_LINE_RE = re.compile(
    r"^(?:ERROR:\s*logging before (?:google|flag)\.Init:\s*)?"
    r"([IWEF])(\d{4})\s+(\d{2}:\d{2}:\d{2})(?:\.\d+)?\s+\d+\s+([^\]]+)\]\s*(.*)$"
)

_OEM_PLACEHOLDERS = {
    "",
    "to be filled by o.e.m.",
    "default string",
    "system product name",
    "system manufacturer",
    "not specified",
    "not applicable",
    "none",
    "unknown",
    "o.e.m.",
    "oem",
}


def sanitize_text(text):
    """Удаляет из текста и логов токены, e-mail, ID переписок и имя пользователя ОС."""
    if not text:
        return ""
    out = str(text)
    out = _JWT_RE.sub("<JWT_REDACTED>", out)
    out = _SECRET_KV_RE.sub(r"\1<REDACTED>", out)
    out = _EMAIL_RE.sub("<EMAIL>", out)
    out = _CONV_ID_RE.sub(r"\1<ID>", out)

    def _mask_user(match):
        prefix, uname = match.group(1), match.group(2)
        if uname.lower() in _ALLOWED_PATH_PLACEHOLDERS:
            return match.group(0)
        return f"{prefix}<USER>"

    out = _WIN_USER_RE.sub(_mask_user, out)
    out = _MAC_USER_RE.sub(_mask_user, out)
    out = _LINUX_USER_RE.sub(_mask_user, out)
    return out


def _real_home():
    if os.name == "posix":
        h = get_posix_invoking_user_home()
        if h:
            return h
    return os.path.expanduser("~")


def get_reports_dir():
    d = os.path.join(get_state_dir(), "reports")
    os.makedirs(d, exist_ok=True)
    fix_posix_permissions(d)
    return d


def _session_trace_path():
    return os.path.join(get_state_dir(), "session_trace.log")


def is_monitor_enabled():
    """Умный мониторинг логов включён по умолчанию, пока пользователь явно не отключил его."""
    return not bool(load_config().get("monitor_opt_out", False))


def set_monitor_enabled(enabled):
    """Включает или отключает авто-мониторинг умных логов в ~/.depatch/config.json."""
    cfg = load_config()
    cfg["monitor_opt_out"] = not bool(enabled)
    save_config(cfg)
    return bool(enabled)


def _acquire_monitor_lock():
    """Межпроцессная неблокирующая блокировка, чтобы два окна DePatch не дублировали строки логов."""
    lock_path = os.path.join(get_state_dir(), "monitor.lock")
    try:
        f = open(lock_path, "a+b")
        if os.name == "nt":
            import msvcrt
            f.seek(0)
            if os.path.getsize(lock_path) == 0:
                f.write(b"1")
                f.flush()
            f.seek(0)
            msvcrt.locking(f.fileno(), msvcrt.LK_NBLCK, 1)
        else:
            import fcntl
            fcntl.flock(f.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
        return f
    except OSError:
        try:
            f.close()
        except Exception:
            pass
        return None


def _release_monitor_lock(lock_file):
    if lock_file is None:
        return
    try:
        if os.name == "nt":
            import msvcrt
            lock_file.seek(0)
            msvcrt.locking(lock_file.fileno(), msvcrt.LK_UNLCK, 1)
        else:
            import fcntl
            fcntl.flock(lock_file.fileno(), fcntl.LOCK_UN)
    except OSError:
        pass
    try:
        lock_file.close()
    except OSError:
        pass


def append_session_trace(message):
    """Записывает очищенную от приватных данных строку в хронологию живого монитора."""
    ts = time.strftime("%Y-%m-%d %H:%M:%S")
    line = f"[{ts}] {sanitize_text(message)}\n"
    p = _session_trace_path()
    try:
        if os.path.isfile(p) and os.path.getsize(p) > 256 * 1024:
            with open(p, "r", encoding="utf-8", errors="replace") as f:
                tail = f.readlines()[-200:]
            with open(p, "w", encoding="utf-8", newline="\n") as f:
                f.writelines(tail)
        with open(p, "a", encoding="utf-8", newline="\n") as f:
            f.write(line)
        fix_posix_permissions(p)
    except OSError:
        pass
    return line.strip()


def read_session_trace(limit=60):
    p = _session_trace_path()
    if not os.path.isfile(p):
        return []
    try:
        with open(p, "r", encoding="utf-8", errors="replace") as f:
            lines = [ln.rstrip("\r\n") for ln in f.readlines()]
        return lines[-limit:]
    except OSError:
        return []


def clear_diagnostic_logs(remove_reports=False):
    """Очищает локальный журнал DePatch (guard.log) и хронологию монитора (session_trace.log)."""
    state_dir = get_state_dir()
    guard_log = os.path.join(state_dir, "guard.log")
    trace_log = _session_trace_path()
    cleared = []

    for path in (guard_log, trace_log):
        try:
            if os.path.isfile(path):
                with open(path, "w", encoding="utf-8", newline="\n") as f:
                    f.write("")
                fix_posix_permissions(path)
                cleared.append(os.path.basename(path))
        except OSError:
            pass

    removed_reports = 0
    if remove_reports:
        rdir = get_reports_dir()
        for fpath in glob.glob(os.path.join(rdir, "depatch_report_*.txt")):
            try:
                os.remove(fpath)
                removed_reports += 1
            except OSError:
                pass

    append_guard_log("Журнал DePatch очищен пользователем.")
    return {
        "ok": True,
        "cleared": cleared,
        "removed_reports": removed_reports,
        "message": "Журнал DePatch и хронология монитора очищены.",
    }


def _clean_hw_str(value):
    s = re.sub(r"\s+", " ", str(value or "")).strip()
    if s.lower() in _OEM_PLACEHOLDERS:
        return ""
    return s


def _detect_ag2_bundle_type(targets):
    for t in targets or []:
        if t.get("id") == "manager" and t.get("found") and t.get("path"):
            res_dir = os.path.dirname(os.path.dirname(t["path"]))
            unpacked_pkg = os.path.join(res_dir, "app", "package.json")
            asar_file = os.path.join(res_dir, "app.asar")
            if os.path.isfile(unpacked_pkg):
                return "распакованный app/package.json (Rudex / custom)"
            if os.path.isfile(asar_file):
                return "стандартный app.asar"
    return "не определено"


_CACHED_STATIC_HW = None


def _collect_static_hw_profile():
    """Собирает неизменные характеристики ОС и железа один раз за запуск процесса."""
    global _CACHED_STATIC_HW
    if _CACHED_STATIC_HW is not None:
        return _CACHED_STATIC_HW

    os_name = platform.system()
    arch = platform.machine() or "unknown"
    os_label = f"{os_name} {platform.release()} ({arch})"
    device_model = ""
    form_factor = "не определено"
    cpu_model = _clean_hw_str(platform.processor())
    ram_gb = None
    session_env = ""

    if os.name == "nt":
        try:
            ver = sys.getwindowsversion()
            win_gen = "11" if ver.build >= 22000 else platform.release()
            os_label = f"Windows {win_gen} (Build {ver.build}, {arch})"
        except Exception:
            pass

        try:
            import winreg

            def _reg_str(subkey, val_name):
                try:
                    with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, subkey) as k:
                        v, _ = winreg.QueryValueEx(k, val_name)
                        return _clean_hw_str(v)
                except OSError:
                    return ""

            manuf = _reg_str(r"HARDWARE\DESCRIPTION\System\BIOS", "SystemManufacturer")
            prod = _reg_str(r"HARDWARE\DESCRIPTION\System\BIOS", "SystemProductName")
            if not prod:
                manuf = manuf or _reg_str(r"HARDWARE\DESCRIPTION\System\BIOS", "BaseBoardManufacturer")
                prod = _reg_str(r"HARDWARE\DESCRIPTION\System\BIOS", "BaseBoardProduct")
            if manuf and prod and manuf.lower() not in prod.lower():
                device_model = f"{manuf} {prod}"
            else:
                device_model = prod or manuf

            reg_cpu = _reg_str(r"HARDWARE\DESCRIPTION\System\CentralProcessor\0", "ProcessorNameString")
            if reg_cpu:
                cpu_model = reg_cpu
        except Exception:
            pass

        try:
            class _MEMSTAT(ctypes.Structure):
                _fields_ = [
                    ("dwLength", ctypes.c_ulong),
                    ("dwMemoryLoad", ctypes.c_ulong),
                    ("ullTotalPhys", ctypes.c_ulonglong),
                    ("ullAvailPhys", ctypes.c_ulonglong),
                    ("ullTotalPageFile", ctypes.c_ulonglong),
                    ("ullAvailPageFile", ctypes.c_ulonglong),
                    ("ullTotalVirtual", ctypes.c_ulonglong),
                    ("ullAvailVirtual", ctypes.c_ulonglong),
                    ("ullAvailExtendedVirtual", ctypes.c_ulonglong),
                ]

            ms = _MEMSTAT()
            ms.dwLength = ctypes.sizeof(_MEMSTAT)
            if ctypes.windll.kernel32.GlobalMemoryStatusEx(ctypes.byref(ms)):
                ram_gb = round(ms.ullTotalPhys / (1024 ** 3), 1)
        except Exception:
            pass

        try:
            class _PWRSTAT(ctypes.Structure):
                _fields_ = [
                    ("ACLineStatus", ctypes.c_byte),
                    ("BatteryFlag", ctypes.c_byte),
                    ("BatteryLifePercent", ctypes.c_byte),
                    ("SystemStatusFlag", ctypes.c_byte),
                    ("BatteryLifeTime", ctypes.c_ulong),
                    ("BatteryFullLifeTime", ctypes.c_ulong),
                ]

            ps = _PWRSTAT()
            if ctypes.windll.kernel32.GetSystemPowerStatus(ctypes.byref(ps)):
                form_factor = "ПК (стационарный)" if (ps.BatteryFlag & 128) else "Ноутбук / устройство с батареей"
        except Exception:
            pass

    elif sys.platform == "darwin":
        mac_ver = platform.mac_ver()[0] or platform.release()
        os_label = f"macOS {mac_ver} ({arch})"
        for cmd, key in (
            (["sysctl", "-n", "hw.model"], "model"),
            (["sysctl", "-n", "machdep.cpu.brand_string"], "cpu"),
            (["sysctl", "-n", "hw.memsize"], "ram"),
        ):
            try:
                r = subprocess.run(cmd, capture_output=True, text=True, timeout=3)
                if r.returncode == 0:
                    val = r.stdout.strip()
                    if key == "model":
                        device_model = _clean_hw_str(val)
                        form_factor = "Ноутбук (MacBook)" if "macbook" in device_model.lower() else "Настольный Mac"
                    elif key == "cpu" and val:
                        cpu_model = _clean_hw_str(val)
                    elif key == "ram" and val.isdigit():
                        ram_gb = round(int(val) / (1024 ** 3), 1)
            except Exception:
                pass

    else:
        distro = ""
        try:
            with open("/etc/os-release", "r", encoding="utf-8") as f:
                for ln in f:
                    if ln.startswith("PRETTY_NAME="):
                        distro = ln.split("=", 1)[1].strip().strip('"')
                        break
        except OSError:
            pass
        if distro:
            os_label = f"{distro} (kernel {platform.release()}, {arch})"

        if os.environ.get("WAYLAND_DISPLAY"):
            session_env = "Wayland"
        elif os.environ.get("DISPLAY"):
            session_env = "X11"
        else:
            session_env = "headless / SSH"

        try:
            dmi_base = "/sys/devices/virtual/dmi/id"
            vendor = ""
            prod = ""
            for fn, target in (("sys_vendor", "v"), ("product_name", "p")):
                fp = os.path.join(dmi_base, fn)
                if os.path.isfile(fp):
                    with open(fp, "r", encoding="utf-8", errors="replace") as f:
                        txt = _clean_hw_str(f.read())
                    if target == "v":
                        vendor = txt
                    else:
                        prod = txt
            if vendor and prod and vendor.lower() not in prod.lower():
                device_model = f"{vendor} {prod}"
            else:
                device_model = prod or vendor
        except OSError:
            pass

        try:
            ps_dir = "/sys/class/power_supply"
            if os.path.isdir(ps_dir):
                has_bat = any(name.upper().startswith("BAT") for name in os.listdir(ps_dir))
                form_factor = "Ноутбук / устройство с батареей" if has_bat else "ПК / сервер"
        except OSError:
            pass

        try:
            with open("/proc/cpuinfo", "r", encoding="utf-8", errors="replace") as f:
                for ln in f:
                    if ln.lower().startswith("model name") and ":" in ln:
                        cpu_model = _clean_hw_str(ln.split(":", 1)[1])
                        break
        except OSError:
            pass

        try:
            with open("/proc/meminfo", "r", encoding="utf-8", errors="replace") as f:
                for ln in f:
                    if ln.startswith("MemTotal:"):
                        kb = int(ln.split()[1])
                        ram_gb = round(kb / (1024 ** 2), 1)
                        break
        except Exception:
            pass

    try:
        os_locale = locale.getlocale()[0] or locale.getpreferredencoding(False) or "unknown"
    except Exception:
        os_locale = "unknown"

    run_mode = "автономный бинарник (PyInstaller)" if getattr(sys, "frozen", False) else f"из исходников (Python {platform.python_version()})"
    threads = os.cpu_count() or 0

    _CACHED_STATIC_HW = {
        "os": os_label,
        "arch": arch,
        "form_factor": form_factor,
        "device_model": device_model or "не определено",
        "cpu": f"{cpu_model} ({threads} потоков)" if cpu_model and threads else (cpu_model or f"{threads} потоков"),
        "ram_gb": f"{ram_gb} ГБ" if ram_gb is not None else "не определено",
        "session_env": session_env,
        "locale": str(os_locale),
        "run_mode": run_mode,
    }
    return _CACHED_STATIC_HW


def collect_device_profile(targets=None):
    """Собирает строго анонимный технический профиль устройства для open-source диагностики.

    НЕ собирает и НЕ сохраняет: имя ПК (hostname), имя пользователя, IP/MAC-адреса,
    серийные номера BIOS/дисков, HWID/UUID, токены или содержимое переписок.
    """
    base = dict(_collect_static_hw_profile())
    proxy_set = any(
        bool(os.environ.get(k))
        for k in ("HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "http_proxy", "https_proxy", "all_proxy")
    )
    base["proxy_env"] = proxy_set
    base["admin"] = bool(is_admin())
    base["ag2_bundle_type"] = _detect_ag2_bundle_type(targets)
    return base


def _antigravity_config_roots():
    """Возвращает базовые каталоги данных Antigravity 2.0 и Antigravity IDE для текущей ОС."""
    home = _real_home()
    if os.name == "nt":
        appdata = os.environ.get("APPDATA") or os.path.join(home, "AppData", "Roaming")
        return {
            "ag2": os.path.join(appdata, "Antigravity"),
            "ide": os.path.join(appdata, "Antigravity IDE"),
            "gemini": os.path.join(home, ".gemini", "antigravity"),
        }
    if sys.platform == "darwin":
        app_sup = os.path.join(home, "Library", "Application Support")
        return {
            "ag2": os.path.join(app_sup, "Antigravity"),
            "ide": os.path.join(app_sup, "Antigravity IDE"),
            "gemini": os.path.join(home, ".gemini", "antigravity"),
        }
    xdg_cfg = os.environ.get("XDG_CONFIG_HOME")
    if os.name == "posix" and os.getuid() == 0 and os.environ.get("SUDO_USER") and xdg_cfg and xdg_cfg.startswith("/root"):
        xdg_cfg = ""
    cfg_root = xdg_cfg or os.path.join(home, ".config")
    return {
        "ag2": os.path.join(cfg_root, "Antigravity"),
        "ide": os.path.join(cfg_root, "Antigravity IDE"),
        "gemini": os.path.join(home, ".gemini", "antigravity"),
    }


def discover_antigravity_log_sources(roots=None):
    """Находит актуальные файлы логов Antigravity 2.0, Antigravity IDE и DePatch."""
    r = roots or _antigravity_config_roots()
    ag2_logs = os.path.join(r["ag2"], "logs")
    ide_logs_root = os.path.join(r["ide"], "logs")
    crashes_dir = os.path.join(r["gemini"], "crashes")

    sources = {
        "ag2_main": "",
        "ag2_ls": "",
        "ide_session_dir": "",
        "ide_auth": "",
        "ide_cloudcode": "",
        "ide_main": "",
        "ide_network": "",
        "crashes_dir": crashes_dir if os.path.isdir(crashes_dir) else "",
        "guard_log": os.path.join(get_state_dir(), "guard.log"),
    }

    ag2_main = os.path.join(ag2_logs, "main.log")
    if os.path.isfile(ag2_main):
        sources["ag2_main"] = ag2_main

    ag2_ls = os.path.join(ag2_logs, "language_server.log")
    if os.path.isfile(ag2_ls):
        sources["ag2_ls"] = ag2_ls

    if os.path.isdir(ide_logs_root):
        try:
            subdirs = [
                os.path.join(ide_logs_root, name)
                for name in os.listdir(ide_logs_root)
                if os.path.isdir(os.path.join(ide_logs_root, name))
            ]
            subdirs.sort(key=lambda p: (os.path.basename(p), os.path.getmtime(p)))
            if subdirs:
                latest = subdirs[-1]
                sources["ide_session_dir"] = latest
                for key, fname in (
                    ("ide_auth", "auth.log"),
                    ("ide_cloudcode", "cloudcode.log"),
                    ("ide_main", "main.log"),
                    ("ide_network", "network-shared.log"),
                ):
                    fpath = os.path.join(latest, fname)
                    if os.path.isfile(fpath):
                        sources[key] = fpath
        except OSError:
            pass

    return sources


def _read_tail_lines(path, max_lines=600, max_bytes=262144):
    """Быстро читает последние строки лог-файла без загрузки больших файлов в память."""
    if not path or not os.path.isfile(path):
        return []
    try:
        size = os.path.getsize(path)
        with open(path, "rb") as f:
            if size > max_bytes:
                f.seek(size - max_bytes)
                raw = f.read()
                nl = raw.find(b"\n")
                if nl != -1:
                    raw = raw[nl + 1:]
            else:
                raw = f.read()
        lines = raw.decode("utf-8", errors="replace").splitlines()
        return lines[-max_lines:]
    except OSError:
        return []


def _extract_timestamp(line):
    m = re.search(r"(\d{4}-\d{2}-\d{2}\s+\d{2}:\d{2}:\d{2})", line)
    if m:
        return m.group(1)
    gm = _GLOG_LINE_RE.match(line.strip())
    if gm:
        return gm.group(3)
    return ""


def parse_glog_line(raw_line):
    """Разбирает строку Go/glog формата `language_server.log` на (severity, time, src, body)."""
    s = raw_line.strip()
    m = _GLOG_LINE_RE.match(s)
    if not m:
        return "", "", "", s
    return m.group(1), m.group(3), m.group(4).strip(), m.group(5).strip()


def _is_benign_ls_noise(src_file, body):
    """Отсекает заведомо безвредный системный шум language_server.log и состояние до входа в аккаунт."""
    low_src = (src_file or "").lower()
    low_body = (body or "").lower()
    if "cs path /usr/bin/cs invalid" in low_body or "failed to get cs path" in low_body:
        return True
    if "admin controls not applicable" in low_body:
        return True
    if "you are not logged into antigravity" in low_body:
        return True
    if any(n in low_src for n in ("llm_monitor.go", "monitor_config_manager", "monitoring.go", "runner.go")):
        return True
    return False


def _is_benign_main_noise(line):
    """Отсекает безвредный системный шум Electron main.log (например, отсутствие WSL на Windows 10)."""
    low = (line or "").lower()
    if any(k in low for k in ("failed to list wsl distros", "wsl:get-state failed", "wsl.exe --list --verbose")):
        return True
    return False


def _classify_auth_status_line(low_line):
    """Точно классифицирует строку `[auth-status]`, разделяя DNS, HTTP 403, регион и состояние до входа."""
    if "[auth-status]" not in low_line:
        return None
    if "get_auth_status valid=true" in low_line:
        return "ok_access"
    if "has_token=true" in low_line:
        return "ok_token"
    if "has_token=false" in low_line:
        return "unauthenticated"
    if "valid=false" in low_line or "failure_details" in low_line or "ineligible" in low_line or "not_eligible" in low_line:
        if "net_error=dns" in low_line or "net_error=" in low_line or "reason=transient" in low_line:
            return "dns"
        if "reason=ineligible" in low_line or "not_eligible" in low_line or "ineligible" in low_line:
            return "eligibility"
        if "http_status=403" in low_line:
            return "http_403"
        return "auth_error"
    return None


def _slice_last_ag2_session(lines):
    """Выделяет строки последнего запуска Antigravity 2.0 (от последнего `Starting app`)."""
    last_idx = -1
    for i, ln in enumerate(lines):
        if "Starting app (" in ln or "Starting app " in ln:
            last_idx = i
    if last_idx >= 0:
        return lines[max(0, last_idx - 2):]
    return lines[-120:]


def _list_running_antigravity_processes():
    """Возвращает сводку запущенных процессов Antigravity/language_server/agy без приватных аргументов."""
    keywords = ("antigravity", "language_server", "agy", "depatch")
    counts = {}
    try:
        if os.name == "nt":
            r = subprocess.run(
                ["tasklist", "/FO", "CSV", "/NH"],
                capture_output=True,
                text=True,
                errors="replace",
                timeout=6,
                creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0x08000000),
            )
            if r.returncode == 0:
                for line in (r.stdout or "").splitlines():
                    parts = [p.strip().strip('"') for p in line.split(",")]
                    if parts and parts[0]:
                        name = parts[0]
                        low = name.lower()
                        if any(k in low for k in keywords):
                            counts[name] = counts.get(name, 0) + 1
        else:
            r = subprocess.run(["ps", "-eo", "comm="], capture_output=True, text=True, errors="replace", timeout=5)
            if r.returncode == 0:
                for line in (r.stdout or "").splitlines():
                    name = line.strip()
                    low = name.lower()
                    if name and any(k in low for k in keywords):
                        counts[name] = counts.get(name, 0) + 1
    except Exception:
        pass
    return counts


def _count_recent_crashes(crashes_dir, max_age_sec=86400):
    if not crashes_dir or not os.path.isdir(crashes_dir):
        return 0
    now = time.time()
    count = 0
    crash_exts = (".dmp", ".crash", ".ips", ".log", ".txt")
    try:
        for root, _dirs, files in os.walk(crashes_dir):
            for fname in files:
                if not fname.lower().endswith(crash_exts):
                    continue
                p = os.path.join(root, fname)
                try:
                    if os.path.getsize(p) > 0 and (now - os.path.getmtime(p)) <= max_age_sec:
                        count += 1
                except OSError:
                    pass
    except OSError:
        pass
    return count


_ELIGIBILITY_ERROR_MARKERS = (
    "this account is not eligible",
    "location_not_eligible",
    "unsupported_location",
    "ccpa_ineligible",
    "account_state_invalid",
    "user location is not supported",
    "location is not supported",
    "ineligible_reason",
    "reason=ineligible",
    "not eligible for antigravity",
    "not eligible for gemini code assist",
)

_AUTH_ERROR_MARKERS = (
    "no stored token",
    "keyring error",
    "oauth2: token refresh",
    "failed to compute token",
    "failed to fetchlicenses",
    "do not have a valid license",
    "#3501",
    "unauthenticated",
    "permission_denied",
    "permission denied",
    "failure_details",
    "auth failed",
    "has_valid_auth=false",
    "hasvalidauth=false",
)

_NET_ERROR_MARKERS = (
    "no such host",
    "err_name_not_resolved",
    "err_connection_refused",
    "err_ssl_protocol_error",
    "x509:",
    "context deadline exceeded",
    "connection reset by peer",
    "eof",
)


def _parse_ag2_stages(session_lines, ls_lines):
    """Разбирает полный цикл Antigravity 2.0: запуск → Hub → авторизация/регион → CloudCode → чат."""
    stages = [
        {"id": "ag2_start", "label": "Запуск Antigravity 2.0", "status": "pending", "time": "", "detail": ""},
        {"id": "ag2_ls_spawn", "label": "Старт language_server", "status": "pending", "time": "", "detail": ""},
        {"id": "ag2_hub_port", "label": "Поднятие локального Hub-сервера", "status": "pending", "time": "", "detail": ""},
        {"id": "ag2_auth_bootstrap", "label": "Загрузка интерфейса входа (AuthBootstrap)", "status": "pending", "time": "", "detail": ""},
        {"id": "ag2_auth_result", "label": "Авторизация и проверка доступа/региона", "status": "pending", "time": "", "detail": ""},
        {"id": "ag2_cloudcode", "label": "Запросы CloudCode API (профиль и модели)", "status": "pending", "time": "", "detail": ""},
        {"id": "ag2_chat_ready", "label": "Загрузка чатов и работа моделей", "status": "pending", "time": "", "detail": ""},
        {"id": "ag2_updater", "label": "Фоновая проверка обновлений", "status": "pending", "time": "", "detail": ""},
    ]
    by_id = {s["id"]: s for s in stages}
    errors = []
    ls_key_lines = []
    cc_endpoints = []

    for raw in session_lines:
        ln = sanitize_text(raw)
        low = ln.lower()
        ts = _extract_timestamp(ln)

        if "starting app (" in low or "starting app " in low:
            m = re.search(r"Starting app\s*\(([^)]+)\)", ln)
            by_id["ag2_start"].update(status="ok", time=ts, detail=m.group(1) if m else "запущен")
        elif "spawning:" in low and "language_server" in low:
            by_id["ag2_ls_spawn"].update(status="ok", time=ts, detail="language_server запущен")
        elif "port changed! reloading all windows" in low or ("reloading all windows" in low and "127.0.0.1" in low):
            by_id["ag2_hub_port"].update(status="ok", time=ts, detail="локальный Hub отвечает")
        elif "[authbootstrap]" in low:
            if "[error]" in low or "fail" in low:
                by_id["ag2_auth_bootstrap"].update(status="error", time=ts, detail=ln[-140:])
            else:
                by_id["ag2_auth_bootstrap"].update(status="ok", time=ts, detail="Hub URL загружен")
        elif "[autoupdater]" in low:
            if "[error]" in low or "failed" in low:
                by_id["ag2_updater"].update(status="warn", time=ts, detail=ln[-120:])
            elif "update downloaded:" in low:
                m_ver = re.search(r"Update downloaded:\s*([0-9A-Za-z._-]+)", ln)
                ver_s = f"v{m_ver.group(1)}" if m_ver else ""
                by_id["ag2_updater"].update(status="warn", time=ts, detail=f"обновление {ver_s} скачано (ждёт перезапуска)".strip())
            elif "update available:" in low:
                m_ver = re.search(r"Update available:\s*([0-9A-Za-z._-]+)", ln)
                ver_s = f"v{m_ver.group(1)}" if m_ver else ""
                by_id["ag2_updater"].update(status="warn", time=ts, detail=f"доступно обновление {ver_s}".strip())
            elif "up to date" in low:
                m_ver = re.search(r"Up to date\s*\(([^)]+)\)", ln)
                ver_s = f"v{m_ver.group(1)}" if m_ver else ""
                by_id["ag2_updater"].update(status="ok", time=ts, detail=f"актуальная версия {ver_s}".strip())
            elif by_id["ag2_updater"]["status"] == "pending":
                by_id["ag2_updater"].update(status="ok", time=ts, detail="активен")

        if "[error]" in low or "fatal" in low or "panic:" in low or "exited with code" in low:
            cleaned = ln.strip()
            if cleaned and not cleaned.endswith("[error]") and not _is_benign_main_noise(cleaned):
                errors.append(f"[AG2 main.log] {cleaned[:260]}")

    for raw in ls_lines[-400:]:
        cleaned = sanitize_text(raw).strip()
        if not cleaned:
            continue
        sev, ts, src, body = parse_glog_line(cleaned)
        if _is_benign_ls_noise(src, body):
            continue
        low = body.lower()

        if "starting language server process" in low:
            if by_id["ag2_ls_spawn"]["status"] == "pending":
                by_id["ag2_ls_spawn"].update(status="ok", time=ts, detail="language_server стартовал")
            ls_key_lines.append(f"[{ts or '--'}] {body[:200]}")
        elif "initialized server successfully" in low:
            if by_id["ag2_hub_port"]["status"] == "pending":
                by_id["ag2_hub_port"].update(status="ok", time=ts, detail=body[:90])
            ls_key_lines.append(f"[{ts or '--'}] {body[:200]}")
        elif "serving ui bundle from embedded assets" in low:
            if by_id["ag2_auth_bootstrap"]["status"] == "pending":
                by_id["ag2_auth_bootstrap"].update(status="ok", time=ts, detail="UI bundle загружен")
        elif "auth succeeded" in low:
            by_id["ag2_auth_result"].update(status="ok", time=ts, detail="Auth succeeded (вход подтверждён)")
            ls_key_lines.append(f"[{ts or '--'}] {body[:200]}")
        elif "[auth-status]" in low:
            ls_key_lines.append(f"[{ts or '--'}] {body[:200]}")
            auth_cls = _classify_auth_status_line(low)
            if auth_cls == "ok_access":
                by_id["ag2_auth_result"].update(status="ok", time=ts, detail="Доступ подтверждён (get_auth_status valid=true)")
            elif auth_cls == "ok_token":
                if by_id["ag2_auth_result"]["status"] != "error":
                    by_id["ag2_auth_result"].update(status="ok", time=ts, detail="Auth token активен (has_token=true)")
            elif auth_cls == "unauthenticated":
                if by_id["ag2_auth_result"]["status"] == "pending":
                    by_id["ag2_auth_result"].update(status="warn", time=ts, detail="Ожидание входа (has_token=false)")
            elif auth_cls == "dns":
                by_id["ag2_auth_result"].update(status="error", time=ts, detail=f"Ошибка DNS/сети ({body[:120]})")
                errors.append(f"[AG2 language_server.log] {body[:260]}")
            elif auth_cls == "http_403":
                by_id["ag2_auth_result"].update(status="error", time=ts, detail=f"Отказ Google API HTTP 403 ({body[:110]})")
                errors.append(f"[AG2 language_server.log] {body[:260]}")
            elif auth_cls in ("eligibility", "auth_error"):
                by_id["ag2_auth_result"].update(status="error", time=ts, detail=body[:140])
                errors.append(f"[AG2 language_server.log] {body[:260]}")
        elif any(m in low for m in _ELIGIBILITY_ERROR_MARKERS):
            by_id["ag2_auth_result"].update(status="error", time=ts, detail=body[:140])
            errors.append(f"[AG2 language_server.log] {body[:260]}")
            ls_key_lines.append(f"[{ts or '--'}] [ERR] {body[:200]}")
        elif any(m in low for m in _AUTH_ERROR_MARKERS):
            by_id["ag2_auth_result"].update(status="error", time=ts, detail=body[:140])
            errors.append(f"[AG2 language_server.log] {body[:260]}")
            ls_key_lines.append(f"[{ts or '--'}] [ERR] {body[:200]}")

        # CloudCode API & загрузка моделей
        for ep in ("loadCodeAssist", "onboardUser", "fetchAvailableModels"):
            if f"v1internal:{ep.lower()}" in low:
                if ep not in cc_endpoints:
                    cc_endpoints.append(ep)
                if by_id["ag2_cloudcode"]["status"] != "error":
                    by_id["ag2_cloudcode"].update(status="ok", time=ts, detail=", ".join(cc_endpoints))
                ls_key_lines.append(f"[{ts or '--'}] CloudCode {ep}")
        if "state refresh took" in low:
            if by_id["ag2_cloudcode"]["status"] == "pending":
                by_id["ag2_cloudcode"].update(status="ok", time=ts, detail=body[:80])
            ls_key_lines.append(f"[{ts or '--'}] {body[:200]}")

        # Появление чата и работа диалогов/моделей
        if "[summaries] reconcile checked" in low:
            m_conv = re.search(r"checked\s+(\d+)\s+conversations", body, re.IGNORECASE)
            cnt = f"{m_conv.group(1)} диалогов" if m_conv else "история синхронизирована"
            if by_id["ag2_chat_ready"]["status"] == "pending":
                by_id["ag2_chat_ready"].update(status="ok", time=ts, detail=f"чат загружен ({cnt})")
            ls_key_lines.append(f"[{ts or '--'}] {body[:200]}")
        elif "v1internal:streamgeneratecontent" in low or "send_user_cascade_message" in low:
            by_id["ag2_chat_ready"].update(status="ok", time=ts, detail="чат активен (стрим ответов модели работает)")
            if not ls_key_lines or "streamGenerateContent" not in ls_key_lines[-1]:
                ls_key_lines.append(f"[{ts or '--'}] Чат активен: streamGenerateContent")

        # Общие ошибки уровня E / F или HTTP 4xx/5xx/сетевые ошибки
        is_glog_err = sev in ("E", "F")
        is_http_err = bool(re.search(r"\b(?:http|status|code)\s*[:=]?\s*(?:400|401|403|429|500|502|503)\b", low))
        is_warn_err = sev == "W" and any(k in low for k in ("fail", "error", "denied", "ineligible", "unauth", "timeout", "refused", "invalid"))
        if is_glog_err or is_http_err or is_warn_err:
            tag = f"[AG2 language_server.log] [{sev or 'ERR'}] {body[:260]}"
            if tag not in errors:
                errors.append(tag)
            if any(k in low for k in ("cloudcode", "loadcodeassist", "onboarduser", "fetchavailablemodels", "streamgeneratecontent")):
                by_id["ag2_cloudcode"].update(status="error", time=ts, detail=body[:140])

    if by_id["ag2_auth_result"]["status"] == "ok":
        # После успешного перезапуска и входа (например, горячей замены) плановый exit code 1 уже не актуален
        errors = [e for e in errors if "language server crashed: exited with code 1" not in e.lower()]

    if by_id["ag2_start"]["status"] == "ok" and by_id["ag2_ls_spawn"]["status"] == "pending":
        by_id["ag2_ls_spawn"].update(status="error", detail="language_server не зафиксирован после старта")
    if by_id["ag2_ls_spawn"]["status"] == "ok" and by_id["ag2_hub_port"]["status"] == "pending" and by_id["ag2_auth_bootstrap"]["status"] == "pending":
        by_id["ag2_hub_port"].update(status="warn", detail="Hub-порт не подтверждён в логе текущей сессии")

    return stages, errors, ls_key_lines[-25:]


def _parse_ide_stages(auth_lines, cloudcode_lines, main_lines, net_lines):
    """Разбирает этапы входа и CloudCode API в Antigravity IDE."""
    stages = [
        {"id": "ide_onboarding", "label": "Сервер входа (BrowserOnboarding)", "status": "pending", "time": "", "detail": ""},
        {"id": "ide_auth_validate", "label": "Проверка OAuth / валидация входа", "status": "pending", "time": "", "detail": ""},
        {"id": "ide_auth_signed_in", "label": "Успешная авторизация (signedIn)", "status": "pending", "time": "", "detail": ""},
        {"id": "ide_cloudcode", "label": "Запросы CloudCode API (модели / онбординг)", "status": "pending", "time": "", "detail": ""},
    ]
    by_id = {s["id"]: s for s in stages}
    errors = []

    for raw in main_lines[-120:]:
        ln = sanitize_text(raw).strip()
        low = ln.lower()
        ts = _extract_timestamp(ln)
        if "browser onboarding server started" in low:
            by_id["ide_onboarding"].update(status="ok", time=ts, detail="локальный сервер входа запущен")
        if "[error]" in low:
            errors.append(f"[IDE main.log] {ln[:260]}")

    for raw in auth_lines[-150:]:
        ln = sanitize_text(raw).strip()
        low = ln.lower()
        ts = _extract_timestamp(ln)
        m = re.search(r"Auth state changed to:\s*([A-Za-z0-9_-]+)", ln)
        if m:
            st_name = m.group(1)
            if st_name.lower() == "validatinglogin":
                by_id["ide_auth_validate"].update(status="ok", time=ts, detail="validatingLogin")
            elif st_name.lower() in ("success", "signedin"):
                by_id["ide_auth_signed_in"].update(status="ok", time=ts, detail=st_name)
            elif st_name.lower() in ("error", "failed", "signedout", "unauthenticated"):
                by_id["ide_auth_signed_in"].update(status="error", time=ts, detail=st_name)
        elif "handleauthrefresh" in low:
            by_id["ide_auth_validate"].update(status="ok", time=ts, detail="OAuth token refresh")
        if any(k in low for k in ("[error]", "failed", "user location", "not eligible", "ineligible", "3501")):
            errors.append(f"[IDE auth.log] {ln[:260]}")

    if by_id["ide_auth_validate"]["status"] == "ok" and by_id["ide_auth_signed_in"]["status"] == "pending":
        by_id["ide_auth_signed_in"].update(status="error", detail="застрял на validatingLogin (signedIn не достигнут)")

    cc_ok_calls = []
    for raw in cloudcode_lines[-150:]:
        ln = sanitize_text(raw).strip()
        low = ln.lower()
        ts = _extract_timestamp(ln)
        for ep in ("loadCodeAssist", "onboardUser", "fetchAvailableModels"):
            if ep.lower() in low and ep not in cc_ok_calls:
                cc_ok_calls.append(ep)
        if any(k in low for k in ("[error]", "400", "401", "403", "500", "failed", "user location", "not supported", "not eligible", "ineligible", "3501", "valid license", "no such host")):
            errors.append(f"[IDE cloudcode.log] {ln[:260]}")
            by_id["ide_cloudcode"].update(status="error", time=ts, detail=ln[-120:])
        elif cc_ok_calls and by_id["ide_cloudcode"]["status"] != "error":
            by_id["ide_cloudcode"].update(status="ok", time=ts, detail=", ".join(cc_ok_calls))

    for raw in net_lines[-80:]:
        ln = sanitize_text(raw).strip()
        low = ln.lower()
        if "[error]" in low and "googleapis.com" in low:
            errors.append(f"[IDE network.log] {ln[:260]}")

    return stages, errors


def _extract_ag2_update_history(raw_main_lines):
    """Извлекает историю обновлений Antigravity 2.0 из main.log (скачивания и смены версий)."""
    events = []
    last_ver = ""
    for raw in raw_main_lines:
        ln = sanitize_text(raw).strip()
        if not ln:
            continue
        low = ln.lower()
        ts = _extract_timestamp(ln)
        if "starting app (" in low:
            m = re.search(r"Starting app\s*\(v?([^)]+)\)", ln)
            if m:
                ver = m.group(1).strip()
                if last_ver and ver != last_ver:
                    events.append(f"[{ts or '--'}] Смена версии Antigravity 2.0: v{last_ver} → v{ver}")
                last_ver = ver
        elif "[autoupdater] update available:" in low:
            m = re.search(r"Update available:\s*([0-9A-Za-z._-]+)", ln)
            if m:
                events.append(f"[{ts or '--'}] Найдено обновление Antigravity: v{m.group(1)}")
        elif "[autoupdater] update downloaded:" in low:
            m = re.search(r"Update downloaded:\s*([0-9A-Za-z._-]+)", ln)
            if m:
                events.append(f"[{ts or '--'}] Обновление v{m.group(1)} скачано (установка при перезапуске)")
    return events[-12:]


def classify_problems(targets, network_res, ag2_stages, ide_stages, recent_errors, recent_crashes=0, session_trace=None):
    """Классифицирует найденные сбои и формирует точные причины + рекомендации."""
    problems = []
    cur_err_text = "\n".join(recent_errors or []).lower()
    trace_text = "\n".join(session_trace or []).lower()
    ag2_auth_ok = any(s.get("id") == "ag2_auth_result" and s.get("status") == "ok" for s in (ag2_stages or []))
    joined_errors = cur_err_text if ag2_auth_ok else (cur_err_text + "\n" + trace_text)

    for t in targets:
        if not t.get("found"):
            continue
        st = t.get("status")
        if st == "unknown":
            problems.append({
                "code": "SIGNATURE_UNKNOWN",
                "severity": "error",
                "title": f"{t['name']}: неизвестная сборка / сигнатура не найдена",
                "hint": "Вышла новая сборка Google Antigravity — отправьте этот отчёт разработчику для обновления сигнатуры.",
            })
        elif st == "locked":
            problems.append({
                "code": "TARGET_LOCKED",
                "severity": "warn",
                "title": f"{t['name']}: файл заблокирован запущенным процессом",
                "hint": "Закройте Antigravity или включите опцию «Закрывать процессы при блокировке файла».",
            })

    if network_res and not network_res.get("ok"):
        if network_res.get("loopback_hijack"):
            problems.append({
                "code": "LOOPBACK_PROXY_CONFLICT",
                "severity": "error",
                "title": f"Локальный перехват доменов Google API ({', '.join(network_res['loopback_hijack'])})",
                "hint": "Остался конфликт со сторонним прокси-патчером или запись в файле hosts (127.x). Нажмите «Починить DNS» или выполните очистку следов (--cleanup).",
            })
        else:
            problems.append({
                "code": "NETWORK_OR_DNS",
                "severity": "error",
                "title": "Проблема сети или DNS до серверов Google API",
                "hint": network_res.get("message", "Проверьте DNS / VPN."),
            })

    if any(m in joined_errors for m in _ELIGIBILITY_ERROR_MARKERS):
        problems.append({
            "code": "REGION_OR_ELIGIBILITY_BLOCK",
            "severity": "error",
            "title": "Ограничение региона / eligibility аккаунта в логах Antigravity",
            "hint": "Проверьте, что нужный компонент обработан в DePatch и перезапущен. Если ошибка остаётся на обработанном клиенте, проверьте DNS/VPN или аккаунт.",
        })

    if "http_status=403" in joined_errors:
        problems.append({
            "code": "API_HTTP_403_BLOCK",
            "severity": "error",
            "title": "Отказ Google API (HTTP 403) в логах Antigravity",
            "hint": "Сервер Google отклонил запрос по IP/региону или через общий DNS-прокси. Попробуйте чистый VPN или другой DNS (1.1.1.1 / 8.8.8.8).",
        })

    if "#3501" in joined_errors or "do not have a valid license" in joined_errors or "failed to fetchlicenses" in joined_errors:
        problems.append({
            "code": "LICENSE_ERROR_3501",
            "severity": "error",
            "title": "Ошибка лицензии аккаунта (#3501 / FetchLicenses / HTTP 500)",
            "hint": "Серверная ошибка на стороне аккаунта Google API — попробуйте войти под другим аккаунтом.",
        })

    if any(k in joined_errors for k in ("err_name_not_resolved", "no such host", "net_error=dns", "err_ssl_protocol_error", "err_connection_refused", "x509:")):
        problems.append({
            "code": "LOG_NETWORK_ERROR",
            "severity": "warn",
            "title": "Сетевые или DNS/SSL-ошибки в логах Antigravity",
            "hint": "В логах зафиксированы сбои DNS/SSL/соединения. Проверьте файл hosts, системный DNS (1.1.1.1 / 8.8.8.8) или VPN.",
        })

    for st in ag2_stages + ide_stages:
        if st["status"] == "error":
            problems.append({
                "code": f"STAGE_FAILED_{st['id'].upper()}",
                "severity": "error",
                "title": f"Сбой этапа «{st['label']}»",
                "hint": st.get("detail") or "Проверьте фрагмент логов в отчёте.",
            })

    if recent_crashes > 0:
        problems.append({
            "code": "RECENT_CRASHES",
            "severity": "warn",
            "title": f"Найдены свежие crash-файлы Antigravity за 24ч ({recent_crashes} шт.)",
            "hint": "Если приложение падает при запуске, приложите этот отчёт — проверим совместимость бинаря.",
        })

    return problems


def analyze_antigravity_launch(roots=None, targets=None, check_network=True):
    """Выполняет полный параллельный умный анализ устройства, этапов запуска/входа/чата Antigravity и DePatch."""
    if targets is None:
        targets = discover_all()
    sources = discover_antigravity_log_sources(roots=roots)

    def _scan_legacy_safe():
        try:
            from patcher.core.cleanup import scan_legacy_traces
            tpaths = [t.get("path") for t in (targets or []) if t.get("path")]
            return scan_legacy_traces(target_paths=tpaths, check_tasks=True)
        except Exception:
            return {"tasks": [], "autostart_files": [], "shortcuts": [], "dirs": [], "orphan_files": [], "loopback_hosts": [], "total": 0}

    with ThreadPoolExecutor(max_workers=5) as pool:
        dev_fut = pool.submit(collect_device_profile, targets)
        net_fut = pool.submit(check_network_diagnostics, 3.0) if check_network else None
        guard_fut = pool.submit(get_autostart_status)
        procs_fut = pool.submit(_list_running_antigravity_processes)
        legacy_fut = pool.submit(_scan_legacy_safe)

        ag2_raw = _read_tail_lines(sources["ag2_main"], max_lines=500) if sources["ag2_main"] else []
        ag2_update_history = _extract_ag2_update_history(ag2_raw) if ag2_raw else []
        ag2_session = _slice_last_ag2_session(ag2_raw) if ag2_raw else []
        ag2_ls_raw = _read_tail_lines(sources["ag2_ls"], max_lines=400) if sources["ag2_ls"] else []
        ag2_stages, ag2_errors, ag2_ls_events = (
            _parse_ag2_stages(ag2_session, ag2_ls_raw) if (ag2_session or ag2_ls_raw) else ([], [], [])
        )

        ide_target = next((t for t in targets if t.get("id") == "ide"), None)
        ide_installed = True if ide_target is None else bool(ide_target.get("found"))
        ide_auth = _read_tail_lines(sources["ide_auth"], max_lines=150) if (ide_installed and sources["ide_auth"]) else []
        ide_cc = _read_tail_lines(sources["ide_cloudcode"], max_lines=150) if (ide_installed and sources["ide_cloudcode"]) else []
        ide_main = _read_tail_lines(sources["ide_main"], max_lines=120) if (ide_installed and sources["ide_main"]) else []
        ide_net = _read_tail_lines(sources["ide_network"], max_lines=80) if (ide_installed and sources["ide_network"]) else []
        has_ide_logs = bool(ide_auth or ide_cc or ide_main)
        ide_stages, ide_errors = _parse_ide_stages(ide_auth, ide_cc, ide_main, ide_net) if has_ide_logs else ([], [])

        recent_errors = (ag2_errors + ide_errors)[-40:]
        recent_crashes = _count_recent_crashes(sources["crashes_dir"])
        session_trace = read_session_trace(limit=40)

        device = dev_fut.result()
        network_res = net_fut.result() if net_fut is not None else None
        guard_st = guard_fut.result()
        running_procs = procs_fut.result()
        legacy_traces = legacy_fut.result()

    problems = classify_problems(
        targets,
        network_res,
        ag2_stages,
        ide_stages,
        recent_errors,
        recent_crashes,
        session_trace=session_trace,
    )
    if legacy_traces and (legacy_traces.get("tasks") or legacy_traces.get("autostart_files")):
        problems.append({
            "code": "LEGACY_PATCHER_CONFLICT",
            "severity": "warn",
            "title": "Обнаружены следы автозапуска прошлых патчеров",
            "hint": "Выполните очистку следов в DePatch (кнопка «Очистить следы» или флаг --cleanup), чтобы устранить конфликты.",
        })

    if any(p["severity"] == "error" for p in problems):
        severity = "error"
    elif problems:
        severity = "warn"
    else:
        severity = "ok"

    if severity == "ok":
        summary = "Диагностика: критических проблем не обнаружено."
    elif severity == "warn":
        summary = f"Диагностика: найдено предупреждений — {len(problems)}."
    else:
        err_cnt = sum(1 for p in problems if p["severity"] == "error")
        summary = f"Диагностика: обнаружено проблем — {err_cnt} (отчёт готов к отправке)."

    return {
        "ok": severity != "error",
        "severity": severity,
        "summary": summary,
        "device": device,
        "targets": targets,
        "network": network_res,
        "guard": guard_st,
        "protected": get_protected_targets() or [],
        "ag2_stages": ag2_stages,
        "ag2_update_history": ag2_update_history,
        "ide_stages": ide_stages,
        "ag2_ls_events": ag2_ls_events,
        "ag2_session_tail": [sanitize_text(ln) for ln in ag2_session[-20:]],
        "ide_auth_tail": [sanitize_text(ln) for ln in ide_auth[-15:]],
        "ide_cloudcode_tail": [sanitize_text(ln) for ln in ide_cc[-15:]],
        "session_trace": session_trace,
        "recent_errors": recent_errors,
        "recent_crashes": recent_crashes,
        "problems": problems,
        "legacy_traces": legacy_traces,
        "running_processes": running_procs,
        "sources": {k: sanitize_text(v) for k, v in sources.items() if v},
        "guard_logs": [sanitize_text(ln) for ln in read_guard_logs(limit=35)],
    }


def build_diagnostic_report(analysis=None, trigger_reason="", extra_notes=None):
    """Формирует компактный, очищенный от приватных данных отчёт для разработчика / ИИ."""
    if analysis is None:
        analysis = analyze_antigravity_launch()

    dev = analysis.get("device") or collect_device_profile(targets=analysis.get("targets"))
    ts = time.strftime("%Y-%m-%d %H:%M:%S")
    lines = [
        f"=== DePatch Smart Diagnostic Report (v{VERSION}) ===",
        f"Время: {ts}",
    ]
    if trigger_reason:
        lines.append(f"Повод отчёта: {sanitize_text(trigger_reason)}")
    lines.append(f"Итог: {analysis['summary']}")
    lines.append("")

    # 0. Анонимный профиль устройства и окружения
    lines.append("--- 0. УСТРОЙСТВО И ОКРУЖЕНИЕ (АНОНИМНО) ---")
    lines.append(f"  ОС: {dev.get('os', 'не определено')}")
    lines.append(f"  Устройство: {dev.get('form_factor', '—')} | Модель: {dev.get('device_model', '—')}")
    lines.append(f"  CPU: {dev.get('cpu', '—')} | RAM: {dev.get('ram_gb', '—')}")
    env_parts = [
        f"Режим: {dev.get('run_mode', '—')}",
        f"Admin: {'да' if dev.get('admin') else 'нет'}",
        f"Локаль: {dev.get('locale', '—')}",
        f"Прокси (env): {'да' if dev.get('proxy_env') else 'нет'}",
    ]
    if dev.get("session_env"):
        env_parts.append(f"Графика: {dev['session_env']}")
    lines.append("  " + " | ".join(env_parts))
    lines.append(f"  Сборка Antigravity 2.0: {dev.get('ag2_bundle_type', '—')}")
    lines.append("")

    # 1. Проблемы
    lines.append("--- 1. ОБНАРУЖЕННЫЕ ПРОБЛЕМЫ ---")
    if analysis["problems"]:
        for p in analysis["problems"]:
            tag = "ERR" if p["severity"] == "error" else "WARN"
            lines.append(f"  [{tag}] ({p['code']}) {p['title']}")
            if p.get("hint"):
                lines.append(f"        -> {p['hint']}")
    else:
        lines.append("  Проблем не выявлено.")
    lines.append("")

    # 2. Состояние компонентов
    lines.append("--- 2. КОМПОНЕНТЫ ANTIGRAVITY ---")
    protected = set(analysis.get("protected") or [])
    for t in analysis.get("targets") or []:
        prot = "Guard:ON" if t["id"] in protected else "Guard:OFF"
        ver = f" v{t['version']}" if t.get("version") else ""
        bak = "bak:да" if t.get("has_backup") else "bak:нет"
        path_clean = sanitize_text(t.get("path") or "—")
        lines.append(f"  - {t['name']}{ver}: status={t['status']} | {t.get('size_human', '—')} | {bak} | {prot}")
        if t.get("found"):
            lines.append(f"    path: {path_clean}")
            if t.get("gate"):
                lines.append(f"    gate: {t['gate']}")
    g = analysis.get("guard") or {}
    lines.append(f"  Update Guard: enabled={g.get('enabled')} ({g.get('method', '—')})")
    procs = analysis.get("running_processes") or {}
    if procs:
        proc_str = ", ".join(f"{k} x{v}" for k, v in sorted(procs.items()))
        lines.append(f"  Активные процессы: {proc_str}")
    leg = analysis.get("legacy_traces") or {}
    if leg.get("total"):
        parts = []
        if leg.get("tasks"):
            parts.append(f"задачи: {', '.join(leg['tasks'])}")
        if leg.get("autostart_files"):
            parts.append(f"автозапуск: {len(leg['autostart_files'])}")
        if leg.get("dirs"):
            parts.append(f"папки: {len(leg['dirs'])}")
        if leg.get("orphan_files"):
            parts.append(f"временные файлы: {len(leg['orphan_files'])}")
        if leg.get("loopback_hosts"):
            parts.append(f"loopback hosts: {len(leg['loopback_hosts'])}")
        if parts:
            lines.append(f"  Следы прошлых патчеров: {'; '.join(parts)}")
    lines.append("")

    # 3. Этапы запуска, входа и чата Antigravity
    lines.append("--- 3. ЭТАПЫ ЗАПУСКА, ВХОДА И ЧАТА ANTIGRAVITY ---")
    st_icon = {"ok": "OK", "warn": "WARN", "error": "ERR", "pending": "--"}
    if analysis.get("ag2_stages"):
        lines.append("  [Antigravity 2.0]")
        for s in analysis["ag2_stages"]:
            t_part = f" ({s['time']})" if s.get("time") else ""
            d_part = f" — {s['detail']}" if s.get("detail") else ""
            lines.append(f"    [{st_icon.get(s['status'], '--')}] {s['label']}{t_part}{d_part}")
    else:
        lines.append("  [Antigravity 2.0] логи не найдены.")

    if analysis.get("ide_stages"):
        lines.append("  [Antigravity IDE]")
        for s in analysis["ide_stages"]:
            t_part = f" ({s['time']})" if s.get("time") else ""
            d_part = f" — {s['detail']}" if s.get("detail") else ""
            lines.append(f"    [{st_icon.get(s['status'], '--')}] {s['label']}{t_part}{d_part}")
    if analysis.get("ag2_update_history"):
        lines.append("  [История обновлений Antigravity 2.0]")
        for u_ln in analysis["ag2_update_history"][-8:]:
            lines.append(f"    · {u_ln}")
    lines.append("")

    # 4. Сеть и DNS
    net = analysis.get("network")
    if net:
        lines.append("--- 4. ДИАГНОСТИКА СЕТИ (DNS / TCP:443) ---")
        lines.append(f"  {net.get('message', '')}")
        for d in net.get("details") or []:
            lines.append(f"    · {d}")
        lines.append("")

    # 5. Ошибки из логов Antigravity
    if analysis.get("recent_errors"):
        lines.append("--- 5. ПОСЛЕДНИЕ ОШИБКИ В ЛОГАХ ANTIGRAVITY ---")
        for err_ln in analysis["recent_errors"][-25:]:
            lines.append(f"  {err_ln}")
        lines.append("")

    # 6. Хронология живого монитора (сохраняется даже после перезапуска Antigravity)
    if analysis.get("session_trace"):
        lines.append("--- 6. ХРОНОЛОГИЯ ЖИВОГО МОНИТОРА ВХОДА (~/.depatch/session_trace.log) ---")
        for ln in analysis["session_trace"][-30:]:
            lines.append(f"  {ln}")
        lines.append("")

    # 7. Ключевые события language_server.log текущей сессии
    if analysis.get("ag2_ls_events"):
        lines.append("--- 7. КЛЮЧЕВЫЕ СОБЫТИЯ LANGUAGE_SERVER (ТЕКУЩАЯ СЕССИЯ) ---")
        for ln in analysis["ag2_ls_events"][-20:]:
            lines.append(f"  {ln}")
        lines.append("")

    # 8. Хвост последней сессии Electron (main.log)
    if analysis.get("ag2_session_tail"):
        lines.append("--- 8. ХВОСТ ПОСЛЕДНЕГО ЗАПУСКА ANTIGRAVITY 2.0 (main.log) ---")
        for ln in analysis["ag2_session_tail"][-15:]:
            lines.append(f"  {ln}")
        lines.append("")

    if analysis.get("ide_auth_tail") or analysis.get("ide_cloudcode_tail"):
        lines.append("--- 9. ХВОСТ ЛОГОВ ANTIGRAVITY IDE (auth / cloudcode) ---")
        for ln in (analysis.get("ide_auth_tail") or [])[-10:]:
            lines.append(f"  [auth] {ln}")
        for ln in (analysis.get("ide_cloudcode_tail") or [])[-10:]:
            lines.append(f"  [cloudcode] {ln}")
        lines.append("")

    # 10. Журнал DePatch
    lines.append("--- 10. ЖУРНАЛ DEPATCH (~/.depatch/guard.log) ---")
    for ln in (analysis.get("guard_logs") or [])[-20:]:
        lines.append(f"  {ln}")

    if extra_notes:
        lines.append("")
        lines.append("--- ДОПОЛНИТЕЛЬНЫЙ КОНТЕКСТ ---")
        for note in extra_notes:
            lines.append(f"  {sanitize_text(note)}")

    lines.append("")
    lines.append("=== Конец отчёта (токены, e-mail, ID переписок и имя пользователя скрыты; серийные номера/HWID не собираются) ===")
    return sanitize_text("\n".join(lines)) + "\n"


def _copy_windows_clipboard(text):
    """Копирует Unicode-текст в буфер обмена Windows через Win32 API (CF_UNICODETEXT)."""
    CF_UNICODETEXT = 13
    GMEM_MOVEABLE = 0x0002

    user32 = ctypes.windll.user32
    kernel32 = ctypes.windll.kernel32

    user32.OpenClipboard.argtypes = [ctypes.c_void_p]
    user32.OpenClipboard.restype = ctypes.c_bool
    user32.EmptyClipboard.argtypes = []
    user32.EmptyClipboard.restype = ctypes.c_bool
    user32.SetClipboardData.argtypes = [ctypes.c_uint, ctypes.c_void_p]
    user32.SetClipboardData.restype = ctypes.c_void_p
    user32.CloseClipboard.argtypes = []
    user32.CloseClipboard.restype = ctypes.c_bool

    kernel32.GlobalAlloc.argtypes = [ctypes.c_uint, ctypes.c_size_t]
    kernel32.GlobalAlloc.restype = ctypes.c_void_p
    kernel32.GlobalLock.argtypes = [ctypes.c_void_p]
    kernel32.GlobalLock.restype = ctypes.c_void_p
    kernel32.GlobalUnlock.argtypes = [ctypes.c_void_p]
    kernel32.GlobalUnlock.restype = ctypes.c_bool
    kernel32.GlobalFree.argtypes = [ctypes.c_void_p]
    kernel32.GlobalFree.restype = ctypes.c_void_p

    data = (text + "\x00").encode("utf-16-le")
    hmem = kernel32.GlobalAlloc(GMEM_MOVEABLE, len(data))
    if not hmem:
        return False

    ptr = kernel32.GlobalLock(hmem)
    if not ptr:
        kernel32.GlobalFree(hmem)
        return False
    ctypes.memmove(ptr, data, len(data))
    kernel32.GlobalUnlock(hmem)

    opened = False
    for _ in range(5):
        if user32.OpenClipboard(None):
            opened = True
            break
        time.sleep(0.03)
    if not opened:
        kernel32.GlobalFree(hmem)
        return False

    try:
        user32.EmptyClipboard()
        if not user32.SetClipboardData(CF_UNICODETEXT, hmem):
            kernel32.GlobalFree(hmem)
            return False
        return True
    finally:
        user32.CloseClipboard()


def copy_to_clipboard(text, tk_root=None):
    """Кроссплатформенное копирование текста в системный буфер обмена."""
    if not text:
        return False

    if os.name == "nt":
        try:
            if _copy_windows_clipboard(text):
                return True
        except Exception:
            pass

    if tk_root is not None:
        try:
            tk_root.clipboard_clear()
            tk_root.clipboard_append(text)
            tk_root.update_idletasks()
            return True
        except Exception:
            pass

    cmds = []
    if sys.platform == "darwin":
        cmds = [["pbcopy"]]
    elif os.name == "posix":
        if os.environ.get("WAYLAND_DISPLAY"):
            cmds.append(["wl-copy"])
        cmds.extend([["xclip", "-selection", "clipboard"], ["xsel", "--clipboard", "--input"]])

    for cmd in cmds:
        try:
            p = subprocess.run(cmd, input=text.encode("utf-8"), capture_output=True, timeout=5)
            if p.returncode == 0:
                return True
        except Exception:
            continue
    return False


def _rotate_old_reports(reports_dir, keep=15):
    try:
        files = sorted(glob.glob(os.path.join(reports_dir, "depatch_report_*.txt")))
        for old in files[:-keep]:
            try:
                os.remove(old)
            except OSError:
                pass
    except OSError:
        pass


def export_diagnostic_report(
    analysis=None,
    trigger_reason="",
    extra_notes=None,
    copy_clipboard=True,
    tk_root=None,
):
    """Собирает умный отчёт, сохраняет его в ~/.depatch/reports/ и копирует в буфер обмена."""
    if analysis is None:
        analysis = analyze_antigravity_launch()
    report_text = build_diagnostic_report(analysis=analysis, trigger_reason=trigger_reason, extra_notes=extra_notes)

    reports_dir = get_reports_dir()
    stamp = time.strftime("%Y%m%d_%H%M%S")
    report_path = os.path.join(reports_dir, f"depatch_report_{stamp}.txt")
    saved = False
    try:
        with open(report_path, "w", encoding="utf-8", newline="\n") as f:
            f.write(report_text)
        fix_posix_permissions(report_path)
        _rotate_old_reports(reports_dir, keep=15)
        saved = True
    except OSError:
        report_path = ""

    copied = copy_to_clipboard(report_text, tk_root=tk_root) if copy_clipboard else False

    where = []
    if copied:
        where.append("скопирован в буфер обмена")
    if saved:
        where.append(f"сохранён в {os.path.basename(report_path)}")
    suffix = " и ".join(where) if where else "сформирован"

    append_guard_log(f"[Диагностика] {analysis['summary']} Отчёт {suffix}.")
    return {
        "ok": True,
        "analysis": analysis,
        "report_text": report_text,
        "report_path": report_path,
        "saved": saved,
        "copied": copied,
        "message": f"{analysis['summary']} Отчёт {suffix}.",
    }


def classify_live_log_line(source_name, raw_line):
    """Анализирует новую строку живого лога Antigravity (включая glog language_server.log)."""
    cleaned = sanitize_text(raw_line).strip()
    if not cleaned:
        return None

    sev, _ts, src, body = parse_glog_line(cleaned)
    if _is_benign_ls_noise(src, body):
        return None

    ln = body if sev else cleaned
    if _is_benign_main_noise(ln):
        return None
    low = ln.lower()

    # 0.5 Точная классификация строк [auth-status] (DNS vs HTTP 403 vs регион vs до входа)
    if "[auth-status]" in low:
        auth_cls = _classify_auth_status_line(low)
        if auth_cls == "ok_access":
            return {"kind": "stage", "source": source_name, "title": "Доступ подтверждён (get_auth_status valid=true)", "line": ln[:240]}
        if auth_cls == "ok_token":
            return {"kind": "stage", "source": source_name, "title": "Токен авторизации подтверждён (has_token=true)", "line": ln[:240]}
        if auth_cls == "unauthenticated":
            return {"kind": "stage", "source": source_name, "title": "Ожидание входа (не авторизован)", "line": ln[:240]}
        if auth_cls == "dns":
            return {"kind": "error", "source": source_name, "title": "Ошибка DNS / сети при проверке доступа", "line": ln[:240]}
        if auth_cls == "http_403":
            return {"kind": "error", "source": source_name, "title": "Отказ Google API (HTTP 403 — IP/VPN/DNS-прокси)", "line": ln[:240]}
        if auth_cls == "eligibility":
            return {"kind": "error", "source": source_name, "title": "Отказ по региону / eligibility", "line": ln[:240]}
        if auth_cls == "auth_error":
            return {"kind": "error", "source": source_name, "title": "Ошибка авторизации / лицензии", "line": ln[:240]}

    # 1. Критические ошибки региона / eligibility / лицензии / авторизации (проверяем ПЕРВЫМИ!)
    if any(k in low for k in _ELIGIBILITY_ERROR_MARKERS):
        return {"kind": "error", "source": source_name, "title": "Отказ по региону / eligibility", "line": ln[:240]}

    if any(k in low for k in _AUTH_ERROR_MARKERS):
        return {"kind": "error", "source": source_name, "title": "Ошибка авторизации / лицензии", "line": ln[:240]}

    # 1.5 События обновления Antigravity (AutoUpdater)
    if "[autoupdater] update available:" in low:
        m_ver = re.search(r"Update available:\s*([0-9A-Za-z._-]+)", ln)
        ver_s = f" v{m_ver.group(1)}" if m_ver else ""
        return {"kind": "update", "source": source_name, "title": f"Найдено обновление Antigravity{ver_s}", "line": ln[:240]}
    if "downloading update from" in low:
        return {"kind": "update", "source": source_name, "title": "Скачивание обновления Antigravity", "line": ln[:240]}
    if "[autoupdater] update downloaded:" in low:
        m_ver = re.search(r"Update downloaded:\s*([0-9A-Za-z._-]+)", ln)
        ver_s = f" v{m_ver.group(1)}" if m_ver else ""
        return {
            "kind": "update",
            "source": source_name,
            "title": f"Обновление Antigravity{ver_s} скачано (установится при перезапуске)",
            "line": ln[:240],
        }

    # 2. Этапы запуска, авторизации, CloudCode и загрузки чата
    stage_rules = [
        ("starting app (", "Старт Antigravity 2.0"),
        ("spawning:", "Запуск language_server"),
        ("starting language server process", "language_server запущен"),
        ("port changed! reloading all windows", "Локальный Hub-сервер поднят"),
        ("initialized server successfully", "language_server готов к работе"),
        ("[authbootstrap]", "Загрузка окна входа (AuthBootstrap)"),
        ("serving ui bundle from embedded assets", "UI-интерфейс Antigravity загружен"),
        ("auth succeeded", "Вход успешен (Auth succeeded)"),
        ("get_auth_status valid=true", "Доступ подтверждён (get_auth_status valid=true)"),
        ("has_token=true", "Токен авторизации подтверждён (has_token=true)"),
        ("v1internal:loadcodeassist", "CloudCode API: loadCodeAssist"),
        ("v1internal:onboarduser", "CloudCode API: onboardUser"),
        ("v1internal:fetchavailablemodels", "CloudCode API: список моделей получен"),
        ("state refresh took", "Профиль и модели обновлены"),
        ("[summaries] reconcile checked", "Чат загружен (история диалогов открыта)"),
        ("v1internal:streamgeneratecontent", "Чат активен (ответ модели)"),
        ("send_user_cascade_message", "Отправка сообщения в чат"),
        ("browser onboarding server started", "Запущен сервер входа IDE"),
        ("auth state changed to: validatinglogin", "Проверка авторизации IDE (validatingLogin)"),
        ("auth state changed to: signedin", "Вход в IDE выполнен (signedIn)"),
        ("auth state changed to: success", "Авторизация IDE подтверждена"),
    ]
    for needle, title in stage_rules:
        if needle in low:
            if sev in ("E", "F") or "[error]" in low or "fail" in low:
                return {"kind": "error", "source": source_name, "title": f"Сбой: {title}", "line": ln[:240]}
            return {"kind": "stage", "source": source_name, "title": title, "line": ln[:240]}

    # 3. Сетевые ошибки, HTTP 4xx/5xx, падения процессов и любые glog E/F строки
    is_http_err = bool(re.search(r"\b(?:http|status|code)\s*[:=]?\s*(?:400|401|403|429|500|502|503)\b", low))
    is_net_err = any(k in low for k in _NET_ERROR_MARKERS) and "onecollector" not in low
    is_crash = any(k in low for k in ("exited with code", "panic:", "fatal"))
    is_electron_err = "[error]" in low and "onecollector" not in low and not ln.endswith("[error]")
    is_glog_err = sev in ("E", "F") or (sev == "W" and any(k in low for k in ("fail", "error", "denied", "ineligible", "unauth", "timeout", "refused")))

    if is_http_err or is_net_err or is_crash or is_electron_err or is_glog_err:
        return {"kind": "error", "source": source_name, "title": "Ошибка Antigravity", "line": ln[:240]}

    return None


def watch_antigravity_session(
    on_event=None,
    on_error_report=None,
    stop_event=None,
    duration_sec=None,
    poll_interval=0.5,
    roots=None,
    tk_root=None,
    use_lock=True,
    quiet_lifecycle=False,
    auto_report_errors=True,
):
    """В реальном времени отслеживает этапы запуска, входа и чата Antigravity по логам.
    Использует межпроцессную блокировку (исключает дубли при нескольких окнах DePatch),
    сохраняет хронологию в session_trace.log (переживает перезапуски Antigravity)
    и при обнаружении проблемы автоматически сохраняет отчёт и копирует его в буфер."""
    lock_file = _acquire_monitor_lock() if use_lock else None
    if use_lock and lock_file is None:
        return {"events": [], "auto_reported": False, "already_running": True}

    sources = discover_antigravity_log_sources(roots=roots)
    watch_map = {}
    for key, label in (
        ("ag2_main", "AG2"),
        ("ag2_ls", "LS"),
        ("ide_auth", "IDE/auth"),
        ("ide_cloudcode", "IDE/cloudcode"),
        ("ide_main", "IDE/main"),
    ):
        p = sources.get(key)
        if p and os.path.isfile(p):
            try:
                watch_map[label] = {"path": p, "offset": os.path.getsize(p)}
            except OSError:
                pass

    started = time.time()
    auto_reported_in_run = False
    events = []
    last_chat_stream_ts = 0.0
    last_load_assist_ts = 0.0
    last_seen_ag2_ver = ""
    if sources.get("ag2_main") and os.path.isfile(sources["ag2_main"]):
        for _ln in reversed(_read_tail_lines(sources["ag2_main"], max_lines=200)):
            _m = re.search(r"Starting app\s*\(v?([^)]+)\)", _ln)
            if _m:
                last_seen_ag2_ver = _m.group(1).strip()
                break
    seen_recent = {}

    if not quiet_lifecycle:
        append_guard_log(f"[Монитор входа] Запущено отслеживание логов Antigravity ({len(watch_map)} источников).")
        append_session_trace("=== Старт живого мониторинга входа Antigravity ===")

    try:
        while True:
            if stop_event is not None and stop_event.is_set():
                break
            if duration_sec is not None and (time.time() - started) >= duration_sec:
                break

            # Подхватываем новую папку сессии IDE или впервые созданные логи
            fresh = discover_antigravity_log_sources(roots=roots)
            for key, label in (
                ("ag2_main", "AG2"),
                ("ag2_ls", "LS"),
                ("ide_auth", "IDE/auth"),
                ("ide_cloudcode", "IDE/cloudcode"),
                ("ide_main", "IDE/main"),
            ):
                p = fresh.get(key)
                if p and os.path.isfile(p):
                    if label not in watch_map or watch_map[label]["path"] != p:
                        watch_map[label] = {"path": p, "offset": 0}

            for label, meta in list(watch_map.items()):
                path = meta["path"]
                try:
                    size = os.path.getsize(path)
                    if size < meta["offset"]:
                        # Antigravity перезапустился и пересоздал/обнулил лог-файл
                        meta["offset"] = 0
                        auto_reported_in_run = False
                    if size == meta["offset"]:
                        continue
                    with open(path, "rb") as f:
                        f.seek(meta["offset"])
                        chunk = f.read(size - meta["offset"])
                    meta["offset"] = size
                except OSError:
                    continue

                for raw_line in chunk.decode("utf-8", errors="replace").splitlines():
                    ev = classify_live_log_line(label, raw_line)
                    if not ev:
                        continue

                    # Во время плановой горячей замены language_server не считаем собственный перезапуск аварией
                    if ev["kind"] == "error" and is_hotswap_window(grace_sec=8.0):
                        low_ev = ev["line"].lower()
                        if "language server crashed" in low_ev or "exited with code" in low_ev:
                            ev = {
                                "kind": "stage",
                                "source": label,
                                "title": "Перезапуск language_server после горячей замены",
                                "line": ev["line"],
                            }
                        elif "reason=ineligible" in low_ev:
                            # Короткий отказ необработанного процесса прямо в момент авто-восстановления Guard
                            ev = {
                                "kind": "update",
                                "source": label,
                                "title": "Временный отказ до завершения горячей замены",
                                "line": ev["line"],
                            }

                    now = time.time()
                    # Сброс флага авто-отчёта и отслеживание смены версии при новом запуске Antigravity
                    if ev["title"] == "Старт Antigravity 2.0":
                        auto_reported_in_run = False
                        m_ver = re.search(r"Starting app\s*\(v?([^)]+)\)", ev["line"])
                        if m_ver:
                            cur_ver = m_ver.group(1).strip()
                            if last_seen_ag2_ver and cur_ver != last_seen_ag2_ver:
                                upd_ev = {
                                    "kind": "update",
                                    "source": label,
                                    "title": f"Antigravity 2.0 обновился: v{last_seen_ag2_ver} → v{cur_ver}",
                                    "line": ev["line"],
                                }
                                events.append(upd_ev)
                                append_guard_log(f"[Обновление · {label}] {upd_ev['title']}")
                                append_session_trace(f"[UPDATE · {label}] {upd_ev['title']}")
                                if on_event:
                                    try:
                                        on_event(upd_ev)
                                    except Exception:
                                        pass
                            last_seen_ag2_ver = cur_ver

                    # Дедупликация одинаковых событий в коротком окне (3 сек)
                    dedup_key = (label, ev["title"], ev["line"][:120])
                    if (now - seen_recent.get(dedup_key, 0.0)) < 3.0:
                        continue
                    seen_recent[dedup_key] = now
                    if len(seen_recent) > 200:
                        seen_recent = {k: v for k, v in seen_recent.items() if (now - v) < 10.0}

                    # Не спамим в журнал частыми одинаковыми запросами streamGenerateContent и loadCodeAssist
                    if ev["title"] == "Чат активен (ответ модели)":
                        if (now - last_chat_stream_ts) < 15.0:
                            continue
                        last_chat_stream_ts = now
                    elif ev["title"] == "CloudCode API: loadCodeAssist":
                        if (now - last_load_assist_ts) < 12.0:
                            continue
                        last_load_assist_ts = now

                    events.append(ev)
                    if ev["kind"] == "error":
                        log_line = f"[Монитор · {label}] {ev['title']}: {ev['line'][:160]}"
                    elif ev["kind"] == "update":
                        log_line = f"[Обновление · {label}] {ev['title']}"
                    else:
                        log_line = f"[Монитор · {label}] {ev['title']}"
                    append_guard_log(log_line)
                    append_session_trace(f"[{ev['kind'].upper()} · {label}] {ev['title']} | {ev['line'][:180]}")

                    if on_event:
                        try:
                            on_event(ev)
                        except Exception:
                            pass

                    if auto_report_errors and ev["kind"] == "error" and not auto_reported_in_run:
                        auto_reported_in_run = True
                        rep = export_diagnostic_report(
                            trigger_reason=f"Авто-перехват проблемы при запуске/входе ({label}): {ev['line'][:140]}",
                            copy_clipboard=True,
                            tk_root=tk_root,
                        )
                        if on_error_report:
                            try:
                                on_error_report(rep, ev)
                            except Exception:
                                pass

            time.sleep(poll_interval)
    finally:
        _release_monitor_lock(lock_file)

    if not quiet_lifecycle:
        append_guard_log(f"[Монитор входа] Остановлен (событий: {len(events)}).")
        append_session_trace(f"=== Мониторинг остановлен (событий: {len(events)}) ===")
    return {"events": events, "auto_reported": auto_reported_in_run, "already_running": False}
