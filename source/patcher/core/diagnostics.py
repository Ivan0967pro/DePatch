"""Умная диагностика, анонимный профиль устройства, отслеживание этапов входа Antigravity и экспорт отчётов."""

import csv
import ctypes
import glob
import io
import locale
import os
import platform
import re
import socket
import subprocess
import sys
import time
from concurrent.futures import ThreadPoolExecutor
from urllib.parse import urlsplit

import patcher.core.engine as _engine_mod
from patcher.constants import VERSION
from patcher.core.engine import (
    check_network_diagnostics,
    discover_all,
    get_protected_targets,
    get_state_dir,
    is_hotswap_window,
)
from patcher.core.guard import (
    _atomic_write_small_text,
    _decode_subprocess_out,
    append_guard_log,
    get_autostart_status,
    load_config as _guard_load_config,
    read_guard_logs,
    save_config as _guard_save_config,
)
from patcher.utils.admin import get_real_user_home, is_admin
from patcher.utils.file import fix_posix_permissions


def load_config():
    return _guard_load_config()


def save_config(cfg):
    return _guard_save_config(cfg)


_EMAIL_RE = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")
_URL_CREDENTIALS_RE = re.compile(
    r"(?i)\b((?:https?|wss?|socks(?:4a?|5h?)?|ftp|ssh|sftp|scp)://)([^/@?#\s\"']+)@"
)
_REMOTE_AUTHORITY_HEX_RE = re.compile(
    r"(?i)\b(ssh-remote|wsl|dev-container|attached-container|tunnel)(\+|%2b)(?!<REDACTED>)[A-Za-z0-9._:%-]{2,}"
)
_JWT_RE = re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]*\b")
_STANDALONE_TOKEN_RE = re.compile(
    r"\b(?:"
    r"1//[0-9A-Za-z_-]{16,}|"
    r"GOCSPX-[0-9A-Za-z_-]{16,}|"
    r"(?:ghp|gho|ghu|ghs|ghr)_[0-9A-Za-z]{20,}|"
    r"github_pat_[0-9A-Za-z_]{20,}|"
    r"sk-(?:proj-|ant-)?[A-Za-z0-9_-]{20,}"
    r")\b"
)
_COOKIE_JSON_RE = re.compile(
    r'(?i)((?:\\"|["\'])(?:set-)?cookie(?:\\"|["\'])\s*[:=]\s*(?:\\"|["\']))(?!<REDACTED>)[^"\'\r\n]{4,}'
)
_COOKIE_HDR_RE = re.compile(
    r"(?i)((?:^|[\r\n])\s*(?:set-)?cookie\s*:\s*|(?<![a-z0-9_\"'-])(?:set-)?cookie\s*:\s+)(?!<REDACTED>)(?![\"'])[^\r\n]{4,}"
)
_SECRET_KV_RE = re.compile(
    r"(?i)((?:bearer\s+|ya29\.|AIza|#t=|"
    r"[?&](?:token|access_token|accessToken|refresh_token|refreshToken|id_token|idToken|code|state|key|api_key|apiKey|auth|auth_token|authToken|client_secret|clientSecret|session_token|sessionToken|csrf_token|csrfToken)=|"
    r"(?<![a-z0-9_])(?:proxy[-_])?authorization(?:\\\"|[\"'])?\s*[:=]\s*(?:\\\"|[\"'])?(?:(?:bearer|basic|digest|token)\s+)?|"
    r"(?<![a-z0-9_])(?:access_token|accessToken|refresh_token|refreshToken|id_token|idToken|cookie|set-cookie|x-goog-api-key|x-api-key|x-auth-token|x-csrf-token|api_key|apiKey|client_secret|clientSecret|auth_token|authToken|session_token|sessionToken|csrf_token|csrfToken|bearer_token|bearerToken)(?:\\\"|[\"'])?\s*[:=]\s*(?:\\\"|[\"'])?))"
    r"(?!true\b|false\b|null\b|none\b|bearer\b|basic\b|digest\b|<REDACTED>|<JWT_REDACTED>)"
    r"[A-Za-z0-9._\-/+%=]{6,}"
)
_CONV_ID_RE = re.compile(
    r"(?i)((?:conversationId|conversation_id|cascadeId|cascade_id|sessionId|session_id|deviceId|device_id|machineId|machine_id|clientId|client_id|userId|user_id)(?:\\\"|[\"'])?\s*[:=]\s*(?:\\\"|[\"'])?)[0-9a-f-]{8,}"
)
_UUID_RE = re.compile(r"\b[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}\b")
_WIN_USER_SPACED_RE = re.compile(
    r"(?i)((?:\\\\\?\\)?[A-Z]:(?:\\\\|\\|/)+Users(?:\\\\|\\|/)+)"
    r"([^\\/\r\n\"'<>|*?:]+?)"
    r"((?:\\\\|\\|/)+(?:AppData|Desktop|Downloads|Documents|OneDrive|Music|Pictures|Videos|Saved Games|Contacts|Favorites|Links|Searches|"
    r"Рабочий стол|Загрузки|Документы|Изображения|Музыка|Видео|scoop|Projects|source|"
    r"\.gemini|\.depatch|\.vscode|\.cursor|\.windsurf|\.antigravity|\.ssh|\.config|\.local)\b)"
)
_POSIX_USER_SPACED_RE = re.compile(
    r"((?:/Users/|/var/home/|/home/|/mnt/[a-zA-Z]/Users/))"
    r"([^/\r\n\"']+?)"
    r"(/(?:Library|Desktop|Downloads|Documents|Applications|AppData|\.gemini|\.depatch|\.vscode|\.cursor|\.windsurf|\.antigravity|\.ssh|\.config|\.local|\.cache)\b)"
)
_FILE_URI_USER_RE = re.compile(r"(?i)(file:///[A-Z](?:%3A|:)/Users/)([^/\s\"'&?#]+)")
_UNC_USER_RE = re.compile(r"(?i)(\\\\)([^\\/\s\"']+)(\\Users\\)([^\\/\s\"']+)")
_WIN_USER_RE = re.compile(r"(?i)((?:\\\\\?\\)?[A-Z]:(?:\\\\|\\|/)+Users(?:\\\\|\\|/)+)([^\\/\s\"'<>|*?]+)")
_WSL_WIN_USER_RE = re.compile(r"(?i)(/mnt/[a-z]/Users/)([^/\s\"']+)")
_MAC_USER_RE = re.compile(r"(/Users/)([^/\s\"']+)")
_LINUX_USER_RE = re.compile(r"((?:/var)?/home/)([^/\s\"']+)")

_IPV4_CAND_RE = re.compile(
    r"(?<![0-9A-Za-z._-])(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})(?![0-9A-Za-z_]|\.[0-9])"
)
_IPV4_VERSION_CTX_RE = re.compile(
    r"(?i)\b(?:v|ver|version|build|release|electron|chrome|chromium|node|python|sdk|api|kernel|os)[\s:=v/-]*$"
)
_PUBLIC_DNS_IPS = {
    "0.0.0.0",
    "1.1.1.1",
    "1.0.0.1",
    "8.8.8.8",
    "8.8.4.4",
    "9.9.9.9",
    "149.112.112.112",
    "77.88.8.8",
    "77.88.8.1",
    "208.67.222.222",
    "208.67.220.220",
}
_GOOGLE_IPV4_PREFIXES = tuple(p for p in _engine_mod._GOOGLE_IP_PREFIXES if "." in p)
_GOOGLE_IPV6_PREFIXES = tuple(p.lower() for p in _engine_mod._GOOGLE_IP_PREFIXES if ":" in p)
_IPV6_RE = re.compile(
    r"(?<![0-9A-Za-z:])(?:"
    r"(?:[0-9a-fA-F]{1,4}:){7}[0-9a-fA-F]{1,4}|"
    r"(?:[0-9a-fA-F]{1,4}:){1,6}:[0-9a-fA-F]{1,4}|"
    r"(?:[0-9a-fA-F]{1,4}:){1,7}:|"
    r"(?:[0-9a-fA-F]{1,4}:){1,5}(?::[0-9a-fA-F]{1,4}){1,2}|"
    r"(?:[0-9a-fA-F]{1,4}:){1,4}(?::[0-9a-fA-F]{1,4}){1,3}|"
    r"(?:[0-9a-fA-F]{1,4}:){1,3}(?::[0-9a-fA-F]{1,4}){1,4}|"
    r"(?:[0-9a-fA-F]{1,4}:){1,2}(?::[0-9a-fA-F]{1,4}){1,5}|"
    r"[0-9a-fA-F]{1,4}:(?::[0-9a-fA-F]{1,4}){1,6}|"
    r"::(?:[0-9a-fA-F]{1,4}(?::[0-9a-fA-F]{1,4}){0,6})?"
    r")(?:%[0-9A-Za-z._-]+)?(?![0-9A-Za-z]|:[0-9a-fA-F:])"
)
_USER_AT_MASKED_IP_RE = re.compile(
    r"(?<![A-Za-z0-9._%+-])([A-Za-z0-9._-]{1,64})@(<IP>|<IPv6>|\[<IPv6>\])"
)
_SSH_BRACKET_HOST_RE = re.compile(r"(\[ssh\s+)([^\s\]<>]+)(\])", re.IGNORECASE)
_SSH_MSG_HOST_RE = re.compile(
    r"(?i)(\[ssh(?:\s+[^\]]+)?\][^\r\n]{0,48}?\b(?:connected to|connecting to|opened a window on|antigravity server on|server on)\s+)"
    r"([^\s<>\"'(),;…]+?)(?=[.…\s\"'(),;]|$)"
)
_SSH_CMD_HOST_RE = re.compile(r"(\bssh\b[^\r\n]{0,220}?\s--\s+)([^\s<>\"']+)(\s+sh\s+-s\b)", re.IGNORECASE)
_SSH_HOST_STOPWORDS = {
    "<ip>",
    "<ipv6>",
    "<ssh_host>",
    "localhost",
    "127.0.0.1",
    "::1",
    "the",
    "a",
    "an",
    "running",
    "remote",
    "local",
    "antigravity",
    "server",
    "host",
}
_EOF_WORD_RE = re.compile(r"\beof\b", re.IGNORECASE)
_FATAL_WORD_RE = re.compile(r"(?i)(?<!non-)(?<!non)\bfatal\b(?!\s*[:=]\s*(?:false|0)\b)")
_HTTP_403_RE = re.compile(
    r"(?i)(?:http_status=403|\b(?:http(?:/\d+(?:\.\d+)?)?|status(?:_?code)?)\s*[:=\s]\s*403\b|\b403\s+forbidden\b)"
)
_TS_SESSION_DIR_RE = re.compile(r"^\d{8}T\d{6}")

_ALLOWED_PATH_PLACEHOLDERS = {
    "user",
    "name",
    "username",
    "example",
    "public",
    "default",
    "default user",
    "all users",
    "<user>",
}

_GLOG_LINE_RE = re.compile(
    r"^(?:ERROR:\s*logging before (?:google|flag)\.Init:\s*)?"
    r"([IWEF])(\d{4})\s+(\d{2}:\d{2}:\d{2})(?:\.\d+)?\s+\d+\s+([^\]]+)\]\s*(.*)$"
)
_HTTP_ERROR_STATUS_RE = re.compile(
    r"(?i)(?:"
    r"\b(?:http(?:/\d+(?:\.\d+)?)?|http_status|status(?:_?code)?|code|err(?:or)?)(?:[\"']?\s*[:=(]\s*[\"']?|\s+)(?:400|401|403|429|451|500|502|503)\b"
    r"|\b(?:400\s+bad\s+request|401\s+unauthorized|403\s+forbidden|429\s+too\s+many\s+requests|451\s+unavailable|500\s+internal\s+server|502\s+bad\s+gateway|503\s+service\s+unavailable)\b"
    r")"
)
_HTTP_GEO_STATUS_RE = re.compile(
    r"(?i)(?:"
    r"\b(?:http(?:/\d+(?:\.\d+)?)?|http_status|status(?:_?code)?|code|err(?:or)?)(?:[\"']?\s*[:=(]\s*[\"']?|\s+)(?:403|451)\b"
    r"|\b(?:403\s+forbidden|451\s+unavailable)\b"
    r")"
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
    """Удаляет из текста и логов токены, e-mail, UUID/ID переписок, внешние/локальные IP и имя пользователя ОС."""
    if not text:
        return ""
    out = str(text)
    out = _JWT_RE.sub("<JWT_REDACTED>", out)
    out = _STANDALONE_TOKEN_RE.sub("<REDACTED>", out)
    out = _COOKIE_JSON_RE.sub(r"\1<REDACTED>", out)
    out = _COOKIE_HDR_RE.sub(r"\1<REDACTED>", out)
    out = _SECRET_KV_RE.sub(r"\1<REDACTED>", out)

    def _mask_url_creds(match):
        scheme, creds = match.group(1), match.group(2)
        if ":" in creds:
            return f"{scheme}<CREDENTIALS>@"
        return f"{scheme}<USER>@"

    out = _URL_CREDENTIALS_RE.sub(_mask_url_creds, out)
    out = _EMAIL_RE.sub("<EMAIL>", out)
    out = _REMOTE_AUTHORITY_HEX_RE.sub(r"\1\2<REDACTED>", out)
    out = _CONV_ID_RE.sub(r"\1<ID>", out)
    out = _UUID_RE.sub("<UUID>", out)

    def _mask_user_spaced(match):
        prefix, uname, suffix = match.group(1), match.group(2), match.group(3)
        if uname.strip().lower() in _ALLOWED_PATH_PLACEHOLDERS:
            return match.group(0)
        return f"{prefix}<USER>{suffix}"

    def _mask_user(match):
        prefix, uname = match.group(1), match.group(2)
        if uname.strip().lower() in _ALLOWED_PATH_PLACEHOLDERS:
            return match.group(0)
        return f"{prefix}<USER>"

    def _mask_unc_user(match):
        slashes, host, mid, uname = match.groups()
        masked_host = host if host.lower() in ("localhost", "127.0.0.1", "?", ".", "<host>") else "<HOST>"
        masked_user = uname if uname.strip().lower() in _ALLOWED_PATH_PLACEHOLDERS else "<USER>"
        return f"{slashes}{masked_host}{mid}{masked_user}"

    out = _WIN_USER_SPACED_RE.sub(_mask_user_spaced, out)
    out = _POSIX_USER_SPACED_RE.sub(_mask_user_spaced, out)
    out = _FILE_URI_USER_RE.sub(_mask_user, out)
    out = _UNC_USER_RE.sub(_mask_unc_user, out)
    out = _WIN_USER_RE.sub(_mask_user, out)
    out = _WSL_WIN_USER_RE.sub(_mask_user, out)
    out = _MAC_USER_RE.sub(_mask_user, out)
    out = _LINUX_USER_RE.sub(_mask_user, out)

    def _mask_ipv4(match):
        octets = match.groups()
        nums = []
        for part in octets:
            if len(part) > 1 and part.startswith("0"):
                return match.group(0)
            val = int(part)
            if val > 255:
                return match.group(0)
            nums.append(val)
        full_ip = match.group(0)
        if nums[0] == 127 or full_ip in _PUBLIC_DNS_IPS or full_ip.startswith(_GOOGLE_IPV4_PREFIXES):
            return full_ip
        ctx_before = out[max(0, match.start() - 24):match.start()]
        if _IPV4_VERSION_CTX_RE.search(ctx_before):
            return full_ip
        return "<IP>"

    out = _IPV4_CAND_RE.sub(_mask_ipv4, out)

    def _mask_ipv6(match):
        val = match.group(0)
        low_val = val.lower()
        base_val = low_val.split("%", 1)[0]
        if base_val in ("::1", "::") and "%" not in low_val:
            return val
        if base_val.startswith(_GOOGLE_IPV6_PREFIXES):
            return val
        return "<IPv6>"

    out = _IPV6_RE.sub(_mask_ipv6, out)
    out = _USER_AT_MASKED_IP_RE.sub(r"<USER>@\2", out)

    def _mask_ssh_bracket(match):
        pref, host, suf = match.groups()
        if host.lower() in _SSH_HOST_STOPWORDS:
            return match.group(0)
        return f"{pref}<SSH_HOST>{suf}"

    def _mask_ssh_msg_host(match):
        pref, host = match.groups()
        if host.lower() in _SSH_HOST_STOPWORDS:
            return match.group(0)
        return f"{pref}<SSH_HOST>"

    def _mask_ssh_cmd_host(match):
        pref, host, suf = match.groups()
        if host.lower() in _SSH_HOST_STOPWORDS:
            return match.group(0)
        return f"{pref}<SSH_HOST>{suf}"

    out = _SSH_BRACKET_HOST_RE.sub(_mask_ssh_bracket, out)
    out = _SSH_MSG_HOST_RE.sub(_mask_ssh_msg_host, out)
    out = _SSH_CMD_HOST_RE.sub(_mask_ssh_cmd_host, out)
    return out


def _real_home():
    return get_real_user_home()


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
    f = None
    try:
        f = open(lock_path, "a+b")
        fix_posix_permissions(lock_path)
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
        if f is not None:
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
    update_log = os.path.join(state_dir, "update_apply.log")
    cleared = []

    for path in (guard_log, trace_log, update_log):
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
        for fpath in glob.glob(os.path.join(glob.escape(rdir), "depatch_report_*.txt")):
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
            is_workstation = getattr(ver, "product_type", 1) == 1
            if is_workstation and ver.build >= 22000:
                win_gen = "11"
            else:
                win_gen = platform.release()
            wow_arch = (os.environ.get("PROCESSOR_ARCHITEW6432") or "").strip()
            arch_disp = f"{arch}, host {wow_arch}" if (wow_arch and wow_arch.lower() != arch.lower()) else arch
            os_label = f"Windows {win_gen} (Build {ver.build}, {arch_disp})"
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

            k32 = ctypes.windll.kernel32
            k32.GlobalMemoryStatusEx.argtypes = [ctypes.c_void_p]
            k32.GlobalMemoryStatusEx.restype = ctypes.c_int
            ms = _MEMSTAT()
            ms.dwLength = ctypes.sizeof(_MEMSTAT)
            if k32.GlobalMemoryStatusEx(ctypes.byref(ms)):
                ram_gb = round(ms.ullTotalPhys / (1024 ** 3), 1)
        except Exception:
            pass

        try:
            class _PWRSTAT(ctypes.Structure):
                _fields_ = [
                    ("ACLineStatus", ctypes.c_ubyte),
                    ("BatteryFlag", ctypes.c_ubyte),
                    ("BatteryLifePercent", ctypes.c_ubyte),
                    ("SystemStatusFlag", ctypes.c_ubyte),
                    ("BatteryLifeTime", ctypes.c_ulong),
                    ("BatteryFullLifeTime", ctypes.c_ulong),
                ]

            k32 = ctypes.windll.kernel32
            k32.GetSystemPowerStatus.argtypes = [ctypes.c_void_p]
            k32.GetSystemPowerStatus.restype = ctypes.c_int
            ps = _PWRSTAT()
            if k32.GetSystemPowerStatus(ctypes.byref(ps)):
                if ps.BatteryFlag == 255:
                    form_factor = "не определено"
                elif ps.BatteryFlag & 128:
                    form_factor = "ПК (стационарный)"
                else:
                    form_factor = "Ноутбук / устройство с батареей"
        except Exception:
            pass

    elif sys.platform == "darwin":
        mac_ver = platform.mac_ver()[0] or platform.release()
        os_label = f"macOS {mac_ver} ({arch})"
        for cmd, key in (
            (["sysctl", "-n", "hw.model"], "model"),
            (["sysctl", "-n", "machdep.cpu.brand_string"], "cpu"),
            (["sysctl", "-n", "hw.memsize"], "ram"),
            (["sysctl", "-n", "sysctl.proc_translated"], "rosetta"),
        ):
            try:
                r = subprocess.run(cmd, capture_output=True, timeout=3)
                if r.returncode == 0:
                    val = _decode_subprocess_out(r.stdout).strip()
                    if key == "model":
                        device_model = _clean_hw_str(val)
                        form_factor = "Ноутбук (MacBook)" if "macbook" in device_model.lower() else "Настольный Mac"
                    elif key == "cpu" and val:
                        cpu_model = _clean_hw_str(val)
                    elif key == "ram" and val.isdigit():
                        ram_gb = round(int(val) / (1024 ** 3), 1)
                    elif key == "rosetta" and val == "1":
                        session_env = "Rosetta 2 (x86_64 на Apple Silicon)"
            except Exception:
                pass
        if (not cpu_model or cpu_model.lower() == "arm") and ("arm" in arch.lower() or session_env):
            cpu_model = "Apple Silicon"

    else:
        distro = ""
        try:
            with open("/etc/os-release", "r", encoding="utf-8", errors="replace") as f:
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
            if not device_model and os.path.isfile("/sys/firmware/devicetree/base/model"):
                with open("/sys/firmware/devicetree/base/model", "rb") as f:
                    dt_model = f.read(256).replace(b"\x00", b"").decode("utf-8", errors="replace")
                device_model = _clean_hw_str(dt_model)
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
            hw_fallback = ""
            with open("/proc/cpuinfo", "r", encoding="utf-8", errors="replace") as f:
                for ln in f:
                    low_ln = ln.lower()
                    if low_ln.startswith("model name") and ":" in ln:
                        cand_cpu = _clean_hw_str(ln.split(":", 1)[1])
                        if cand_cpu:
                            cpu_model = cand_cpu
                            break
                    elif not hw_fallback and (low_ln.startswith("hardware") or low_ln.startswith("processor")) and ":" in ln:
                        cand_hw = _clean_hw_str(ln.split(":", 1)[1])
                        if cand_hw and not cand_hw.isdigit():
                            hw_fallback = cand_hw
            if not cpu_model and hw_fallback:
                cpu_model = hw_fallback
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
        os_locale = (
            locale.getlocale()[0]
            or os.environ.get("LC_ALL")
            or os.environ.get("LANG")
            or locale.getpreferredencoding(False)
            or "unknown"
        )
    except Exception:
        os_locale = os.environ.get("LANG") or "unknown"

    device_model = sanitize_text(device_model)
    cpu_model = sanitize_text(cpu_model)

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


def _is_ipv4_loopback(host):
    parts = (host or "").split(".")
    if len(parts) != 4:
        return False
    try:
        nums = [int(p) for p in parts]
    except ValueError:
        return False
    return nums[0] == 127 and all(0 <= n <= 255 for n in nums)


def _parse_proxy_entry(raw_value, source, allow_scheme_map=False):
    """Разбирает строку прокси без сохранения логинов/паролей и внешних хостов."""
    out = []
    txt = (raw_value or "").strip()
    if not txt:
        return out
    parts = [p.strip() for p in txt.split(";") if p.strip()] if allow_scheme_map else [txt]
    for item in parts:
        addr = item
        if allow_scheme_map and "=" in item:
            eq_idx = item.find("=")
            scheme_idx = item.find("://")
            if scheme_idx == -1 or eq_idx < scheme_idx:
                addr = item[eq_idx + 1:].strip()
        if not addr:
            continue
        candidate = addr if "://" in addr else f"http://{addr}"
        try:
            parsed = urlsplit(candidate)
            host = (parsed.hostname or "").strip().lower()
            port = parsed.port
        except ValueError:
            continue
        if not host:
            continue
        if host in ("localhost", "::1") or _is_ipv4_loopback(host):
            if port and 1 <= port <= 65535:
                disp_host = f"[{host}]" if ":" in host else host
                out.append({
                    "host": host,
                    "port": port,
                    "endpoint": f"{disp_host}:{port}",
                    "loopback": True,
                    "source": source,
                })
        else:
            out.append({
                "endpoint": "<remote-proxy>",
                "loopback": False,
                "source": source,
            })
    return out


def _probe_loopback_port(host, port, timeout=0.35):
    """Read-only проверка, слушает ли локальный loopback-порт."""
    try:
        with socket.create_connection((host, port), timeout=timeout):
            return True
    except OSError:
        return False


def _read_windows_system_proxy():
    """Read-only чтение настроек системного прокси Windows (Internet Settings)."""
    if os.name != "nt":
        return {"enabled": False, "server": "", "pac": False}
    try:
        import winreg
        key_path = r"Software\Microsoft\Windows\CurrentVersion\Internet Settings"
        with winreg.OpenKey(winreg.HKEY_CURRENT_USER, key_path) as key:
            try:
                enabled_val, _ = winreg.QueryValueEx(key, "ProxyEnable")
                enabled = bool(int(enabled_val))
            except (OSError, ValueError, TypeError):
                enabled = False
            try:
                server_val, _ = winreg.QueryValueEx(key, "ProxyServer")
                server = str(server_val or "").strip()
            except OSError:
                server = ""
            try:
                pac_val, _ = winreg.QueryValueEx(key, "AutoConfigURL")
                pac = bool(str(pac_val or "").strip())
            except OSError:
                pac = False
            return {"enabled": enabled, "server": server, "pac": pac}
    except OSError:
        return {"enabled": False, "server": "", "pac": False}


def inspect_proxy_configuration(probe=True, probe_timeout=0.35):
    """Read-only, приватная диагностика env и системного прокси Windows (без изменения настроек).

    Для loopback-адресов (`127.0.0.1`, `localhost`, `[::1]`) сохраняет `host:port` и проверяет
    доступность TCP-порта; внешние хосты и учётные данные никогда не возвращаются.
    """
    env_vars = []
    entries = []
    seen_env_vals = set()
    for k in ("HTTPS_PROXY", "HTTP_PROXY", "ALL_PROXY", "https_proxy", "http_proxy", "all_proxy"):
        val = os.environ.get(k)
        if val and val.strip():
            val_clean = val.strip()
            env_sig = (k.upper(), val_clean)
            if env_sig in seen_env_vals:
                continue
            seen_env_vals.add(env_sig)
            env_vars.append(k)
            entries.extend(_parse_proxy_entry(val_clean, f"env {k}", allow_scheme_map=False))

    win_cfg = _read_windows_system_proxy()
    win_proxy_enabled = bool(win_cfg.get("enabled") and win_cfg.get("server"))
    pac_configured = bool(win_cfg.get("pac"))
    if win_proxy_enabled:
        entries.extend(_parse_proxy_entry(win_cfg["server"], "системный прокси Windows", allow_scheme_map=True))

    loopback_alive = []
    loopback_dead = []
    loopback_all = []
    remote_sources = []
    probe_cache = {}
    seen_ep_src = set()

    for item in entries:
        if item["loopback"]:
            ep = item["endpoint"]
            src = item["source"]
            if (ep, src) in seen_ep_src:
                continue
            seen_ep_src.add((ep, src))
            rec = {"endpoint": ep, "source": src}
            loopback_all.append(rec)
            if probe:
                key = (item["host"], item["port"])
                if key not in probe_cache:
                    if len(probe_cache) < 4:
                        probe_cache[key] = _probe_loopback_port(item["host"], item["port"], timeout=probe_timeout)
                    else:
                        probe_cache[key] = None
                alive = probe_cache[key]
                if alive is True:
                    loopback_alive.append(rec)
                elif alive is False:
                    loopback_dead.append(rec)
        else:
            if item["source"] not in remote_sources:
                remote_sources.append(item["source"])

    return {
        "env_vars": env_vars,
        "win_proxy_enabled": win_proxy_enabled,
        "pac_configured": pac_configured,
        "loopback": loopback_all,
        "loopback_alive": loopback_alive,
        "loopback_dead": loopback_dead,
        "remote_configured": bool(remote_sources),
        "remote_sources": remote_sources,
    }


def collect_device_profile(targets=None, probe_proxy=True):
    """Собирает строго анонимный технический профиль устройства для open-source диагностики.

    НЕ собирает и НЕ сохраняет: имя ПК (hostname), имя пользователя, IP/MAC-адреса,
    серийные номера BIOS/дисков, HWID/UUID, токены или содержимое переписок.
    """
    base = dict(_collect_static_hw_profile())
    proxy_info = inspect_proxy_configuration(probe=probe_proxy)
    base["proxy_env"] = bool(proxy_info["env_vars"])
    base["proxy_info"] = proxy_info
    base["admin"] = bool(is_admin())
    base["ag2_bundle_type"] = _detect_ag2_bundle_type(targets)
    return base


def _antigravity_config_roots():
    """Возвращает базовые каталоги данных Antigravity 2.0 и Antigravity IDE для текущей ОС."""
    home = _real_home()
    if os.name == "nt":
        appdata = os.environ.get("APPDATA") or os.path.join(home, "AppData", "Roaming")
        ide_default = os.path.join(appdata, "Antigravity IDE")
        scoop_ide = os.path.join(home, "scoop", "persist", "antigravity-ide", "data", "user-data")
        roots_nt = {
            "ag2": os.path.join(appdata, "Antigravity"),
            "ide": ide_default,
            "gemini": os.path.join(home, ".gemini", "antigravity"),
            "vscode": os.path.join(appdata, "Code"),
            "ag2_hub_server": os.path.join(home, ".antigravity-hub-server"),
        }
        if os.path.isdir(scoop_ide):
            roots_nt["ide_alt"] = scoop_ide
        return roots_nt
    if sys.platform == "darwin":
        app_sup = os.path.join(home, "Library", "Application Support")
        lib_logs = os.path.join(home, "Library", "Logs")
        return {
            "ag2": os.path.join(app_sup, "Antigravity"),
            "ag2_logs": os.path.join(lib_logs, "Antigravity"),
            "ide": os.path.join(app_sup, "Antigravity IDE"),
            "ide_logs": os.path.join(lib_logs, "Antigravity IDE"),
            "gemini": os.path.join(home, ".gemini", "antigravity"),
            "vscode": os.path.join(app_sup, "Code"),
            "ag2_hub_server": os.path.join(home, ".antigravity-hub-server"),
        }
    xdg_cfg = os.environ.get("XDG_CONFIG_HOME")
    elevated_user_ctx = any(
        os.environ.get(var) for var in ("SUDO_USER", "PKEXEC_UID", "DOAS_USER", "DEPATCH_USER_HOME")
    )
    if os.name == "posix" and os.getuid() == 0 and elevated_user_ctx and xdg_cfg and xdg_cfg.startswith("/root"):
        xdg_cfg = ""
    cfg_root = xdg_cfg or os.path.join(home, ".config")
    return {
        "ag2": os.path.join(cfg_root, "Antigravity"),
        "ide": os.path.join(cfg_root, "Antigravity IDE"),
        "gemini": os.path.join(home, ".gemini", "antigravity"),
        "vscode": os.path.join(cfg_root, "Code"),
        "ag2_hub_server": os.path.join(home, ".antigravity-hub-server"),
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
        "ag2_remote_ls": "",
        "ide_session_dir": "",
        "ide_auth": "",
        "ide_cloudcode": "",
        "ide_main": "",
        "ide_network": "",
        "ide_renderer": "",
        "ide_exthost": "",
        "ide_ssh": "",
        "ide_wsl": "",
        "ide_install": "",
        "ide_cli": "",
        "vscode_exthost": "",
        "crashes_dir": crashes_dir if os.path.isdir(crashes_dir) else "",
        "guard_log": os.path.join(get_state_dir(), "guard.log"),
        "update_log": os.path.join(get_state_dir(), "update_apply.log"),
    }

    gemini_root = os.path.dirname(r["gemini"]) if r.get("gemini") else os.path.join(_real_home(), ".gemini")
    ide_install_cand = os.path.join(gemini_root, "logs", "install.log")
    if os.path.isfile(ide_install_cand):
        sources["ide_install"] = ide_install_cand

    if r.get("gemini"):
        cli_cands = []
        for base_dir in (r["gemini"], os.path.join(r["gemini"], "cli")):
            direct_cli = os.path.join(base_dir, "cli.log")
            if os.path.isfile(direct_cli):
                cli_cands.append(direct_cli)
            for rot_cli in glob.glob(os.path.join(glob.escape(base_dir), "log", "cli-*.log")):
                if os.path.isfile(rot_cli):
                    cli_cands.append(rot_cli)
        non_empty_cli = []
        for p in cli_cands:
            try:
                if os.path.getsize(p) > 0:
                    non_empty_cli.append(p)
            except OSError:
                pass
        pool_cli = non_empty_cli or cli_cands
        if pool_cli:
            try:
                pool_cli.sort(key=lambda p: (os.path.getmtime(p), p))
                sources["ide_cli"] = pool_cli[-1]
            except OSError:
                pass

    ag2_log_dirs = []
    if r.get("ag2_logs"):
        ag2_log_dirs.append(r["ag2_logs"])
    if ag2_logs:
        ag2_log_dirs.append(ag2_logs)
    if r.get("gemini"):
        ag2_log_dirs.append(os.path.join(r["gemini"], "logs"))

    def _pick_ag2_log(filenames):
        cands = []
        seen = set()
        for d in ag2_log_dirs:
            if not d or not os.path.isdir(d):
                continue
            for name in filenames:
                if "*" in name:
                    for fp in glob.glob(os.path.join(glob.escape(d), name)):
                        if os.path.isfile(fp) and fp not in seen:
                            seen.add(fp)
                            cands.append(fp)
                else:
                    fp = os.path.join(d, name)
                    if os.path.isfile(fp) and fp not in seen:
                        seen.add(fp)
                        cands.append(fp)
        if not cands:
            return ""
        non_empty = []
        for p in cands:
            try:
                if os.path.getsize(p) > 0:
                    non_empty.append(p)
            except OSError:
                pass
        pool = non_empty or cands
        try:
            pool.sort(key=lambda p: (os.path.getmtime(p), p))
        except OSError:
            pass
        return pool[-1]

    sources["ag2_main"] = _pick_ag2_log(("main.log", "main*.log"))
    sources["ag2_ls"] = _pick_ag2_log(("language_server.log", "language_server*.log"))

    hub_srv_root = r.get("ag2_hub_server") or ""
    if hub_srv_root:
        hub_data = os.path.join(hub_srv_root, "data")
        if os.path.isdir(hub_data):
            rls_cands = [p for p in glob.glob(os.path.join(glob.escape(hub_data), "ls-*.log")) if os.path.isfile(p)]
            if rls_cands:
                try:
                    rls_cands.sort(key=lambda p: (os.path.getmtime(p), p))
                    sources["ag2_remote_ls"] = rls_cands[-1]
                except OSError:
                    pass

    ide_log_roots = []
    for cand_root in (
        ide_logs_root,
        r.get("ide_logs") or "",
        os.path.join(r["ide_alt"], "logs") if r.get("ide_alt") else "",
    ):
        if cand_root and os.path.isdir(cand_root) and cand_root not in ide_log_roots:
            ide_log_roots.append(cand_root)

    if ide_log_roots:
        try:
            subdirs = []
            for lr in ide_log_roots:
                try:
                    for name in os.listdir(lr):
                        sp = os.path.join(lr, name)
                        if os.path.isdir(sp):
                            subdirs.append(sp)
                except OSError:
                    pass
            subdirs.sort(
                key=lambda p: (
                    1 if _TS_SESSION_DIR_RE.match(os.path.basename(p)) else 0,
                    os.path.getmtime(p),
                    os.path.basename(p),
                )
            )
            if subdirs:
                probe_rels = (
                    "auth.log",
                    "cloudcode.log",
                    "main.log",
                    os.path.join("window1", "renderer.log"),
                )
                latest = subdirs[-1]
                for cand in reversed(subdirs):
                    has_content = False
                    for rel in probe_rels:
                        fp = os.path.join(cand, rel)
                        try:
                            if os.path.isfile(fp) and os.path.getsize(fp) > 0:
                                has_content = True
                                break
                        except OSError:
                            pass
                    if not has_content:
                        for w_ren in glob.glob(os.path.join(glob.escape(cand), "window*", "renderer.log")):
                            try:
                                if os.path.isfile(w_ren) and os.path.getsize(w_ren) > 0:
                                    has_content = True
                                    break
                            except OSError:
                                pass
                    if has_content:
                        latest = cand
                        break

                sources["ide_session_dir"] = latest
                for key, rel in (
                    ("ide_auth", "auth.log"),
                    ("ide_cloudcode", "cloudcode.log"),
                    ("ide_main", "main.log"),
                    ("ide_network", "network-shared.log"),
                ):
                    fpath = os.path.join(latest, rel)
                    if os.path.isfile(fpath):
                        sources[key] = fpath

                def _pick_newest_file(pattern):
                    cands = [p for p in glob.glob(pattern) if os.path.isfile(p)]
                    if not cands:
                        return ""
                    non_empty = []
                    for p in cands:
                        try:
                            if os.path.getsize(p) > 0:
                                non_empty.append(p)
                        except OSError:
                            pass
                    pool = non_empty or cands
                    pool.sort(key=lambda p: (os.path.getmtime(p), p))
                    return pool[-1]

                esc_latest = glob.escape(latest)
                sources["ide_renderer"] = _pick_newest_file(os.path.join(esc_latest, "window*", "renderer.log"))
                sources["ide_exthost"] = _pick_newest_file(os.path.join(esc_latest, "window*", "exthost", "exthost.log"))
                sources["ide_ssh"] = _pick_newest_file(
                    os.path.join(esc_latest, "window*", "exthost", "google.antigravity-remote-openssh", "Remote - SSH*.log")
                )
                sources["ide_wsl"] = _pick_newest_file(
                    os.path.join(esc_latest, "window*", "exthost", "google.antigravity-remote-wsl", "*.log")
                )
        except OSError:
            pass

    vsc_root = r.get("vscode") or ""
    if vsc_root:
        vsc_logs = os.path.join(vsc_root, "logs")
        if os.path.isdir(vsc_logs):
            try:
                v_dirs = [
                    os.path.join(vsc_logs, nm)
                    for nm in os.listdir(vsc_logs)
                    if os.path.isdir(os.path.join(vsc_logs, nm))
                ]
                if v_dirs:
                    v_dirs.sort(
                        key=lambda p: (
                            1 if _TS_SESSION_DIR_RE.match(os.path.basename(p)) else 0,
                            os.path.getmtime(p),
                            os.path.basename(p),
                        )
                    )
                    v_latest = glob.escape(v_dirs[-1])
                    v_cands = [
                        p
                        for p in glob.glob(os.path.join(v_latest, "window*", "exthost", "google.*", "*.log"))
                        if os.path.isfile(p)
                    ]
                    if v_cands:
                        v_cands.sort(key=lambda p: (os.path.getmtime(p), p))
                        sources["vscode_exthost"] = v_cands[-1]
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
    if m:
        return m.group(1), m.group(3), m.group(4).strip(), m.group(5).strip()
    m_br = re.match(r"^(?:\d{4}[-/]\d{2}[-/]\d{2}\s+(\d{2}:\d{2}:\d{2})(?:\.\d+)?\s+)?\[([IWEF])\]\s*(.*)$", s)
    if m_br:
        return m_br.group(2), m_br.group(1) or "", "", m_br.group(3).strip()
    return "", "", "", s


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
    if "play.googleapis.com/log" in low_body or "clearcut responded with http code:" in low_body:
        return True
    if "falling back to ccpa" in low_body:
        return True
    if "failed to refresh marketplace" in low_body or "serving the cached copy" in low_body:
        return True
    if "linpluginmigration" in low_body or "skipping empty or temp file" in low_body:
        return True
    if "websocket: close 1005" in low_body:
        return True
    if "invalid rule trigger:" in low_body or "cortex_memory_trigger_unspecified" in low_body:
        return True
    if _PLUGIN_SIDECAR_EXIT_RE.search(low_body):
        return True
    if "remote-control-" in low_body and "webchannel error callback triggered" in low_body:
        return True
    if any(
        k in low_body
        for k in (
            "v1internal:listexperiments",
            "cascadenuxes",
            "getcascadenuxes",
            "remote:listtriggers",
            "remote:listtriggeroptions",
            "remote:listcustomizations",
            "remote:listconversations",
            "cache(peopleinfo)",
            "oauth2/v2/userinfo",
        )
    ) and any(
        t in low_body for t in ("eof", "context deadline exceeded", "context canceled", "tls handshake timeout", "no such host")
    ):
        return True
    src_base = os.path.basename(low_src.split(":", 1)[0].replace("\\", "/"))
    if src_base == "runner.go" or any(n in low_src for n in ("llm_monitor.go", "monitor_config_manager", "monitoring.go")):
        return True
    return False


def _is_benign_ide_noise(line):
    """Отсекает безвредный системный шум VS Code / Electron / сторонних расширений в логах IDE."""
    low = (line or "").lower()
    return any(
        k in low
        for k in (
            "onecollector",
            "[vscode.git]:",
            "is already registered",
            "already registered",
            "navigator is now a global",
            "metadata not appended as it was not recognized",
            "openssh_for_windows_",
            "missing 'tunnelapplicationconfig'",
            "channel has been closed",
            "antigravity.renderers",
            "antigravity.rendererstartupperf",
        )
    )


def _slice_last_ls_session(lines):
    """Выделяет строки последнего запуска language_server (от последнего `Starting language server process`)."""
    last_idx = -1
    for i, ln in enumerate(lines):
        if "starting language server process" in ln.lower():
            last_idx = i
    if last_idx >= 0:
        return lines[last_idx:]
    return lines[-400:]


def _is_benign_main_noise(line):
    """Отсекает безвредный системный шум Electron main.log (например, отсутствие WSL на Windows 10)."""
    low = (line or "").lower()
    if any(k in low for k in ("failed to list wsl distros", "wsl:get-state failed", "wsl.exe --list --verbose")):
        return True
    return False


def _has_nonzero_exit_code(low_line):
    """True только для аварийного завершения процесса (исключает штатный `exited with code: 0`)."""
    if not re.search(r"exit(?:ed|ing)\s+with\s+code", low_line):
        return False
    if re.search(r"exit(?:ed|ing)\s+with\s+code:?\s*0\b", low_line):
        return False
    return True


def _classify_auth_status_line(low_line):
    """Точно классифицирует строку `[auth-status]`, разделяя DNS, HTTP 403, регион и состояние до входа."""
    if "[auth-status]" not in low_line:
        return None
    if "get_auth_status valid=true" in low_line:
        return "ok_access"
    if "valid=false" in low_line or "failure_details" in low_line or "ineligible" in low_line or "not_eligible" in low_line:
        if "net_error=dns" in low_line or "net_error=" in low_line or "reason=transient" in low_line:
            return "dns"
        if "reason=ineligible" in low_line or "not_eligible" in low_line or "ineligible" in low_line:
            return "eligibility"
        if "http_status=403" in low_line:
            return "http_403"
        return "auth_error"
    if "has_token=true" in low_line:
        return "ok_token"
    if "has_token=false" in low_line:
        return "unauthenticated"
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
                timeout=6,
                creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0x08000000),
            )
            out = _decode_subprocess_out(r.stdout)
            if r.returncode == 0 and out:
                for row in csv.reader(io.StringIO(out)):
                    if len(row) >= 2 and row[1].strip().isdigit() and row[0].strip():
                        name = row[0].strip()
                        low = name.lower()
                        if any(k in low for k in keywords):
                            counts[name] = counts.get(name, 0) + 1
        else:
            r = subprocess.run(["ps", "-eo", "comm="], capture_output=True, timeout=5)
            out = _decode_subprocess_out(r.stdout)
            if r.returncode == 0 and out:
                for line in out.splitlines():
                    name = os.path.basename(line.strip())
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

_PLUGIN_SIDECAR_EXIT_RE = re.compile(
    r"\bsidecar\s+[a-z0-9._-]+/[a-z0-9._-]+\s+exited\s+with\s+error\b",
    re.IGNORECASE,
)

_PROXY_ERROR_MARKERS = (
    "proxyconnect",
    "err_proxy_connection_failed",
    "err_tunnel_connection_failed",
    "err_mandatory_proxy_configuration_failed",
    "proxy authentication required",
    "http/1.1 407",
    "status=407",
)

_DNS_ERROR_MARKERS = (
    "no such host",
    "err_name_not_resolved",
    "net_error=dns",
    "server misbehaving",
    "temporary failure in name resolution",
)

_STRICT_NET_ERROR_MARKERS = (
    *_PROXY_ERROR_MARKERS,
    *_DNS_ERROR_MARKERS,
    "err_connection_refused",
    "err_connection_reset",
    "err_timed_out",
    "err_ssl_protocol_error",
    "connectex:",
    "actively refused it",
    "connection refused",
    "tls handshake timeout",
    "i/o timeout",
    "x509:",
    "context deadline exceeded",
    "connection reset by peer",
    "network is unreachable",
    "no route to host",
)

_NET_ERROR_MARKERS = _STRICT_NET_ERROR_MARKERS


def _has_net_eof_error(low_line, sev=""):
    if not _EOF_WORD_RE.search(low_line):
        return False
    if sev in ("W", "E", "F") or "[error]" in low_line:
        return True
    return any(
        w in low_line
        for w in ("unexpected eof", "read tcp", "write tcp", "tls", "http", "rpc", "dial", "googleapis", "stream", "connection")
    )

_PROXY_LOOPBACK_RE = re.compile(
    r"(?i)(?:proxyconnect(?:\s+\w+)?:|err_proxy_connection_failed|err_tunnel_connection_failed|proxy(?:\s+server)?[:=\s]+)"
    r"[^;\r\n]{0,80}?"
    r"(?<![0-9A-Za-z._:-])((?:127(?:\.\d{1,3}){3}|localhost|\[::1\]):(\d{1,5}))(?![0-9])"
)


def _is_proxy_error_line(low_text):
    return any(k in low_text for k in _PROXY_ERROR_MARKERS)


def _is_dns_error_line(low_text):
    return any(k in low_text for k in _DNS_ERROR_MARKERS)


def _extract_proxy_loopback_endpoints(text):
    """Извлекает уникальные loopback-адреса прокси (`127.0.0.1:<port>`, `localhost:<port>`, `[::1]:<port>`)."""
    found = []
    for m in _PROXY_LOOPBACK_RE.finditer(text or ""):
        ep = m.group(1).lower()
        try:
            port = int(m.group(2))
        except ValueError:
            continue
        if not (1 <= port <= 65535):
            continue
        host_part = ep.rsplit(":", 1)[0]
        if host_part.startswith("127.") and not _is_ipv4_loopback(host_part):
            continue
        if ep not in found:
            found.append(ep)
    return found


def _extract_proxy_loopback_endpoint(text):
    eps = _extract_proxy_loopback_endpoints(text)
    return eps[0] if eps else ""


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
    ag2_ssh_seen = False
    ag2_ssh_ts = ""
    ag2_ssh_ver = ""
    ag2_ssh_patched = False
    ag2_ssh_relay = False
    ag2_ssh_tunnel = False
    ag2_ssh_signin = False
    ag2_ssh_connected = False
    ag2_ssh_err = ""

    for raw in session_lines:
        ln = sanitize_text(raw)
        low = ln.lower()
        ts = _extract_timestamp(ln)

        if "[ssh " in low or "[ssh]" in low:
            ag2_ssh_seen = True
            if ts:
                ag2_ssh_ts = ts
            if "connecting to " in low and "running server" not in low and "antigravity server" not in low:
                ag2_ssh_err = ""
            if "[depatch] ssh api relay ready" in low or (" -r 127.0.0.1:" in low and "sh -s" in low):
                ag2_ssh_relay = True
            if "[depatch] ssh api tunnel active" in low:
                ag2_ssh_tunnel = True
            if "[depatch] remote language_server patched" in low or "[depatch] remote language_server already patched" in low:
                ag2_ssh_patched = True
            if "[depatch] python3 not found" in low:
                ag2_ssh_err = "На SSH-хосте нет python3 — удалённый language_server не пропатчен"
                tag_ssh = f"[AG2 SSH] {ln.strip()[:260]}"
                if tag_ssh not in errors:
                    errors.append(tag_ssh)
            if "gate signature not matched" in low:
                ag2_ssh_err = "Сигнатура language_server на SSH-хосте не найдена — требуется обновление DePatch"
                tag_ssh = f"[AG2 SSH] {ln.strip()[:260]}"
                if tag_ssh not in errors:
                    errors.append(tag_ssh)
            if "[depatch] [remote-ls]" in low and (
                "location_not_eligible" in low
                or "unsupported_location" in low
                or "not eligible for" in low
                or "permission_denied" in low
            ):
                ag2_ssh_err = "Отказ Google API на SSH-хосте (IP/регион)"
                tag_ssh = f"[AG2 SSH remote-ls] {ln.strip()[:260]}"
                if tag_ssh not in errors:
                    errors.append(tag_ssh)
            if "remote server ready (" in low:
                m_rv = re.search(r"version\s+([0-9A-Za-z._-]+)", ln)
                if m_rv:
                    ag2_ssh_ver = m_rv.group(1)
            if "[ssh] connected to " in low or "[ssh] opened a window on " in low:
                ag2_ssh_connected = True
            if "passed the sign-in callback" in low:
                ag2_ssh_signin = True
            if "remote error " in low:
                ag2_ssh_err = ln.strip()[-140:]
                tag_ssh = f"[AG2 SSH] {ln.strip()[:260]}"
                if tag_ssh not in errors:
                    errors.append(tag_ssh)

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

        if (
            "[autoupdater]" not in low
            and ("[error]" in low or bool(_FATAL_WORD_RE.search(low)) or "panic:" in low or _has_nonzero_exit_code(low))
        ):
            cleaned = ln.strip()
            if cleaned and not cleaned.endswith("[error]") and not _is_benign_main_noise(cleaned):
                tag_main = f"[AG2 main.log] {cleaned[:260]}"
                if tag_main not in errors:
                    errors.append(tag_main)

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
        is_line_net_err = any(k in low for k in _STRICT_NET_ERROR_MARKERS)
        for ep in ("loadCodeAssist", "onboardUser", "fetchAvailableModels"):
            if f"v1internal:{ep.lower()}" in low:
                if ep not in cc_endpoints:
                    cc_endpoints.append(ep)
                if sev not in ("E", "F") and "failed" not in low and "error" not in low and not is_line_net_err:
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
            is_stream_err = (
                sev in ("E", "F")
                or bool(_HTTP_ERROR_STATUS_RE.search(low))
                or is_line_net_err
                or "failed" in low
                or "error" in low
            )
            if not is_stream_err:
                by_id["ag2_chat_ready"].update(status="ok", time=ts, detail="чат активен (стрим ответов модели работает)")
                if by_id["ag2_cloudcode"]["status"] != "ok":
                    by_id["ag2_cloudcode"].update(status="ok", time=ts, detail=", ".join(cc_endpoints) or "streamGenerateContent")
                if not ls_key_lines or "streamGenerateContent" not in ls_key_lines[-1]:
                    ls_key_lines.append(f"[{ts or '--'}] Чат активен: streamGenerateContent")

        # Общие ошибки уровня E / F или HTTP 4xx/5xx/сетевые ошибки
        is_glog_err = sev in ("E", "F")
        is_http_err = bool(_HTTP_ERROR_STATUS_RE.search(low))
        is_warn_err = sev == "W" and any(k in low for k in ("fail", "error", "denied", "ineligible", "unauth", "timeout", "refused"))
        if is_glog_err or is_http_err or is_warn_err or is_line_net_err:
            tag = f"[AG2 language_server.log] [{sev or 'ERR'}] {body[:260]}"
            if tag not in errors:
                errors.append(tag)
            if "oauth2.googleapis.com/token" in low and (is_glog_err or is_http_err or is_line_net_err):
                proxy_ep = _extract_proxy_loopback_endpoint(body)
                if _is_proxy_error_line(low) and proxy_ep:
                    detail = f"Сбой обновления OAuth-токена: локальный прокси {proxy_ep} недоступен"
                elif _is_proxy_error_line(low):
                    detail = f"Сбой обновления OAuth-токена через прокси ({body[:100]})"
                elif _is_dns_error_line(low):
                    detail = f"Сбой обновления OAuth-токена: ошибка DNS ({body[:100]})"
                else:
                    detail = f"Сбой обновления OAuth-токена ({body[:110]})"
                by_id["ag2_auth_result"].update(status="error", time=ts, detail=detail)
            is_core_cc = any(k in low for k in ("loadcodeassist", "onboarduser", "fetchavailablemodels", "streamgeneratecontent")) or (
                "cloudcode-pa.googleapis.com" in low and (bool(re.search(r"\b(?:401|403|429)\b", low)) or is_line_net_err)
            )
            if is_core_cc:
                by_id["ag2_cloudcode"].update(status="error", time=ts, detail=body[:140])

    if by_id["ag2_auth_result"]["status"] == "ok":
        # После успешного перезапуска и входа (например, горячей замены) плановый exit code 1 уже не актуален
        errors = [e for e in errors if "language server crashed: exited with code 1" not in e.lower()]

    if by_id["ag2_start"]["status"] == "ok" and by_id["ag2_ls_spawn"]["status"] == "pending":
        by_id["ag2_ls_spawn"].update(status="error", detail="language_server не зафиксирован после старта")
    if by_id["ag2_ls_spawn"]["status"] == "ok" and by_id["ag2_hub_port"]["status"] == "pending" and by_id["ag2_auth_bootstrap"]["status"] == "pending":
        by_id["ag2_hub_port"].update(status="warn", detail="Hub-порт не подтверждён в логе текущей сессии")

    if ag2_ssh_seen:
        ver_note = f"v{ag2_ssh_ver}" if ag2_ssh_ver else ""
        if ag2_ssh_err:
            ssh_st, ssh_det = "error", ag2_ssh_err
        elif ag2_ssh_patched and (ag2_ssh_tunnel or ag2_ssh_relay):
            ssh_st = "ok"
            ssh_det = f"автопатч и SSH VPN-туннель активны ({ver_note})".replace(" ()", "")
        elif ag2_ssh_patched:
            ssh_st = "ok"
            ssh_det = f"удалённый language_server пропатчен ({ver_note})".replace(" ()", "")
        elif ag2_ssh_connected or ag2_ssh_ver or ag2_ssh_signin:
            ssh_st = "warn"
            if ag2_ssh_relay:
                ssh_det = f"релей -R поднят, но патч удалённого language_server не подтверждён ({ver_note}) — перепримените DePatch и переподключитесь".replace(" ()", "")
            else:
                ssh_det = f"подключение без автопатча DePatch ({ver_note}) — перепримените DePatch и перезапустите Antigravity 2.0".replace(" ()", "")
        else:
            ssh_st = "ok"
            ssh_det = "попытка подключения к SSH-хосту"
        stages.append({
            "id": "ag2_ssh_remote",
            "label": "Удалённая сессия SSH-хост (~/.antigravity-hub-server)",
            "status": ssh_st,
            "time": ag2_ssh_ts,
            "detail": ssh_det,
        })

    return stages, errors, ls_key_lines[-25:]


def _parse_ide_stages(
    auth_lines,
    cloudcode_lines,
    main_lines,
    net_lines,
    renderer_lines=None,
    exthost_lines=None,
    ssh_lines=None,
    install_lines=None,
    cli_lines=None,
):
    """Разбирает этапы входа, CloudCode API, фоновых обновлений и SSH Remote в Antigravity IDE."""
    stages = [
        {"id": "ide_onboarding", "label": "Сервер входа (BrowserOnboarding)", "status": "pending", "time": "", "detail": ""},
        {"id": "ide_auth_validate", "label": "Проверка OAuth-токена оболочки IDE", "status": "pending", "time": "", "detail": ""},
        {"id": "ide_auth_signed_in", "label": "OAuth-токен оболочки IDE (хост)", "status": "pending", "time": "", "detail": ""},
        {"id": "ide_cloudcode", "label": "Запросы CloudCode API оболочки IDE", "status": "pending", "time": "", "detail": ""},
    ]
    by_id = {s["id"]: s for s in stages}
    errors = []
    staged_update_ts = ""
    staged_update_state = ""

    for raw in main_lines[-120:]:
        ln = sanitize_text(raw).strip()
        low = ln.lower()
        ts = _extract_timestamp(ln)
        if "browser onboarding server started" in low:
            by_id["ide_onboarding"].update(status="ok", time=ts, detail="локальный сервер входа запущен")
        elif "update#setstate ready" in low:
            staged_update_ts = ts
            staged_update_state = "обновление скачано в _/ и применится при перезапуске IDE"
        elif "update#setstate updating" in low and not staged_update_state:
            staged_update_ts = ts
            staged_update_state = "идёт фоновая установка обновления IDE"
        if "[error]" in low and not _is_benign_ide_noise(ln):
            tag_im = f"[IDE main.log] {ln[:260]}"
            if tag_im not in errors:
                errors.append(tag_im)

    if staged_update_state:
        stages.append({
            "id": "ide_updater",
            "label": "Фоновое обновление Antigravity IDE",
            "status": "warn",
            "time": staged_update_ts,
            "detail": staged_update_state,
        })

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
        if any(
            k in low
            for k in (
                "[error]",
                "failed",
                "user location",
                "not eligible",
                "ineligible",
                "#3501",
                "proxyconnect",
                "no such host",
                "err_name_not_resolved",
                "err_proxy_connection_failed",
                "connection refused",
                "connectex:",
            )
        ):
            errors.append(f"[IDE auth.log] {ln[:260]}")

    if by_id["ide_auth_validate"]["status"] == "ok" and by_id["ide_auth_signed_in"]["status"] == "pending":
        by_id["ide_auth_signed_in"].update(status="error", detail="застрял на validatingLogin (signedIn не достигнут)")

    cc_ok_calls = []
    for raw in cloudcode_lines[-150:]:
        ln = sanitize_text(raw).strip()
        low = ln.lower()
        ts = _extract_timestamp(ln)
        is_cc_err = bool(_HTTP_ERROR_STATUS_RE.search(low)) or any(
            k in low
            for k in (
                "[error]",
                "failed",
                "user location",
                "not supported",
                "not eligible",
                "ineligible",
                "#3501",
                "do not have a valid license",
                "no such host",
                "err_name_not_resolved",
                "proxyconnect",
                "err_proxy_connection_failed",
                "connection refused",
                "connectex:",
            )
        )
        if is_cc_err:
            if "cascadenuxes" in low and any(t in low for t in ("eof", "disconnected", "timeout", "deadline")):
                continue
            errors.append(f"[IDE cloudcode.log] {ln[:260]}")
            if "cascadenuxes" not in low:
                by_id["ide_cloudcode"].update(status="error", time=ts, detail=ln[-120:])
        else:
            for ep in ("loadCodeAssist", "onboardUser", "fetchAvailableModels"):
                if ep.lower() in low and ep not in cc_ok_calls:
                    cc_ok_calls.append(ep)
            if cc_ok_calls:
                by_id["ide_cloudcode"].update(status="ok", time=ts, detail=", ".join(cc_ok_calls))

    for raw in net_lines[-80:]:
        ln = sanitize_text(raw).strip()
        low = ln.lower()
        if "[error]" in low and "googleapis.com" in low:
            errors.append(f"[IDE network.log] {ln[:260]}")

    ssh_remote_ts = ""
    ssh_remote_detected = False
    ssh_remote_patched = False
    ssh_relay_ready = False
    ssh_relay_ts = ""
    ssh_disconnected_ts = ""
    hub_ok_ts = ""
    hub_ok_detail = ""
    hub_err_ts = ""
    hub_err_detail = ""
    stream_lines = (
        list(exthost_lines or [])[-150:]
        + list(ssh_lines or [])[-300:]
        + list(install_lines or [])[-150:]
        + list(cli_lines or [])[-200:]
        + list(renderer_lines or [])[-400:]
    )
    for raw in stream_lines:
        ln = sanitize_text(raw).strip()
        if not ln:
            continue
        low = ln.lower()
        if (
            "resolveauthority(ssh-remote" in low
            or ".antigravity-ide-server/" in low
            or ".antigravity-server/" in low
            or "launching ssh server with command:" in low
        ):
            ssh_remote_detected = True
            ts = _extract_timestamp(ln)
            if ts:
                ssh_remote_ts = ts
        if "ssh server closed unexpectedly" in low or "resolveauthority(ssh-remote) returned an error" in low:
            ssh_remote_detected = True
            ssh_disconnected_ts = _extract_timestamp(ln) or ssh_disconnected_ts or "--"
        elif "returned 'websocket(" in low or "returned websocket(" in low or "[depatch] ssh api tunnel active" in low or "[depatch] remote server" in low:
            ssh_disconnected_ts = ""
        if "[depatch] remote server patched" in low or "[depatch] remote server already patched" in low:
            ssh_remote_detected = True
            ssh_remote_patched = True
            ts = _extract_timestamp(ln)
            if ts:
                ssh_remote_ts = ts
        if "[depatch] ssh api relay ready" in low or "[depatch] ssh api tunnel active" in low:
            ssh_remote_detected = True
            ssh_relay_ready = True
            ts = _extract_timestamp(ln)
            if ts:
                ssh_relay_ts = ts
        if "[depatch_hub_stage]" in low:
            idx_st = low.find("[depatch_hub_stage]")
            st_body = ln[idx_st + len("[depatch_hub_stage]"):].strip()
            low_st = st_body.lower()
            ts_st = _extract_timestamp(ln)
            if "ssh api tunnel active" in low_st:
                ssh_remote_detected = True
                ssh_relay_ready = True
                ssh_disconnected_ts = ""
                ssh_relay_ts = ts_st or ssh_relay_ts
            elif "v1internal:streamgeneratecontent" in low_st:
                hub_ok_ts = ts_st or hub_ok_ts
                hub_ok_detail = "чат агента IDE активен (ответ модели работает)"
                hub_err_detail = ""
            elif "send_user_cascade_message" in low_st:
                hub_ok_ts = ts_st or hub_ok_ts
                if not hub_ok_detail:
                    hub_ok_detail = "чат агента IDE запущен"
            elif "v1internal:fetchavailablemodels" in low_st or "get_auth_status valid=true" in low_st:
                hub_ok_ts = ts_st or hub_ok_ts
                if "ответ модели" not in hub_ok_detail:
                    hub_ok_detail = "сервер агента agy --hub авторизован (модели получены)"
            elif ("initialized server successfully" in low_st or "auth succeeded" in low_st or "v1internal:loadcodeassist" in low_st) and not hub_ok_detail:
                hub_ok_ts = ts_st or hub_ok_ts
                hub_ok_detail = "сервер агента agy --hub готов"
            continue
        if "[hub stderr]" in low:
            idx_hub = low.find("[hub stderr]")
            hub_body = ln[idx_hub + len("[hub stderr]"):].strip()
            sev_h, _ts_h, src_h, body_h = parse_glog_line(hub_body)
            if _is_benign_ls_noise(src_h, body_h):
                continue
            low_h = body_h.lower()
            if sev_h in ("E", "F") or bool(_HTTP_ERROR_STATUS_RE.search(low_h)) or any(
                k in low_h
                for k in (
                    "failed to generate content",
                    "agent execution terminated",
                    "permission_denied",
                    "failed_precondition",
                    "unauthenticated",
                    "user location",
                    "unsupported_location",
                    "not_eligible",
                    "ineligible",
                    "rpc error:",
                    "failed",
                    "proxyconnect",
                    "no such host",
                    "connection refused",
                    "connectex:",
                )
            ):
                tag = f"[IDE agy --hub] {body_h[:260]}"
                if tag not in errors:
                    errors.append(tag)
                hub_err_ts = _extract_timestamp(ln)
                hub_err_detail = body_h[:140]
        elif (
            "[error]" in low
            and not _is_benign_ide_noise(ln)
            and "not implemented" not in low
            and any(
                k in low
                for k in (
                    "agent execution terminated",
                    "failed to generate content",
                    "permission_denied",
                    "user location is not supported",
                    "not_eligible",
                    "ineligible",
                )
            )
        ):
            tag = f"[IDE renderer.log] {ln[:260]}"
            if tag not in errors:
                errors.append(tag)
            hub_err_ts = _extract_timestamp(ln)
            hub_err_detail = ln[-140:]
        else:
            sev_c, ts_c, src_c, body_c = parse_glog_line(ln)
            if sev_c and not _is_benign_ls_noise(src_c, body_c):
                low_c = body_c.lower()
                is_cli_err = (
                    sev_c in ("E", "F")
                    or bool(_HTTP_ERROR_STATUS_RE.search(low_c))
                    or any(k in low_c for k in _STRICT_NET_ERROR_MARKERS)
                    or any(
                        k in low_c
                        for k in ("failed to generate content", "agent execution terminated", "user location", "permission_denied")
                    )
                )
                if "v1internal:streamgeneratecontent" in low_c and not is_cli_err and "failed" not in low_c and "error" not in low_c:
                    hub_ok_ts = ts_c or hub_ok_ts
                    hub_ok_detail = "чат агента IDE активен (ответ модели работает)"
                    hub_err_detail = ""
                elif is_cli_err:
                    tag = f"[IDE cli.log] {body_c[:260]}"
                    if tag not in errors:
                        errors.append(tag)
                    hub_err_ts = ts_c or hub_err_ts
                    hub_err_detail = body_c[:140]
    if ssh_remote_detected:
        if ssh_disconnected_ts:
            ssh_status = "warn"
            ssh_detail = "соединение с SSH-сервером прервано (переподключите окно IDE)"
        elif ssh_relay_ready:
            ssh_status = "ok"
            ssh_detail = "автоматический патч и SSH VPN-туннель DePatch активны (запросы моделей идут через VPN вашего ПК)"
        elif ssh_remote_patched:
            ssh_status = "ok"
            ssh_detail = "автоматический патч DePatch на удалённом SSH-сервере активен (перезапустите IDE для активации SSH VPN-туннеля)"
        else:
            ssh_status = "warn"
            ssh_detail = "панель агента работает через серверный бинарь ~/.gemini/bin/agy на удалённом хосте (переподключите IDE после патча DePatch)"
        stages.append({
            "id": "ide_ssh_remote",
            "label": "Удалённая сессия SSH Remote (~/.antigravity-ide-server)",
            "status": ssh_status,
            "time": ssh_disconnected_ts if ssh_disconnected_ts else (ssh_relay_ts or ssh_remote_ts),
            "detail": ssh_detail,
        })
    if hub_err_detail:
        stages.append({
            "id": "ide_agent_hub",
            "label": "Панель агента IDE (agy --hub)",
            "status": "error",
            "time": hub_err_ts,
            "detail": hub_err_detail,
        })
    elif hub_ok_detail:
        stages.append({
            "id": "ide_agent_hub",
            "label": "Панель агента IDE (agy --hub)",
            "status": "ok",
            "time": hub_ok_ts,
            "detail": hub_ok_detail,
        })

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


def classify_problems(
    targets,
    network_res,
    ag2_stages,
    ide_stages,
    recent_errors,
    recent_crashes=0,
    session_trace=None,
    proxy_info=None,
):
    """Классифицирует найденные сбои и формирует точные причины + рекомендации."""
    problems = []
    cur_err_text = "\n".join(recent_errors or []).lower()
    trace_err_lines = [ln for ln in (session_trace or []) if "[error" in str(ln).lower()]
    trace_text = "\n".join(trace_err_lines).lower()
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
        if network_res.get("geo_blocked"):
            problems.append({
                "code": "LOCAL_IP_GEO_BLOCKED",
                "severity": "error",
                "title": "Google AI API блокирует текущий IP по региону (User location is not supported)",
                "hint": "TCP:443 доступен, но исходящий IP находится в неподдерживаемом регионе. Включите VPN или добавьте *.googleapis.com в маршрутизацию VPN.",
            })
        elif network_res.get("loopback_hijack"):
            problems.append({
                "code": "LOOPBACK_PROXY_CONFLICT",
                "severity": "error",
                "title": f"Локальный перехват доменов Google API ({', '.join(network_res['loopback_hijack'])})",
                "hint": "Остался конфликт со сторонним прокси-патчером или запись в файле hosts (127.x). Нажмите «Починить DNS» или выполните очистку следов (--cleanup).",
            })
        elif network_res.get("tls_failed"):
            problems.append({
                "code": "TLS_HANDSHAKE_FAILED",
                "severity": "error",
                "title": f"Сбой или таймаут TLS handshake до {', '.join(network_res['tls_failed'])}",
                "hint": network_res.get(
                    "message",
                    "TCP:443 доступен, но TLS-рукопожатие обрывается или зависает (DPI/SNI, VPN или MTU).",
                ),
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

    if _HTTP_403_RE.search(joined_errors):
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

    log_proxy_err = _is_proxy_error_line(joined_errors)
    log_proxy_eps = _extract_proxy_loopback_endpoints(joined_errors) if log_proxy_err else []
    dead_local_proxies = list((proxy_info or {}).get("loopback_dead") or [])
    configured_local_eps = {item["endpoint"] for item in ((proxy_info or {}).get("loopback") or [])}

    if log_proxy_err or dead_local_proxies:
        if dead_local_proxies:
            dead_desc = ", ".join(f"{item['endpoint']} ({item['source']})" for item in dead_local_proxies)
            problems.append({
                "code": "PROXY_CONNECTION_FAILED",
                "severity": "error",
                "title": f"Недоступен настроенный локальный прокси: {dead_desc}",
                "hint": (
                    "На указанном локальном порту ничего не слушает (connection refused). "
                    "Запустите прокси/VPN-клиент или уберите зависший локальный прокси в настройках Windows / переменных окружения "
                    "(HTTP_PROXY / HTTPS_PROXY / ALL_PROXY), затем полностью перезапустите Antigravity."
                ),
            })
        elif log_proxy_eps:
            ep_str = ", ".join(log_proxy_eps)
            if proxy_info is not None and not any(ep in configured_local_eps for ep in log_proxy_eps):
                hint_txt = (
                    f"В текущих настройках системы порт {ep_str} уже не указан — вероятно, завис старый процесс "
                    "language_server после отключения или перезапуска VPN/прокси. Полностью закройте Antigravity "
                    "(включая все процессы language_server в Диспетчере задач) и запустите снова."
                )
            else:
                hint_txt = (
                    f"language_server не смог подключиться к локальному прокси {ep_str} (порт закрыт). "
                    "Проверьте, запущен ли ваш VPN/прокси, проверьте системный прокси Windows и переменные "
                    "HTTP_PROXY / HTTPS_PROXY / ALL_PROXY, затем полностью перезапустите Antigravity и language_server."
                )
            problems.append({
                "code": "PROXY_CONNECTION_FAILED",
                "severity": "error",
                "title": f"Недоступен локальный прокси в логах Antigravity ({ep_str})",
                "hint": hint_txt,
            })
        else:
            problems.append({
                "code": "PROXY_CONNECTION_FAILED",
                "severity": "error",
                "title": "Ошибка подключения через прокси в логах Antigravity",
                "hint": "Проверьте доступность и настройки прокси (системный прокси ОС или HTTP_PROXY / HTTPS_PROXY / ALL_PROXY) и перезапустите Antigravity.",
            })

    non_proxy_err_lines = [ln for ln in joined_errors.splitlines() if not _is_proxy_error_line(ln)]
    non_proxy_joined = "\n".join(non_proxy_err_lines)
    if any(
        k in non_proxy_joined
        for k in (
            "err_name_not_resolved",
            "no such host",
            "net_error=dns",
            "server misbehaving",
            "temporary failure in name resolution",
            "err_ssl_protocol_error",
            "err_connection_refused",
            "err_connection_reset",
            "err_timed_out",
            "connection refused",
            "connectex:",
            "actively refused it",
            "tls handshake timeout",
            "i/o timeout",
            "x509:",
        )
    ):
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

    if any(
        st.get("id") == "ide_ssh_remote"
        and st.get("status") == "warn"
        and "прервано" not in (st.get("detail") or "").lower()
        for st in (ide_stages or [])
    ):
        problems.append({
            "code": "IDE_SSH_REMOTE_SESSION",
            "severity": "warn",
            "title": "В Antigravity IDE открыта непатченная удалённая сессия SSH Remote",
            "hint": "Примените патч Antigravity IDE в DePatch и переподключите SSH-окно (или перезапустите IDE) — DePatch автоматически пропатчит удалённый сервер при следующем SSH-подключении.",
        })

    if any(st.get("id") == "ag2_ssh_remote" and st.get("status") == "warn" for st in (ag2_stages or [])):
        problems.append({
            "code": "AG2_SSH_REMOTE_UNPATCHED",
            "severity": "warn",
            "title": "В Antigravity 2.0 открыта сессия SSH-хост без подтверждённого патча DePatch",
            "hint": "Перепримените патч Antigravity 2.0 в DePatch, полностью перезапустите Antigravity 2.0 и переподключитесь к SSH-хосту.",
        })

    ssh_stage_obj = next((st for st in (ide_stages or []) if st.get("id") == "ide_ssh_remote"), None)
    if ssh_stage_obj and any(
        st.get("id") == "ide_agent_hub" and st.get("status") == "error" for st in (ide_stages or [])
    ):
        tunnel_on = "vpn-туннель" in (ssh_stage_obj.get("detail") or "").lower()
        ssh_api_hint = (
            "Запросы агента маршрутизируются через SSH VPN-туннель вашего ПК, но сервер вернул ошибку. Проверьте, что VPN на вашем ПК включён и маршрутизирует *.googleapis.com, либо нажмите Retry в чате."
            if tunnel_on
            else "Перезапустите Antigravity IDE (или переподключите SSH-окно) после патча DePatch, чтобы активировать встроенный SSH VPN-туннель через ваш ПК."
        )
        problems.append({
            "code": "SSH_REMOTE_AGENT_API_ERROR",
            "severity": "error",
            "title": "Сбой выполнения агента на удалённом SSH-сервере (agy --hub)",
            "hint": ssh_api_hint,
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
        ag2_ls_raw = _read_tail_lines(sources["ag2_ls"], max_lines=600) if sources["ag2_ls"] else []
        ag2_ls_session = _slice_last_ls_session(ag2_ls_raw) if ag2_ls_raw else []
        ag2_stages, ag2_errors, ag2_ls_events = (
            _parse_ag2_stages(ag2_session, ag2_ls_session) if (ag2_session or ag2_ls_session) else ([], [], [])
        )

        ide_target = next((t for t in targets if t.get("id") == "ide"), None)
        ide_installed = True if ide_target is None else bool(ide_target.get("found"))
        ide_auth = _read_tail_lines(sources["ide_auth"], max_lines=150) if (ide_installed and sources["ide_auth"]) else []
        ide_cc = _read_tail_lines(sources["ide_cloudcode"], max_lines=150) if (ide_installed and sources["ide_cloudcode"]) else []
        ide_main = _read_tail_lines(sources["ide_main"], max_lines=120) if (ide_installed and sources["ide_main"]) else []
        ide_net = _read_tail_lines(sources["ide_network"], max_lines=80) if (ide_installed and sources["ide_network"]) else []
        ide_renderer = _read_tail_lines(sources["ide_renderer"], max_lines=400) if (ide_installed and sources.get("ide_renderer")) else []
        ide_exthost = _read_tail_lines(sources["ide_exthost"], max_lines=150) if (ide_installed and sources.get("ide_exthost")) else []
        ide_ssh = _read_tail_lines(sources["ide_ssh"], max_lines=300) if (ide_installed and sources.get("ide_ssh")) else []
        if ide_installed and sources.get("ide_wsl"):
            ide_ssh = ide_ssh + _read_tail_lines(sources["ide_wsl"], max_lines=150)
        cli_relevant = ide_installed or any(
            t.get("id") in ("agy", "vscode") and t.get("found") for t in (targets or [])
        )
        ide_install = []
        if cli_relevant and sources.get("ide_install"):
            try:
                if (time.time() - os.path.getmtime(sources["ide_install"])) <= 86400:
                    ide_install = _read_tail_lines(sources["ide_install"], max_lines=150)
            except OSError:
                pass
        ide_cli = []
        if cli_relevant and sources.get("ide_cli"):
            try:
                if (time.time() - os.path.getmtime(sources["ide_cli"])) <= 86400:
                    ide_cli = _read_tail_lines(sources["ide_cli"], max_lines=200)
            except OSError:
                pass
        has_ide_logs = bool(ide_auth or ide_cc or ide_main or ide_renderer or ide_exthost or ide_ssh or ide_install or ide_cli)
        ide_stages, ide_errors = (
            _parse_ide_stages(
                ide_auth,
                ide_cc,
                ide_main,
                ide_net,
                renderer_lines=ide_renderer,
                exthost_lines=ide_exthost,
                ssh_lines=ide_ssh,
                install_lines=ide_install,
                cli_lines=ide_cli,
            )
            if has_ide_logs
            else ([], [])
        )
        ide_agent_tail = []
        for raw_ln in (ide_renderer[-200:] + ide_ssh[-120:] + ide_install[-80:]):
            s_ln = sanitize_text(raw_ln).strip()
            low_ln = s_ln.lower()
            if not s_ln or _is_benign_ide_noise(s_ln) or "debug1:" in low_ln or "extensionenabledapiproposals" in low_ln:
                continue
            if any(
                k in low_ln
                for k in (
                    "[depatch]",
                    "[depatch_hub_stage]",
                    "[hub stderr]",
                    "[launch]",
                    "[launch error]",
                    "[jetski]",
                    "connecterror",
                    "failed to fetch",
                    "failed to generate content",
                    "agent execution terminated",
                    "permission_denied",
                    "user location",
                    "remote port:",
                )
            ):
                ide_agent_tail.append(s_ln[:240])
        ide_agent_tail = ide_agent_tail[-14:]
        # Если на Windows старый лог закрытой сессии содержал `update#setState ready`,
        # но каталог `_/` уже применён и удалён — не показываем устаревший WARN.
        if (
            os.name == "nt"
            and ide_target is not None
            and isinstance(ide_target.get("extra"), dict)
            and "staged_main_js" in ide_target["extra"]
            and not ide_target["extra"]["staged_main_js"]
        ):
            ide_stages = [s for s in ide_stages if s.get("id") != "ide_updater"]

        recent_errors = list(dict.fromkeys(ag2_errors + ide_errors))[-40:]
        recent_crashes = _count_recent_crashes(sources["crashes_dir"])
        session_trace = [sanitize_text(ln) for ln in read_session_trace(limit=40)]
        update_apply_logs = (
            [sanitize_text(ln) for ln in _read_tail_lines(sources["update_log"], max_lines=25)]
            if sources.get("update_log") and os.path.isfile(sources["update_log"])
            else []
        )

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
        proxy_info=device.get("proxy_info") if isinstance(device, dict) else None,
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
        "ide_agent_tail": ide_agent_tail,
        "session_trace": session_trace,
        "recent_errors": recent_errors,
        "recent_crashes": recent_crashes,
        "problems": problems,
        "legacy_traces": legacy_traces,
        "running_processes": running_procs,
        "sources": {k: sanitize_text(v) for k, v in sources.items() if v},
        "guard_logs": [sanitize_text(ln) for ln in read_guard_logs(limit=35)],
        "update_apply_logs": update_apply_logs,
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
    pinfo = dev.get("proxy_info") if isinstance(dev.get("proxy_info"), dict) else None
    if pinfo:
        if pinfo.get("win_proxy_enabled"):
            env_parts.append("Прокси (система): вкл")
        if pinfo.get("pac_configured"):
            env_parts.append("PAC: да")
    if dev.get("session_env"):
        env_parts.append(f"Графика: {dev['session_env']}")
    lines.append("  " + " | ".join(env_parts))
    if pinfo and (pinfo.get("loopback") or pinfo.get("remote_configured")):
        p_details = []
        dead_set = {(d["endpoint"], d["source"]) for d in (pinfo.get("loopback_dead") or [])}
        alive_set = {(a["endpoint"], a["source"]) for a in (pinfo.get("loopback_alive") or [])}
        for item in pinfo.get("loopback") or []:
            key = (item["endpoint"], item["source"])
            st_lbl = "НЕ ОТВЕЧАЕТ" if key in dead_set else ("OK" if key in alive_set else "не проверен")
            p_details.append(f"{item['endpoint']} ({item['source']}: {st_lbl})")
        if pinfo.get("remote_configured"):
            p_details.append(f"<remote-proxy> ({', '.join(pinfo.get('remote_sources') or [])})")
        lines.append("  Прокси-детали: " + "; ".join(p_details))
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

    if analysis.get("ide_agent_tail"):
        lines.append("--- 9b. ХВОСТ ЛОГОВ АГЕНТА IDE (renderer / SSH / hub) ---")
        for ln in (analysis.get("ide_agent_tail") or [])[-12:]:
            lines.append(f"  {ln}")
        lines.append("")

    # 10. Журнал DePatch
    lines.append("--- 10. ЖУРНАЛ DEPATCH (~/.depatch/guard.log) ---")
    for ln in (analysis.get("guard_logs") or [])[-20:]:
        lines.append(f"  {ln}")

    if analysis.get("update_apply_logs"):
        lines.append("")
        lines.append("--- 10b. ЛОГ САМООБНОВЛЕНИЯ (~/.depatch/update_apply.log) ---")
        for ln in (analysis.get("update_apply_logs") or [])[-15:]:
            lines.append(f"  {ln}")

    try:
        from patcher.flow import get_flow_extension_status, read_chrome_flow_logs
        fst = get_flow_extension_status()
        fbr = fst.get("browser") or {}
        lines.append("")
        lines.append("--- 10c. GOOGLE FLOW (РАСШИРЕНИЕ БРАУЗЕРА) ---")
        lines.append(
            f"  Распаковано: {fst.get('installed')} (v{fst.get('installed_version')}) | "
            f"Браузер: {fbr.get('browser') or 'нет'} | Подключено: {fbr.get('connected')} | "
            f"Включено: {fbr.get('enabled')}"
        )
        flogs = read_chrome_flow_logs(limit=10)
        for fl in flogs:
            lines.append(f"  [{fl.get('code', 'FLOW')}] {fl.get('msg', '')}")
    except Exception:
        pass

    if extra_notes:
        lines.append("")
        lines.append("--- ДОПОЛНИТЕЛЬНЫЙ КОНТЕКСТ ---")
        for note in extra_notes:
            lines.append(f"  {sanitize_text(note)}")

    lines.append("")
    lines.append("=== Конец отчёта (токены, e-mail, ID переписок и имя пользователя скрыты; серийные номера/HWID не собираются) ===")
    return sanitize_text("\n".join(lines)) + "\n"


def _copy_windows_clipboard(text):
    """Копирует Unicode-текст в буфер обмена Windows через Win32 API (CF_UNICODETEXT, 64-bit safe)."""
    CF_UNICODETEXT = 13
    GMEM_MOVEABLE = 0x0002

    user32 = ctypes.windll.user32
    kernel32 = ctypes.windll.kernel32

    # Важно: Win32 BOOL — это 32-битный INT (c_int), а все HANDLE / HGLOBAL / LPVOID — 64-битные указатели (c_void_p)!
    user32.OpenClipboard.argtypes = [ctypes.c_void_p]
    user32.OpenClipboard.restype = ctypes.c_int
    user32.EmptyClipboard.argtypes = []
    user32.EmptyClipboard.restype = ctypes.c_int
    user32.SetClipboardData.argtypes = [ctypes.c_uint, ctypes.c_void_p]
    user32.SetClipboardData.restype = ctypes.c_void_p
    user32.CloseClipboard.argtypes = []
    user32.CloseClipboard.restype = ctypes.c_int

    kernel32.GlobalAlloc.argtypes = [ctypes.c_uint, ctypes.c_size_t]
    kernel32.GlobalAlloc.restype = ctypes.c_void_p
    kernel32.GlobalLock.argtypes = [ctypes.c_void_p]
    kernel32.GlobalLock.restype = ctypes.c_void_p
    kernel32.GlobalUnlock.argtypes = [ctypes.c_void_p]
    kernel32.GlobalUnlock.restype = ctypes.c_int
    kernel32.GlobalFree.argtypes = [ctypes.c_void_p]
    kernel32.GlobalFree.restype = ctypes.c_void_p

    data = (str(text) + "\x00").encode("utf-16-le", errors="replace")
    hmem = kernel32.GlobalAlloc(GMEM_MOVEABLE, len(data))
    if not hmem:
        return False

    ownership_transferred = False
    try:
        ptr = kernel32.GlobalLock(hmem)
        if not ptr:
            return False
        try:
            ctypes.memmove(ptr, data, len(data))
        finally:
            kernel32.GlobalUnlock(hmem)

        opened = False
        for _ in range(5):
            if user32.OpenClipboard(None):
                opened = True
                break
            time.sleep(0.03)
        if not opened:
            return False

        try:
            if not user32.EmptyClipboard():
                return False
            if not user32.SetClipboardData(CF_UNICODETEXT, hmem):
                return False
            ownership_transferred = True
            return True
        finally:
            user32.CloseClipboard()
    finally:
        if not ownership_transferred and hmem:
            kernel32.GlobalFree(hmem)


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
            p = subprocess.run(
                cmd,
                input=text.encode("utf-8"),
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                timeout=5,
            )
            if p.returncode == 0:
                return True
        except Exception:
            continue
    return False


def _rotate_old_reports(reports_dir, keep=15):
    try:
        files = sorted(glob.glob(os.path.join(glob.escape(reports_dir), "depatch_report_*.txt")))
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
    if source_name.startswith("IDE") and _is_benign_ide_noise(ln):
        return None
    low = ln.lower()

    # Не дублируем промежуточный переход `success` (через 0 мс идёт `signedIn`)
    if "auth state changed to: success" in low:
        return None

    # 0.25 Высокосигнальные события DePatch / SSH Remote / локального агента IDE
    if "[depatch_hub_stage]" in low:
        idx_st = low.find("[depatch_hub_stage]")
        st_raw = ln[idx_st + len("[depatch_hub_stage]"):].strip()
        low_st = st_raw.lower()
        if "ssh api tunnel active" in low_st:
            return {"kind": "stage", "source": source_name, "title": "SSH VPN-туннель активирован для удалённого agy --hub", "line": st_raw[:240]}
        if "remote host has direct google api access" in low_st:
            return {"kind": "stage", "source": source_name, "title": "Удалённый сервер имеет прямой доступ к Google API", "line": st_raw[:240]}
        if "v1internal:streamgeneratecontent" in low_st:
            return {"kind": "stage", "source": source_name, "title": "Чат IDE активен (ответ модели)", "line": st_raw[:240]}
        if "send_user_cascade_message" in low_st:
            return {"kind": "stage", "source": source_name, "title": "Отправка сообщения в чат IDE", "line": st_raw[:240]}
        if "v1internal:loadcodeassist" in low_st:
            return {"kind": "stage", "source": source_name, "title": "CloudCode API агента IDE: loadCodeAssist", "line": st_raw[:240]}
        if "v1internal:fetchavailablemodels" in low_st:
            return {"kind": "stage", "source": source_name, "title": "CloudCode API агента IDE: список моделей получен", "line": st_raw[:240]}
        if "v1internal:onboarduser" in low_st:
            return {"kind": "stage", "source": source_name, "title": "CloudCode API агента IDE: onboardUser", "line": st_raw[:240]}
        if "get_auth_status valid=true" in low_st:
            return {"kind": "stage", "source": source_name, "title": "Доступ агента IDE подтверждён (valid=true)", "line": st_raw[:240]}
        if "auth succeeded" in low_st:
            return {"kind": "stage", "source": source_name, "title": "Авторизация агента IDE подтверждена (Auth succeeded)", "line": st_raw[:240]}
        if "initialized server successfully" in low_st:
            return {"kind": "stage", "source": source_name, "title": "Сервер агента IDE (agy --hub) готов", "line": st_raw[:240]}
        return {"kind": "stage", "source": source_name, "title": "Событие агента IDE (agy --hub)", "line": st_raw[:240]}
    if "ssh server closed unexpectedly" in low or "resolveauthority(ssh-remote) returned an error" in low:
        return {"kind": "error", "source": source_name, "title": "Обрыв соединения SSH Remote в IDE", "line": ln[:240]}
    if "[depatch] ssh api relay ready" in low:
        if "[ssh " in low and not source_name.startswith("IDE"):
            return {"kind": "stage", "source": source_name, "title": "Поднят локальный SSH VPN-релей (SSH-хост Antigravity 2.0)", "line": ln[:240]}
        return {"kind": "stage", "source": source_name, "title": "Поднят локальный SSH VPN-релей для удалённого агента IDE", "line": ln[:240]}
    if "[depatch] ssh api tunnel active" in low:
        if not source_name.startswith("IDE"):
            return {"kind": "stage", "source": source_name, "title": "SSH VPN-туннель активирован (SSH-хост Antigravity 2.0)", "line": ln[:240]}
        return {"kind": "stage", "source": source_name, "title": "SSH VPN-туннель активирован для удалённого агента IDE", "line": ln[:240]}
    if "[depatch] remote language_server patched" in low:
        return {"kind": "stage", "source": source_name, "title": "SSH-сервер Antigravity 2.0 пропатчен DePatch", "line": ln[:240]}
    if "[depatch] remote language_server already patched" in low:
        return {"kind": "stage", "source": source_name, "title": "SSH-сервер Antigravity 2.0: патч DePatch активен", "line": ln[:240]}
    if "[depatch] remote patch skipped:" in low:
        return {"kind": "update", "source": source_name, "title": "Патч SSH-сервера пропущен", "line": ln[:240]}
    if "[depatch] restarting remote language_server" in low or "[depatch] restarting remote server..." in low:
        return {"kind": "update", "source": source_name, "title": "Перезапуск SSH-сервера для применения патча / VPN-туннеля", "line": ln[:240]}
    if "[depatch] python3 not found on remote host" in low:
        return {"kind": "error", "source": source_name, "title": "На SSH-хосте нет python3 — удалённый сервер не пропатчен", "line": ln[:240]}
    if "[depatch] remote language_server gate signature not matched" in low:
        return {"kind": "error", "source": source_name, "title": "Сигнатура language_server на SSH-хосте не найдена", "line": ln[:240]}
    if "[depatch] [remote-ls]" in low:
        if (
            "location_not_eligible" in low
            or "unsupported_location" in low
            or "not eligible for" in low
            or "permission_denied" in low
        ):
            return {"kind": "error", "source": source_name, "title": "Отказ Google API на SSH-хосте (IP/регион)", "line": ln[:240]}
        if "auth succeeded" in low:
            return {"kind": "stage", "source": source_name, "title": "Вход на SSH-хосте подтверждён (Auth succeeded)", "line": ln[:240]}
        return {"kind": "stage", "source": source_name, "title": "Событие SSH-сервера Antigravity 2.0", "line": ln[:240]}
    if "[ssh " in low or "[ssh]" in low:
        if "remote error " in low:
            return {"kind": "error", "source": source_name, "title": "Ошибка SSH-хоста Antigravity 2.0", "line": ln[:240]}
        if "remote server ready (" in low:
            return {"kind": "stage", "source": source_name, "title": "SSH-сервер Antigravity 2.0 готов", "line": ln[:240]}
        if "restarting the antigravity server on " in low:
            return {"kind": "update", "source": source_name, "title": "Перезапуск сервера на SSH-хосте", "line": ln[:240]}
        if "installed the antigravity server on " in low:
            return {"kind": "stage", "source": source_name, "title": "Сервер Antigravity установлен на SSH-хосте", "line": ln[:240]}
        if "[ssh] connected to " in low:
            return {"kind": "stage", "source": source_name, "title": "Подключено к SSH-хосту Antigravity 2.0", "line": ln[:240]}
        if "[ssh] opened a window on " in low:
            return {"kind": "stage", "source": source_name, "title": "Открыто окно SSH-хоста Antigravity 2.0", "line": ln[:240]}
        if "passed the sign-in callback" in low:
            return {"kind": "stage", "source": source_name, "title": "Авторизация в SSH-хосте (OAuth callback передан)", "line": ln[:240]}
        if "connecting to " in low and "running server" not in low and "antigravity server" not in low:
            return {"kind": "update", "source": source_name, "title": "Подключение к SSH-хосту (Antigravity 2.0)", "line": ln[:240]}
    if "[depatch] remote server patched" in low:
        return {"kind": "stage", "source": source_name, "title": "Удалённый сервер SSH автоматически пропатчен DePatch", "line": ln[:240]}
    if "[depatch] remote server already patched" in low:
        return {"kind": "stage", "source": source_name, "title": "Удалённый сервер SSH: патч DePatch активен", "line": ln[:240]}
    if "[depatch] patched agy binary" in low:
        return {"kind": "stage", "source": source_name, "title": "Бинарь agy (--hub) автоматически пропатчен перед запуском", "line": ln[:240]}
    if "skipping update check (depatch)" in low:
        return {"kind": "stage", "source": source_name, "title": "Проверка обновлений agy пропущена (защита DePatch)", "line": ln[:240]}
    if "activating remote resolvers ssh-remote" in low or "launching ssh server with command:" in low:
        return {"kind": "update", "source": source_name, "title": "Открыта сессия SSH Remote (агент работает на удалённом сервере)", "line": ln[:240]}
    if "[launch] spawning" in low and ("agy" in low or "antigravity" in low):
        return {"kind": "stage", "source": source_name, "title": "Запуск сервера панели агента (agy --hub)", "line": ln[:240]}

    # Для сырых потоков расширений и SSH-сессии пропускаем только релевантные события Antigravity/DePatch
    is_ide_ext_stream = source_name in ("IDE/ext", "IDE/agent", "IDE/SSH", "IDE/WSL", "IDE/install", "VSCode/ext")
    if is_ide_ext_stream:
        if "[hub stderr]" in low:
            idx_hub = low.find("[hub stderr]")
            hub_raw = ln[idx_hub + len("[hub stderr]"):].strip()
            sev_h, _ts_h, src_h, body_h = parse_glog_line(hub_raw)
            if _is_benign_ls_noise(src_h, body_h):
                return None
            low_h = body_h.lower()
            if (
                any(m in low_h for m in _ELIGIBILITY_ERROR_MARKERS)
                or bool(_HTTP_GEO_STATUS_RE.search(low_h))
                or "permission_denied" in low_h
                or "failed_precondition" in low_h
            ):
                return {"kind": "error", "source": source_name, "title": "Отказ Google API в агенте IDE (IP/регион)", "line": body_h[:240]}
            if _is_proxy_error_line(low_h):
                ep_h = _extract_proxy_loopback_endpoint(body_h)
                t_h = f"Недоступен локальный прокси ({ep_h}) в агенте IDE" if ep_h else "Ошибка прокси в агенте IDE (agy --hub)"
                return {"kind": "error", "source": source_name, "title": t_h, "line": body_h[:240]}
            if _is_dns_error_line(low_h):
                return {"kind": "error", "source": source_name, "title": "Ошибка DNS (no such host) в агенте IDE", "line": body_h[:240]}
            if (
                sev_h in ("E", "F")
                or "failed to generate content" in low_h
                or "agent execution terminated" in low_h
                or "rpc error:" in low_h
                or "failed" in low_h
                or "terminated" in low_h
                or "connection refused" in low_h
                or "connectex:" in low_h
            ):
                return {"kind": "error", "source": source_name, "title": "Ошибка агента IDE (agy --hub)", "line": body_h[:240]}
            return None
        if "[auth-status]" not in low and "[hub stdout]" not in low and "[launch process error]" not in low and not any(m in low for m in _ELIGIBILITY_ERROR_MARKERS):
            return None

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
        ("auth state changed to: validatinglogin", "Проверка OAuth-токена оболочки IDE"),
        ("auth state changed to: signedin", "OAuth-токен оболочки IDE активен (хост)"),
    ]
    for needle, title in stage_rules:
        if needle in low:
            if _is_proxy_error_line(low):
                ep = _extract_proxy_loopback_endpoint(ln)
                p_title = f"Недоступен локальный прокси ({ep}): {title}" if ep else f"Ошибка прокси: {title}"
                return {"kind": "error", "source": source_name, "title": p_title, "line": ln[:240]}
            if _is_dns_error_line(low):
                return {"kind": "error", "source": source_name, "title": f"Ошибка DNS (no such host): {title}", "line": ln[:240]}
            if (
                sev in ("E", "F")
                or "[error]" in low
                or "fail" in low
                or bool(_HTTP_ERROR_STATUS_RE.search(low))
                or any(k in low for k in _STRICT_NET_ERROR_MARKERS)
            ):
                return {"kind": "error", "source": source_name, "title": f"Сбой: {title}", "line": ln[:240]}
            return {"kind": "stage", "source": source_name, "title": title, "line": ln[:240]}

    # 3. Сетевые ошибки, HTTP 4xx/5xx, падения процессов и любые glog E/F строки
    if "onecollector" not in low:
        if _is_proxy_error_line(low):
            ep = _extract_proxy_loopback_endpoint(ln)
            p_title = f"Недоступен локальный прокси ({ep})" if ep else "Ошибка подключения через прокси"
            return {"kind": "error", "source": source_name, "title": p_title, "line": ln[:240]}
        if _is_dns_error_line(low):
            return {"kind": "error", "source": source_name, "title": "Ошибка DNS (no such host)", "line": ln[:240]}
    is_http_err = bool(_HTTP_ERROR_STATUS_RE.search(low))
    is_net_err = (any(k in low for k in _NET_ERROR_MARKERS) or _has_net_eof_error(low, sev=sev)) and "onecollector" not in low
    is_crash = _has_nonzero_exit_code(low) or "panic:" in low or bool(_FATAL_WORD_RE.search(low))
    is_electron_err = "[error]" in low and "onecollector" not in low and "[autoupdater]" not in low and not ln.endswith("[error]")
    is_glog_err = sev in ("E", "F") or (sev == "W" and any(k in low for k in ("fail", "error", "denied", "ineligible", "unauth", "timeout", "refused")))

    if is_http_err or is_net_err or is_crash or is_electron_err or is_glog_err:
        return {"kind": "error", "source": source_name, "title": "Ошибка Antigravity", "line": ln[:240]}

    return None


def _is_high_confidence_auto_report_error(ev):
    """Фильтрует единичные шумные warnings от авто-генерации диагностического отчёта."""
    if not ev or ev.get("kind") != "error":
        return False
    title = ev.get("title") or ""
    if title != "Ошибка Antigravity":
        return True
    low_line = (ev.get("line") or "").lower()
    return (
        bool(_HTTP_ERROR_STATUS_RE.search(low_line))
        or any(k in low_line for k in _STRICT_NET_ERROR_MARKERS)
        or any(k in low_line for k in _ELIGIBILITY_ERROR_MARKERS)
        or any(k in low_line for k in _AUTH_ERROR_MARKERS)
        or _has_nonzero_exit_code(low_line)
        or "panic:" in low_line
        or bool(_FATAL_WORD_RE.search(low_line))
        or "[error]" in low_line
    )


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
    auto_copy_clipboard=True,
    read_only=False,
):
    """В реальном времени отслеживает этапы запуска, входа и чата Antigravity по логам.
    Использует межпроцессную блокировку (исключает дубли при нескольких окнах DePatch),
    сохраняет хронологию в session_trace.log (переживает перезапуски Antigravity)
    и при обнаружении проблемы автоматически сохраняет отчёт и (опционально) копирует его в буфер."""
    lock_file = _acquire_monitor_lock() if use_lock else None
    if use_lock and lock_file is None:
        return {"events": [], "auto_reported": False, "already_running": True}

    sources = discover_antigravity_log_sources(roots=roots)
    watch_pairs = (
        ("ag2_main", "AG2"),
        ("ag2_ls", "LS"),
        ("ag2_remote_ls", "LS/remote"),
        ("ide_auth", "IDE/auth"),
        ("ide_cloudcode", "IDE/cloudcode"),
        ("ide_main", "IDE/main"),
        ("ide_network", "IDE/net"),
        ("ide_exthost", "IDE/ext"),
        ("ide_renderer", "IDE/agent"),
        ("ide_ssh", "IDE/SSH"),
        ("ide_wsl", "IDE/WSL"),
        ("ide_install", "IDE/install"),
        ("ide_cli", "IDE/cli"),
        ("vscode_exthost", "VSCode/ext"),
    )
    watch_map = {}
    known_offsets = {}
    for key, label in watch_pairs:
        p = sources.get(key)
        if p and os.path.isfile(p):
            try:
                st = os.stat(p)
                dev_ino = (st.st_dev, st.st_ino)
                watch_map[label] = {
                    "path": p,
                    "offset": st.st_size,
                    "dev_ino": dev_ino,
                    "stalled_partial": False,
                }
                known_offsets[(label, p)] = (st.st_size, dev_ino)
            except OSError:
                pass

    started = time.time()
    last_discover_ts = time.monotonic()
    discover_interval = 5.0 if float(poll_interval) >= 0.25 else max(0.02, float(poll_interval))
    auto_reported_in_run = False
    events = []
    max_chunk_bytes = 512 * 1024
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

    if not quiet_lifecycle and not read_only:
        append_guard_log(f"[Монитор входа] Запущено отслеживание логов Antigravity ({len(watch_map)} источников).")
        append_session_trace("=== Старт живого мониторинга входа Antigravity ===")

    try:
        while True:
            if stop_event is not None and stop_event.is_set():
                break
            if duration_sec is not None and (time.time() - started) >= duration_sec:
                break

            # Подхватываем новую папку сессии IDE или впервые созданные логи (с троттлингом в проде до 5с)
            mono_now = time.monotonic()
            if (mono_now - last_discover_ts) >= discover_interval:
                last_discover_ts = mono_now
                fresh = discover_antigravity_log_sources(roots=roots)
                for key, label in watch_pairs:
                    p = fresh.get(key)
                    if p and os.path.isfile(p):
                        if label not in watch_map or watch_map[label]["path"] != p:
                            if label in watch_map:
                                prev = watch_map[label]
                                known_offsets[(label, prev["path"])] = (prev["offset"], prev.get("dev_ino", (0, 0)))
                            try:
                                st_new = os.stat(p)
                                dev_ino_new = (st_new.st_dev, st_new.st_ino)
                                remembered = known_offsets.get((label, p))
                                if remembered is not None and remembered[1] == dev_ino_new and remembered[0] <= st_new.st_size:
                                    init_offset = remembered[0]
                                else:
                                    init_offset = st_new.st_size if st_new.st_mtime < (started - 5.0) else 0
                            except OSError:
                                dev_ino_new = (0, 0)
                                init_offset = 0
                            watch_map[label] = {
                                "path": p,
                                "offset": init_offset,
                                "dev_ino": dev_ino_new,
                                "stalled_partial": False,
                            }
                            known_offsets[(label, p)] = (init_offset, dev_ino_new)
                if len(known_offsets) > 128:
                    active_keys = {(lb, m["path"]) for lb, m in watch_map.items()}
                    known_offsets = {k: v for k, v in known_offsets.items() if k in active_keys}

            for label, meta in list(watch_map.items()):
                path = meta["path"]
                try:
                    st = os.stat(path)
                    size = st.st_size
                    cur_dev_ino = (st.st_dev, st.st_ino)
                    prev_dev_ino = meta.get("dev_ino", (0, 0))
                    rotated_inode = (
                        cur_dev_ino != (0, 0)
                        and prev_dev_ino != (0, 0)
                        and cur_dev_ino != prev_dev_ino
                    )
                    if size < meta["offset"] or rotated_inode:
                        # Antigravity перезапустился и пересоздал/ротировал/обнулил лог-файл
                        meta["offset"] = 0
                        meta["dev_ino"] = cur_dev_ino
                        meta["stalled_partial"] = False
                        auto_reported_in_run = False
                    else:
                        meta["dev_ino"] = cur_dev_ino

                    if size == meta["offset"]:
                        continue

                    read_offset = meta["offset"]
                    skip_leading_partial = False
                    if (size - read_offset) > max_chunk_bytes:
                        read_offset = size - max_chunk_bytes
                        skip_leading_partial = True

                    with open(path, "rb") as f:
                        f.seek(read_offset)
                        chunk = f.read(size - read_offset)

                    if not chunk:
                        meta["offset"] = size
                        continue

                    if skip_leading_partial:
                        first_nl = chunk.find(b"\n")
                        if first_nl != -1:
                            chunk = chunk[first_nl + 1:]
                            read_offset += first_nl + 1

                    # Если писатель ещё не дописал '\n' в хвосте (неполная строка / разрыв UTF-8),
                    # откладываем короткий хвост до следующего тика опроса (но не дольше 1 тика)
                    if not chunk.endswith((b"\n", b"\r")):
                        last_nl = max(chunk.rfind(b"\n"), chunk.rfind(b"\r"))
                        trailing_len = len(chunk) - (last_nl + 1 if last_nl != -1 else 0)
                        if trailing_len < 16384 and not meta.get("stalled_partial"):
                            meta["stalled_partial"] = True
                            if last_nl == -1:
                                continue
                            chunk = chunk[:last_nl + 1]
                            meta["offset"] = read_offset + last_nl + 1
                        else:
                            meta["stalled_partial"] = False
                            meta["offset"] = read_offset + len(chunk)
                    else:
                        meta["stalled_partial"] = False
                        meta["offset"] = read_offset + len(chunk)
                    known_offsets[(label, path)] = (meta["offset"], meta.get("dev_ino", (0, 0)))
                except FileNotFoundError:
                    meta["offset"] = 0
                    meta["dev_ino"] = (0, 0)
                    meta["stalled_partial"] = False
                    continue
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
                                if not read_only:
                                    append_guard_log(f"[Обновление · {label}] {upd_ev['title']}")
                                    append_session_trace(f"[UPDATE · {label}] {upd_ev['title']}")
                                if on_event:
                                    try:
                                        on_event(upd_ev)
                                    except Exception:
                                        pass
                            last_seen_ag2_ver = cur_ver

                    # Дедупликация одинаковых событий: этапы/обновления по заголовку (4 сек), ошибки — с фрагментом строки (3 сек)
                    if ev["kind"] in ("stage", "update"):
                        dedup_key = (label, ev["title"])
                        dedup_window = 4.0
                    else:
                        dedup_key = (label, ev["title"], ev["line"][:120])
                        dedup_window = 3.0
                    if (now - seen_recent.get(dedup_key, 0.0)) < dedup_window:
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
                    if len(events) > 1000:
                        del events[:-500]
                    if ev["kind"] == "error":
                        log_line = f"[Монитор · {label}] {ev['title']}: {ev['line'][:220]}"
                    elif ev["kind"] == "update":
                        log_line = f"[Обновление · {label}] {ev['title']}"
                    else:
                        log_line = f"[Монитор · {label}] {ev['title']}"
                    if not read_only:
                        append_guard_log(log_line)
                        append_session_trace(f"[{ev['kind'].upper()} · {label}] {ev['title']} | {ev['line'][:180]}")

                    if on_event:
                        try:
                            on_event(ev)
                        except Exception:
                            pass

                    if (
                        auto_report_errors
                        and _is_high_confidence_auto_report_error(ev)
                        and not auto_reported_in_run
                    ):
                        auto_reported_in_run = True
                        rep = export_diagnostic_report(
                            trigger_reason=f"Авто-перехват проблемы при запуске/входе ({label}): {ev['line'][:140]}",
                            copy_clipboard=auto_copy_clipboard,
                            tk_root=tk_root,
                        )
                        if on_error_report:
                            try:
                                on_error_report(rep, ev)
                            except Exception:
                                pass

            if stop_event is not None:
                if stop_event.wait(poll_interval):
                    break
            else:
                time.sleep(poll_interval)
    finally:
        _release_monitor_lock(lock_file)

    if not quiet_lifecycle and not read_only:
        append_guard_log(f"[Монитор входа] Остановлен (событий: {len(events)}).")
        append_session_trace(f"=== Мониторинг остановлен (событий: {len(events)}) ===")
    return {"events": events, "auto_reported": auto_reported_in_run, "already_running": False}
