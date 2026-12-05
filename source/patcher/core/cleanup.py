"""Поиск и безопасное удаление следов прошлых патчеров/реализаций и конфликтующих артефактов."""

import csv
import ctypes
import glob
import io
import locale
import os
import shlex
import shutil
import signal
import subprocess
import sys

from patcher.core.engine import (
    _comment_hosts_google_overrides,
    _flush_dns_cache,
    _inspect_hosts_file_overrides,
    _is_loopback_or_bogon_ip,
    get_state_dir,
)
from patcher.utils.admin import _posix_protected_pids
from patcher.utils.file import get_posix_invoking_user_home

# Автозапуск прошлых патчеров и старых реализаций (Windows Task Scheduler / Startup / systemd / LaunchAgent)
LEGACY_WINDOWS_TASKS = (
    "OpenAGPatcherGuard",
    "OpenAGPatcher",
    "OpenAGUpdateGuard",
    "AntigravityPatcher",
    "AntigravityPatcherGuard",
    "EligibilityPatcher",
    "AGPatcherGuard",
    "AGPatcher",
)

LEGACY_WINDOWS_STARTUP_FILES = (
    "OpenAGPatcherGuard.vbs",
    "OpenAGPatcher.vbs",
    "OpenAGPatcherGuard.bat",
    "AntigravityPatcher.vbs",
    "EligibilityPatcher.vbs",
    "AGPatcherGuard.vbs",
)

LEGACY_WINDOWS_SHORTCUTS = (
    "OpenAGPatcher.lnk",
    "Open AG Patcher.lnk",
    "EligibilityPatcher.lnk",
)

LEGACY_LINUX_UNITS = (
    "openag-guard.service",
    "openag-patcher.service",
    "ag-patcher.service",
    "eligibility-patcher.service",
)

LEGACY_LINUX_AUTOSTART = (
    "openag-guard.desktop",
    "openag-patcher.desktop",
    "ag-patcher.desktop",
    "eligibility-patcher.desktop",
)

LEGACY_MACOS_PLISTS = (
    "com.avencores.openagpatcher.guard.plist",
    "com.openagpatcher.guard.plist",
    "com.qnix.eligibilitypatcher.plist",
    "com.agpatcher.guard.plist",
)

LEGACY_STATE_DIRS = (
    ".openagpatcher",
    ".open-ag-patcher",
    ".agpatcher",
    ".eligibility-antigravity-patcher",
    ".eligibility_patcher",
)

LEGACY_PROCESS_NAMES = (
    "OpenAGPatcher",
    "OpenAGPatcher_Windows_x64",
    "OpenAGPatcher_Windows_arm64",
    "EligibilityPatcher",
    "AntigravityPatcher",
)

# Хвосты временных файлов и бэкапов от прошлых реализаций (священные .agybak/.bak/.vscodebak DePatch НЕ трогаем!)
LEGACY_TARGET_TMP_PATTERNS = (
    "{base}.depatch_old*",
    "{base}.depatch_new*",
    "{base}.old.*",
    "{base}.agybak.tmp",
    "{base}.bak.tmp",
    "{base}.vscodebak.tmp",
    "{base}.openagbak",
    "{base}.openagbak.*",
)


def _real_home():
    if os.name == "posix":
        h = get_posix_invoking_user_home()
        if h:
            return h
    return os.path.expanduser("~")


def _windows_startup_dir():
    appdata = os.environ.get("APPDATA", "")
    if not appdata:
        return ""
    return os.path.join(appdata, "Microsoft", "Windows", "Start Menu", "Programs", "Startup")


def _find_loopback_hosts_entries(hosts_path=None):
    """Возвращает строки из hosts, перенаправляющие хосты Google Antigravity на 127.x / 0.0.0.0 / ::1."""
    overrides = _inspect_hosts_file_overrides(hosts_path=hosts_path)
    out = []
    for entry in overrides:
        parts = entry.split()
        if parts and _is_loopback_or_bogon_ip(parts[0]):
            out.append(entry)
    return out


def _decode_win_output(raw):
    """Безопасно декодирует stdout/stderr системных утилит Windows (UTF-8 / OEM cp866 / ANSI cp1251)."""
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


def _run_posix_user_cmd(args, timeout=5):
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


def _query_windows_legacy_tasks():
    if os.name != "nt":
        return []
    # Прямая проверка файлов задач в %WINDIR%\Sysnative\Tasks и %WINDIR%\System32\Tasks без спавна schtasks.exe (<0.1 мс)
    windir = os.environ.get("WINDIR") or r"C:\Windows"
    task_dirs = [
        os.path.join(windir, "Sysnative", "Tasks"),
        os.path.join(windir, "System32", "Tasks"),
    ]
    found = []
    seen = set()
    for tasks_dir in task_dirs:
        if not os.path.isdir(tasks_dir):
            continue
        for name in LEGACY_WINDOWS_TASKS:
            if name not in seen and os.path.isfile(os.path.join(tasks_dir, name)):
                seen.add(name)
                found.append(name)
    return found


def _collect_orphan_temp_files(target_paths=None):
    found = []
    seen = set()

    def _add(p):
        ap = os.path.abspath(p)
        k = os.path.normcase(ap)
        if k not in seen and (os.path.isfile(ap) or os.path.islink(ap)):
            seen.add(k)
            found.append(ap)

    state_dir = get_state_dir()
    if os.path.isdir(state_dir):
        esc_state = glob.escape(state_dir)
        for pat in ("*.tmp", "*.update_new*", "*.update_old*", "*.update_tmp*"):
            for m in glob.glob(os.path.join(esc_state, pat)):
                _add(m)

    if getattr(sys, "frozen", False):
        exe_abs = os.path.abspath(sys.executable)
        exe_dir = os.path.dirname(exe_abs)
        exe_base = glob.escape(os.path.basename(exe_abs))
        if os.path.isdir(exe_dir):
            esc_exe_dir = glob.escape(exe_dir)
            for pat in (
                f"{exe_base}.update_new*",
                f"{exe_base}.update_old*",
                f"{exe_base}.update_tmp*",
                f"{exe_base}.sync_new.*",
                f"{exe_base}.sync_old.*",
            ):
                for m in glob.glob(os.path.join(esc_exe_dir, pat)):
                    _add(m)

    for tp in target_paths or ():
        if not tp:
            continue
        parent = os.path.dirname(tp)
        base = os.path.basename(tp)
        if not parent or not base or not os.path.isdir(parent):
            continue
        esc_parent = glob.escape(parent)
        esc_base = glob.escape(base)
        for tmpl in LEGACY_TARGET_TMP_PATTERNS:
            for m in glob.glob(os.path.join(esc_parent, tmpl.format(base=esc_base))):
                _add(m)

    return found


def scan_legacy_traces(target_paths=None, check_tasks=True, hosts_path=None):
    """Read-only сканирование следов прошлых патчеров, конфликтующего автозапуска, хвостов и loopback-hosts.

    Возвращает структурированный dict с найденными категориями и общим счётчиком `total`.
    """
    home = _real_home()
    legacy_tasks = _query_windows_legacy_tasks() if (check_tasks and os.name == "nt") else []
    legacy_autostart_files = []
    legacy_shortcuts = []
    legacy_dirs = []

    if os.name == "nt":
        sdir = _windows_startup_dir()
        if sdir and os.path.isdir(sdir):
            for fname in LEGACY_WINDOWS_STARTUP_FILES:
                p = os.path.join(sdir, fname)
                if os.path.lexists(p):
                    legacy_autostart_files.append(p)

        desktop = os.path.join(home, "Desktop")
        onedrive_desktop = os.path.join(home, "OneDrive", "Desktop")
        appdata = os.environ.get("APPDATA", "")
        start_progs = os.path.join(appdata, "Microsoft", "Windows", "Start Menu", "Programs") if appdata else ""
        seen_sc = set()
        for folder in (desktop, onedrive_desktop, start_progs):
            if folder and os.path.isdir(folder):
                for lnk in LEGACY_WINDOWS_SHORTCUTS:
                    p = os.path.join(folder, lnk)
                    norm_p = os.path.normcase(os.path.abspath(p))
                    if norm_p not in seen_sc and os.path.lexists(p):
                        seen_sc.add(norm_p)
                        legacy_shortcuts.append(p)
    elif sys.platform == "darwin":
        agents_dir = os.path.join(home, "Library", "LaunchAgents")
        for plist in LEGACY_MACOS_PLISTS:
            p = os.path.join(agents_dir, plist)
            if os.path.lexists(p):
                legacy_autostart_files.append(p)
    else:
        sd_dir = os.path.join(home, ".config", "systemd", "user")
        for unit in LEGACY_LINUX_UNITS:
            p = os.path.join(sd_dir, unit)
            if os.path.lexists(p):
                legacy_autostart_files.append(p)
        auto_dir = os.path.join(home, ".config", "autostart")
        for desk in LEGACY_LINUX_AUTOSTART:
            p = os.path.join(auto_dir, desk)
            if os.path.lexists(p):
                legacy_autostart_files.append(p)

    for dname in LEGACY_STATE_DIRS:
        p = os.path.join(home, dname)
        if os.path.isdir(p) and not os.path.islink(p):
            legacy_dirs.append(p)

    if os.name == "nt":
        local_app = os.environ.get("LOCALAPPDATA", "")
        if local_app:
            for dname in ("OpenAGPatcher", "EligibilityPatcher"):
                p = os.path.join(local_app, dname)
                if os.path.isdir(p) and not os.path.islink(p):
                    legacy_dirs.append(p)

    orphan_files = _collect_orphan_temp_files(target_paths=target_paths)
    loopback_hosts = _find_loopback_hosts_entries(hosts_path=hosts_path)

    total = (
        len(legacy_tasks)
        + len(legacy_autostart_files)
        + len(legacy_shortcuts)
        + len(legacy_dirs)
        + len(orphan_files)
        + len(loopback_hosts)
    )
    return {
        "tasks": legacy_tasks,
        "autostart_files": legacy_autostart_files,
        "shortcuts": legacy_shortcuts,
        "dirs": legacy_dirs,
        "orphan_files": orphan_files,
        "loopback_hosts": loopback_hosts,
        "total": total,
    }


def _kill_legacy_processes(actions):
    if os.name == "nt":
        no_win = getattr(subprocess, "CREATE_NO_WINDOW", 0x08000000)
        # Один вызов tasklist вместо 5 последовательных taskkill (быстро на слабых ПК!)
        try:
            r = subprocess.run(
                ["tasklist", "/FO", "CSV", "/NH"],
                capture_output=True,
                timeout=6,
                creationflags=no_win,
            )
            out = _decode_win_output(r.stdout)
            if r.returncode != 0 or not out:
                return
            running = set()
            for row in csv.reader(io.StringIO(out)):
                if len(row) >= 2 and row[1].strip().isdigit() and row[0].strip():
                    running.add(row[0].strip().lower())
        except Exception:
            return

        for proc_name in LEGACY_PROCESS_NAMES:
            exe = f"{proc_name}.exe"
            if exe.lower() not in running:
                continue
            try:
                kr = subprocess.run(
                    ["taskkill", "/F", "/IM", exe],
                    capture_output=True,
                    timeout=5,
                    creationflags=no_win,
                )
                if kr.returncode == 0:
                    actions.append(f"Завершён конфликтующий процесс прошлого патчера: {exe}")
            except Exception:
                pass
        return

    # На POSIX завершаем строго по точному имени исполняемого файла (без опасного `pkill -f`,
    # который мог бы задеть сам DePatch или редактор при совпадении имени папки в пути!)
    protected = _posix_protected_pids()
    legacy_low_map = {nm.lower(): nm for nm in LEGACY_PROCESS_NAMES}
    matched_by_name = {nm: set() for nm in LEGACY_PROCESS_NAMES}

    for proc_name in LEGACY_PROCESS_NAMES:
        try:
            r = subprocess.run(["pgrep", "-x", proc_name], capture_output=True, timeout=4)
            out = _decode_win_output(r.stdout)
            if r.returncode == 0:
                for line in out.splitlines():
                    s = line.strip()
                    if s.isdigit():
                        pid = int(s)
                        if pid > 1 and pid not in protected:
                            matched_by_name[proc_name].add(pid)
        except Exception:
            pass

    try:
        ps_r = subprocess.run(["ps", "-eo", "pid=,args="], capture_output=True, timeout=5)
        ps_out = _decode_win_output(ps_r.stdout)
        if ps_r.returncode == 0:
            for line in ps_out.splitlines():
                parts = line.strip().split(None, 1)
                if len(parts) < 2 or not parts[0].isdigit():
                    continue
                pid = int(parts[0])
                if pid <= 1 or pid in protected:
                    continue
                try:
                    argv = shlex.split(parts[1])
                except ValueError:
                    argv = parts[1].split()
                if not argv:
                    continue
                exe_base = os.path.basename(argv[0]).lower()
                if exe_base in ("python", "python3") or exe_base.startswith("python3."):
                    for tok in argv[1:]:
                        if not tok.startswith("-"):
                            script_base = os.path.splitext(os.path.basename(tok))[0].lower()
                            if script_base in legacy_low_map:
                                matched_by_name[legacy_low_map[script_base]].add(pid)
                            break
                elif exe_base in legacy_low_map:
                    matched_by_name[legacy_low_map[exe_base]].add(pid)
    except Exception:
        pass

    for proc_name in LEGACY_PROCESS_NAMES:
        killed_any = False
        for pid in sorted(matched_by_name[proc_name]):
            try:
                os.kill(pid, signal.SIGTERM)
                killed_any = True
            except OSError:
                pass
        if killed_any:
            actions.append(f"Завершён конфликтующий процесс прошлого патчера: {proc_name}")


def cleanup_legacy_traces(
    target_paths=None,
    remove_legacy_dirs=True,
    kill_legacy_processes=True,
    remove_legacy_autostart=True,
    clean_loopback_hosts=False,
    hosts_path=None,
    hosts_backup_path=None,
):
    """Безопасно и идемпотентно удаляет следы прошлых патчеров, конфликтующий автозапуск и осиротевшие файлы.

    Рабочие бэкапы DePatch (.agybak, .bak, .vscodebak) и пользовательские данные никогда не затрагиваются.
    При clean_loopback_hosts=True также комментирует 127.x / 0.0.0.0 записи googleapis.com в hosts (с бэкапом).
    """
    actions = []
    errors = []

    if kill_legacy_processes:
        _kill_legacy_processes(actions)

    found = scan_legacy_traces(
        target_paths=target_paths,
        check_tasks=remove_legacy_autostart,
        hosts_path=hosts_path,
    )

    if remove_legacy_autostart:
        no_win = getattr(subprocess, "CREATE_NO_WINDOW", 0x08000000) if os.name == "nt" else 0
        for tn in found["tasks"]:
            try:
                r = subprocess.run(
                    ["schtasks", "/Delete", "/TN", tn, "/F"],
                    capture_output=True,
                    timeout=6,
                    creationflags=no_win,
                )
                if r.returncode == 0:
                    actions.append(f"Удалена конфликтующая задача Планировщика: {tn}")
                else:
                    detail = _decode_win_output(r.stderr or r.stdout).strip()
                    if detail:
                        errors.append(f"Задача {tn}: {detail}")
            except Exception as e:
                errors.append(f"Задача {tn}: {e}")

        removed_systemd_unit = False
        for af in found["autostart_files"]:
            try:
                if sys.platform == "darwin" and af.endswith(".plist"):
                    _run_posix_user_cmd(["launchctl", "unload", af], timeout=5)
                elif sys.platform.startswith("linux") and af.endswith(".service"):
                    _run_posix_user_cmd(
                        ["systemctl", "--user", "disable", "--now", os.path.basename(af)],
                        timeout=5,
                    )
                    removed_systemd_unit = True
            except Exception:
                pass
            try:
                if os.path.lexists(af):
                    os.unlink(af)
                    actions.append(f"Удалён автозапуск прошлого патчера: {os.path.basename(af)}")
            except OSError as e:
                errors.append(f"{af}: {e}")

        if removed_systemd_unit:
            try:
                _run_posix_user_cmd(["systemctl", "--user", "daemon-reload"], timeout=5)
            except Exception:
                pass

        for sc in found["shortcuts"]:
            try:
                if os.path.lexists(sc):
                    os.unlink(sc)
                    actions.append(f"Удалён старый ярлык: {os.path.basename(sc)}")
            except OSError as e:
                errors.append(f"{sc}: {e}")

    if remove_legacy_dirs:
        for d in found["dirs"]:
            try:
                if os.path.isdir(d) and not os.path.islink(d):
                    shutil.rmtree(d, ignore_errors=False)
                    actions.append(f"Удалён старый каталог патчера: {os.path.basename(d)}")
            except OSError as e:
                errors.append(f"{d}: {e}")

    for fp in found["orphan_files"]:
        try:
            if os.path.isfile(fp) or os.path.islink(fp):
                os.unlink(fp)
                actions.append(f"Удалён временный файл: {os.path.basename(fp)}")
        except OSError as e:
            errors.append(f"{fp}: {e}")

    if clean_loopback_hosts and found["loopback_hosts"]:
        try:
            commented = _comment_hosts_google_overrides(
                hosts_path=hosts_path, backup_path=hosts_backup_path
            )
            if commented:
                _flush_dns_cache()
                actions.append(
                    f"Закомментированы конфликтующие loopback-записи в hosts (бэкап создан): {len(commented)} шт."
                )
        except PermissionError:
            errors.append("Нет прав администратора для очистки конфликтующих записей в hosts.")
        except Exception as e:
            errors.append(f"hosts: {e}")

    return {
        "ok": len(errors) == 0,
        "actions": actions,
        "errors": errors,
        "count": len(actions),
        "remaining_loopback_hosts": [] if (clean_loopback_hosts and not errors) else found["loopback_hosts"],
    }
