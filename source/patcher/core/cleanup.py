"""Поиск и безопасное удаление следов прошлых патчеров/реализаций и конфликтующих артефактов."""

import glob
import os
import shutil
import subprocess
import sys

from patcher.core.engine import (
    _comment_hosts_google_overrides,
    _flush_dns_cache,
    _inspect_hosts_file_overrides,
    _is_loopback_or_bogon_ip,
    get_state_dir,
)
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


def _query_windows_legacy_tasks():
    if os.name != "nt":
        return []
    no_win = getattr(subprocess, "CREATE_NO_WINDOW", 0x08000000)
    # Один быстрый вызов schtasks вместо N отдельных процессов (в 8x быстрее на слабых ПК!)
    try:
        r = subprocess.run(
            ["schtasks", "/Query", "/FO", "CSV", "/NH"],
            capture_output=True,
            text=True,
            errors="replace",
            timeout=6,
            creationflags=no_win,
        )
        if r.returncode != 0 or not r.stdout:
            return []
        wanted = {t.lower(): t for t in LEGACY_WINDOWS_TASKS}
        found = []
        seen = set()
        for line in r.stdout.splitlines():
            line = line.strip()
            if not line.startswith('"'):
                continue
            raw_tn = line.split('"', 2)[1].lstrip("\\").strip()
            base_tn = raw_tn.rsplit("\\", 1)[-1].lower()
            if base_tn in wanted and raw_tn.lower() not in seen:
                seen.add(raw_tn.lower())
                found.append(raw_tn)
        return found
    except Exception:
        return []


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
        for pat in ("*.tmp", "*.update_new*", "*.update_old*", "*.update_tmp*"):
            for m in glob.glob(os.path.join(state_dir, pat)):
                _add(m)

    if getattr(sys, "frozen", False):
        exe_dir = os.path.dirname(os.path.abspath(sys.executable))
        exe_base = os.path.basename(os.path.abspath(sys.executable))
        if os.path.isdir(exe_dir):
            for pat in (f"{exe_base}.update_new*", f"{exe_base}.update_old*", f"{exe_base}.update_tmp*"):
                for m in glob.glob(os.path.join(exe_dir, pat)):
                    _add(m)

    for tp in target_paths or ():
        if not tp:
            continue
        parent = os.path.dirname(tp)
        base = os.path.basename(tp)
        if not parent or not os.path.isdir(parent):
            continue
        for tmpl in LEGACY_TARGET_TMP_PATTERNS:
            for m in glob.glob(os.path.join(parent, tmpl.format(base=base))):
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
        appdata = os.environ.get("APPDATA", "")
        start_progs = os.path.join(appdata, "Microsoft", "Windows", "Start Menu", "Programs") if appdata else ""
        for folder in (desktop, start_progs):
            if folder and os.path.isdir(folder):
                for lnk in LEGACY_WINDOWS_SHORTCUTS:
                    p = os.path.join(folder, lnk)
                    if os.path.lexists(p):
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
                text=True,
                errors="replace",
                timeout=6,
                creationflags=no_win,
            )
            if r.returncode != 0 or not r.stdout:
                return
            running = set()
            for line in r.stdout.splitlines():
                line = line.strip()
                if line.startswith('"'):
                    running.add(line.split('"', 2)[1].lower())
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

    for proc_name in LEGACY_PROCESS_NAMES:
        try:
            r = subprocess.run(["pkill", "-f", proc_name], capture_output=True, timeout=4)
            if r.returncode == 0:
                actions.append(f"Завершён конфликтующий процесс прошлого патчера: {proc_name}")
        except Exception:
            pass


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
                    text=True,
                    errors="replace",
                    timeout=6,
                    creationflags=no_win,
                )
                if r.returncode == 0:
                    actions.append(f"Удалена конфликтующая задача Планировщика: {tn}")
            except Exception as e:
                errors.append(f"Задача {tn}: {e}")

        for af in found["autostart_files"]:
            try:
                if sys.platform == "darwin" and af.endswith(".plist"):
                    subprocess.run(["launchctl", "unload", af], capture_output=True, timeout=5)
                elif sys.platform.startswith("linux") and af.endswith(".service"):
                    subprocess.run(
                        ["systemctl", "--user", "disable", "--now", os.path.basename(af)],
                        capture_output=True,
                        timeout=5,
                    )
            except Exception:
                pass
            try:
                if os.path.lexists(af):
                    os.unlink(af)
                    actions.append(f"Удалён автозапуск прошлого патчера: {os.path.basename(af)}")
            except OSError as e:
                errors.append(f"{af}: {e}")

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
