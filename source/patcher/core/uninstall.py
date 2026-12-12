"""Полное безопасное удаление DePatch (Windows, Linux, macOS) с опциональным откатом."""

import os
import re
import sys
import glob
import shutil
import tempfile
import subprocess

from patcher.core.engine import (
    TARGET_ORDER,
    discover_all,
    get_state_dir,
    has_dns_fix_backup,
    restore_network_dns,
    restore_target,
)
from patcher.core.guard import uninstall_autostart
from patcher.utils.admin import clean_pyinstaller_env, get_real_user_home


def _real_home():
    return get_real_user_home()


def _windows_downloads_dir():
    dl = ""
    if os.name == "nt":
        try:
            import winreg
            with winreg.OpenKey(
                winreg.HKEY_CURRENT_USER,
                r"Software\Microsoft\Windows\CurrentVersion\Explorer\User Shell Folders",
            ) as k:
                val, _ = winreg.QueryValueEx(k, "{374DE290-123F-4565-9164-39C4925E467B}")
                if val:
                    dl = os.path.expandvars(str(val))
        except Exception:
            pass
    return dl or os.path.join(_real_home(), "Downloads")


_WIN_DEPATCH_BIN_RE = re.compile(
    r"(?i)^(?:depatch\.exe|depatch(?:_v\d+(?:\.\d+)*)?_windows_(?:x64|arm64)(?:\s*\(\d+\))?\.exe)"
    r"(?:\.(?:update_new|update_old|update_tmp|sync_new|sync_old)[^\s\\/]*)?$"
)
_MACOS_DEPATCH_BIN_RE = re.compile(
    r"^DePatch(?:_v\d+(?:\.\d+)*)?_macOS(?:\s*\(\d+\))?(?:\.(?:update_new|update_old|update_tmp|sync_new|sync_old)[^\s\\/]*)?$"
)
_LINUX_DEPATCH_BIN_RE = re.compile(
    r"^DePatch(?:_v\d+(?:\.\d+)*)?_Linux_(?:x64|arm64)(?:\s*\(\d+\))?(?:\.(?:update_new|update_old|update_tmp|sync_new|sync_old)[^\s\\/]*)?$"
)


def _is_regular_or_link(path):
    return os.path.islink(path) or os.path.isfile(path)


def _is_safe_uninstall_dir(path):
    if not path:
        return False
    ap = os.path.abspath(path)
    parent = os.path.dirname(ap)
    if not parent or ap == parent:
        return False
    return os.path.basename(ap).lower() in (".depatch", "depatch")


def collect_uninstall_paths(current_exe=None):
    """Собирает список ярлыков, бинарников и каталогов DePatch, подлежащих удалению."""
    home = _real_home()
    state_dir = get_state_dir()
    frozen = bool(getattr(sys, "frozen", False))
    raw_cur = current_exe if current_exe else (sys.executable if frozen else "")
    cur = os.path.abspath(raw_cur) if raw_cur else ""

    shortcuts = []
    binaries = []
    dirs_to_remove = [state_dir]

    if os.name == "nt":
        desktop = os.path.join(home, "Desktop")
        appdata = os.environ.get("APPDATA", "")
        local_app = os.environ.get("LOCALAPPDATA", "")
        dl_dir = _windows_downloads_dir()

        shortcuts.append(os.path.join(desktop, "DePatch.lnk"))
        onedrive_desktop = os.path.join(home, "OneDrive", "Desktop", "DePatch.lnk")
        if os.path.lexists(onedrive_desktop):
            shortcuts.append(onedrive_desktop)
        if appdata:
            shortcuts.append(os.path.join(appdata, "Microsoft", "Windows", "Start Menu", "Programs", "DePatch.lnk"))

        for folder in (
            dl_dir,
            os.path.join(local_app, "DePatch") if local_app else "",
            desktop,
            os.path.join(home, "OneDrive", "Desktop"),
        ):
            if folder and os.path.isdir(folder):
                esc_folder = glob.escape(folder)
                for pat in ("DePatch_Windows_*", "DePatch_v*_Windows_*", "DePatch.exe*"):
                    for p in glob.glob(os.path.join(esc_folder, pat)):
                        if _is_regular_or_link(p) and _WIN_DEPATCH_BIN_RE.match(os.path.basename(p)):
                            binaries.append(os.path.abspath(p))
        if local_app:
            dirs_to_remove.append(os.path.join(local_app, "DePatch"))
    elif sys.platform == "darwin":
        shortcuts.extend([
            os.path.join(home, "Applications", "DePatch.command"),
            os.path.join(home, "Desktop", "DePatch.command"),
            os.path.join(home, ".local", "bin", "depatch"),
        ])
        dl_dir = os.path.join(home, "Downloads")
        if os.path.isdir(dl_dir):
            esc_dl = glob.escape(dl_dir)
            for pat in ("DePatch_macOS*", "DePatch_v*_macOS*"):
                for p in glob.glob(os.path.join(esc_dl, pat)):
                    if _is_regular_or_link(p) and _MACOS_DEPATCH_BIN_RE.match(os.path.basename(p)):
                        binaries.append(os.path.abspath(p))
        mac_support_dir = os.path.join(home, "Library", "Application Support", "DePatch")
        if os.path.isdir(mac_support_dir):
            dirs_to_remove.append(mac_support_dir)
    else:
        shortcuts.extend([
            os.path.join(home, ".local", "share", "applications", "depatch.desktop"),
            os.path.join(home, "Desktop", "DePatch.desktop"),
            os.path.join(home, ".local", "bin", "depatch"),
        ])
        dl_dir = os.path.join(home, "Downloads")
        if os.path.isdir(dl_dir):
            esc_dl = glob.escape(dl_dir)
            for pat in ("DePatch_Linux_*", "DePatch_v*_Linux_*"):
                for p in glob.glob(os.path.join(esc_dl, pat)):
                    if _is_regular_or_link(p) and _LINUX_DEPATCH_BIN_RE.match(os.path.basename(p)):
                        binaries.append(os.path.abspath(p))
        xdg = os.environ.get("XDG_CONFIG_HOME")
        if hasattr(os, "getuid") and os.getuid() == 0 and os.environ.get("SUDO_USER") and xdg and xdg.startswith("/root"):
            xdg = ""
        linux_cfg_dir = os.path.join(xdg or os.path.join(home, ".config"), "depatch")
        if os.path.isdir(linux_cfg_dir):
            dirs_to_remove.append(linux_cfg_dir)

    if cur and (frozen or bool(current_exe)) and os.path.isfile(cur):
        binaries.append(cur)

    def _dedup(seq):
        out = []
        seen = set()
        for item in seq:
            if not item:
                continue
            key = os.path.normcase(os.path.abspath(item))
            if key not in seen:
                seen.add(key)
                out.append(os.path.abspath(item))
        return out

    return {
        "frozen": frozen,
        "current_exe": cur if (frozen or bool(current_exe)) else "",
        "shortcuts": _dedup(shortcuts),
        "binaries": _dedup(binaries),
        "dirs": _dedup(dirs_to_remove),
    }


def _spawn_windows_self_delete(plan):
    """Запускает скрытый PowerShell-скрипт для удаления занятого .exe, копий, ярлыков и ~/.depatch после выхода."""
    main_pid = os.getpid()
    pids = [str(main_pid)]
    ppid = os.getppid()
    if ppid and ppid > 4 and ppid != main_pid:
        pids.append(str(ppid))

    ps = (
        "$ErrorActionPreference = 'SilentlyContinue'\n"
        "$mainPid = [int]$env:DEPATCH_UNINST_MAIN_PID\n"
        "$pids = @($env:DEPATCH_UNINST_PIDS -split ',' | Where-Object { $_ -match '^\\d+$' } | ForEach-Object { [int]$_ })\n"
        "$files = @($env:DEPATCH_UNINST_FILES -split '\\|' | Where-Object { $_.Trim() })\n"
        "$dirs = @($env:DEPATCH_UNINST_DIRS -split '\\|' | Where-Object { $_.Trim() })\n"
        "$binSet = New-Object 'System.Collections.Generic.HashSet[string]' ([System.StringComparer]::OrdinalIgnoreCase)\n"
        "foreach ($f in $files) { if ($f) { [void]$binSet.Add($f) } }\n"
        "$nameRe = '^DePatch(?:_v\\d+(?:\\.\\d+)*)?(?:_Windows_(?:x64|arm64))?$'\n"
        "$deadline = (Get-Date).AddSeconds(15)\n"
        "while ((Get-Date) -lt $deadline) {\n"
        "  $alive = $false\n"
        "  foreach ($p in $pids) {\n"
        "    $proc = Get-Process -Id $p -ErrorAction SilentlyContinue\n"
        "    if ($proc -and ($p -eq $mainPid -or $proc.ProcessName -like 'DePatch*' -or ($proc.Path -and $binSet.Contains($proc.Path)))) { $alive = $true }\n"
        "  }\n"
        "  if (-not $alive) { break }\n"
        "  Start-Sleep -Milliseconds 200\n"
        "}\n"
        "Get-Process | Where-Object { ($_.Path -and $binSet.Contains($_.Path)) -or ($_.ProcessName -match $nameRe) } | Stop-Process -Force -ErrorAction SilentlyContinue\n"
        "Start-Sleep -Milliseconds 250\n"
        "$deskLnk = Join-Path ([Environment]::GetFolderPath('Desktop')) 'DePatch.lnk'\n"
        "$startLnk = Join-Path ([Environment]::GetFolderPath('Programs')) 'DePatch.lnk'\n"
        "$files += @($deskLnk, $startLnk)\n"
        "for ($attempt = 0; $attempt -lt 20; $attempt++) {\n"
        "  $left = 0\n"
        "  foreach ($f in $files) {\n"
        "    if ($f -and (Test-Path -LiteralPath $f)) {\n"
        "      Remove-Item -LiteralPath $f -Force -ErrorAction SilentlyContinue\n"
        "      if (Test-Path -LiteralPath $f) { $left++ }\n"
        "    }\n"
        "  }\n"
        "  foreach ($d in $dirs) {\n"
        "    if ($d -and (Test-Path -LiteralPath $d)) {\n"
        "      Remove-Item -LiteralPath $d -Recurse -Force -ErrorAction SilentlyContinue\n"
        "      if (Test-Path -LiteralPath $d) { $left++ }\n"
        "    }\n"
        "  }\n"
        "  if ($left -eq 0) { break }\n"
        "  Start-Sleep -Milliseconds 300\n"
        "}\n"
        "if ($PSCommandPath) { Remove-Item -LiteralPath $PSCommandPath -Force -ErrorAction SilentlyContinue }\n"
    )
    try:
        from patcher.utils.update import notify_windows_shell_icon_refresh
        notify_windows_shell_icon_refresh()
    except Exception:
        pass
    fd, ps_path = tempfile.mkstemp(prefix="depatch_uninst_", suffix=".ps1")
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        f.write(ps)
    env = clean_pyinstaller_env()
    env["DEPATCH_UNINST_MAIN_PID"] = str(main_pid)
    env["DEPATCH_UNINST_PIDS"] = ",".join(pids)
    env["DEPATCH_UNINST_FILES"] = "|".join(plan["binaries"] + plan["shortcuts"])
    env["DEPATCH_UNINST_DIRS"] = "|".join(plan["dirs"])

    flags = (
        getattr(subprocess, "CREATE_NO_WINDOW", 0x08000000)
        | getattr(subprocess, "CREATE_NEW_PROCESS_GROUP", 0x00000200)
    )
    subprocess.Popen(
        ["powershell", "-NoProfile", "-ExecutionPolicy", "Bypass", "-File", ps_path],
        env=env,
        creationflags=flags,
        stdin=subprocess.DEVNULL,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )


def perform_full_uninstall(restore_targets=False, restore_dns=False):
    """Полностью удаляет DePatch (Update Guard, ярлыки, конфиги/логи и исполняемые файлы)."""
    steps = []

    # 1. СНАЧАЛА останавливаем и удаляем Update Guard, чтобы фоновый сторож не перепатчил цели во время отката!
    g_res = uninstall_autostart()
    steps.append(g_res.get("message", "Update Guard отключён."))

    # 2. Опциональный откат обработанных целей Antigravity (пока ~/.depatch/config.json с путями ещё на месте)
    if restore_targets:
        items = discover_all()
        for it in items:
            if not it.get("found") or it["id"] not in TARGET_ORDER:
                continue
            extra = it.get("extra") if isinstance(it.get("extra"), dict) else {}
            can_restore = bool(
                it.get("has_backup")
                or it.get("status") == "patched"
                or extra.get("agy_has_backup")
            )
            if can_restore:
                r = restore_target(it["id"])
                steps.append(f"Откат {it['name']}: {r.get('message', '')}")

    # 3. Опциональный возврат DNS / hosts из резервной копии
    if restore_dns and has_dns_fix_backup():
        r_dns = restore_network_dns()
        steps.append(f"Откат DNS/hosts: {r_dns.get('message', '')}")
        if not r_dns.get("ok"):
            return {
                "ok": False,
                "exit_required": False,
                "steps": steps,
                "message": (
                    "Удаление остановлено: не удалось восстановить DNS/hosts "
                    f"({r_dns.get('message', 'ошибка')}). Папка ~/.depatch с резервной копией сохранена."
                ),
            }

    plan = collect_uninstall_paths()

    # 4. Удаление ярлыков и лишних файлов
    removed_shortcuts = 0
    for sc in plan["shortcuts"]:
        if os.path.lexists(sc):
            try:
                os.remove(sc)
                removed_shortcuts += 1
            except OSError:
                pass
    if removed_shortcuts:
        steps.append(f"Удалено ярлыков: {removed_shortcuts}.")

    # 5. На Windows (frozen) передаём финальную зачистку запущенного .exe и ~/.depatch в PowerShell-хвост
    if os.name == "nt" and plan["frozen"]:
        _spawn_windows_self_delete(plan)
        steps.append("Запланировано удаление бинарников, ярлыков и папки ~/.depatch после закрытия окна.")
        return {
            "ok": True,
            "exit_required": True,
            "steps": steps,
            "message": "DePatch полностью удаляется — окно сейчас закроется.",
        }

    # 6. На POSIX (или в режиме исходников) удаляем сразу на месте
    removed_bins = 0
    for bp in plan["binaries"]:
        if _is_regular_or_link(bp):
            try:
                os.remove(bp)
                removed_bins += 1
            except OSError:
                pass
    if removed_bins:
        steps.append(f"Удалено исполняемых файлов: {removed_bins}.")

    for d in plan["dirs"]:
        if not _is_safe_uninstall_dir(d):
            continue
        if os.path.islink(d):
            try:
                os.unlink(d)
            except OSError:
                pass
        elif os.path.isdir(d):
            try:
                shutil.rmtree(d, ignore_errors=True)
            except OSError:
                pass
    steps.append("Удалена папка данных ~/.depatch.")

    if plan["frozen"]:
        return {
            "ok": True,
            "exit_required": True,
            "steps": steps,
            "message": "DePatch полностью удалён с устройства.",
        }

    return {
        "ok": True,
        "exit_required": True,
        "steps": steps,
        "message": "Update Guard, ярлыки и ~/.depatch удалены (папку с исходниками при желании можно удалить вручную).",
    }
