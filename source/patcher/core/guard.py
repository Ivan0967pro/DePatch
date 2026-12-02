import os
import sys
import time
import subprocess

from patcher.core.engine import (
    get_state_dir,
    discover_all,
    patch_target,
    load_config,
)
from patcher.utils.file import fix_posix_permissions, get_posix_invoking_user_home

WINDOWS_TASK_NAME = "DePatchUpdateGuard"
LINUX_SERVICE_NAME = "depatch-guard.service"
MACOS_LABEL = "com.ivan0967pro.depatch.guard"


def _log_path():
    return os.path.join(get_state_dir(), "guard.log")


def append_guard_log(message):
    ts = time.strftime("%Y-%m-%d %H:%M:%S")
    line = f"[{ts}] {message}\n"
    p = _log_path()
    try:
        if os.path.isfile(p) and os.path.getsize(p) > 256 * 1024:
            with open(p, "r", encoding="utf-8", errors="replace") as f:
                tail = f.readlines()[-200:]
            with open(p, "w", encoding="utf-8") as f:
                f.writelines(tail)
        with open(p, "a", encoding="utf-8") as f:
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
    """Returns argv list to run DePatch in silent --guard background mode."""
    if getattr(sys, "frozen", False):
        return [os.path.abspath(sys.executable), "--guard"]
    main_py = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "..", "main.py"))
    py = sys.executable
    if os.name == "nt":
        pyw = os.path.join(os.path.dirname(py), "pythonw.exe")
        if os.path.isfile(pyw):
            py = pyw
    return [py, main_py, "--guard"]


def run_guard_once(auto_close=False):
    """Scans all Antigravity targets and automatically re-patches any target reset by an update."""
    targets = discover_all()
    repatched = []
    errors = []

    for item in targets:
        if not item["found"]:
            continue
        if item["status"] == "unpatched":
            res = patch_target(item["id"], auto_close=auto_close)
            if res.get("ok") and res.get("changed"):
                msg = f"Авто-восстановление патча после обновления: {item['name']} — {res['message']}"
                append_guard_log(msg)
                repatched.append({"id": item["id"], "name": item["name"], "message": res["message"]})
            elif not res.get("ok"):
                msg = f"Не удалось авто-обновить {item['name']}: {res.get('message', '')}"
                append_guard_log(msg)
                errors.append({"id": item["id"], "name": item["name"], "message": res.get("message", "")})

    if not repatched and not errors:
        append_guard_log("Проверка Update Guard: все найденные компоненты актуальны и защищены.")

    return {
        "ok": len(errors) == 0,
        "repatched": repatched,
        "errors": errors,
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


def run_guard_loop(interval=None):
    """Low-overhead background watcher that survives Antigravity updates automatically."""
    if interval is None:
        interval = max(5, int(load_config().get("guard_interval_sec", 15)))

    append_guard_log(f"DePatch Update Guard запущен (интервал проверки: {interval} сек).")
    run_guard_once(auto_close=False)

    last_fp = {}
    while True:
        try:
            targets = discover_all()
            watch_paths = []
            for t in targets:
                if t.get("path"):
                    watch_paths.append(t["path"])
                extra = t.get("extra") or {}
                if extra.get("agy_path"):
                    watch_paths.append(extra["agy_path"])

            cur_fp = _stat_fingerprint(watch_paths)
            needs_check = (last_fp and cur_fp != last_fp) or any(
                t["found"] and t["status"] == "unpatched" for t in targets
            )
            if needs_check:
                # Даём установщику обновления 2 секунды закончить запись файлов
                time.sleep(2)
                run_guard_once(auto_close=False)
                cur_fp = _stat_fingerprint(watch_paths)
            last_fp = cur_fp
        except KeyboardInterrupt:
            append_guard_log("DePatch Update Guard остановлен пользователем.")
            break
        except Exception as e:
            append_guard_log(f"Ошибка в цикле Update Guard: {e}")
        time.sleep(interval)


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


def get_autostart_status():
    """Checks whether Update Guard autostart is enabled on the current OS."""
    if os.name == "nt":
        vbs = _windows_startup_vbs()
        has_vbs = bool(vbs and os.path.isfile(vbs))
        has_task = False
        try:
            r = subprocess.run(
                ["schtasks", "/Query", "/TN", WINDOWS_TASK_NAME],
                capture_output=True, text=True, timeout=8,
            )
            has_task = r.returncode == 0
        except Exception:
            pass
        enabled = has_task or has_vbs
        method = "Windows Task Scheduler" if has_task else ("Папка автозагрузки Windows" if has_vbs else "не настроено")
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


def install_autostart():
    """Installs background Update Guard autostart for Windows, Ubuntu/Linux, or macOS."""
    cmd = _guard_launch_command()

    if os.name == "nt":
        quoted = " ".join(f'"{c}"' for c in cmd)
        vbs = _windows_startup_vbs()
        try:
            os.makedirs(os.path.dirname(vbs), exist_ok=True)
            # Silent VBS launcher runs DePatch --guard with zero console window
            vbs_cmd = quoted.replace('"', '""')
            vbs_body = f'CreateObject("WScript.Shell").Run "{vbs_cmd}", 0, False\r\n'
            with open(vbs, "w", encoding="utf-8") as f:
                f.write(vbs_body)
            # Start guard immediately in background
            subprocess.Popen(
                cmd,
                creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0x08000000),
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
            )
            append_guard_log("Установлена авто-защита от обновлений (Windows Startup).")
            return {"ok": True, "message": "Авто-защита включена (Windows Startup) и запущена в фоне."}
        except Exception as e:
            return {"ok": False, "message": f"Не удалось установить авто-защиту: {e}"}

    home = _real_home()
    if sys.platform == "darwin":
        agents_dir = os.path.join(home, "Library", "LaunchAgents")
        plist = os.path.join(agents_dir, f"{MACOS_LABEL}.plist")
        try:
            os.makedirs(agents_dir, exist_ok=True)
            args_xml = "\n".join(f"        <string>{a}</string>" for a in cmd)
            plist_body = f"""<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>Label</key>
    <string>{MACOS_LABEL}</string>
    <key>ProgramArguments</key>
    <array>
{args_xml}
    </array>
    <key>RunAtLoad</key>
    <true/>
    <key>KeepAlive</key>
    <true/>
</dict>
</plist>
"""
            with open(plist, "w", encoding="utf-8") as f:
                f.write(plist_body)
            fix_posix_permissions(plist)
            subprocess.run(["launchctl", "unload", plist], capture_output=True, timeout=8)
            subprocess.run(["launchctl", "load", plist], capture_output=True, timeout=8)
            append_guard_log("Установлена авто-защита от обновлений (macOS LaunchAgent).")
            return {"ok": True, "message": "Авто-защита включена (macOS LaunchAgent) и запущена."}
        except Exception as e:
            return {"ok": False, "message": f"Не удалось создать LaunchAgent: {e}"}

    # Ubuntu / Linux: systemd --user + XDG autostart fallback
    exec_str = " ".join(f'"{c}"' for c in cmd)
    systemd_dir = os.path.join(home, ".config", "systemd", "user")
    unit_path = os.path.join(systemd_dir, LINUX_SERVICE_NAME)
    try:
        os.makedirs(systemd_dir, exist_ok=True)
        unit_body = (
            "[Unit]\n"
            "Description=DePatch Update Guard for Google Antigravity\n"
            "After=default.target\n\n"
            "[Service]\n"
            f"ExecStart={exec_str}\n"
            "Restart=always\n"
            "RestartSec=10\n\n"
            "[Install]\n"
            "WantedBy=default.target\n"
        )
        with open(unit_path, "w", encoding="utf-8") as f:
            f.write(unit_body)
        fix_posix_permissions(unit_path)

        systemctl_ok = False
        try:
            subprocess.run(["systemctl", "--user", "daemon-reload"], capture_output=True, timeout=8)
            r = subprocess.run(
                ["systemctl", "--user", "enable", "--now", LINUX_SERVICE_NAME],
                capture_output=True, timeout=10,
            )
            systemctl_ok = r.returncode == 0
        except Exception:
            pass

        if not systemctl_ok:
            autostart_dir = os.path.join(home, ".config", "autostart")
            os.makedirs(autostart_dir, exist_ok=True)
            desktop_path = os.path.join(autostart_dir, "depatch-guard.desktop")
            desktop_body = (
                "[Desktop Entry]\n"
                "Type=Application\n"
                "Name=DePatch Update Guard\n"
                f"Exec={exec_str}\n"
                "Hidden=false\n"
                "NoDisplay=true\n"
                "X-GNOME-Autostart-enabled=true\n"
            )
            with open(desktop_path, "w", encoding="utf-8") as f:
                f.write(desktop_body)
            fix_posix_permissions(desktop_path)
            subprocess.Popen(cmd, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, start_new_session=True)

        append_guard_log("Установлена авто-защита от обновлений (Ubuntu/Linux).")
        return {"ok": True, "message": "Авто-защита включена (Ubuntu/Linux) и запущена в фоне."}
    except Exception as e:
        return {"ok": False, "message": f"Не удалось установить авто-защиту: {e}"}


def uninstall_autostart():
    """Removes Update Guard autostart from Windows, Ubuntu/Linux, or macOS."""
    if os.name == "nt":
        vbs = _windows_startup_vbs()
        if vbs and os.path.isfile(vbs):
            try:
                os.remove(vbs)
            except OSError:
                pass
        try:
            subprocess.run(["schtasks", "/Delete", "/TN", WINDOWS_TASK_NAME, "/F"], capture_output=True, timeout=8)
        except Exception:
            pass
        append_guard_log("Авто-защита от обновлений отключена (Windows).")
        return {"ok": True, "message": "Авто-защита отключена."}

    home = _real_home()
    if sys.platform == "darwin":
        plist = os.path.join(home, "Library", "LaunchAgents", f"{MACOS_LABEL}.plist")
        if os.path.isfile(plist):
            try:
                subprocess.run(["launchctl", "unload", plist], capture_output=True, timeout=8)
                os.remove(plist)
            except Exception:
                pass
        append_guard_log("Авто-защита от обновлений отключена (macOS).")
        return {"ok": True, "message": "Авто-защита отключена."}

    unit_path = os.path.join(home, ".config", "systemd", "user", LINUX_SERVICE_NAME)
    desktop_path = os.path.join(home, ".config", "autostart", "depatch-guard.desktop")
    try:
        subprocess.run(["systemctl", "--user", "disable", "--now", LINUX_SERVICE_NAME], capture_output=True, timeout=8)
    except Exception:
        pass
    for p in (unit_path, desktop_path):
        if os.path.isfile(p):
            try:
                os.remove(p)
            except OSError:
                pass
    append_guard_log("Авто-защита от обновлений отключена (Ubuntu/Linux).")
    return {"ok": True, "message": "Авто-защита отключена."}
