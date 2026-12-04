import os
import sys
import time
import re
import signal
import tempfile
import threading
import subprocess
from xml.sax.saxutils import escape as _xml_escape, unescape as _xml_unescape

from patcher.constants import VERSION
from patcher.core.engine import (
    cleanup_stale_swap_files,
    get_state_dir,
    discover_all,
    resolve_watch_paths,
    patch_target,
    load_config,
    save_config,
    get_protected_targets,
    ensure_protected_targets_initialized,
)
from patcher.utils.admin import (
    acquire_single_instance_lock,
    is_admin,
    release_single_instance_lock,
    _posix_protected_pids,
)
from patcher.utils.file import fix_posix_permissions, get_posix_invoking_user_home

WINDOWS_TASK_NAME = "DePatchUpdateGuard"
LINUX_SERVICE_NAME = "depatch-guard.service"
MACOS_LABEL = "com.ivan0967pro.depatch.guard"


def _log_path():
    return os.path.join(get_state_dir(), "guard.log")


def _pid_path():
    return os.path.join(get_state_dir(), "guard.pid")


def _write_guard_pid(pid=None):
    p = _pid_path()
    try:
        with open(p, "w", encoding="utf-8") as f:
            f.write(str(os.getpid() if pid is None else pid))
        fix_posix_permissions(p)
    except OSError:
        pass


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


def _is_guard_process(pid):
    """Проверяет, что указанный PID принадлежит именно процессу DePatch/Python Update Guard."""
    if not pid or pid <= 1 or pid == os.getpid():
        return False
    if os.name == "nt":
        try:
            r = subprocess.run(
                ["tasklist", "/FI", f"PID eq {pid}", "/FO", "CSV", "/NH"],
                capture_output=True,
                text=True,
                errors="replace",
                timeout=8,
                creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0x08000000),
            )
            out = (r.stdout or "").lower()
            return str(pid) in out and ("depatch" in out or "python" in out)
        except Exception:
            return False

    proc_cmd = f"/proc/{pid}/cmdline"
    if os.path.isfile(proc_cmd):
        try:
            with open(proc_cmd, "rb") as f:
                raw = f.read().decode("utf-8", errors="ignore")
            return "--guard" in raw
        except OSError:
            return False

    try:
        r = subprocess.run(["ps", "-p", str(pid), "-o", "args="], capture_output=True, text=True, timeout=5)
        return r.returncode == 0 and "--guard" in (r.stdout or "")
    except Exception:
        return False


def _stop_legacy_guard_processes():
    """Останавливает старые фоновые процессы --guard (включая версии без guard.pid)."""
    stopped = False
    my_pid = os.getpid()
    parent_pid = os.getppid()
    if os.name == "nt":
        no_win = getattr(subprocess, "CREATE_NO_WINDOW", 0x08000000)
        ps_cmd = (
            f"Get-CimInstance Win32_Process | Where-Object {{ "
            f"$_.CommandLine -like '*--guard*' -and "
            f"($_.CommandLine -like '*DePatch*' -or $_.CommandLine -like '*main.py*' -or $_.CommandLine -like '*-m patcher*') -and "
            f"$_.ProcessId -ne {my_pid} -and $_.ProcessId -ne {parent_pid} "
            f"}} | ForEach-Object {{ Stop-Process -Id $_.ProcessId -Force -ErrorAction SilentlyContinue }}"
        )
        try:
            r = subprocess.run(
                ["powershell", "-NoProfile", "-Command", ps_cmd],
                capture_output=True,
                timeout=10,
                creationflags=no_win,
            )
            stopped = r.returncode == 0
        except Exception:
            pass
        return stopped

    protected = _posix_protected_pids()
    try:
        r = subprocess.run(["pgrep", "-f", "--", "--guard"], capture_output=True, text=True, timeout=5)
        if r.returncode == 0:
            for line in (r.stdout or "").splitlines():
                line = line.strip()
                if line.isdigit():
                    pid = int(line)
                    if pid not in protected:
                        try:
                            os.kill(pid, signal.SIGTERM)
                            stopped = True
                        except OSError:
                            pass
    except Exception:
        pass
    return stopped


def _stop_running_guard():
    """Останавливает ранее запущенный фоновый процесс Update Guard по guard.pid и по --guard."""
    pid = _read_guard_pid()
    stopped = False
    if pid and _is_guard_process(pid):
        try:
            if os.name == "nt":
                r = subprocess.run(
                    ["taskkill", "/F", "/PID", str(pid)],
                    capture_output=True,
                    timeout=8,
                    creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0x08000000),
                )
                stopped = r.returncode == 0
            else:
                os.kill(pid, signal.SIGTERM)
                stopped = True
        except Exception:
            pass
    if _stop_legacy_guard_processes():
        stopped = True
    _clear_guard_pid()
    return stopped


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


def _build_windows_task_xml(cmd):
    """Формирует XML-задачу Планировщика Windows с запуском HighestAvailable без UAC-запросов."""
    exe = _xml_escape(cmd[0])
    args_list = [f'"{a}"' if (" " in a or "\t" in a) else a for a in cmd[1:]]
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
        '    <Hidden>true</Hidden>\r\n'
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
                repatched.append({"id": item["id"], "name": item["name"], "message": res["message"]})
            elif not res.get("ok"):
                msg = f"Не удалось авто-обновить {item['name']}: {res.get('message', '')}"
                if not quiet_errors:
                    append_guard_log(msg)
                    _record_update_trace(f"[ERROR · Guard] {msg}")
                errors.append({"id": item["id"], "name": item["name"], "message": res.get("message", "")})

    if versions_changed:
        cfg["last_versions"] = known_versions
        save_config(cfg)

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
                        stop_event.wait(2.5)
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
    prev = _stat_fingerprint(paths)
    deadline = time.monotonic() + max(0.3, float(max_wait_sec))
    stable_ticks = 0
    while time.monotonic() < deadline:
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
        raw_interval = int(cfg.get("guard_interval_sec", 3))
        if raw_interval == 15:
            # Мигрируем старое медленное значение по умолчанию (15 сек) на быстрое (3 сек)
            raw_interval = 3
            cfg["guard_interval_sec"] = 3
            save_config(cfg)
        interval = max(2, raw_interval)

    if enable_bg_monitor is None:
        enable_bg_monitor = max_iterations is None

    # Межпроцессная блокировка: исключает одновременную работу двух копий Update Guard
    use_instance_lock = max_iterations is None
    if use_instance_lock:
        if not acquire_single_instance_lock("DePatch_Guard", wait_sec=1.5):
            return

    my_pid = os.getpid()
    _write_guard_pid(my_pid)
    append_guard_log(f"DePatch Update Guard v{VERSION} запущен (PID {my_pid}, интервал проверки: {interval} сек).")

    bg_mon_stop = threading.Event()
    if enable_bg_monitor:
        _start_bg_log_monitor(bg_mon_stop)

    try:
        init_res = run_guard_once(auto_close=False)
        pending_retry = not bool(init_res and init_res.get("ok", True))
        cur_protected = get_protected_targets() or []
        last_fp = _stat_fingerprint(resolve_watch_paths(only_targets=cur_protected)) if cur_protected else {}
        iterations = 0
        last_repatch_ts = 0.0

        while max_iterations is None or iterations < max_iterations:
            time.sleep(interval)
            iterations += 1
            try:
                next_protected = get_protected_targets()
                if next_protected is None:
                    next_protected = cur_protected
                watch_paths = resolve_watch_paths(only_targets=next_protected) if next_protected else []
                cur_fp = _stat_fingerprint(watch_paths) if watch_paths else {}
                changed = (cur_fp != last_fp) or (next_protected != cur_protected)
                if next_protected and (changed or pending_retry):
                    if cur_fp != last_fp:
                        _wait_files_stable(watch_paths, max_wait_sec=6.0, step_sec=0.3)
                    # Защита от лимита MAX_RESTARTS=3 в Electron languageServer.js (не чаще 1 авто-повтора в 15с)
                    if not changed and pending_retry and (time.monotonic() - last_repatch_ts) < 15.0:
                        cur_protected = next_protected
                        last_fp = cur_fp
                        continue
                    res = run_guard_once(auto_close=False, quiet_errors=(pending_retry and not changed))
                    if res and res.get("repatched"):
                        last_repatch_ts = time.monotonic()
                    pending_retry = not bool(res and res.get("ok", True))
                    next_protected = get_protected_targets() or []
                    cur_fp = _stat_fingerprint(resolve_watch_paths(only_targets=next_protected)) if next_protected else {}
                elif not next_protected:
                    pending_retry = False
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


def get_autostart_status():
    """Проверяет, включена ли авто-защита Update Guard в текущей ОС."""
    if os.name == "nt":
        vbs = _windows_startup_vbs()
        has_vbs = bool(vbs and os.path.isfile(vbs))
        has_task = False
        try:
            r = subprocess.run(
                ["schtasks", "/Query", "/TN", WINDOWS_TASK_NAME],
                capture_output=True,
                timeout=8,
                creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0x08000000),
            )
            has_task = r.returncode == 0
        except Exception:
            pass
        enabled = has_task or has_vbs
        method = (
            "Планировщик задач Windows (без UAC)"
            if has_task
            else ("Папка автозагрузки Windows" if has_vbs else "не настроено")
        )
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
    """Читает путь исполняемого файла из зарегистрированной задачи Планировщика Windows."""
    if os.name != "nt":
        return ""
    try:
        r = subprocess.run(
            ["schtasks", "/Query", "/TN", WINDOWS_TASK_NAME, "/XML"],
            capture_output=True,
            text=True,
            errors="replace",
            timeout=8,
            creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0x08000000),
        )
        if r.returncode != 0 or not r.stdout:
            return ""
        m = re.search(r"<Command>(.*?)</Command>", r.stdout, re.DOTALL)
        return _xml_unescape(m.group(1)).strip().strip('"') if m else ""
    except Exception:
        return ""


def _needs_autostart_upgrade(status):
    """Проверяет, устарела ли запись автозапуска: старый .vbs, старый путь к .exe или старая версия Guard."""
    if not status.get("enabled"):
        return False
    cfg = load_config()
    cur_cmd = _guard_launch_command()
    cur_exe = os.path.abspath(cur_cmd[0]) if cur_cmd else ""

    if os.name == "nt":
        vbs = _windows_startup_vbs()
        if is_admin() and vbs and os.path.isfile(vbs):
            return True
        task_exe = _get_windows_task_command()
        if task_exe:
            if not os.path.isfile(task_exe):
                return True
            if getattr(sys, "frozen", False) and cur_exe:
                if os.path.normcase(os.path.abspath(task_exe)) != os.path.normcase(cur_exe):
                    return True

    if getattr(sys, "frozen", False) and cfg.get("guard_version") != VERSION:
        return True
    return False


def ensure_guard_enabled_by_default():
    """Включает авто-защиту Update Guard по умолчанию и мигрирует устаревший автозапуск."""
    cfg = load_config()
    if cfg.get("guard_opt_out", False):
        return {"auto_installed": False, "status": get_autostart_status()}

    # Инициализируем protected_targets только уже пропатченными целями (никогда не трогаем unpatched)
    ensure_protected_targets_initialized()

    st = get_autostart_status()
    if st.get("enabled") and not _needs_autostart_upgrade(st):
        return {"auto_installed": False, "status": st}

    was_upgrade = bool(st.get("enabled"))
    res = install_autostart()
    if res.get("ok"):
        if was_upgrade:
            append_guard_log("Авто-защита обновлена до актуальной версии Update Guard.")
        else:
            append_guard_log("Авто-защита от обновлений включена по умолчанию.")
    return {"auto_installed": bool(res.get("ok")), "result": res, "status": get_autostart_status()}


def install_autostart():
    """Включает фоновую авто-защиту Update Guard для Windows, Ubuntu/Linux или macOS."""
    _set_guard_opt_out(False)
    try:
        from patcher.core.cleanup import cleanup_legacy_traces
        cleanup_legacy_traces(
            remove_legacy_dirs=False,
            kill_legacy_processes=True,
            remove_legacy_autostart=True,
            clean_loopback_hosts=False,
        )
    except Exception:
        pass
    cfg = load_config()
    cfg["guard_version"] = VERSION
    if cfg.get("guard_interval_sec") == 15:
        cfg["guard_interval_sec"] = 3
    save_config(cfg)
    cmd = _guard_launch_command()

    if os.name == "nt":
        _stop_running_guard()
        no_win = getattr(subprocess, "CREATE_NO_WINDOW", 0x08000000)

        # Если есть права администратора (включая --uac-admin exe) — ставим задачу в Планировщик Windows
        # с RunLevel=HighestAvailable, чтобы сторож тихо стартовал при входе без запросов UAC.
        if is_admin():
            tmp_xml = ""
            try:
                xml_body = _build_windows_task_xml(cmd)
                fd, tmp_xml = tempfile.mkstemp(prefix="depatch_task_", suffix=".xml")
                with os.fdopen(fd, "w", encoding="utf-16") as f:
                    f.write(xml_body)
                r = subprocess.run(
                    ["schtasks", "/Create", "/F", "/TN", WINDOWS_TASK_NAME, "/XML", tmp_xml],
                    capture_output=True,
                    timeout=12,
                    creationflags=no_win,
                )
                if r.returncode == 0:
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

        # Запасной вариант без прав администратора: папка автозагрузки (.vbs)
        quoted = " ".join(f'"{c}"' for c in cmd)
        vbs = _windows_startup_vbs()
        try:
            os.makedirs(os.path.dirname(vbs), exist_ok=True)
            vbs_cmd = quoted.replace('"', '""')
            vbs_body = f'CreateObject("WScript.Shell").Run "{vbs_cmd}", 0, False\r\n'
            with open(vbs, "w", encoding="utf-8") as f:
                f.write(vbs_body)
            subprocess.Popen(
                cmd,
                creationflags=no_win,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
            )
            append_guard_log("Установлена авто-защита от обновлений (папка автозагрузки Windows).")
            return {"ok": True, "message": "Авто-защита включена (автозагрузка Windows) и запущена в фоне."}
        except Exception as e:
            return {"ok": False, "message": f"Не удалось установить авто-защиту: {e}"}

    home = _real_home()
    if sys.platform == "darwin":
        agents_dir = os.path.join(home, "Library", "LaunchAgents")
        plist = os.path.join(agents_dir, f"{MACOS_LABEL}.plist")
        try:
            os.makedirs(agents_dir, exist_ok=True)
            args_xml = "\n".join(f"        <string>{_xml_escape(a)}</string>" for a in cmd)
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
    _stop_running_guard()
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
    """Отключает авто-защиту Update Guard и останавливает фоновый процесс."""
    _set_guard_opt_out(True)
    if os.name == "nt":
        no_win = getattr(subprocess, "CREATE_NO_WINDOW", 0x08000000)
        vbs = _windows_startup_vbs()
        if vbs and os.path.isfile(vbs):
            try:
                os.remove(vbs)
            except OSError:
                pass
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
                subprocess.run(["launchctl", "unload", plist], capture_output=True, timeout=8)
                os.remove(plist)
            except Exception:
                pass
        _stop_running_guard()
        append_guard_log("Авто-защита от обновлений отключена (macOS).")
        return {"ok": True, "message": "Авто-защита отключена и фоновый процесс остановлен."}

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
    _stop_running_guard()
    append_guard_log("Авто-защита от обновлений отключена (Ubuntu/Linux).")
    return {"ok": True, "message": "Авто-защита отключена и фоновый процесс остановлен."}
