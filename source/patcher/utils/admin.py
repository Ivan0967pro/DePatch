import os
import re
import sys
import ctypes
import shutil
import signal
import subprocess

try:
    import pwd
except ImportError:
    pwd = None

_PRESERVED_POSIX_ENV_KEYS = (
    "DISPLAY",
    "WAYLAND_DISPLAY",
    "XAUTHORITY",
    "XDG_RUNTIME_DIR",
    "DBUS_SESSION_BUS_ADDRESS",
    "LANG",
    "LC_ALL",
    "NO_COLOR",
    "SKIP_UPDATE_CHECK",
    "HTTPS_PROXY",
    "HTTP_PROXY",
    "ALL_PROXY",
    "https_proxy",
    "http_proxy",
    "all_proxy",
)


_MEI_SEGMENT_RE = re.compile(r"(?i)(?:^|[\\/])_mei[0-9a-f]{4,}(?:[\\/]|$)")


def clean_pyinstaller_env(base_env=None, reset_pyi=True):
    """Возвращает копию окружения без внутренних переменных PyInstaller `--onefile`.

    PyInstaller 6.9+ отслеживает `_PYI_PARENT_PROCESS_LEVEL` / `_PYI_APPLICATION_HOME_DIR`
    при запуске дочернего `--onefile` бинарника (а 6.22.1+ дополнительно валидирует PID
    исходного родителя): если родительский процесс уже завершился (самообновление, фоновый
    `--guard`, повышение прав), загрузчик падает с `Security validation failure` или
    `Failed to load Python DLL`. Дополнительно выставляет официальный флаг
    `PYINSTALLER_RESET_ENVIRONMENT=1` для гарантированного чистого старта нового экземпляра.
    """
    env = dict(os.environ if base_env is None else base_env)
    for key in list(env.keys()):
        ku = key.upper()
        if ku.startswith("_PYI_") or ku in ("_MEIPASS", "_MEIPASS2"):
            env.pop(key, None)

    mei_dir = getattr(sys, "_MEIPASS", "") or ""
    mei_norm = os.path.normcase(os.path.abspath(mei_dir)) if mei_dir else ""

    # Восстанавливаем пути динамических библиотек на Linux/macOS (или убираем сегмент _MEIPASS)
    for lib_var in ("LD_LIBRARY_PATH", "DYLD_LIBRARY_PATH", "LIBPATH"):
        orig_key = f"{lib_var}_ORIG"
        if orig_key in env:
            orig_val = env.pop(orig_key)
            if orig_val:
                env[lib_var] = orig_val
            else:
                env.pop(lib_var, None)
        elif mei_norm and lib_var in env:
            kept = [
                part for part in env[lib_var].split(os.pathsep)
                if part and os.path.normcase(os.path.abspath(part)) != mei_norm
            ]
            if kept:
                env[lib_var] = os.pathsep.join(kept)
            else:
                env.pop(lib_var, None)

    # Убираем TCL_LIBRARY / TK_LIBRARY / PYTHONHOME, если они указывают внутрь временного _MEI
    for tk_key in list(env.keys()):
        if tk_key.upper() not in ("TCL_LIBRARY", "TK_LIBRARY", "PYTHONHOME"):
            continue
        raw_val = (env.get(tk_key) or "").strip()
        if not raw_val:
            continue
        val_norm = os.path.normcase(os.path.abspath(raw_val))
        in_current_mei = bool(mei_norm and (val_norm == mei_norm or val_norm.startswith(mei_norm + os.sep)))
        if in_current_mei or _MEI_SEGMENT_RE.search(raw_val):
            env.pop(tk_key, None)

    if reset_pyi:
        env["PYINSTALLER_RESET_ENVIRONMENT"] = "1"

    return env


def get_real_user_home():
    """Возвращает домашний каталог реального пользователя даже при запуске через sudo / pkexec / doas."""
    if os.name == "posix":
        env_home = (os.environ.get("DEPATCH_USER_HOME") or "").strip()
        if env_home and os.path.isabs(env_home):
            return env_home

        if pwd is not None:
            for uid_var in ("SUDO_UID", "PKEXEC_UID"):
                raw_uid = (os.environ.get(uid_var) or "").strip()
                if raw_uid.isdigit():
                    try:
                        pw_dir = pwd.getpwuid(int(raw_uid)).pw_dir
                        if pw_dir:
                            return pw_dir
                    except Exception:
                        pass

            for user_var in ("SUDO_USER", "DOAS_USER"):
                raw_user = (os.environ.get(user_var) or "").strip()
                if raw_user and raw_user != "root":
                    try:
                        pw_dir = pwd.getpwnam(raw_user).pw_dir
                        if pw_dir:
                            return pw_dir
                    except Exception:
                        pass

        try:
            from patcher.utils.file import get_posix_invoking_user_home
            inv_home = get_posix_invoking_user_home()
            if inv_home:
                return inv_home
        except Exception:
            pass

        home = (os.environ.get("HOME") or "").strip()
        if home:
            return home
        return os.path.expanduser("~")

    return os.environ.get("USERPROFILE") or os.path.expanduser("~")


def expand_user_path(raw_path):
    """Раскрывает '~' относительно реального пользователя (без подмены на /root под sudo)."""
    if not raw_path:
        return ""
    if raw_path == "~":
        return get_real_user_home()
    if raw_path.startswith("~/") or (os.name == "nt" and raw_path.startswith("~\\")):
        return os.path.join(get_real_user_home(), raw_path[2:])
    return os.path.expanduser(raw_path)


def is_admin():
    try:
        if os.name == "posix":
            uid_fn = getattr(os, "geteuid", None) or getattr(os, "getuid", None)
            return bool(uid_fn is not None and uid_fn() == 0)
        shell32 = ctypes.windll.shell32
        shell32.IsUserAnAdmin.argtypes = []
        shell32.IsUserAnAdmin.restype = ctypes.c_int
        return bool(shell32.IsUserAnAdmin())
    except Exception:
        return False


def build_windows_admin_command(gui_mode=False, argv=None):
    """Формирует (executable, args_str, cwd) с экранированием кавычек/пробелов по правилам CommandLineToArgvW."""
    raw_args = list(sys.argv[1:] if argv is None else argv)
    try:
        cwd = os.getcwd()
    except OSError:
        cwd = ""

    if getattr(sys, "frozen", False):
        executable = os.path.abspath(sys.executable)
        args_str = subprocess.list2cmdline(raw_args) if raw_args else ""
    else:
        executable = os.path.abspath(sys.executable)
        if gui_mode:
            pyw = os.path.join(os.path.dirname(executable), "pythonw.exe")
            if os.path.isfile(pyw):
                executable = pyw
        script = os.path.abspath(sys.argv[0]) if (sys.argv and sys.argv[0]) else ""
        cmd_args = ([script] + raw_args) if script else raw_args
        args_str = subprocess.list2cmdline(cmd_args) if cmd_args else ""

    if not cwd or not os.path.isdir(cwd):
        cwd = os.path.dirname(executable)
    return executable, args_str, cwd


def run_as_admin(gui_mode=False):
    if os.name != "nt":
        return True
    if is_admin():
        return True

    executable, args_str, cwd = build_windows_admin_command(gui_mode=gui_mode)
    saved_pyi = {}
    had_reset = "PYINSTALLER_RESET_ENVIRONMENT" in os.environ
    prev_reset = os.environ.get("PYINSTALLER_RESET_ENVIRONMENT")
    for key in list(os.environ.keys()):
        ku = key.upper()
        if ku.startswith("_PYI_") or ku in ("_MEIPASS", "_MEIPASS2"):
            saved_pyi[key] = os.environ.pop(key)
    os.environ["PYINSTALLER_RESET_ENVIRONMENT"] = "1"
    try:
        shell32 = ctypes.windll.shell32
        shell32.ShellExecuteW.argtypes = [
            ctypes.c_void_p,
            ctypes.c_wchar_p,
            ctypes.c_wchar_p,
            ctypes.c_wchar_p,
            ctypes.c_wchar_p,
            ctypes.c_int,
        ]
        shell32.ShellExecuteW.restype = ctypes.c_void_p
        ret = shell32.ShellExecuteW(None, "runas", executable, args_str, cwd, 1)
        return int(ret or 0) > 32
    except Exception:
        return False
    finally:
        for key, val in saved_pyi.items():
            os.environ[key] = val
        if had_reset:
            os.environ["PYINSTALLER_RESET_ENVIRONMENT"] = prev_reset
        else:
            os.environ.pop("PYINSTALLER_RESET_ENVIRONMENT", None)


def build_posix_elevation_cmd(argv=None, gui_mode=False):
    """Собирает безопасную команду повышения прав на Linux/macOS с сохранением X11/Wayland и реального HOME."""
    raw_args = list(sys.argv[1:] if argv is None else argv)
    if getattr(sys, "frozen", False):
        target_cmd = [os.path.abspath(sys.executable)] + raw_args
    else:
        script = os.path.abspath(sys.argv[0]) if (sys.argv and sys.argv[0]) else ""
        target_cmd = [os.path.abspath(sys.executable)] + ([script] if script else []) + raw_args

    env_pairs = []
    real_home = get_real_user_home()
    if real_home:
        env_pairs.append(f"DEPATCH_USER_HOME={real_home}")
    for key in _PRESERVED_POSIX_ENV_KEYS:
        val = os.environ.get(key)
        if val:
            env_pairs.append(f"{key}={val}")

    env_bin = shutil.which("env") or "/usr/bin/env"
    has_tty = bool(sys.stdin is not None and hasattr(sys.stdin, "isatty") and sys.stdin.isatty())
    if gui_mode and not has_tty and sys.platform != "darwin" and shutil.which("pkexec"):
        elev_bin = "pkexec"
    else:
        elev_bin = "sudo"

    if env_pairs:
        return [elev_bin, env_bin, *env_pairs, *target_cmd]
    return [elev_bin, *target_cmd]


def _posix_protected_pids():
    """Returns PIDs of current process and its direct ancestor chain so we never terminate ourselves."""
    protected = {os.getpid(), os.getppid()}
    pid = os.getppid()
    for _ in range(16):
        if pid <= 1:
            break
        try:
            res = subprocess.run(
                ["ps", "-o", "ppid=", "-p", str(pid)],
                capture_output=True, text=True, timeout=5,
            )
            if res.returncode != 0:
                break
            parent = int(res.stdout.strip())
            if parent <= 1 or parent in protected:
                break
            protected.add(parent)
            pid = parent
        except Exception:
            break
    return protected


_WIN32_K32 = None


def _win32_kernel32():
    """Returns a dedicated kernel32 WinDLL instance with explicit 64-bit HANDLE signatures."""
    global _WIN32_K32
    if _WIN32_K32 is None:
        import ctypes.wintypes as wt

        k32 = ctypes.WinDLL("kernel32", use_last_error=True)
        k32.CreateToolhelp32Snapshot.restype = wt.HANDLE
        k32.CreateToolhelp32Snapshot.argtypes = [wt.DWORD, wt.DWORD]
        k32.OpenProcess.restype = wt.HANDLE
        k32.OpenProcess.argtypes = [wt.DWORD, wt.BOOL, wt.DWORD]
        k32.TerminateProcess.restype = wt.BOOL
        k32.TerminateProcess.argtypes = [wt.HANDLE, wt.UINT]
        k32.CloseHandle.restype = wt.BOOL
        k32.CloseHandle.argtypes = [wt.HANDLE]
        _WIN32_K32 = k32
    return _WIN32_K32


def _win32_find_pids_by_name(target_exe_names):
    """Returns matching Windows PIDs (excluding self) using Toolhelp32 without spawning taskkill."""
    if os.name != "nt":
        return []
    import ctypes.wintypes as wt

    TH32CS_SNAPPROCESS = 0x00000002
    INVALID_HANDLE_VALUE = ctypes.c_void_p(-1).value

    class PROCESSENTRY32W(ctypes.Structure):
        _fields_ = [
            ("dwSize", wt.DWORD),
            ("cntUsage", wt.DWORD),
            ("th32ProcessID", wt.DWORD),
            ("th32DefaultHeapID", ctypes.c_size_t),
            ("th32ModuleID", wt.DWORD),
            ("cntThreads", wt.DWORD),
            ("th32ParentProcessID", wt.DWORD),
            ("pcPriClassBase", ctypes.c_long),
            ("dwFlags", wt.DWORD),
            ("szExeFile", wt.WCHAR * 260),
        ]

    k32 = _win32_kernel32()
    k32.Process32FirstW.restype = wt.BOOL
    k32.Process32FirstW.argtypes = [wt.HANDLE, ctypes.POINTER(PROCESSENTRY32W)]
    k32.Process32NextW.restype = wt.BOOL
    k32.Process32NextW.argtypes = [wt.HANDLE, ctypes.POINTER(PROCESSENTRY32W)]

    want = {n.lower() for n in target_exe_names}
    self_pid = os.getpid()
    snap = k32.CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0)
    if not snap or snap == INVALID_HANDLE_VALUE:
        return []
    pids = []
    try:
        pe = PROCESSENTRY32W()
        pe.dwSize = ctypes.sizeof(PROCESSENTRY32W)
        if k32.Process32FirstW(snap, ctypes.byref(pe)):
            while True:
                pid = int(pe.th32ProcessID)
                if pid > 4 and pid != self_pid and pe.szExeFile.lower() in want:
                    pids.append(pid)
                if not k32.Process32NextW(snap, ctypes.byref(pe)):
                    break
    finally:
        k32.CloseHandle(snap)
    return pids


def _win32_terminate_pid(pid):
    PROCESS_TERMINATE = 0x0001
    k32 = _win32_kernel32()
    handle = k32.OpenProcess(PROCESS_TERMINATE, False, int(pid))
    if not handle:
        return False
    try:
        return bool(k32.TerminateProcess(handle, 1))
    finally:
        k32.CloseHandle(handle)


def terminate_processes(names):
    """Пытается безопасно завершить целевые процессы по их именам."""
    success = False
    if os.name == "nt":
        exec_names = [n if n.lower().endswith(".exe") else f"{n}.exe" for n in names]
        try:
            for pid in _win32_find_pids_by_name(exec_names):
                if _win32_terminate_pid(pid):
                    success = True
            return success
        except Exception:
            pass

    protected = _posix_protected_pids() if os.name != "nt" else set()
    for name in names:
        try:
            if os.name == "nt":
                exec_name = name if name.lower().endswith(".exe") else f"{name}.exe"
                res = subprocess.run(
                    ["taskkill", "/F", "/IM", exec_name],
                    capture_output=True,
                    timeout=10,
                    creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0x08000000),
                )
                if res.returncode == 0:
                    success = True
            else:
                # Ищем точное имя процесса (pgrep -x) и только затем по команде,
                # обязательно исключая собственный процесс патчера и его родителей.
                pids = set()
                for flags in (["-x", name], ["-f", f"/{re.escape(name)}(\\s|$)"]):
                    res = subprocess.run(
                        ["pgrep", *flags],
                        capture_output=True, text=True, timeout=10,
                    )
                    if res.returncode == 0:
                        for line in res.stdout.splitlines():
                            line = line.strip()
                            if line.isdigit():
                                pids.add(int(line))
                for pid in pids - protected:
                    try:
                        os.kill(pid, signal.SIGTERM)
                        success = True
                    except OSError:
                        pass
        except Exception:
            pass
    return success


_INSTANCE_LOCKS = {}


def focus_existing_window(title_prefix="DePatch"):
    """На Windows находит уже открытое окно приложения по префиксу заголовка и выводит на передний план."""
    if os.name != "nt" or not title_prefix:
        return False
    try:
        user32 = ctypes.windll.user32
        WNDENUMPROC = ctypes.WINFUNCTYPE(ctypes.c_int, ctypes.c_void_p, ctypes.c_void_p)
        user32.IsWindowVisible.argtypes = [ctypes.c_void_p]
        user32.IsWindowVisible.restype = ctypes.c_int
        user32.IsIconic.argtypes = [ctypes.c_void_p]
        user32.IsIconic.restype = ctypes.c_int
        user32.GetWindowTextLengthW.argtypes = [ctypes.c_void_p]
        user32.GetWindowTextLengthW.restype = ctypes.c_int
        user32.GetWindowTextW.argtypes = [ctypes.c_void_p, ctypes.c_wchar_p, ctypes.c_int]
        user32.GetWindowTextW.restype = ctypes.c_int
        user32.GetClassNameW.argtypes = [ctypes.c_void_p, ctypes.c_wchar_p, ctypes.c_int]
        user32.GetClassNameW.restype = ctypes.c_int
        user32.GetWindowThreadProcessId.argtypes = [ctypes.c_void_p, ctypes.POINTER(ctypes.c_uint32)]
        user32.GetWindowThreadProcessId.restype = ctypes.c_uint32
        user32.EnumWindows.argtypes = [WNDENUMPROC, ctypes.c_void_p]
        user32.EnumWindows.restype = ctypes.c_int
        user32.ShowWindow.argtypes = [ctypes.c_void_p, ctypes.c_int]
        user32.ShowWindow.restype = ctypes.c_int
        user32.SetForegroundWindow.argtypes = [ctypes.c_void_p]
        user32.SetForegroundWindow.restype = ctypes.c_int

        found_hwnd = ctypes.c_void_p(0)
        prefix_low = title_prefix.lower()
        own_pid = os.getpid()
        ignored_classes = {"cabinetwclass", "explorewclass", "chrome_widgetwin_1", "mozillawindowclass"}

        def _cb(hwnd, _lparam):
            if not hwnd or not user32.IsWindowVisible(hwnd):
                return True
            win_pid = ctypes.c_uint32(0)
            user32.GetWindowThreadProcessId(hwnd, ctypes.byref(win_pid))
            if win_pid.value == own_pid:
                return True
            length = user32.GetWindowTextLengthW(hwnd)
            if length <= 0 or length > 256:
                return True
            buf = ctypes.create_unicode_buffer(length + 1)
            user32.GetWindowTextW(hwnd, buf, length + 1)
            title_low = buf.value.strip().lower()
            if not (
                title_low == prefix_low
                or title_low.startswith(prefix_low + " ")
                or title_low.startswith(prefix_low + " v")
            ):
                return True
            cls_buf = ctypes.create_unicode_buffer(64)
            user32.GetClassNameW(hwnd, cls_buf, 64)
            if cls_buf.value.strip().lower() in ignored_classes:
                return True
            found_hwnd.value = hwnd
            return False

        cb_ref = WNDENUMPROC(_cb)
        user32.EnumWindows(cb_ref, None)
        if found_hwnd.value:
            if user32.IsIconic(found_hwnd.value):
                SW_RESTORE = 9
                user32.ShowWindow(found_hwnd.value, SW_RESTORE)
            user32.SetForegroundWindow(found_hwnd.value)
            return True
    except Exception:
        pass
    return False


def acquire_single_instance_lock(name="DePatch_GUI", wait_sec=0.0):
    """Захватывает межпроцессную блокировку, предотвращая запуск дубликатов GUI или Update Guard.

    Возвращает True, если блокировка захвачена, иначе False.
    """
    import time

    if name in _INSTANCE_LOCKS:
        return True

    deadline = time.monotonic() + max(0.0, float(wait_sec or 0.0))

    if os.name == "nt":
        raw_k32 = ctypes.windll.kernel32
        use_win_last_err = isinstance(raw_k32, ctypes.WinDLL)
        k32 = ctypes.WinDLL("kernel32", use_last_error=True) if use_win_last_err else raw_k32
        k32.CreateMutexW.argtypes = [ctypes.c_void_p, ctypes.c_int, ctypes.c_wchar_p]
        k32.CreateMutexW.restype = ctypes.c_void_p
        k32.CloseHandle.argtypes = [ctypes.c_void_p]
        k32.CloseHandle.restype = ctypes.c_int
        mutex_name = f"Local\\{name}"
        while True:
            if use_win_last_err:
                ctypes.set_last_error(0)
            handle = k32.CreateMutexW(None, False, mutex_name)
            last_err = ctypes.get_last_error() if use_win_last_err else k32.GetLastError()
            if handle:
                if last_err == 183:  # ERROR_ALREADY_EXISTS
                    k32.CloseHandle(handle)
                    if time.monotonic() < deadline:
                        time.sleep(0.15)
                        continue
                    return False
                _INSTANCE_LOCKS[name] = ("nt", handle, k32)
                return True
            if last_err == 5:  # ERROR_ACCESS_DENIED: mutex уже создан повышенным (admin) процессом
                if time.monotonic() < deadline:
                    time.sleep(0.15)
                    continue
                return False
            return True

    import fcntl
    from patcher.core.engine import get_state_dir
    from patcher.utils.file import fix_posix_permissions

    lock_dir = get_state_dir()
    os.makedirs(lock_dir, exist_ok=True)
    fix_posix_permissions(lock_dir)
    lock_path = os.path.join(lock_dir, f"{name}.lock")
    while True:
        f = open(lock_path, "a+", encoding="utf-8")
        try:
            fix_posix_permissions(lock_path)
            fcntl.flock(f.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
            f.seek(0)
            f.truncate()
            f.write(str(os.getpid()))
            f.flush()
            _INSTANCE_LOCKS[name] = ("posix", f, None)
            return True
        except OSError:
            f.close()
            if time.monotonic() < deadline:
                time.sleep(0.15)
                continue
            return False


def release_single_instance_lock(name="DePatch_GUI"):
    """Освобождает ранее захваченную межпроцессную блокировку экземпляра."""
    entry = _INSTANCE_LOCKS.pop(name, None)
    if not entry:
        return
    kind = entry[0]
    obj = entry[1]
    extra = entry[2] if len(entry) > 2 else None
    try:
        if kind == "nt":
            k32 = extra or ctypes.windll.kernel32
            k32.CloseHandle.argtypes = [ctypes.c_void_p]
            k32.CloseHandle.restype = ctypes.c_int
            k32.CloseHandle(obj)
        else:
            import fcntl
            fcntl.flock(obj.fileno(), fcntl.LOCK_UN)
            obj.close()
    except Exception:
        pass
