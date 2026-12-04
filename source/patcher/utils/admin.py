import os
import sys
import ctypes
import signal
import subprocess


def is_admin():
    try:
        if os.name == "posix":
            return os.getuid() == 0
        return bool(ctypes.windll.shell32.IsUserAnAdmin())
    except Exception:
        return False


def run_as_admin(gui_mode=False):
    if os.name != "nt":
        return True
    if is_admin():
        return True

    # Автоматическое повышение прав с обработкой путей с пробелами
    if getattr(sys, "frozen", False):
        executable = sys.executable
        args_str = " ".join([f'"{a}"' for a in sys.argv[1:]])
    else:
        executable = sys.executable
        if gui_mode:
            pyw = os.path.join(os.path.dirname(executable), "pythonw.exe")
            if os.path.isfile(pyw):
                executable = pyw
        script = sys.argv[0]
        args_str = " ".join([f'"{a}"' for a in [script] + sys.argv[1:]])

    try:
        ret = ctypes.windll.shell32.ShellExecuteW(None, "runas", executable, args_str, None, 1)
        return ret > 32
    except Exception:
        return False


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


def terminate_processes(names):
    """Пытается безопасно завершить целевые процессы по их именам."""
    success = False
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
                for flags in (["-x", name], ["-f", f"/{name}(\\s|$)"]):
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
        found_hwnd = ctypes.c_void_p(0)
        prefix_low = title_prefix.lower()

        WNDENUMPROC = ctypes.WINFUNCTYPE(ctypes.c_bool, ctypes.c_void_p, ctypes.c_void_p)

        def _cb(hwnd, _lparam):
            if not user32.IsWindowVisible(hwnd):
                return True
            length = user32.GetWindowTextLengthW(hwnd)
            if length <= 0 or length > 256:
                return True
            buf = ctypes.create_unicode_buffer(length + 1)
            user32.GetWindowTextW(hwnd, buf, length + 1)
            if buf.value.lower().startswith(prefix_low):
                found_hwnd.value = hwnd
                return False
            return True

        user32.EnumWindows(WNDENUMPROC(_cb), 0)
        if found_hwnd.value:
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
        k32 = ctypes.windll.kernel32
        k32.CreateMutexW.argtypes = [ctypes.c_void_p, ctypes.c_bool, ctypes.c_wchar_p]
        k32.CreateMutexW.restype = ctypes.c_void_p
        k32.CloseHandle.argtypes = [ctypes.c_void_p]
        k32.CloseHandle.restype = ctypes.c_bool
        mutex_name = f"Local\\{name}"
        while True:
            handle = k32.CreateMutexW(None, False, mutex_name)
            last_err = k32.GetLastError()
            if handle:
                if last_err == 183:  # ERROR_ALREADY_EXISTS
                    k32.CloseHandle(handle)
                    if time.monotonic() < deadline:
                        time.sleep(0.15)
                        continue
                    return False
                _INSTANCE_LOCKS[name] = ("nt", handle)
                return True
            return True

    import fcntl
    from patcher.core.engine import get_state_dir

    lock_dir = get_state_dir()
    os.makedirs(lock_dir, exist_ok=True)
    lock_path = os.path.join(lock_dir, f"{name}.lock")
    while True:
        f = open(lock_path, "a+", encoding="utf-8")
        try:
            fcntl.flock(f.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
            f.seek(0)
            f.truncate()
            f.write(str(os.getpid()))
            f.flush()
            _INSTANCE_LOCKS[name] = ("posix", f)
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
    kind, obj = entry
    try:
        if kind == "nt":
            ctypes.windll.kernel32.CloseHandle(obj)
        else:
            import fcntl
            fcntl.flock(obj.fileno(), fcntl.LOCK_UN)
            obj.close()
    except Exception:
        pass
