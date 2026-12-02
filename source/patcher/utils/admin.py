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
