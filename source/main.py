import sys
import os

from patcher.constants import VERSION
from patcher.utils.admin import is_admin, run_as_admin
from patcher.utils.console import setup_console
from patcher.utils.update import ISSUES_URL
from patcher.cli import run_cli, run_status, confirmed


def _print_help():
    script_name = os.path.basename(sys.argv[0]) or "main.py"
    cmd = script_name if getattr(sys, "frozen", False) else f"python3 {script_name}"
    print(f"Open AG Patcher v{VERSION}")
    print()
    print("Usage:")
    print(f"  {cmd} [options] [target_path]")
    print()
    print("Options:")
    print("  -h, --help               Show this help message and exit")
    print("  -v, --version            Show version and exit")
    print("  --status                 Detect installed targets, show status, and exit")
    print("  --no-color               Disable ANSI colors in terminal output")
    print("  --skip-update-check      Skip GitHub update check on startup")
    print()
    print("Examples:")
    print(f'  {cmd} "/usr/share/antigravity-ide"')
    print(f'  {cmd} "/Applications/Antigravity.app"')
    print(f'  {cmd} "C:\\Users\\Name\\AppData\\Local\\Programs\\Antigravity IDE"')


if __name__ == "__main__":
    argv = sys.argv[1:]

    if "-h" in argv or "--help" in argv:
        _print_help()
        sys.exit(0)

    if "-v" in argv or "--version" in argv:
        print(f"Open AG Patcher v{VERSION}")
        sys.exit(0)

    setup_console()

    if "--status" in argv:
        run_status()
        sys.exit(0)

    if os.name == "nt" and os.environ.get("SKIP_ELEVATION") != "1" and not is_admin():
        if run_as_admin():
            sys.exit(0)
        else:
            print("  [!] Could not elevate privileges. The script may fail to modify files.")
    elif os.name == "posix" and os.environ.get("SKIP_ELEVATION") != "1" and not is_admin():
        print("  [!] Root access is required to patch files in system directories.")
        if confirmed("Re-launch with sudo?"):
            try:
                if getattr(sys, "frozen", False):
                    args = ["sudo", sys.executable] + sys.argv[1:]
                else:
                    args = ["sudo", sys.executable] + sys.argv
                os.execvp("sudo", args)
            except Exception as e:
                print(f"  [!] Failed to re-launch with sudo: {e}")
                sys.exit(1)
        else:
            from patcher.constants import COLOR_YELLOW
            from patcher.utils.console import color
            print(color("  [!] Proceeding without root. Write errors are possible.", COLOR_YELLOW))
            print()

    try:
        run_cli()
    except KeyboardInterrupt:
        print("\n  [i] Exiting...")
        sys.exit(0)
    except (PermissionError, OSError) as e:
        print(f"\n  [!] Filesystem error: {e}")
        if sys.platform == "darwin":
            print("  [i] macOS blocked writing inside Antigravity.app.")
            print("  [i] Close Antigravity and re-run with sudo:")
            print("        sudo python3 main.py   (or sudo ./Open_AG_Patcher_macOS)")
            print("  [i] If it still says 'Operation not permitted', check flags:")
            print("        ls -lO /Applications/Antigravity.app/Contents/resources/bin/language_server")
        else:
            print("  [i] No write access — re-run as admin/root and close Antigravity first.")
        sys.exit(1)
    except Exception as e:
        print(f"\n  [!] Unexpected error: {e}")
        print(f"  [i] Please report it: {ISSUES_URL}")
        sys.exit(1)
