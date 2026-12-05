import os
import re
import sys
import json
import shutil
import subprocess
import string
from enum import Enum
from patcher.constants import AG_REGISTRY_SUBKEY, MIN_AG_VERSION
from patcher.utils.file import get_posix_invoking_user_home
from patcher.utils.console import ok
from patcher.utils.version import normalize_version_str as _normalize_version_str, parse_version as Version


class VersionStatus(Enum):
    OK = "ok"
    TOO_OLD = "too_old"
    NOT_FOUND = "not_found"
    PARSE_ERROR = "parse_error"


def clean_path(raw_path):
    return raw_path.strip().strip('"').strip("'")


def find_portable_candidates(search_type="ide"):
    """Ищет портативные версии в пользовательских папках и на других дисках."""
    roots = []

    home = ""
    if sys.platform != "win32":
        home = get_posix_invoking_user_home()
    if not home:
        home = os.path.expanduser("~")

    if home and os.path.isdir(home):
        standard_subs = [
            "Downloads", "Загрузки", "downloads", "загрузки",
            "Desktop", "Рабочий стол", "desktop", "рабочий стол",
            "Documents", "Документы", "documents", "документы",
        ]
        for sub in standard_subs:
            p = os.path.join(home, sub)
            if os.path.isdir(p):
                roots.append(p)

    # На Linux/Ubuntu получаем точные XDG-каталоги пользователя
    if sys.platform != "win32" and os.name == "posix":
        sudo_user = os.environ.get("SUDO_USER")
        for folder_type in ("DOWNLOAD", "DESKTOP", "DOCUMENTS"):
            try:
                cmd = ["xdg-user-dir", folder_type]
                if sudo_user:
                    cmd = ["sudo", "-u", sudo_user, "xdg-user-dir", folder_type]
                res = subprocess.run(cmd, capture_output=True, text=True, check=False, timeout=10)
                if res.returncode == 0:
                    path = res.stdout.strip()
                    if path and os.path.isdir(path):
                        roots.append(path)
            except Exception:
                pass

    cwd = os.getcwd()
    if cwd and os.path.isdir(cwd):
        roots.append(cwd)

    if os.name == "nt":
        for letter in string.ascii_uppercase:
            if letter == "C":
                continue
            drive = f"{letter}:\\"
            if os.path.exists(drive):
                roots.append(drive)

    if home and os.path.isdir(home):
        roots.append(home)

    seen = set()
    unique_roots = []
    for r in roots:
        r_abs = os.path.abspath(r)
        if r_abs not in seen:
            seen.add(r_abs)
            unique_roots.append(r_abs)
    roots = unique_roots

    candidates = []
    visited_dirs = 0
    max_dirs = 1500

    prune_dirs = {
        ".git", "node_modules", "AppData", "Application Data", "Library",
        "System Volume Information", "$RECYCLE.BIN", "Windows", "Program Files",
        "Program Files (x86)", "usr", "var", "sys", "proc", "dev", "dist", "build",
        "__pycache__", ".idea", ".vscode", ".cache", "snap",
    }
    prune_lower = {p.lower() for p in prune_dirs}

    for root in roots:
        if not os.path.isdir(root):
            continue
        for dirpath, dirnames, filenames in os.walk(root):
            visited_dirs += 1
            if visited_dirs > max_dirs:
                return candidates

            dirnames[:] = [d for d in dirnames if d.lower() not in prune_lower and not d.startswith(".")]

            try:
                rel = os.path.relpath(dirpath, root)
                depth = 0 if rel == "." else len(rel.replace("\\", "/").split("/"))
            except ValueError:
                depth = 999

            if depth >= 3:
                dirnames[:] = []

            is_match = "antigravity" in dirpath.lower() or dirpath == root or root == cwd

            if is_match:
                if search_type == "ide":
                    for sub in (
                        os.path.join("resources", "app", "out", "main.js"),
                        os.path.join("resources", "app", "main.js"),
                        os.path.join("out", "main.js"),
                        "main.js",
                    ):
                        if os.path.exists(os.path.join(dirpath, sub)):
                            if dirpath not in candidates:
                                candidates.append(dirpath)
                                try:
                                    ok(f"Found portable Antigravity IDE at: {dirpath}")
                                except Exception:
                                    print(f"  [+] Found portable Antigravity IDE at: {dirpath}")
                                break
                elif search_type == "antigravity":
                    if os.path.exists(os.path.join(dirpath, "resources", "app.asar")) or \
                       os.path.exists(os.path.join(dirpath, "resources", "app1.asar")):
                        if dirpath not in candidates:
                            candidates.append(dirpath)
                            try:
                                ok(f"Found portable Antigravity at: {dirpath}")
                            except Exception:
                                print(f"  [+] Found portable Antigravity at: {dirpath}")

    return candidates


def find_install_root():
    candidates = []

    if sys.platform == "darwin":
        home = get_posix_invoking_user_home() or os.path.expanduser("~")
        mac_candidates = [
            "/Applications/Antigravity IDE.app",
            os.path.join(home, "Applications", "Antigravity IDE.app"),
            "/Applications/antigravity ide.app",
            os.path.join(home, "Applications", "antigravity ide.app"),
        ]
        for app in mac_candidates:
            candidates.append(os.path.join(app, "Contents", "Resources", "app"))
    elif os.name == "posix":
        home = get_posix_invoking_user_home() or os.path.expanduser("~")
        # Resolve executable symlink from PATH on Ubuntu/Linux (e.g. /usr/bin/antigravity-ide -> /usr/share/antigravity-ide/...)
        for cmd in ("antigravity-ide", "antigravity"):
            which_path = shutil.which(cmd)
            if which_path:
                real_bin = os.path.realpath(which_path)
                parent = os.path.dirname(real_bin)
                candidates.append(parent)
                candidates.append(os.path.dirname(parent))

        candidates.extend([
            "/usr/share/antigravity-ide",
            "/usr/share/antigravity",
            "/usr/lib/antigravity-ide",
            "/usr/lib/antigravity",
            "/opt/Antigravity IDE",
            "/opt/antigravity-ide",
            "/opt/antigravity ide",
            "/opt/Antigravity IDE/resources/app/out",
            "/opt/Antigravity",
            "/opt/antigravity",
            os.path.join(home, ".local", "share", "antigravity-ide"),
            os.path.join(home, ".local", "share", "Antigravity IDE"),
        ])

    if os.name == "nt":
        local_app_data = os.environ.get("LOCALAPPDATA")
        if local_app_data:
            candidates.append(os.path.join(local_app_data, "Programs", "Antigravity IDE"))
        pf = os.environ.get("PROGRAMFILES")
        if pf:
            candidates.append(os.path.join(pf, "Antigravity IDE"))
        pfx86 = os.environ.get("PROGRAMFILES(X86)")
        if pfx86:
            candidates.append(os.path.join(pfx86, "Antigravity IDE"))

        try:
            import winreg
            for hive in (winreg.HKEY_CURRENT_USER, winreg.HKEY_LOCAL_MACHINE):
                try:
                    with winreg.OpenKey(hive, AG_REGISTRY_SUBKEY) as key:
                        install_loc, _ = winreg.QueryValueEx(key, "InstallLocation")
                        if install_loc and install_loc.strip():
                            candidates.append(install_loc.strip())
                except OSError:
                    pass
        except ImportError:
            pass

    for path in candidates:
        for sub in (
            os.path.join("resources", "app", "out", "main.js"),
            os.path.join("resources", "app", "main.js"),
            os.path.join("out", "main.js"),
            "main.js",
        ):
            if os.path.exists(os.path.join(path, sub)):
                return path

    portable = find_portable_candidates("ide")
    if portable:
        return portable[0]

    return ""


def find_main_js(root):
    if sys.platform == "darwin" and root.lower().endswith(".app") and os.path.isdir(root):
        root = os.path.join(root, "Contents", "Resources", "app")

    for sub in (
        os.path.join("resources", "app", "out", "main.js"),
        os.path.join("resources", "app", "main.js"),
        os.path.join("out", "main.js"),
        "main.js",
    ):
        p = os.path.join(root, sub)
        if os.path.exists(p):
            return p
    return ""


def find_ide_companion_files(main_js_path):
    """Возвращает сопутствующие файлы установки Antigravity IDE v2.8+/v2.9+:
    - builtin_agy_js:     встроенное расширение resources/app/extensions/agy/vscode/extension.js
    - builtin_openssh_js: встроенное расширение SSH Remote (bootstrap-скрипт удалённого сервера)
    - builtin_wsl_js:     встроенное расширение WSL Remote (bootstrap-скрипт WSL-сервера)
    - staged_main_js:     предзагруженное обновление InnoSetup _/resources/app/out/main.js
    - staged_agy_js:      встроенное расширение extensions/agy внутри _/resources/app/
    - staged_openssh_js:  SSH Remote внутри _/resources/app/
    - staged_wsl_js:      WSL Remote внутри _/resources/app/
    """
    result = {
        "builtin_agy_js": "",
        "builtin_openssh_js": "",
        "builtin_wsl_js": "",
        "staged_main_js": "",
        "staged_agy_js": "",
        "staged_openssh_js": "",
        "staged_wsl_js": "",
    }
    if not main_js_path or not os.path.isfile(main_js_path):
        return result

    main_dir = os.path.dirname(os.path.abspath(main_js_path))
    app_dir = os.path.dirname(main_dir) if os.path.basename(main_dir).lower() == "out" else main_dir

    def _fill_ext_paths(root_app, prefix):
        for rel in (
            os.path.join("extensions", "agy", "vscode", "extension.js"),
            os.path.join("extensions", "agy", "extension.js"),
        ):
            cand = os.path.join(root_app, rel)
            if os.path.isfile(cand):
                result[f"{prefix}_agy_js"] = cand
                break
        openssh_cand = os.path.join(root_app, "extensions", "antigravity-remote-openssh", "dist", "extension.js")
        if os.path.isfile(openssh_cand):
            result[f"{prefix}_openssh_js"] = openssh_cand
        wsl_cand = os.path.join(root_app, "extensions", "antigravity-remote-wsl", "dist", "extension.js")
        if os.path.isfile(wsl_cand):
            result[f"{prefix}_wsl_js"] = wsl_cand

    _fill_ext_paths(app_dir, "builtin")

    # Windows InnoSetup (VS Code background updater) распаковывает следующее обновление в <install_root>/_/resources/app/
    res_dir = os.path.dirname(app_dir)
    if os.path.basename(app_dir).lower() == "app" and os.path.basename(res_dir).lower() == "resources":
        install_root = os.path.dirname(res_dir)
        if os.path.basename(install_root) != "_":
            staged_app = os.path.join(install_root, "_", "resources", "app")
            staged_main = os.path.join(staged_app, "out", "main.js")
            if os.path.isfile(staged_main):
                result["staged_main_js"] = staged_main
            if os.path.isdir(staged_app):
                _fill_ext_paths(staged_app, "staged")

    return result


def _read_product_ide_version(main_js_path):
    """Читает реальную версию Antigravity IDE (`ideVersion`, напр. 2.8.0/2.9.0) из product.json."""
    if not main_js_path:
        return ""
    main_dir = os.path.dirname(os.path.abspath(main_js_path))
    for rel in (
        os.path.join(main_dir, "..", "product.json"),
        os.path.join(main_dir, "product.json"),
    ):
        prod = os.path.normpath(rel)
        if os.path.isfile(prod):
            try:
                with open(prod, "r", encoding="utf-8") as f:
                    data = json.load(f)
                ver = str(data.get("ideVersion") or "").strip()
                if ver:
                    return ver
            except Exception:
                pass
    return ""


def get_ag_version(main_js_path):
    """Читает версию Antigravity IDE из реестра Windows, Info.plist на macOS или dpkg/rpm/product.json/package.json на Linux.
    Возвращает (version_str, is_pkg_mgr).
    """
    if sys.platform == "darwin":
        prod_ver = _read_product_ide_version(main_js_path)
        if prod_ver:
            return prod_ver, True
        app_path = ""
        p = os.path.dirname(main_js_path)
        while p and p != os.path.dirname(p):
            if p.endswith(".app"):
                app_path = p
                break
            p = os.path.dirname(p)

        if app_path:
            plist_path = os.path.join(app_path, "Contents", "Info.plist")
            if os.path.exists(plist_path):
                try:
                    import plistlib
                    with open(plist_path, "rb") as f:
                        plist = plistlib.load(f)
                    ver = plist.get("CFBundleShortVersionString", "").strip()
                    if not ver:
                        ver = plist.get("CFBundleVersion", "").strip()
                    if ver:
                        return ver, False
                except Exception:
                    pass

        for rel in (
            os.path.join(os.path.dirname(main_js_path), "..", "package.json"),
            os.path.join(os.path.dirname(main_js_path), "package.json"),
        ):
            pkg = os.path.normpath(rel)
            if os.path.exists(pkg):
                try:
                    with open(pkg, "r", encoding="utf-8") as f:
                        data = json.load(f)
                    ver = data.get("version", "").strip()
                    if ver:
                        return ver, False
                except Exception:
                    pass
        return None, False

    if os.name == "posix":
        pkg_names = ["antigravity-ide", "antigravity-ide-bin", "antigravity-ide-custom", "antigravity"]

        # dpkg-query (Ubuntu / Debian)
        for pkg in pkg_names:
            try:
                result = subprocess.run(
                    ["dpkg-query", "-W", "-f=${Version}", pkg],
                    capture_output=True, text=True, timeout=10,
                )
                if result.returncode == 0:
                    ver = result.stdout.strip()
                    if ver:
                        return ver, True
            except Exception:
                pass

        # rpm (Fedora / RHEL / openSUSE)
        for pkg in pkg_names:
            try:
                result = subprocess.run(
                    ["rpm", "-q", "--queryformat", "%{VERSION}", pkg],
                    capture_output=True, text=True, timeout=10,
                )
                if result.returncode == 0:
                    ver = result.stdout.strip()
                    if ver:
                        return ver, True
            except Exception:
                pass

        # Fallback: product.json (ideVersion) -> package.json (portable / snap / flatpak / AppImage)
        prod_ver = _read_product_ide_version(main_js_path)
        if prod_ver:
            return prod_ver, True

        for rel in (
            os.path.join(os.path.dirname(main_js_path), "..", "package.json"),
            os.path.join(os.path.dirname(main_js_path), "package.json"),
        ):
            pkg = os.path.normpath(rel)
            if os.path.exists(pkg):
                try:
                    with open(pkg, "r", encoding="utf-8") as f:
                        data = json.load(f)
                    ver = data.get("version", "").strip()
                    if ver:
                        return ver, False
                except Exception:
                    pass
        return None, False

    if os.name == "nt":
        try:
            import winreg
            for hive in (winreg.HKEY_CURRENT_USER, winreg.HKEY_LOCAL_MACHINE):
                try:
                    with winreg.OpenKey(hive, AG_REGISTRY_SUBKEY) as key:
                        display_ver, _ = winreg.QueryValueEx(key, "DisplayVersion")
                        if display_ver and display_ver.strip():
                            return display_ver.strip(), True
                except OSError:
                    pass
        except ImportError:
            pass

        prod_ver = _read_product_ide_version(main_js_path)
        if prod_ver:
            return prod_ver, True

    return None, False


def check_ag_version(main_js_path):
    """Проверяет версию Antigravity IDE. Возвращает (VersionStatus, detected_version_str | None)."""
    ver_str, is_pkg_mgr = get_ag_version(main_js_path)

    if ver_str is None:
        return VersionStatus.NOT_FOUND, None

    try:
        detected = Version(_normalize_version_str(ver_str))

        min_ver_str = MIN_AG_VERSION
        if sys.platform == "darwin" and not is_pkg_mgr:
            min_ver_str = "1.107.0"
        elif os.name == "posix" and sys.platform != "darwin" and not is_pkg_mgr:
            min_ver_str = "1.107.0"

        minimum = Version(min_ver_str)
        status = VersionStatus.OK if detected >= minimum else VersionStatus.TOO_OLD
        return status, ver_str
    except Exception:
        return VersionStatus.PARSE_ERROR, ver_str


def parse_version_safe(ver_str):
    if not ver_str:
        return None
    try:
        return Version(_normalize_version_str(ver_str))
    except Exception:
        return None


def resolve_target_path(raw_path):
    if not raw_path:
        return ""
    cleaned = clean_path(raw_path)
    if not cleaned:
        return ""
    expanded = os.path.expandvars(os.path.expanduser(cleaned))
    resolved = os.path.abspath(expanded)

    if os.path.isdir(resolved):
        found = find_main_js(resolved)
        return found if found else resolved
    return resolved
