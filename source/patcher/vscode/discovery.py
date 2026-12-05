import os
import glob


def _user_home():
    if os.name == "posix":
        from patcher.utils.file import get_posix_invoking_user_home
        home = get_posix_invoking_user_home()
        if home:
            return home
    return os.path.expanduser("~")


def clean_path(raw_path):
    return raw_path.strip().strip('"').strip("'")


def _extension_roots():
    home = _user_home()
    roots = []
    env = os.environ.get("VSCODE_EXTENSIONS")
    if env and os.path.isdir(env):
        roots.append(env)
    roots += [
        os.path.join(home, ".vscode", "extensions"),
        os.path.join(home, ".vscode-insiders", "extensions"),
        os.path.join(home, ".vscode-oss", "extensions"),
        os.path.join(home, ".vscode-server", "extensions"),
        os.path.join(home, ".vscode-server-insiders", "extensions"),
        # Ubuntu Snap / Flatpak VS Code extension locations
        os.path.join(home, "snap", "code", "current", ".vscode", "extensions"),
        os.path.join(home, ".var", "app", "com.visualstudio.code", "data", "vscode", "extensions"),
    ]

    seen = set()
    out = []
    for r in roots:
        key = os.path.normcase(os.path.abspath(r))
        if key not in seen and os.path.isdir(r):
            seen.add(key)
            out.append(r)
    return out


def _find_js_in_ext_dir(ext_dir):
    """Ищет основной JS-файл расширения google.google-antigravity (v1.12+ vscode/extension.js и старый extension.js)."""
    for rel in (
        os.path.join("vscode", "extension.js"),
        "extension.js",
        os.path.join("out", "extension.js"),
    ):
        cand = os.path.join(ext_dir, rel)
        if os.path.isfile(cand):
            return cand
    return ""


def _remote_server_extension_dirs():
    """Возвращает каталоги встроенного расширения agy в удалённых SSH-серверах Antigravity IDE (Linux/POSIX)."""
    home = _user_home()
    candidates = []
    for base_name in (".antigravity-ide-server", ".antigravity-server"):
        base_dir = os.path.join(home, base_name, "bin")
        if os.path.isdir(base_dir):
            candidates += glob.glob(os.path.join(base_dir, "*", "extensions", "agy"))
    return [d for d in candidates if os.path.isdir(d)]


def find_extension_dir():
    candidates = []
    for root in _extension_roots():
        candidates += glob.glob(os.path.join(root, "google.google-antigravity-*"))
    candidates += _remote_server_extension_dirs()

    dirs = [d for d in candidates if os.path.isdir(d) and _find_js_in_ext_dir(d)]
    if not dirs:
        return ""
    dirs.sort(key=lambda d: os.path.getmtime(d), reverse=True)
    return dirs[0]


def find_all_extension_js():
    """Возвращает все найденные файлы extension.js (VS Code + удалённые ~/.antigravity-ide-server), новейший первым."""
    candidates = []
    for root in _extension_roots():
        candidates += glob.glob(os.path.join(root, "google.google-antigravity-*"))
    candidates += _remote_server_extension_dirs()

    files = []
    seen = set()
    for d in candidates:
        if not os.path.isdir(d):
            continue
        js = _find_js_in_ext_dir(d)
        if not js:
            continue
        key = os.path.normcase(os.path.realpath(js))
        if key not in seen:
            seen.add(key)
            files.append(js)

    files.sort(key=lambda p: os.path.getmtime(p), reverse=True)
    return files


def find_extension_js():
    all_js = find_all_extension_js()
    return all_js[0] if all_js else ""


def resolve_extension_path(raw_path):
    if not raw_path:
        return ""
    cleaned = clean_path(raw_path)
    if not cleaned:
        return ""
    resolved = os.path.abspath(os.path.expandvars(os.path.expanduser(cleaned)))

    if os.path.isfile(resolved):
        return resolved

    if os.path.isdir(resolved):
        direct = _find_js_in_ext_dir(resolved)
        if direct:
            return direct

        hits = []
        for pattern in (
            os.path.join(resolved, "google.google-antigravity-*"),
            os.path.join(resolved, "bin", "*", "extensions", "agy"),
            os.path.join(resolved, "extensions", "agy"),
        ):
            for d in glob.glob(pattern):
                if os.path.isdir(d):
                    js = _find_js_in_ext_dir(d)
                    if js:
                        hits.append(js)
        if hits:
            hits.sort(key=lambda p: os.path.getmtime(p), reverse=True)
            return hits[0]

    return ""


def find_gemini_antigravity_binary():
    home = _user_home()
    ext = ".exe" if os.name == "nt" else ""
    for name in ("agy", "antigravity"):
        p = os.path.join(home, ".gemini", "bin", name + ext)
        if os.path.isfile(p):
            return p
    return ""


def describe_gemini_binary_path():
    name = "agy.exe" if os.name == "nt" else "agy"
    return os.path.join("~", ".gemini", "bin", name)
