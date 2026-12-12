"""Manage local DePatch Google Flow extension, browser state, and Chrome log bridge."""

from __future__ import annotations

import json
import os
import shutil
import socket
import subprocess
import sys
import time
from pathlib import Path
from typing import Any

from patcher.utils.admin import get_real_user_home
from patcher.utils.file import fix_posix_permissions

FLOW_DOMAINS = (
    "flow.google.com",
    "aisandbox-pa-webchannel.clients6.google.com",
    "labs.google",
)


def get_bundled_extension_dir() -> Path:
    """Return the path to the bundled Google Flow extension directory."""
    meipass = getattr(sys, "_MEIPASS", None)
    if meipass:
        candidate = Path(meipass) / "patcher" / "flow" / "extension"
        if candidate.is_dir():
            return candidate
    return Path(__file__).resolve().parent / "extension"


def _user_home() -> Path:
    return Path(get_real_user_home())


def _linux_config_root(home: Path) -> Path:
    xdg = os.environ.get("XDG_CONFIG_HOME")
    if os.name == "posix" and hasattr(os, "getuid") and os.getuid() == 0 and os.environ.get("SUDO_USER"):
        if xdg and xdg.startswith("/root"):
            xdg = ""
    return Path(xdg) if xdg else (home / ".config")


def get_installed_extension_dir() -> Path:
    """Return the per-user target directory for the unpacked Google Flow extension."""
    home = _user_home()
    if sys.platform == "win32":
        base = Path(os.environ.get("LOCALAPPDATA") or (home / "AppData" / "Local"))
        return base / "DePatch" / "extensions" / "flowpass"
    if sys.platform == "darwin":
        return home / "Library" / "Application Support" / "DePatch" / "extensions" / "flowpass"
    return _linux_config_root(home) / "depatch" / "extensions" / "flowpass"


def _read_manifest_version(ext_dir: Path) -> str | None:
    manifest = ext_dir / "manifest.json"
    if not manifest.is_file():
        return None
    try:
        data = json.loads(manifest.read_text(encoding="utf-8"))
        ver = data.get("version")
        return str(ver) if ver else None
    except Exception:
        return None


def _chromium_user_data_roots() -> list[tuple[str, Path]]:
    roots: list[tuple[str, Path]] = []
    home = _user_home()
    if sys.platform == "win32":
        local = Path(os.environ.get("LOCALAPPDATA") or (home / "AppData" / "Local"))
        roots.extend([
            ("Chrome", local / "Google" / "Chrome" / "User Data"),
            ("Edge", local / "Microsoft" / "Edge" / "User Data"),
            ("Brave", local / "BraveSoftware" / "Brave-Browser" / "User Data"),
        ])
    elif sys.platform == "darwin":
        support = home / "Library" / "Application Support"
        roots.extend([
            ("Chrome", support / "Google" / "Chrome"),
            ("Edge", support / "Microsoft Edge"),
            ("Brave", support / "BraveSoftware" / "Brave-Browser"),
        ])
    else:
        cfg = _linux_config_root(home)
        roots.extend([
            ("Chrome", cfg / "google-chrome"),
            ("Chromium", cfg / "chromium"),
            ("Edge", cfg / "microsoft-edge"),
            ("Brave", cfg / "BraveSoftware" / "Brave-Browser"),
        ])
    return roots


def _norm_path_str(p: str | Path) -> str:
    try:
        return os.path.normcase(os.path.normpath(str(p)))
    except Exception:
        return str(p).lower()


def get_browser_flow_status(target_dir: Path | None = None) -> dict[str, Any]:
    """Read-only scan of Chromium profiles to check whether the extension is loaded."""
    target = target_dir or get_installed_extension_dir()
    norm_target = _norm_path_str(target)

    for browser_name, root in _chromium_user_data_roots():
        if not root.is_dir():
            continue
        try:
            profiles = [p for p in root.iterdir() if p.is_dir() and (p.name == "Default" or p.name.startswith("Profile "))]
        except OSError:
            continue
        # Prioritize Default profile
        profiles.sort(key=lambda p: (0 if p.name == "Default" else 1, p.name))

        for prof_dir in profiles:
            for pref_name in ("Secure Preferences", "Preferences"):
                pref_file = prof_dir / pref_name
                if not pref_file.is_file():
                    continue
                try:
                    raw = pref_file.read_text(encoding="utf-8", errors="replace")
                    if "flowpass" not in raw.lower() and "depatch" not in raw.lower():
                        continue
                    data = json.loads(raw)
                    settings = (data.get("extensions") or {}).get("settings") or {}
                    for ext_id, info in settings.items():
                        if not isinstance(info, dict):
                            continue
                        ext_path = str(info.get("path") or "")
                        if not ext_path:
                            continue
                        if _norm_path_str(ext_path) == norm_target or ext_path.lower().endswith(("flowpass", "depatch-flow")):
                            disable_reasons = info.get("disable_reasons") or []
                            state_val = info.get("state")
                            enabled = len(disable_reasons) == 0 and (state_val is None or state_val == 1)
                            storage_dir = prof_dir / "Local Extension Settings" / ext_id
                            return {
                                "connected": True,
                                "enabled": enabled,
                                "browser": browser_name,
                                "profile": prof_dir.name,
                                "extension_id": ext_id,
                                "storage_dir": str(storage_dir) if storage_dir.is_dir() else None,
                            }
                except Exception:
                    continue

    return {
        "connected": False,
        "enabled": False,
        "browser": None,
        "profile": None,
        "extension_id": None,
        "storage_dir": None,
    }


def _extract_json_array_at(raw_bytes: bytes, start_pos: int) -> list[dict[str, Any]] | None:
    """Extract and parse a balanced JSON array starting shortly after start_pos."""
    bracket_idx = raw_bytes.find(b"[", start_pos, start_pos + 32)
    if bracket_idx == -1:
        return None
    depth = 0
    in_str = False
    escaped = False
    end_idx = -1
    limit = min(len(raw_bytes), bracket_idx + 65536)
    for i in range(bracket_idx, limit):
        b = raw_bytes[i]
        if in_str:
            if escaped:
                escaped = False
            elif b == 92:  # backslash
                escaped = True
            elif b == 34:  # quote
                in_str = False
            continue
        if b == 34:
            in_str = True
        elif b == 91:  # [
            depth += 1
        elif b == 93:  # ]
            depth -= 1
            if depth == 0:
                end_idx = i + 1
                break
    if end_idx == -1:
        return None
    try:
        parsed = json.loads(raw_bytes[bracket_idx:end_idx].decode("utf-8", errors="replace"))
        if isinstance(parsed, list):
            return [item for item in parsed if isinstance(item, dict)]
    except Exception:
        return None
    return None


def read_chrome_flow_logs(limit: int = 30, target_dir: Path | None = None) -> list[dict[str, Any]]:
    """Read depatchFlowLogs directly from Chrome's LevelDB WAL (*.log) files in read-only mode."""
    browser_st = get_browser_flow_status(target_dir=target_dir)
    storage_str = browser_st.get("storage_dir")
    if not storage_str:
        return []
    storage_dir = Path(storage_str)
    if not storage_dir.is_dir():
        return []

    log_files = sorted(storage_dir.glob("*.log"), key=lambda p: p.stat().st_mtime)
    latest_entries: list[dict[str, Any]] = []
    marker = b"depatchFlowLogs"

    for lf in log_files:
        try:
            raw = lf.read_bytes()
        except OSError:
            continue
        pos = 0
        while True:
            idx = raw.find(marker, pos)
            if idx == -1:
                break
            parsed = _extract_json_array_at(raw, idx + len(marker))
            if parsed is not None:
                latest_entries = parsed
            pos = idx + len(marker)

    if limit and len(latest_entries) > limit:
        return latest_entries[-limit:]
    return latest_entries


def _cursor_path() -> Path:
    try:
        from patcher.core.engine import get_state_dir
        return Path(get_state_dir()) / "flow_log_cursor.json"
    except Exception:
        return _user_home() / ".depatch" / "flow_log_cursor.json"


def sync_chrome_flow_logs(append_fn, target_dir: Path | None = None) -> int:
    """Forward newly recorded Chrome extension events into DePatch's smart log once per event."""
    entries = read_chrome_flow_logs(limit=40, target_dir=target_dir)
    if not entries:
        return 0

    cpath = _cursor_path()
    seen_keys: set[str] = set()
    seen_order: list[str] = []
    try:
        if cpath.is_file():
            cdata = json.loads(cpath.read_text(encoding="utf-8"))
            seen_order = [str(k) for k in (cdata.get("seen") or [])][-200:]
            seen_keys = set(seen_order)
    except Exception:
        pass

    added = 0
    for item in entries:
        ts = int(item.get("ts") or 0)
        code = str(item.get("code") or "EVENT")
        msg = str(item.get("msg") or "").strip()
        if not msg:
            continue
        key = f"{ts}:{code}:{msg}"
        if key in seen_keys:
            continue
        try:
            t_str = time.strftime("%H:%M:%S", time.localtime(ts / 1000.0)) if ts > 0 else "--:--:--"
        except Exception:
            t_str = "--:--:--"
        append_fn(f"[Chrome · Flow {t_str}] {msg}")
        added += 1
        seen_keys.add(key)
        seen_order.append(key)

    if added > 0:
        try:
            cpath.parent.mkdir(parents=True, exist_ok=True)
            cpath.write_text(
                json.dumps({"seen": seen_order[-200:]}, ensure_ascii=False),
                encoding="utf-8",
            )
            fix_posix_permissions(str(cpath))
        except Exception:
            pass
    return added


def get_flow_extension_status(target_dir: Path | None = None) -> dict[str, Any]:
    """Return installation status, version, paths, and live Chrome attachment status."""
    bundled = get_bundled_extension_dir()
    target = target_dir or get_installed_extension_dir()
    bundled_ver = _read_manifest_version(bundled)
    installed_ver = _read_manifest_version(target)
    browser_st = get_browser_flow_status(target)
    return {
        "installed": installed_ver is not None,
        "installed_version": installed_ver,
        "bundled_version": bundled_ver,
        "installed_path": str(target),
        "bundled_path": str(bundled),
        "needs_update": bool(bundled_ver and installed_ver and bundled_ver != installed_ver),
        "browser": browser_st,
    }


def install_flow_extension(target_dir: Path | None = None) -> dict[str, Any]:
    """Copy the bundled Google Flow extension to the user's unpacked extension directory."""
    bundled = get_bundled_extension_dir()
    if not bundled.is_dir() or not (bundled / "manifest.json").is_file():
        raise FileNotFoundError(f"Bundled Flow extension not found at {bundled}")

    target = target_dir or get_installed_extension_dir()
    target.parent.mkdir(parents=True, exist_ok=True)
    if target.exists():
        shutil.rmtree(target)
    shutil.copytree(bundled, target)
    if os.name == "posix":
        fix_posix_permissions(str(target.parent))
        fix_posix_permissions(str(target))
        for root, dirs, files in os.walk(target):
            for d in dirs:
                fix_posix_permissions(os.path.join(root, d))
            for fn in files:
                fix_posix_permissions(os.path.join(root, fn))
    return get_flow_extension_status(target)


def uninstall_flow_extension(target_dir: Path | None = None) -> bool:
    """Remove the unpacked Google Flow extension directory if present."""
    target = target_dir or get_installed_extension_dir()
    if target.exists():
        shutil.rmtree(target)
        return True
    return False


def open_browser_extensions_page(preferred_browser: str | None = None) -> tuple[bool, str]:
    """Open chrome://extensions (or edge://extensions) directly in the user's browser."""
    if sys.platform == "win32":
        pf = Path(os.environ.get("ProgramFiles") or r"C:\Program Files")
        pf86 = Path(os.environ.get("ProgramFiles(x86)") or r"C:\Program Files (x86)")
        local = Path(os.environ.get("LOCALAPPDATA") or (Path.home() / "AppData" / "Local"))
        candidates = [
            ("Chrome", pf / "Google" / "Chrome" / "Application" / "chrome.exe", "chrome://extensions"),
            ("Chrome", pf86 / "Google" / "Chrome" / "Application" / "chrome.exe", "chrome://extensions"),
            ("Chrome", local / "Google" / "Chrome" / "Application" / "chrome.exe", "chrome://extensions"),
            ("Edge", pf86 / "Microsoft" / "Edge" / "Application" / "msedge.exe", "edge://extensions"),
            ("Edge", pf / "Microsoft" / "Edge" / "Application" / "msedge.exe", "edge://extensions"),
            ("Brave", pf / "BraveSoftware" / "Brave-Browser" / "Application" / "brave.exe", "brave://extensions"),
        ]
        if preferred_browser:
            candidates.sort(key=lambda c: 0 if c[0].lower() == preferred_browser.lower() else 1)
        for bname, exe_path, url in candidates:
            if exe_path.is_file():
                try:
                    subprocess.Popen([str(exe_path), url])
                    return True, bname
                except Exception as exc:
                    return False, str(exc)
        return False, "Браузер Chromium (Chrome/Edge/Brave) не найден"

    if sys.platform == "darwin":
        home = _user_home()
        mac_candidates = [
            ("Chrome", Path("/Applications/Google Chrome.app"), "chrome://extensions"),
            ("Chrome", home / "Applications" / "Google Chrome.app", "chrome://extensions"),
            ("Edge", Path("/Applications/Microsoft Edge.app"), "edge://extensions"),
            ("Brave", Path("/Applications/Brave Browser.app"), "brave://extensions"),
            ("Chromium", Path("/Applications/Chromium.app"), "chrome://extensions"),
        ]
        if preferred_browser:
            mac_candidates.sort(key=lambda c: 0 if c[0].lower() == preferred_browser.lower() else 1)
        for bname, app_path, url in mac_candidates:
            if app_path.exists():
                try:
                    subprocess.Popen(["open", "-a", str(app_path), url])
                    return True, bname
                except Exception as exc:
                    return False, str(exc)
        return False, "Браузер Chromium (Chrome/Edge/Brave) не найден"

    for cmd, bname, url in (
        ("google-chrome", "Chrome", "chrome://extensions"),
        ("chromium", "Chromium", "chrome://extensions"),
        ("microsoft-edge", "Edge", "edge://extensions"),
    ):
        found = shutil.which(cmd)
        if found:
            try:
                subprocess.Popen([found, url])
                return True, bname
            except Exception as exc:
                return False, str(exc)
    return False, "Браузер Chromium не найден"


def check_flow_domains(
    domains: tuple[str, ...] = FLOW_DOMAINS,
    timeout: float = 2.5,
) -> list[dict[str, Any]]:
    """Check DNS resolution and TCP:443 reachability for Flow-related domains."""
    results: list[dict[str, Any]] = []
    for domain in domains:
        entry: dict[str, Any] = {"domain": domain, "dns_ok": False, "tcp_443_ok": False, "ip": None, "error": None}
        try:
            infos = socket.getaddrinfo(domain, 443, type=socket.SOCK_STREAM)
            if infos:
                entry["dns_ok"] = True
                entry["ip"] = infos[0][4][0]
            with socket.create_connection((domain, 443), timeout=timeout):
                entry["tcp_443_ok"] = True
        except Exception as exc:
            entry["error"] = str(exc)
        results.append(entry)
    return results
