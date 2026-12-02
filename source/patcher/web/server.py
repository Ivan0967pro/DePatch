import os
import sys
import json
import secrets
import platform
import threading
import webbrowser
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlparse

from patcher.constants import APP_NAME, VERSION, DOWNLOAD_URL
from patcher.utils.admin import is_admin
from patcher.utils.update import (
    REPO_URL,
    RELEASES_URL,
    check_for_updates,
    get_last_update_result,
)
from patcher.core.engine import (
    discover_all,
    set_custom_path,
    patch_target,
    restore_target,
    patch_all,
)
from patcher.core.guard import (
    run_guard_once,
    get_autostart_status,
    install_autostart,
    uninstall_autostart,
    read_guard_logs,
    append_guard_log,
)
from patcher.web.ui import render_index_html


def has_gui_session():
    """Returns True when a desktop browser session is likely available."""
    if os.name == "nt" or sys.platform == "darwin":
        return True
    if os.environ.get("SSH_TTY") and not (os.environ.get("DISPLAY") or os.environ.get("WAYLAND_DISPLAY")):
        return False
    return bool(os.environ.get("DISPLAY") or os.environ.get("WAYLAND_DISPLAY"))


def _os_label():
    if os.name == "nt":
        return f"Windows ({platform.machine() or 'x64'})"
    if sys.platform == "darwin":
        return f"macOS ({platform.machine() or 'arm64'})"
    # Detect Ubuntu / distro pretty name on Linux
    try:
        with open("/etc/os-release", "r", encoding="utf-8") as f:
            for line in f:
                if line.startswith("PRETTY_NAME="):
                    val = line.split("=", 1)[1].strip().strip('"')
                    return f"{val} ({platform.machine()})"
    except Exception:
        pass
    return f"Linux ({platform.machine()})"


def _format_update_state():
    res = get_last_update_result()
    if isinstance(res, tuple) and res[0] == "update_available":
        return {"state": "update_available", "tag": res[1], "url": res[2] or RELEASES_URL}
    if res == "up_to_date":
        return {"state": "up_to_date", "tag": f"v{VERSION}", "url": RELEASES_URL}
    if res == "network_error":
        return {"state": "network_error", "tag": "", "url": RELEASES_URL}
    return {"state": "idle", "tag": "", "url": RELEASES_URL}


def create_server(host="127.0.0.1", port=0):
    token = secrets.token_urlsafe(24)
    shutdown_event = threading.Event()
    activity_lock = threading.Lock()
    activity_log = []

    def log_event(text, level="info"):
        with activity_lock:
            entry = append_guard_log(text)
            activity_log.append({"level": level, "text": entry})
            if len(activity_log) > 120:
                del activity_log[:-120]

    def build_state():
        return {
            "app": {
                "name": APP_NAME,
                "version": VERSION,
                "os": _os_label(),
                "is_admin": bool(is_admin()),
                "repo_url": REPO_URL,
                "releases_url": RELEASES_URL,
                "download_url": DOWNLOAD_URL,
            },
            "targets": discover_all(),
            "guard": get_autostart_status(),
            "update": _format_update_state(),
            "logs": read_guard_logs(limit=60),
        }

    class DePatchHandler(BaseHTTPRequestHandler):
        def log_message(self, format, *args):
            return

        def _send_json(self, code, payload):
            body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
            self.send_response(code)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
            self.wfile.write(body)

        def _send_html(self, html_str):
            body = html_str.encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
            self.wfile.write(body)

        def _check_token(self):
            return self.headers.get("X-DePatch-Token") == token

        def _read_json(self):
            try:
                length = int(self.headers.get("Content-Length", "0"))
            except ValueError:
                length = 0
            if length <= 0 or length > 1024 * 1024:
                return {}
            raw = self.rfile.read(length)
            try:
                data = json.loads(raw.decode("utf-8"))
                return data if isinstance(data, dict) else {}
            except Exception:
                return {}

        def do_GET(self):
            path = urlparse(self.path).path
            if path in ("/", "/index.html"):
                self._send_html(render_index_html(token=token, version=VERSION, repo_url=REPO_URL))
                return
            if path == "/api/state":
                if not self._check_token():
                    self._send_json(403, {"ok": False, "message": "Forbidden"})
                    return
                self._send_json(200, {"ok": True, **build_state()})
                return
            self._send_json(404, {"ok": False, "message": "Not found"})

        def do_POST(self):
            if not self._check_token():
                self._send_json(403, {"ok": False, "message": "Forbidden"})
                return

            path = urlparse(self.path).path
            data = self._read_json()

            if path == "/api/patch":
                target_id = str(data.get("target", ""))
                force = bool(data.get("force", False))
                auto_close = bool(data.get("auto_close", True))
                res = patch_target(target_id, force=force, auto_close=auto_close)
                log_event(f"[PATCH:{target_id}] {res.get('message', '')}", "ok" if res.get("ok") else "err")
                self._send_json(200, {"result": res, **build_state()})
                return

            if path == "/api/restore":
                target_id = str(data.get("target", ""))
                res = restore_target(target_id)
                log_event(f"[RESTORE:{target_id}] {res.get('message', '')}", "ok" if res.get("ok") else "err")
                self._send_json(200, {"result": res, **build_state()})
                return

            if path == "/api/patch-all":
                auto_close = bool(data.get("auto_close", True))
                res = patch_all(auto_close=auto_close)
                log_event(f"[PATCH-ALL] {res.get('message', '')}", "ok" if res.get("ok") else "err")
                self._send_json(200, {"result": res, **build_state()})
                return

            if path == "/api/path":
                target_id = str(data.get("target", ""))
                raw_path = str(data.get("path", ""))
                res = set_custom_path(target_id, raw_path)
                log_event(f"[PATH:{target_id}] {res.get('message', '')}")
                self._send_json(200, {"result": res, **build_state()})
                return

            if path == "/api/guard/install":
                res = install_autostart()
                self._send_json(200, {"result": res, **build_state()})
                return

            if path == "/api/guard/uninstall":
                res = uninstall_autostart()
                self._send_json(200, {"result": res, **build_state()})
                return

            if path == "/api/guard/run-once":
                auto_close = bool(data.get("auto_close", False))
                res = run_guard_once(auto_close=auto_close)
                msg = (
                    f"Восстановлено после обновлений: {len(res['repatched'])}"
                    if res["repatched"]
                    else "Все компоненты защищены, слётов патча нет."
                )
                self._send_json(200, {"result": {"ok": res["ok"], "message": msg, **res}, **build_state()})
                return

            if path == "/api/update-check":
                check_for_updates(silent=True)
                upd = _format_update_state()
                if upd["state"] == "update_available":
                    msg = f"Доступна новая версия DePatch: {upd['tag']}"
                elif upd["state"] == "up_to_date":
                    msg = f"Установлена актуальная версия DePatch v{VERSION}"
                else:
                    msg = "Не удалось связаться с GitHub (проверьте сеть/VPN)."
                self._send_json(200, {"result": {"ok": upd["state"] != "network_error", "message": msg}, **build_state()})
                return

            if path == "/api/shutdown":
                self._send_json(200, {"ok": True, "message": "DePatch Web UI завершает работу."})
                shutdown_event.set()
                threading.Thread(target=self.server.shutdown, daemon=True).start()
                return

            self._send_json(404, {"ok": False, "message": "Unknown endpoint"})

    server = ThreadingHTTPServer((host, port), DePatchHandler)
    server.daemon_threads = True
    return server, token, shutdown_event


def run_web_ui(port=0, open_browser=True, skip_update_check=False):
    """Starts the local DePatch Web UI server and opens it in the user's browser."""
    if not skip_update_check:
        threading.Thread(target=check_for_updates, kwargs={"silent": True}, daemon=True).start()

    server, _token, shutdown_event = create_server("127.0.0.1", port)
    actual_port = server.server_address[1]
    url = f"http://127.0.0.1:{actual_port}/"

    print(f"  [+] {APP_NAME} v{VERSION} Web UI запущен: {url}")
    print("  [i] Нажмите Ctrl+C в этом окне или кнопку «Завершить» в браузере для выхода.")

    if open_browser:
        threading.Timer(0.35, lambda: webbrowser.open(url)).start()

    try:
        server.serve_forever(poll_interval=0.4)
    except KeyboardInterrupt:
        pass
    finally:
        shutdown_event.set()
        server.server_close()
        print("\n  [i] DePatch Web UI остановлен.")
