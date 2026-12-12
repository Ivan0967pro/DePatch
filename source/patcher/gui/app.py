import os
import sys
import ctypes
import platform
import threading
import webbrowser

from patcher.constants import APP_NAME, VERSION
from patcher.utils.admin import get_real_user_home, is_admin, release_single_instance_lock
from patcher.utils.console import ensure_std_streams
from patcher.utils.file import fix_posix_permissions
from patcher.utils.update import (
    REPO_URL,
    RELEASES_URL,
    check_for_updates,
    get_last_update_result,
    get_last_release_info,
    perform_self_update,
    cleanup_stale_update_files,
    notify_windows_shell_icon_refresh,
)
from patcher.core.engine import (
    discover_all,
    get_state_dir,
    load_config,
    get_protected_targets,
    get_auto_launch_enabled,
    set_auto_launch_enabled,
    set_custom_path,
    patch_target,
    restore_target,
    patch_all,
    close_target_app,
    launch_target_app,
    is_target_app_running,
    _clear_ide_v8_caches,
    check_network_diagnostics,
    has_dns_fix_backup,
    repair_network_dns,
    restore_network_dns,
)
from patcher.core.uninstall import perform_full_uninstall
from patcher.core.guard import (
    run_guard_once,
    get_autostart_status,
    install_autostart,
    uninstall_autostart,
    ensure_guard_enabled_by_default,
    read_guard_logs,
    append_guard_log,
)
from patcher.core.diagnostics import (
    clear_diagnostic_logs,
    copy_to_clipboard,
    export_diagnostic_report,
    is_monitor_enabled,
    set_monitor_enabled,
    watch_antigravity_session,
)

# Сдержанная нейтральная палитра без неоновых градиентов и визуального шума
THEME = {
    "bg": "#141416",
    "surface": "#1c1c20",
    "surface_alt": "#111114",
    "surface_hover": "#232329",
    "border": "#2a2a32",
    "border_strong": "#3c3c47",
    "divider": "#23232a",
    "text": "#ededf0",
    "text_sec": "#9c9ca8",
    "text_muted": "#6e6e7a",
    "accent": "#2f6feb",
    "accent_hover": "#3c7bf4",
    "accent_active": "#245bc7",
    "accent_text": "#ffffff",
    "btn_bg": "#24242b",
    "btn_hover": "#2e2e37",
    "btn_active": "#1e1e24",
    "btn_border": "#363642",
    "btn_text": "#e4e4ea",
    "btn_dis_bg": "#19191d",
    "btn_dis_border": "#25252c",
    "btn_dis_text": "#52525d",
    "danger_bg": "#261a1c",
    "danger_hover": "#332023",
    "danger_active": "#1f1517",
    "danger_border": "#572c32",
    "danger_text": "#ee8888",
    "ok": "#34c77b",
    "warn": "#e5a93b",
    "err": "#e55353",
    "dim": "#60606b",
    "tag_bg": "#24242c",
    "tag_text": "#b8b8c4",
    "banner_bg": "#16241d",
    "banner_border": "#27533c",
    "banner_text": "#b7ebd0",
    "warn_banner_bg": "#262014",
    "warn_banner_border": "#6b501d",
    "warn_banner_text": "#f5d796",
}

STATUS_LABELS = {
    "patched": ("Пропатчен", THEME["ok"]),
    "unpatched": ("Требуется патч", THEME["warn"]),
    "locked": ("Файл занят", THEME["warn"]),
    "not_found": ("Не найден", THEME["dim"]),
    "unknown": ("Неизвестная сборка", THEME["err"]),
}


def _post_patch_one_launch(tid, item_name, target_path, res, auto_close, auto_launch):
    """Обрабатывает автозапуск / перезапуск одиночного компонента после патчинга в GUI."""
    if not res.get("ok"):
        return ""
    if tid == "ide":
        if res.get("closed_for_restart"):
            if auto_launch:
                lres = launch_target_app("ide", target_path=target_path, skip_if_running=False)
                if lres.get("launched"):
                    append_guard_log(f"[Автозапуск] Перезапущен {item_name} ({os.path.basename(lres.get('path', ''))}).")
                    return f" {item_name} перезапущен."
                append_guard_log(f"[Автозапуск] Не удалось перезапустить {item_name}: {lres.get('message', '')}")
                return f" {item_name} закрыт (запустите вручную)."
            return f" {item_name} закрыт (запустите заново)."
        if auto_launch:
            if is_target_app_running("ide"):
                if auto_close:
                    close_res = close_target_app("ide", target_path=target_path)
                    was_closed = bool(close_res.get("closed") if isinstance(close_res, dict) else close_res)
                    if was_closed:
                        _clear_ide_v8_caches()
                        lres = launch_target_app("ide", target_path=target_path, skip_if_running=False)
                        if lres.get("launched"):
                            append_guard_log(f"[Автозапуск] Перезапущен {item_name} ({os.path.basename(lres.get('path', ''))}).")
                            return f" {item_name} перезапущен."
                        append_guard_log(f"[Автозапуск] Не удалось перезапустить {item_name}: {lres.get('message', '')}")
                        return f" {item_name} закрыт (запустите вручную)."
                return " Приложение уже запущено — перезапустите его вручную."
            lres = launch_target_app("ide", target_path=target_path, skip_if_running=True)
            if lres.get("launched"):
                append_guard_log(f"[Автозапуск] Запущен {item_name} ({os.path.basename(lres.get('path', ''))}).")
                return f" {item_name} запущен."
            if lres.get("already_running"):
                return " Приложение уже запущено."
        return ""

    if tid == "manager" and (res.get("restart_required") or res.get("ssh_changed")) and is_target_app_running(tid):
        append_guard_log(
            f"[Автозапуск] {item_name} уже открыт — перезапустите Antigravity 2.0 для активации SSH-хоста."
        )
        if "Перезапустите" in str(res.get("message", "")):
            return ""
        return " Перезапустите Antigravity 2.0 для активации SSH-хоста."

    if auto_launch:
        if res.get("hot_swapped") and is_target_app_running(tid):
            append_guard_log(f"[Автозапуск] {item_name} уже открыт — language_server перезапущен автоматически.")
            return " Окно обновится автоматически."
        lres = launch_target_app(tid, target_path=target_path, skip_if_running=True)
        if lres.get("launched"):
            append_guard_log(f"[Автозапуск] Запущен {item_name} ({os.path.basename(lres.get('path', ''))}).")
            return f" {item_name} запущен."
        if lres.get("already_running"):
            return " Приложение уже запущено."
    return ""


def _post_patch_all_launches(res, auto_launch):
    """Обрабатывает автозапуск и перезапуск компонентов после пакетного патчинга («Применить ко всем»)."""
    launched_names = []
    restarted_names = []
    if not auto_launch:
        return launched_names, restarted_names
    for item_res in res.get("results") or []:
        tid = item_res.get("id")
        if not item_res.get("ok") or tid not in ("manager", "ide"):
            continue
        if not item_res.get("changed") and not item_res.get("closed_for_restart"):
            continue
        if tid == "ide" and item_res.get("closed_for_restart"):
            lres = launch_target_app("ide", target_path=item_res.get("path", ""), skip_if_running=False)
            if lres.get("launched"):
                restarted_names.append(item_res["name"])
                append_guard_log(f"[Автозапуск] Перезапущен {item_res['name']} ({os.path.basename(lres.get('path', ''))}).")
            else:
                append_guard_log(f"[Автозапуск] Не удалось перезапустить {item_res['name']}: {lres.get('message', '')}")
            continue
        if tid == "manager" and (item_res.get("restart_required") or item_res.get("ssh_changed")) and is_target_app_running(tid):
            append_guard_log(
                f"[Автозапуск] {item_res['name']} уже открыт — перезапустите Antigravity 2.0 для активации SSH-хоста."
            )
            continue
        if item_res.get("hot_swapped") and is_target_app_running(tid):
            append_guard_log(f"[Автозапуск] {item_res['name']} уже открыт — language_server перезапущен автоматически.")
            continue
        lres = launch_target_app(tid, target_path=item_res.get("path", ""), skip_if_running=True)
        if lres.get("launched"):
            launched_names.append(item_res["name"])
            append_guard_log(f"[Автозапуск] Запущен {item_res['name']}.")
    return launched_names, restarted_names


def _post_guard_once_launches(res, auto_launch):
    """Перезапускает компоненты, закрытые во время ручной проверки Update Guard («Проверить»), если автозапуск включён."""
    restarted_names = []
    if not auto_launch or not isinstance(res, dict):
        return restarted_names
    candidates = list(res.get("repatched") or []) + list(res.get("errors") or [])
    for item_res in candidates:
        if not item_res.get("closed_for_restart"):
            continue
        tid = item_res.get("id") or "ide"
        lres = launch_target_app(tid, target_path=item_res.get("path", ""), skip_if_running=False)
        if lres.get("launched"):
            name = item_res.get("name") or tid
            restarted_names.append(name)
            append_guard_log(f"[Автозапуск] Перезапущен {name} ({os.path.basename(lres.get('path', ''))}).")
        else:
            append_guard_log(f"[Автозапуск] Не удалось перезапустить {item_res.get('name', tid)}: {lres.get('message', '')}")
    return restarted_names


def compute_card_loading_states(target_ids, active_targets, action_label="Обработка", anim_step=0):
    """Вычисляет состояние индикатора загрузки строго для каждой карточки отдельно (без ложного лоадера на соседях)."""
    active = set(active_targets or ())
    dots = "." * ((int(anim_step) % 3) + 1)
    states = {}
    for tid in target_ids:
        if tid in active:
            states[tid] = {
                "loading": True,
                "dots": dots,
                "label": f"{action_label}{dots}",
            }
        else:
            states[tid] = {
                "loading": False,
                "dots": "",
                "label": "",
            }
    return states


def has_gui_support():
    """Возвращает True, если доступен Tkinter и графическая сессия ОС."""
    if os.name != "nt" and sys.platform != "darwin":
        if not (os.environ.get("DISPLAY") or os.environ.get("WAYLAND_DISPLAY")):
            return False
    try:
        import _tkinter  # noqa: F401
        import tkinter  # noqa: F401
        return True
    except Exception:
        return False


def _resource_path(filename):
    """Находит ресурс рядом с исходниками или внутри распакованного PyInstaller бандла."""
    bases = []
    if getattr(sys, "frozen", False) and hasattr(sys, "_MEIPASS"):
        bases.append(sys._MEIPASS)
    bases.append(os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "..")))
    bases.append(os.getcwd())
    for base in bases:
        p = os.path.join(base, filename)
        if os.path.isfile(p):
            return p
    return ""


def _os_label():
    if os.name == "nt":
        arch = platform.machine() or "x64"
        if arch.lower() in ("amd64", "x86_64"):
            arch = "x64"
        return f"Windows {arch}"
    if sys.platform == "darwin":
        return f"macOS ({platform.machine() or 'arm64'})"
    try:
        with open("/etc/os-release", "r", encoding="utf-8") as f:
            for line in f:
                if line.startswith("PRETTY_NAME="):
                    val = line.split("=", 1)[1].strip().strip('"')
                    return f"{val} ({platform.machine()})"
    except Exception:
        pass
    return f"Linux ({platform.machine()})"


def _shorten_path(path, max_len=64):
    """Аккуратно сокращает длинный путь в середине, сохраняя диск/корень и имя файла."""
    if not path or len(path) <= max_len:
        return path
    head_len = max(14, int(max_len * 0.38))
    tail_len = max(20, max_len - head_len - 3)
    return f"{path[:head_len]}...{path[-tail_len:]}"


def _enable_windows_dpi_awareness():
    if os.name != "nt":
        return
    try:
        user32 = ctypes.windll.user32
        user32.SetProcessDpiAwarenessContext.argtypes = [ctypes.c_void_p]
        user32.SetProcessDpiAwarenessContext.restype = ctypes.c_int
        # DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2 = (DPI_AWARENESS_CONTEXT)-4
        if user32.SetProcessDpiAwarenessContext(ctypes.c_void_p(-4)):
            return
    except Exception:
        pass
    try:
        ctypes.windll.shcore.SetProcessDpiAwareness(2)
        return
    except Exception:
        pass
    try:
        ctypes.windll.shcore.SetProcessDpiAwareness(1)
        return
    except Exception:
        pass
    try:
        ctypes.windll.user32.SetProcessDPIAware()
    except Exception:
        pass


def _compute_dpi_scale(root):
    """Определяет коэффициент масштабирования окна с учётом High-DPI на Windows, Linux (X11/Wayland) и macOS."""
    if sys.platform == "darwin":
        # Cocoa Tk масштабирует Retina-окна нативно в логических пунктах
        return 1.0
    dpi_scale = 1.0
    try:
        dpi_scale = float(root.winfo_fpixels("1i")) / 96.0
    except Exception:
        dpi_scale = 1.0

    if os.name == "posix" and dpi_scale <= 1.05:
        for env_var in ("GDK_SCALE", "QT_SCALE_FACTOR"):
            raw = (os.environ.get(env_var) or "").strip()
            if raw:
                try:
                    env_scale = float(raw)
                    if 1.05 < env_scale <= 3.0:
                        dpi_scale = env_scale
                        try:
                            root.tk.call("tk", "scaling", (96.0 * env_scale) / 72.0)
                        except Exception:
                            pass
                        break
                except ValueError:
                    pass
    return max(1.0, min(2.0, dpi_scale))


def _apply_windows_dark_titlebar(root):
    """Включает нативную тёмную рамку окна Windows 10/11 под цвет фона #141416 (64-bit HWND safe)."""
    if os.name != "nt":
        return
    try:
        root.update_idletasks()
        user32 = ctypes.windll.user32
        user32.GetParent.argtypes = [ctypes.c_void_p]
        user32.GetParent.restype = ctypes.c_void_p

        win_id = root.winfo_id()
        hwnd = user32.GetParent(win_id) or win_id

        dwmapi = ctypes.windll.dwmapi
        dwm = dwmapi.DwmSetWindowAttribute
        dwm.argtypes = [ctypes.c_void_p, ctypes.c_uint, ctypes.c_void_p, ctypes.c_uint]
        dwm.restype = ctypes.c_long

        dark = ctypes.c_int(1)
        if dwm(hwnd, 20, ctypes.byref(dark), ctypes.sizeof(dark)) != 0:
            dwm(hwnd, 19, ctypes.byref(dark), ctypes.sizeof(dark))
        # COLORREF = 0x00BBGGRR для #141416
        caption_bg = ctypes.c_int(0x00161414)
        dwm(hwnd, 35, ctypes.byref(caption_bg), ctypes.sizeof(caption_bg))
        caption_fg = ctypes.c_int(0x00F0EDED)
        dwm(hwnd, 36, ctypes.byref(caption_fg), ctypes.sizeof(caption_fg))
        border_col = ctypes.c_int(0x00322A2A)
        dwm(hwnd, 34, ctypes.byref(border_col), ctypes.sizeof(border_col))
    except Exception:
        pass


def _ui_fonts():
    if os.name == "nt":
        sans = "Segoe UI"
        mono = "Consolas"
        return {
            "title": (sans, 14, "bold"),
            "section": (sans, 9, "bold"),
            "card_title": (sans, 10, "bold"),
            "body": (sans, 9),
            "small": (sans, 8),
            "btn": (sans, 9),
            "btn_bold": (sans, 9, "bold"),
            "mono": (mono, 8),
            "log": (mono, 8),
        }
    if sys.platform == "darwin":
        sans = "Helvetica Neue"
        mono = "Menlo"
        return {
            "title": (sans, 15, "bold"),
            "section": (sans, 10, "bold"),
            "card_title": (sans, 12, "bold"),
            "body": (sans, 11),
            "small": (sans, 10),
            "btn": (sans, 11),
            "btn_bold": (sans, 11, "bold"),
            "mono": (mono, 10),
            "log": (mono, 10),
        }
    sans = "DejaVu Sans"
    mono = "DejaVu Sans Mono"
    return {
        "title": (sans, 14, "bold"),
        "section": (sans, 9, "bold"),
        "card_title": (sans, 10, "bold"),
        "body": (sans, 9),
        "small": (sans, 8),
        "btn": (sans, 9),
        "btn_bold": (sans, 9, "bold"),
        "mono": (mono, 8),
        "log": (mono, 8),
    }


def run_gui(skip_update_check=False, _test_hook=None):
    """Запускает нативное десктопное окно DePatch (без браузера)."""
    ensure_std_streams()
    _enable_windows_dpi_awareness()

    import tkinter as tk
    from tkinter import filedialog, messagebox

    if os.name != "nt" and sys.platform != "darwin":
        if not (os.environ.get("DISPLAY") or os.environ.get("WAYLAND_DISPLAY")):
            raise tk.TclError("Графическая сессия X11/Wayland ($DISPLAY / $WAYLAND_DISPLAY) не обнаружена.")

    fonts = _ui_fonts()

    class FlatButton(tk.Frame):
        """Плоская кнопка с чёткой рамкой 1px, hover-состоянием и нативным откликом."""

        def __init__(self, master, text, command=None, variant="secondary", padx=12, pady=5, width=None):
            self._variant = variant
            self._command = command
            self._enabled = True
            self._hovered = False
            self._pressed = False

            super().__init__(master, bd=0, highlightthickness=0, padx=1, pady=1)
            font = fonts["btn_bold"] if variant == "primary" else fonts["btn"]
            lbl_kw = {
                "text": text,
                "font": font,
                "padx": padx,
                "pady": pady,
                "anchor": "center",
            }
            if width is not None:
                lbl_kw["width"] = width
            self._label = tk.Label(self, **lbl_kw)
            self._label.pack(fill="both", expand=True)

            for w in (self, self._label):
                w.bind("<Enter>", self._on_enter)
                w.bind("<Leave>", self._on_leave)
                w.bind("<ButtonPress-1>", self._on_press)
                w.bind("<ButtonRelease-1>", self._on_release)

            self._apply_colors()

        def _palette(self):
            if not self._enabled:
                return THEME["btn_dis_bg"], THEME["btn_dis_border"], THEME["btn_dis_text"]
            if self._variant == "primary":
                bg = THEME["accent_hover"] if self._hovered else THEME["accent"]
                return bg, bg, THEME["accent_text"]
            if self._variant == "danger":
                bg = THEME["danger_hover"] if self._hovered else THEME["danger_bg"]
                return bg, THEME["danger_border"], THEME["danger_text"]
            bg = THEME["btn_hover"] if self._hovered else THEME["btn_bg"]
            return bg, THEME["btn_border"], THEME["btn_text"]

        def _apply_colors(self, pressed=False):
            try:
                bg, border, fg = self._palette()
                if pressed and self._enabled:
                    if self._variant == "primary":
                        bg = THEME["accent_active"]
                        border = bg
                    elif self._variant == "danger":
                        bg = THEME["danger_active"]
                    else:
                        bg = THEME["btn_active"]
                self.configure(bg=border)
                self._label.configure(
                    bg=bg,
                    fg=fg,
                    cursor="hand2" if self._enabled else "arrow",
                )
            except tk.TclError:
                pass

        def set_text(self, text):
            try:
                self._label.configure(text=text)
            except tk.TclError:
                pass

        def set_variant(self, variant):
            self._variant = variant
            try:
                self._label.configure(font=fonts["btn_bold"] if variant == "primary" else fonts["btn"])
            except tk.TclError:
                return
            self._apply_colors()

        def set_enabled(self, enabled):
            self._enabled = bool(enabled)
            if not self._enabled:
                self._hovered = False
                self._pressed = False
            self._apply_colors()

        def _on_enter(self, _e):
            if self._enabled and not self._hovered:
                self._hovered = True
                self._apply_colors(pressed=self._pressed)

        def _on_leave(self, _e):
            if not self._hovered:
                return
            try:
                px = self.winfo_pointerx() - self.winfo_rootx()
                py = self.winfo_pointery() - self.winfo_rooty()
                if 0 <= px < self.winfo_width() and 0 <= py < self.winfo_height():
                    return
            except tk.TclError:
                return
            self._hovered = False
            self._apply_colors(pressed=False)

        def _on_press(self, _e):
            if self._enabled:
                self._pressed = True
                self._apply_colors(pressed=True)

        def _on_release(self, e):
            was_pressed = self._pressed
            self._pressed = False
            if not self._enabled or not was_pressed:
                return
            self._apply_colors(pressed=False)
            try:
                w_target = e.widget
                w, h = w_target.winfo_width(), w_target.winfo_height()
            except tk.TclError:
                return
            if 0 <= e.x <= w and 0 <= e.y <= h and self._command:
                self._command()

    class FlatCheckbox(tk.Frame):
        """Аккуратный плоский чекбокс в тёмной теме без стандартных белых рамок Tk."""

        def __init__(self, master, text, variable, bg=None, on_change=None, can_toggle=None):
            bg = bg or THEME["bg"]
            super().__init__(master, bg=bg, cursor="hand2")
            self._var = variable
            self._bg = bg
            self._on_change = on_change
            self._can_toggle = can_toggle

            self._box = tk.Canvas(self, width=16, height=16, bg=bg, highlightthickness=0, bd=0, cursor="hand2")
            self._box.pack(side="left", padx=(0, 7))
            self._lbl = tk.Label(self, text=text, bg=bg, fg=THEME["text_sec"], font=fonts["body"], cursor="hand2")
            self._lbl.pack(side="left")

            for w in (self, self._box, self._lbl):
                w.bind("<Button-1>", self._toggle)
            self._draw()

        def _toggle(self, _e=None):
            if self._can_toggle is not None and not self._can_toggle():
                return
            try:
                new_val = not self._var.get()
                self._var.set(new_val)
            except tk.TclError:
                return
            self._draw()
            if self._on_change:
                try:
                    self._on_change(bool(new_val))
                except Exception:
                    pass

        def _draw(self):
            try:
                self._box.delete("all")
                checked = bool(self._var.get())
                fill = THEME["accent"] if checked else THEME["surface"]
                outline = THEME["accent"] if checked else THEME["border_strong"]
                self._box.create_rectangle(1, 1, 14, 14, fill=fill, outline=outline, width=1)
                if checked:
                    self._box.create_line(4, 8, 7, 11, fill="#ffffff", width=2)
                    self._box.create_line(7, 11, 12, 4, fill="#ffffff", width=2)
            except tk.TclError:
                pass

    class DePatchWindow:
        def __init__(self):
            self.root = tk.Tk()
            self.root.title(f"{APP_NAME} {VERSION}")
            self.root.configure(bg=THEME["bg"])

            icon_path = _resource_path("icon.ico")
            if icon_path and os.name == "nt":
                try:
                    self.root.iconbitmap(icon_path)
                except Exception:
                    pass

            dpi_scale = _compute_dpi_scale(self.root)

            scr_w = self.root.winfo_screenwidth()
            scr_h = self.root.winfo_screenheight()
            win_w = min(int(790 * dpi_scale), int(scr_w * 0.92))
            win_h = min(int(870 * dpi_scale), int(scr_h * 0.92))
            min_w = min(int(700 * dpi_scale), win_w)
            min_h = min(int(740 * dpi_scale), win_h)
            pos_x = max(0, (scr_w - win_w) // 2)
            pos_y = max(0, (scr_h - win_h) // 2 - 16)
            self.root.geometry(f"{win_w}x{win_h}+{pos_x}+{pos_y}")
            self.root.minsize(min_w, min_h)

            _apply_windows_dark_titlebar(self.root)

            self._closed = False
            self._dialog_open = False
            self._busy = False
            self._state = None
            self._auto_close_var = tk.BooleanVar(value=True)
            self._auto_launch_var = tk.BooleanVar(value=get_auto_launch_enabled())
            self._target_widgets = {}
            self._all_buttons = []
            self._active_targets = set()
            self._active_action_label = "Обработка"
            self._anim_after_id = None
            self._anim_step = 0
            self._updating_self = False
            self._upd_tag = ""
            self._watch_stop = None
            self._watch_thread = None
            self._watch_active = False
            self._log_poll_after_id = None
            self._guard_log_sig = None
            self._last_log_tail = ""

            self._build_ui()
            self.root.protocol("WM_DELETE_WINDOW", self._on_close)
            if _test_hook is None:
                self._post_ui(self._startup_init, delay_ms=40)

        def _build_ui(self):
            # ── Шапка ───────────────────────────────────────────────────────
            header = tk.Frame(self.root, bg=THEME["bg"], padx=20, pady=14)
            header.pack(fill="x")

            h_left = tk.Frame(header, bg=THEME["bg"])
            h_left.pack(side="left", fill="x", expand=True)

            title_row = tk.Frame(h_left, bg=THEME["bg"])
            title_row.pack(anchor="w")
            tk.Label(
                title_row, text=APP_NAME, bg=THEME["bg"], fg=THEME["text"], font=fonts["title"]
            ).pack(side="left")
            tk.Label(
                title_row, text=f"v{VERSION}", bg=THEME["bg"], fg=THEME["text_muted"], font=fonts["body"]
            ).pack(side="left", padx=(8, 0), pady=(3, 0))

            tk.Label(
                h_left,
                text="Снятие региональных ограничений Google Antigravity",
                bg=THEME["bg"],
                fg=THEME["text_sec"],
                font=fonts["body"],
            ).pack(anchor="w", pady=(2, 0))

            h_right = tk.Frame(header, bg=THEME["bg"])
            h_right.pack(side="right", anchor="n")
            admin_txt = "Администратор" if is_admin() else "Обычный пользователь"
            admin_col = THEME["ok"] if is_admin() else THEME["warn"]
            tk.Label(
                h_right, text=_os_label(), bg=THEME["bg"], fg=THEME["text_sec"], font=fonts["small"]
            ).pack(anchor="e")
            tk.Label(
                h_right, text=admin_txt, bg=THEME["bg"], fg=admin_col, font=fonts["small"]
            ).pack(anchor="e", pady=(2, 0))

            self._header_divider = tk.Frame(self.root, bg=THEME["divider"], height=1)
            self._header_divider.pack(fill="x")

            # ── Скрытый баннер обновления (показывается только при новой версии) ─
            self._upd_wrap = tk.Frame(self.root, bg=THEME["bg"], padx=20)
            self._upd_box = tk.Frame(
                self._upd_wrap, bg=THEME["banner_border"], padx=1, pady=1
            )
            self._upd_box.pack(fill="x", pady=(10, 0))
            upd_inner = tk.Frame(self._upd_box, bg=THEME["banner_bg"], padx=12, pady=8)
            upd_inner.pack(fill="x")
            self._upd_label = tk.Label(
                upd_inner, text="", bg=THEME["banner_bg"], fg=THEME["banner_text"], font=fonts["body"]
            )
            self._upd_label.pack(side="left")
            self._upd_url = RELEASES_URL
            self._upd_btn = FlatButton(
                upd_inner, "Обновить", command=self._on_self_update, variant="primary", padx=12, pady=3
            )
            self._upd_btn.pack(side="right")

            # ── Скрытый баннер сбоя DNS (показывается при no such host, ремонт в 1 клик) ─
            self._net_wrap = tk.Frame(self.root, bg=THEME["bg"], padx=20)
            self._net_box = tk.Frame(
                self._net_wrap, bg=THEME["warn_banner_border"], padx=1, pady=1
            )
            self._net_box.pack(fill="x", pady=(8, 0))
            net_inner = tk.Frame(self._net_box, bg=THEME["warn_banner_bg"], padx=12, pady=8)
            net_inner.pack(fill="x")
            self._net_label = tk.Label(
                net_inner,
                text="",
                bg=THEME["warn_banner_bg"],
                fg=THEME["warn_banner_text"],
                font=fonts["body"],
                justify="left",
                anchor="w",
            )
            self._net_label.pack(side="left", fill="x", expand=True, padx=(0, 10))
            self._net_fix_btn = FlatButton(
                net_inner, "Починить DNS", command=self._on_fix_dns, variant="primary", padx=12, pady=3
            )
            self._net_fix_btn.pack(side="right")
            self._all_buttons.append(self._net_fix_btn)

            # ── Нижняя строка состояния (2 компактные строки: статус на всю ширину + ссылки без обрезки) ─
            footer = tk.Frame(self.root, bg=THEME["bg"], padx=20, pady=6)
            footer.pack(side="bottom", fill="x")
            self._footer = footer
            self._footer_divider = tk.Frame(self.root, bg=THEME["divider"], height=1)
            self._footer_divider.pack(side="bottom", fill="x")

            self._status_lbl = tk.Label(
                footer,
                text="Загрузка...",
                bg=THEME["bg"],
                fg=THEME["text_sec"],
                font=fonts["small"],
                anchor="w",
                justify="left",
            )
            self._status_lbl.pack(side="top", fill="x", pady=(0, 3))

            f_links_row = tk.Frame(footer, bg=THEME["bg"])
            f_links_row.pack(side="top", fill="x")
            f_links = tk.Frame(f_links_row, bg=THEME["bg"])
            f_links.pack(side="right")
            self._footer_links = f_links

            def _sync_footer_wrap(event):
                avail = max(240, int(event.width) - 40)
                try:
                    if int(self._status_lbl.cget("wraplength") or 0) != avail:
                        self._status_lbl.configure(wraplength=avail)
                except (tk.TclError, ValueError):
                    pass

            footer.bind("<Configure>", _sync_footer_wrap)

            self._link_restore_dns = tk.Label(
                f_links, text="Вернуть мой DNS", bg=THEME["bg"], fg=THEME["warn"], font=fonts["small"], cursor="hand2"
            )
            self._link_restore_dns.bind("<Button-1>", lambda _e: self._on_restore_dns())
            self._link_restore_dns.bind("<Enter>", lambda _e: self._link_restore_dns.configure(fg=THEME["text"]))
            self._link_restore_dns.bind("<Leave>", lambda _e: self._link_restore_dns.configure(fg=THEME["warn"]))

            self._link_net = tk.Label(
                f_links, text="Проверить сеть", bg=THEME["bg"], fg=THEME["text_sec"], font=fonts["small"], cursor="hand2"
            )
            self._link_net.pack(side="left", padx=(0, 12))
            self._link_net.bind("<Button-1>", lambda _e: self._on_check_network())
            self._link_net.bind("<Enter>", lambda _e: self._link_net.configure(fg=THEME["text"]))
            self._link_net.bind("<Leave>", lambda _e: self._link_net.configure(fg=THEME["text_sec"]))

            self._link_cleanup = tk.Label(
                f_links, text="Очистить следы", bg=THEME["bg"], fg=THEME["text_sec"], font=fonts["small"], cursor="hand2"
            )
            self._link_cleanup.pack(side="left", padx=(0, 12))
            self._link_cleanup.bind("<Button-1>", lambda _e: self._on_cleanup_legacy())
            self._link_cleanup.bind("<Enter>", lambda _e: self._link_cleanup.configure(fg=THEME["text"]))
            self._link_cleanup.bind("<Leave>", lambda _e: self._link_cleanup.configure(fg=THEME["text_sec"]))

            self._link_update = tk.Label(
                f_links, text="Проверить обновления", bg=THEME["bg"], fg=THEME["text_sec"], font=fonts["small"], cursor="hand2"
            )
            self._link_update.pack(side="left", padx=(0, 12))
            self._link_update.bind("<Button-1>", lambda _e: self._on_check_updates())
            self._link_update.bind("<Enter>", lambda _e: self._link_update.configure(fg=THEME["text"]))
            self._link_update.bind("<Leave>", lambda _e: self._link_update.configure(fg=THEME["text_sec"]))

            self._link_uninstall = tk.Label(
                f_links, text="Удалить DePatch", bg=THEME["bg"], fg=THEME["danger_text"], font=fonts["small"], cursor="hand2"
            )
            self._link_uninstall.pack(side="left", padx=(0, 12))
            self._link_uninstall.bind("<Button-1>", lambda _e: self._on_uninstall_depatch())
            self._link_uninstall.bind("<Enter>", lambda _e: self._link_uninstall.configure(fg=THEME["err"]))
            self._link_uninstall.bind("<Leave>", lambda _e: self._link_uninstall.configure(fg=THEME["danger_text"]))

            link_gh = tk.Label(
                f_links, text="GitHub", bg=THEME["bg"], fg=THEME["text_sec"], font=fonts["small"], cursor="hand2"
            )
            link_gh.pack(side="left")
            self._link_gh = link_gh
            link_gh.bind("<Button-1>", lambda _e: webbrowser.open(REPO_URL))
            link_gh.bind("<Enter>", lambda _e: link_gh.configure(fg=THEME["text"]))
            link_gh.bind("<Leave>", lambda _e: link_gh.configure(fg=THEME["text_sec"]))

            # ── Панель общих действий ───────────────────────────────────────
            toolbar = tk.Frame(self.root, bg=THEME["bg"], padx=20)
            toolbar.pack(fill="x", pady=(10, 4))

            self._btn_patch_all = FlatButton(
                toolbar, "Применить ко всем", command=self._on_patch_all, variant="primary", padx=14, pady=5
            )
            self._btn_patch_all.pack(side="left")
            self._all_buttons.append(self._btn_patch_all)

            self._btn_refresh = FlatButton(
                toolbar, "Обновить статус", command=lambda: self._reload_state(toast="Статус обновлён."), variant="secondary", padx=12, pady=5
            )
            self._btn_refresh.pack(side="left", padx=(8, 0))
            self._all_buttons.append(self._btn_refresh)

            opts_row = tk.Frame(self.root, bg=THEME["bg"], padx=20)
            opts_row.pack(fill="x", pady=(2, 6))

            self._chk_autolaunch = FlatCheckbox(
                opts_row,
                "Автозапуск Antigravity после обработки",
                self._auto_launch_var,
                bg=THEME["bg"],
                on_change=set_auto_launch_enabled,
                can_toggle=lambda: not self._updating_self and not self._closed,
            )
            self._chk_autolaunch.pack(side="left", padx=(0, 18))

            self._chk_autoclose = FlatCheckbox(
                opts_row,
                "Закрывать процессы при блокировке файла",
                self._auto_close_var,
                bg=THEME["bg"],
                can_toggle=lambda: not self._updating_self and not self._closed,
            )
            self._chk_autoclose.pack(side="left")

            # ── Основная область ────────────────────────────────────────────
            body = tk.Frame(self.root, bg=THEME["bg"], padx=20)
            body.pack(fill="both", expand=True)

            tk.Label(
                body, text="КОМПОНЕНТЫ", bg=THEME["bg"], fg=THEME["text_muted"], font=fonts["section"]
            ).pack(anchor="w", pady=(0, 5))

            self._targets_frame = tk.Frame(body, bg=THEME["bg"])
            self._targets_frame.pack(fill="x")

            # ── Блок Update Guard ───────────────────────────────────────────
            tk.Label(
                body, text="АВТО-ЗАЩИТА ОТ ОБНОВЛЕНИЙ", bg=THEME["bg"], fg=THEME["text_muted"], font=fonts["section"]
            ).pack(anchor="w", pady=(10, 5))

            guard_border = tk.Frame(body, bg=THEME["border"], padx=1, pady=1)
            guard_border.pack(fill="x")
            guard_card = tk.Frame(guard_border, bg=THEME["surface"], padx=14, pady=8)
            guard_card.pack(fill="x")

            g_top = tk.Frame(guard_card, bg=THEME["surface"])
            g_top.pack(fill="x")

            g_title_left = tk.Frame(g_top, bg=THEME["surface"])
            g_title_left.pack(side="left")
            self._guard_dot = tk.Canvas(
                g_title_left, width=10, height=10, bg=THEME["surface"], highlightthickness=0, bd=0
            )
            self._guard_dot.pack(side="left", padx=(0, 8), pady=(2, 0))
            tk.Label(
                g_title_left,
                text="Update Guard",
                bg=THEME["surface"],
                fg=THEME["text"],
                font=fonts["card_title"],
            ).pack(side="left")
            tk.Label(
                g_title_left,
                text="По запросу",
                bg=THEME["tag_bg"],
                fg=THEME["tag_text"],
                font=fonts["small"],
                padx=6,
                pady=1,
            ).pack(side="left", padx=(8, 0))

            self._guard_status_lbl = tk.Label(
                g_top, text="Проверка...", bg=THEME["surface"], fg=THEME["text_sec"], font=fonts["body"]
            )
            self._guard_status_lbl.pack(side="right")

            g_bottom = tk.Frame(guard_card, bg=THEME["surface"])
            g_bottom.pack(fill="x", pady=(5, 0))

            g_info = tk.Frame(g_bottom, bg=THEME["surface"])
            g_info.pack(side="left", fill="x", expand=True)
            tk.Label(
                g_info,
                text="Автоматически восстанавливает доступ при обновлениях и ведёт умные логи в фоне.",
                bg=THEME["surface"],
                fg=THEME["text_sec"],
                font=fonts["small"],
            ).pack(anchor="w")
            self._guard_method_lbl = tk.Label(
                g_info, text="Режим: ...", bg=THEME["surface"], fg=THEME["text_muted"], font=fonts["small"]
            )
            self._guard_method_lbl.pack(anchor="w", pady=(1, 0))

            g_btns = tk.Frame(g_bottom, bg=THEME["surface"])
            g_btns.pack(side="right", padx=(12, 0))
            self._btn_guard_check = FlatButton(
                g_btns, "Проверить", command=self._on_guard_once, variant="secondary", padx=10, pady=3
            )
            self._btn_guard_check.pack(side="right", padx=(6, 0))
            self._all_buttons.append(self._btn_guard_check)

            self._btn_guard_toggle = FlatButton(
                g_btns, "Отключить", command=self._on_guard_toggle, variant="secondary", padx=10, pady=3
            )
            self._btn_guard_toggle.pack(side="right")
            self._all_buttons.append(self._btn_guard_toggle)

            # ── Блок Google Flow ─────────────────────────────────────────────
            tk.Label(
                body, text="GOOGLE FLOW (FLOW.GOOGLE.COM)", bg=THEME["bg"], fg=THEME["text_muted"], font=fonts["section"]
            ).pack(anchor="w", pady=(10, 5))

            flow_border = tk.Frame(body, bg=THEME["border"], padx=1, pady=1)
            flow_border.pack(fill="x")
            flow_card = tk.Frame(flow_border, bg=THEME["surface"], padx=14, pady=8)
            flow_card.pack(fill="x")

            f_top = tk.Frame(flow_card, bg=THEME["surface"])
            f_top.pack(fill="x")
            f_title_left = tk.Frame(f_top, bg=THEME["surface"])
            f_title_left.pack(side="left")
            tk.Label(
                f_title_left, text="DePatch · Google Flow", bg=THEME["surface"], fg=THEME["text"], font=fonts["card_title"]
            ).pack(side="left")
            tk.Label(
                f_title_left,
                text="Расширение",
                bg=THEME["tag_bg"],
                fg=THEME["tag_text"],
                font=fonts["small"],
                padx=6,
                pady=1,
            ).pack(side="left", padx=(8, 0))
            self._flow_status_lbl = tk.Label(
                f_top, text="...", bg=THEME["surface"], fg=THEME["text_sec"], font=fonts["body"]
            )
            self._flow_status_lbl.pack(side="right")

            f_bottom = tk.Frame(flow_card, bg=THEME["surface"])
            f_bottom.pack(fill="x", pady=(5, 0))
            tk.Label(
                f_bottom,
                text="Снимает региональный блок в Chrome и передаёт логи патча в Умные логи.",
                bg=THEME["surface"],
                fg=THEME["text_sec"],
                font=fonts["small"],
            ).pack(side="left", fill="x", expand=True)

            f_btns = tk.Frame(f_bottom, bg=THEME["surface"])
            f_btns.pack(side="right", padx=(12, 0))
            self._btn_flow_check = FlatButton(
                f_btns, "Сеть", command=self._on_flow_check, variant="secondary", padx=10, pady=3
            )
            self._btn_flow_check.pack(side="right", padx=(6, 0))
            self._all_buttons.append(self._btn_flow_check)

            self._btn_flow_open = FlatButton(
                f_btns, "Открыть Flow", command=self._on_flow_open_site, variant="secondary", padx=10, pady=3
            )
            self._btn_flow_open.pack(side="right", padx=(6, 0))
            self._all_buttons.append(self._btn_flow_open)

            self._btn_flow_install = FlatButton(
                f_btns, "Подключить", command=self._on_flow_install, variant="primary", padx=10, pady=3
            )
            self._btn_flow_install.pack(side="right")
            self._all_buttons.append(self._btn_flow_install)
            self._refresh_flow_status()

            # ── Компактный журнал и умная диагностика ───────────────────────
            log_head = tk.Frame(body, bg=THEME["bg"])
            log_head.pack(fill="x", pady=(10, 4))

            log_title_wrap = tk.Frame(log_head, bg=THEME["bg"])
            log_title_wrap.pack(side="left")
            tk.Label(
                log_title_wrap, text="УМНЫЕ ЛОГИ", bg=THEME["bg"], fg=THEME["text_muted"], font=fonts["section"]
            ).pack(side="left")
            self._log_state_lbl = tk.Label(
                log_title_wrap, text="· активны", bg=THEME["bg"], fg=THEME["ok"], font=fonts["small"]
            )
            self._log_state_lbl.pack(side="left", padx=(6, 0))

            log_btns = tk.Frame(log_head, bg=THEME["bg"])
            log_btns.pack(side="right")

            self._btn_watch = FlatButton(
                log_btns, "Выкл. логи", command=self._on_toggle_watch, variant="secondary", padx=8, pady=2
            )
            self._btn_watch.pack(side="right", padx=(6, 0))

            self._btn_clear_logs = FlatButton(
                log_btns, "Очистить", command=self._on_clear_logs, variant="secondary", padx=8, pady=2
            )
            self._btn_clear_logs.pack(side="right", padx=(6, 0))
            self._all_buttons.append(self._btn_clear_logs)

            self._btn_save_report = FlatButton(
                log_btns, "Сохранить лог...", command=self._on_save_report_as, variant="secondary", padx=9, pady=2
            )
            self._btn_save_report.pack(side="right", padx=(6, 0))
            self._all_buttons.append(self._btn_save_report)

            self._btn_report = FlatButton(
                log_btns, "Копировать отчёт", command=self._on_export_report, variant="secondary", padx=9, pady=2
            )
            self._btn_report.pack(side="right")
            self._all_buttons.append(self._btn_report)

            log_border = tk.Frame(body, bg=THEME["border"], padx=1, pady=1)
            log_border.pack(fill="both", expand=True, pady=(0, 10))
            log_inner = tk.Frame(log_border, bg=THEME["surface_alt"])
            log_inner.pack(fill="both", expand=True)

            self._log_text = tk.Text(
                log_inner,
                height=5,
                bg=THEME["surface_alt"],
                fg=THEME["text_sec"],
                insertbackground=THEME["text"],
                selectbackground=THEME["accent"],
                relief="flat",
                bd=0,
                padx=10,
                pady=6,
                font=fonts["log"],
                wrap="word",
                state="disabled",
            )
            self._log_text.tag_configure("ok", foreground=THEME["ok"])
            self._log_text.tag_configure("warn", foreground=THEME["warn"])
            self._log_text.tag_configure("err", foreground=THEME["err"])
            self._log_text.pack(side="left", fill="both", expand=True)

        def _ui_alive(self):
            if self._closed:
                return False
            try:
                return bool(self.root.winfo_exists())
            except Exception:
                return False

        def _can_start_action(self):
            return self._ui_alive() and not self._busy and not self._updating_self and not self._dialog_open

        def _post_ui(self, fn, delay_ms=0):
            """Безопасно планирует вызов fn() в главном потоке Tk (защита от TclError/RuntimeError при закрытии окна)."""
            if self._closed:
                return None

            def _safe_run():
                if not self._ui_alive():
                    return
                try:
                    fn()
                except tk.TclError:
                    pass

            try:
                return self.root.after(delay_ms, _safe_run)
            except (tk.TclError, RuntimeError):
                return None

        def _set_status(self, text, color=None):
            if not self._ui_alive():
                return
            try:
                self._status_lbl.configure(text=text, fg=color or THEME["text_sec"])
            except tk.TclError:
                pass

        def _stop_busy_anim(self):
            if self._anim_after_id is not None:
                try:
                    self.root.after_cancel(self._anim_after_id)
                except Exception:
                    pass
                self._anim_after_id = None

        def _apply_card_loading_states(self):
            if not self._ui_alive():
                return
            states = compute_card_loading_states(
                list(self._target_widgets.keys()),
                self._active_targets,
                action_label=self._active_action_label,
                anim_step=self._anim_step,
            )
            for tid, row in list(self._target_widgets.items()):
                st = states.get(tid) or {"loading": False, "dots": "", "label": ""}
                try:
                    row["set_loading"](st["loading"], self._active_action_label, st["dots"])
                except tk.TclError:
                    pass

        def _tick_busy_anim(self):
            self._anim_after_id = None
            if not self._ui_alive() or not self._busy or not self._active_targets:
                return
            self._anim_step = (self._anim_step + 1) % 3
            self._apply_card_loading_states()
            self._anim_after_id = self._post_ui(self._tick_busy_anim, delay_ms=320)

        def _restore_controls_idle(self):
            if not self._ui_alive():
                return
            for btn in self._all_buttons:
                btn.set_enabled(True)
            if not self._updating_self:
                self._upd_btn.set_enabled(True)
            self._apply_card_loading_states()

        def _set_busy(self, busy, status_text=None, active_targets=None, action_label="Обработка"):
            self._stop_busy_anim()
            self._busy = busy
            if not self._ui_alive():
                return
            if status_text is not None:
                self._set_status(status_text, THEME["text_sec"])
            for btn in self._all_buttons:
                btn.set_enabled(not busy)
            if not self._updating_self:
                self._upd_btn.set_enabled(not busy)
            if busy:
                self._active_targets = set(active_targets or ())
                self._active_action_label = action_label
                self._anim_step = 0
                self._apply_card_loading_states()
                if self._active_targets:
                    self._anim_after_id = self._post_ui(self._tick_busy_anim, delay_ms=320)
            else:
                self._active_targets = set()
                self._apply_card_loading_states()

        def _run_async(self, status_text, work_fn, done_fn=None, active_targets=None, action_label="Обработка"):
            if self._closed or self._busy:
                return
            self._set_busy(True, status_text, active_targets=active_targets, action_label=action_label)

            def _worker():
                err_exc = None
                result = None
                try:
                    result = work_fn()
                except Exception as e:
                    err_exc = e

                def _finish():
                    self._stop_busy_anim()
                    self._busy = False
                    self._active_targets = set()
                    if not self._ui_alive():
                        return
                    if err_exc is not None:
                        self._updating_self = False
                        append_guard_log(f"[Ошибка GUI] {status_text}: {type(err_exc).__name__}: {err_exc}")
                        self._restore_controls_idle()
                        self._set_status(f"Ошибка: {err_exc}", THEME["err"])
                        return
                    if done_fn:
                        done_fn(result)
                    if not self._updating_self:
                        self._restore_controls_idle()

                self._post_ui(_finish)

            threading.Thread(target=_worker, daemon=True).start()

        def _collect_state(self):
            try:
                from patcher.flow import sync_chrome_flow_logs
                sync_chrome_flow_logs(append_guard_log)
            except Exception:
                pass
            return {
                "targets": discover_all(),
                "guard": get_autostart_status(),
                "protected": get_protected_targets() or [],
                "logs": read_guard_logs(limit=40),
                "custom_paths": load_config().get("paths", {}),
                "update": get_last_update_result(),
                "has_dns_backup": has_dns_fix_backup(),
            }

        def _startup_init(self):
            if not self._ui_alive():
                return

            def _work():
                # 1-я фаза (быстрая): собираем состояние компонентов (с проверенным дисковым кэшем <1 мс)
                return self._collect_state()

            def _bg_housekeeping(_target_paths):
                if self._closed:
                    return
                changed_any = False
                try:
                    # На Windows не ставим автозапуск молча без клика пользователя; обновляем только уже включённый Guard
                    guard_init = ensure_guard_enabled_by_default()
                    if guard_init.get("auto_installed"):
                        changed_any = True
                        self._post_ui(
                            lambda: self._set_status(
                                "Готово. Авто-защита Update Guard обновлена и активна.",
                                THEME["ok"],
                            )
                        )
                        self._post_ui(
                            lambda: self._start_watch(silent=True) if is_monitor_enabled() else None,
                            delay_ms=200,
                        )
                except Exception:
                    pass
                try:
                    if os.environ.get("DEPATCH_RELAUNCH") == "1":
                        notify_windows_shell_icon_refresh()
                    if cleanup_stale_update_files() == 0 and os.environ.get("DEPATCH_RELAUNCH") == "1":
                        import time as _time
                        _time.sleep(0.5)
                        cleanup_stale_update_files()
                except Exception:
                    pass
                if changed_any and not self._closed:
                    self._post_ui(self._refresh_state_quiet)

            def _done(st):
                if not self._ui_alive():
                    return
                self._render_state(st)
                found_cnt = sum(1 for t in st["targets"] if t["found"])
                self._set_status(f"Готово. Найдено компонентов: {found_cnt}.", THEME["text_sec"])
                target_paths = [t.get("path") for t in st["targets"] if t.get("path")]
                threading.Thread(target=_bg_housekeeping, args=(target_paths,), daemon=True).start()
                if not skip_update_check:
                    threading.Thread(target=self._bg_update_check, daemon=True).start()
                threading.Thread(target=self._bg_network_check, daemon=True).start()
                if is_monitor_enabled():
                    self._start_watch(silent=True)
                else:
                    self._sync_watch_ui(active=False)
                self._schedule_log_poll()

            self._run_async("Сканирование компонентов...", _work, _done)

        def _bg_update_check(self):
            try:
                if self._closed:
                    return
                check_for_updates(silent=True)
                res = get_last_update_result()
                self._post_ui(lambda: self._render_update_banner(res))
            except Exception:
                pass

        def _bg_network_check(self):
            try:
                if self._closed:
                    return
                res = check_network_diagnostics(timeout=2.5)
                self._post_ui(lambda: self._render_net_banner(res))
            except Exception:
                pass

        def _render_net_banner(self, net_res):
            if not self._ui_alive():
                return
            if isinstance(net_res, dict) and not net_res.get("ok") and (net_res.get("dns_failed") or net_res.get("loopback_hijack")):
                if net_res.get("loopback_hijack"):
                    hij = ", ".join(net_res.get("loopback_hijack") or [])
                    txt = f"Конфликт прокси/hosts: {hij} (след прошлого патчера)"
                else:
                    failed = ", ".join(net_res.get("dns_failed") or [])
                    if net_res.get("suspected_proxy_dns") or net_res.get("hosts_overrides"):
                        txt = f"Сбой DNS: сторонний DNS/hosts ломает {failed} (модели не загрузятся)"
                    else:
                        txt = f"Ошибка DNS (no such host) для {failed} — модели не загрузятся"
                self._net_label.configure(text=txt)
                self._net_fix_btn.set_enabled(not self._busy)
                anchor = self._upd_wrap if self._upd_wrap.winfo_manager() else self._header_divider
                if not self._net_wrap.winfo_manager():
                    self._net_wrap.pack(fill="x", after=anchor)
            else:
                if self._net_wrap.winfo_manager():
                    self._net_wrap.pack_forget()

        def _sync_dns_restore_link(self, has_backup):
            if not self._ui_alive():
                return
            if has_backup:
                if not self._link_restore_dns.winfo_manager():
                    self._link_restore_dns.pack(side="left", padx=(0, 12), before=self._link_net)
            else:
                if self._link_restore_dns.winfo_manager():
                    self._link_restore_dns.pack_forget()

        def _render_update_banner(self, res):
            if not self._ui_alive() or self._updating_self:
                return
            if isinstance(res, tuple) and res[0] == "update_available":
                _, tag, url = res
                self._upd_tag = tag
                self._upd_url = url or RELEASES_URL
                self._upd_label.configure(text=f"Доступна новая версия DePatch {tag} (текущая v{VERSION})")
                self._upd_btn.set_text("Обновить")
                self._upd_btn.set_enabled(not self._busy)
                if not self._upd_wrap.winfo_manager():
                    self._upd_wrap.pack(fill="x", after=self._header_divider)
            else:
                if self._upd_wrap.winfo_manager():
                    self._upd_wrap.pack_forget()

        def _render_state(self, state):
            if not self._ui_alive():
                return
            self._state = state
            custom_paths = state.get("custom_paths", {})

            # Перестраиваем карточки целей
            for child in self._targets_frame.winfo_children():
                child.destroy()
            self._target_widgets.clear()

            for idx, item in enumerate(state["targets"]):
                self._build_target_row(item, idx, custom_paths)

            # Update Guard
            guard = state["guard"]
            g_enabled = bool(guard.get("enabled"))
            self._guard_dot.delete("all")
            self._guard_dot.create_oval(1, 1, 9, 9, fill=THEME["ok"] if g_enabled else THEME["dim"], outline="")
            self._guard_status_lbl.configure(
                text="Активна" if g_enabled else "Выключена",
                fg=THEME["ok"] if g_enabled else THEME["text_muted"],
            )
            short_names = {
                "manager": "Antigravity 2.0",
                "ide": "IDE",
                "agy": "CLI",
                "vscode": "VS Code",
            }
            prot_names = [short_names.get(tid, tid) for tid in state.get("protected", [])]
            prot_txt = ", ".join(prot_names) if prot_names else "нет (выберите цель выше)"
            self._guard_method_lbl.configure(
                text=f"Режим: {guard.get('method', 'не настроено')}  ·  Под защитой: {prot_txt}"
            )
            if g_enabled:
                self._btn_guard_toggle.set_text("Отключить")
                self._btn_guard_toggle.set_variant("danger")
            else:
                self._btn_guard_toggle.set_text("Включить")
                self._btn_guard_toggle.set_variant("primary")

            # Журнал
            self._render_logs(state.get("logs") or [])

            self._render_update_banner(state.get("update"))
            self._sync_dns_restore_link(bool(state.get("has_dns_backup", False)))

        def _render_logs(self, logs):
            if not self._ui_alive():
                return
            self._log_text.configure(state="normal")
            self._log_text.delete("1.0", "end")
            if not logs:
                self._log_text.insert("end", "Записей пока нет.\n")
            else:
                for ln in logs:
                    tag = None
                    low = ln.lower()
                    if any(
                        w in low
                        for w in (
                            "ошибка",
                            "не удалось",
                            "нет доступа",
                            "заблокирован",
                            "сбой",
                            "отказ по региону",
                            "отказ google api",
                            "недоступен локальный прокси",
                            "обрыв соединения ssh remote",
                            "сигнатура не найдена",
                            "gate signature not matched",
                            "нет python3",
                        )
                    ):
                        tag = "err"
                    elif any(
                        w in low
                        for w in (
                            "критических проблем не обнаружено",
                            "вход успешен",
                            "доступ подтверждён",
                            "чат загружен",
                            "чат активен",
                            "список моделей получен",
                            "ssh-сервер antigravity 2.0 готов",
                            "ssh-сервер antigravity 2.0 пропатчен",
                            "патч depatch активен",
                            "поднят локальный ssh vpn-релей",
                            "успешно",
                            "восстановлен",
                            "актуальны",
                            "включена",
                            "установлена",
                            "в порядке",
                            "очищен",
                            "автозапуск",
                            "самообновление",
                        )
                    ):
                        tag = "ok"
                    elif any(w in low for w in ("обновлени", "предупреждени", "монитор", "диагностик", "перезапустите")):
                        tag = "warn"
                    if tag:
                        self._log_text.insert("end", ln + "\n", (tag,))
                    else:
                        self._log_text.insert("end", ln + "\n")
                self._log_text.see("end")
            self._log_text.configure(state="disabled")

        def _build_target_row(self, item, idx, custom_paths):
            tid = item["id"]
            is_primary = bool(item.get("featured"))
            base_border = THEME["border_strong"] if is_primary else THEME["border"]

            outer = tk.Frame(self._targets_frame, bg=base_border, padx=1, pady=1)
            outer.pack(fill="x", pady=(0 if idx == 0 else 5, 0))
            card = tk.Frame(outer, bg=THEME["surface"], padx=14, pady=7)
            card.pack(fill="x")

            # Верхняя строка: индикатор, имя, версия + статус справа
            top = tk.Frame(card, bg=THEME["surface"])
            top.pack(fill="x")

            left_title = tk.Frame(top, bg=THEME["surface"])
            left_title.pack(side="left")

            st_text, st_col = STATUS_LABELS.get(item["status"], ("Неизвестно", THEME["err"]))
            dot = tk.Canvas(left_title, width=10, height=10, bg=THEME["surface"], highlightthickness=0, bd=0)
            dot.create_oval(1, 1, 9, 9, fill=st_col, outline="")
            dot.pack(side="left", padx=(0, 8), pady=(2, 0))

            tk.Label(
                left_title, text=item["name"], bg=THEME["surface"], fg=THEME["text"], font=fonts["card_title"]
            ).pack(side="left")

            if is_primary:
                tk.Label(
                    left_title,
                    text="Основной",
                    bg=THEME["tag_bg"],
                    fg=THEME["tag_text"],
                    font=fonts["small"],
                    padx=6,
                    pady=1,
                ).pack(side="left", padx=(8, 0))

            if item.get("version"):
                tk.Label(
                    left_title,
                    text=f"v{item['version']}",
                    bg=THEME["surface"],
                    fg=THEME["text_muted"],
                    font=fonts["small"],
                ).pack(side="left", padx=(8, 0))

            status_lbl = tk.Label(
                top, text=st_text, bg=THEME["surface"], fg=st_col, font=fonts["body"]
            )
            status_lbl.pack(side="right")

            # Нижняя строка: путь/размер слева + компактные кнопки справа
            bottom = tk.Frame(card, bg=THEME["surface"])
            bottom.pack(fill="x", pady=(5, 0))

            info_col = tk.Frame(bottom, bg=THEME["surface"])
            info_col.pack(side="left", fill="x", expand=True)

            if item["found"]:
                path_txt = _shorten_path(item["path"], 56)
                meta = f"{path_txt}  ({item['size_human']})"
                path_fg = THEME["text_sec"]
            else:
                meta = "Не обнаружен автоматически"
                path_fg = THEME["text_muted"]

            tk.Label(
                info_col, text=meta, bg=THEME["surface"], fg=path_fg, font=fonts["mono"]
            ).pack(anchor="w")

            if tid == "vscode" and item.get("found") and item.get("extra"):
                ex = item["extra"]
                if ex.get("agy_found"):
                    ast_lbl, _ = STATUS_LABELS.get(ex["agy_status"], ("Неизвестно", THEME["err"]))
                    sub_txt = f"~/.gemini/bin: {ast_lbl} ({ex['agy_size']})"
                else:
                    sub_txt = "Бинарь ~/.gemini/bin не найден"
                tk.Label(
                    info_col, text=sub_txt, bg=THEME["surface"], fg=THEME["text_muted"], font=fonts["small"]
                ).pack(anchor="w", pady=(1, 0))

            btns = tk.Frame(bottom, bg=THEME["surface"])
            btns.pack(side="right", padx=(10, 0))

            has_custom = bool(custom_paths.get(tid))
            btn_reset = None
            if has_custom:
                btn_reset = FlatButton(
                    btns, "Сброс", command=lambda t=tid: self._on_reset_path(t), variant="secondary", padx=8, pady=3
                )
                btn_reset.pack(side="right", padx=(5, 0))

            btn_path = FlatButton(
                btns, "Путь...", command=lambda it=item: self._on_pick_path(it), variant="secondary", padx=9, pady=3
            )
            btn_path.pack(side="right", padx=(5, 0))

            btn_restore = FlatButton(
                btns, "Откатить", command=lambda it=item: self._on_restore_one(it), variant="secondary", padx=9, pady=3
            )
            btn_restore.set_enabled(bool(item.get("has_backup")))
            btn_restore.pack(side="right", padx=(5, 0))

            patch_lbl = "Переприменить" if item["status"] == "patched" else "Пропатчить"
            patch_var = "primary" if (item["found"] and item["status"] != "patched") else "secondary"
            btn_patch = FlatButton(
                btns,
                patch_lbl,
                command=lambda it=item: self._on_patch_one(it),
                variant=patch_var,
                padx=11,
                pady=3,
            )
            btn_patch.set_enabled(bool(item["found"]))
            btn_patch.pack(side="right")

            def _set_row_loading(
                loading,
                action_label="Обработка",
                dots="...",
                it=item,
                out=outer,
                b_col=base_border,
                d_cnv=dot,
                s_lbl=status_lbl,
                s_txt=st_text,
                s_col=st_col,
                bp=btn_patch,
                p_lbl=patch_lbl,
                br=btn_restore,
                bpath=btn_path,
                bres=btn_reset,
            ):
                if loading:
                    # Показываем загрузку ТОЛЬКО на активной карточке (соседние карточки визуально не меняются)
                    out.configure(bg=THEME["accent"])
                    d_cnv.delete("all")
                    d_cnv.create_oval(1, 1, 9, 9, fill=THEME["accent"], outline="")
                    s_lbl.configure(text=f"{action_label}{dots}", fg=THEME["accent"])
                    if action_label == "Откат":
                        br.set_text(f"Откат{dots}")
                        bp.set_text(p_lbl)
                    else:
                        bp.set_text(f"{action_label}{dots}")
                        br.set_text("Откатить")
                    bp.set_enabled(False)
                    br.set_enabled(False)
                    bpath.set_enabled(False)
                    if bres is not None:
                        bres.set_enabled(False)
                else:
                    out.configure(bg=b_col)
                    d_cnv.delete("all")
                    d_cnv.create_oval(1, 1, 9, 9, fill=s_col, outline="")
                    s_lbl.configure(text=s_txt, fg=s_col)
                    bp.set_text(p_lbl)
                    br.set_text("Откатить")
                    bp.set_enabled(bool(it["found"]))
                    br.set_enabled(bool(it.get("has_backup")))
                    bpath.set_enabled(True)
                    if bres is not None:
                        bres.set_enabled(True)

            self._target_widgets[tid] = {"set_loading": _set_row_loading}

        def _reload_state(self, toast=None, toast_color=None):
            if not self._can_start_action():
                return

            def _done(st):
                self._render_state(st)
                if toast:
                    self._set_status(toast, toast_color or THEME["text_sec"])

            self._run_async("Сканирование...", self._collect_state, _done)

        def _on_patch_one(self, item):
            if not self._can_start_action():
                return
            tid = item["id"]
            force = item["status"] == "patched"
            auto_close = bool(self._auto_close_var.get())
            auto_launch = bool(self._auto_launch_var.get())

            def _work():
                res = patch_target(tid, force=force, auto_close=auto_close)
                append_guard_log(f"[{item['name']}] {res.get('message', '')}")
                details = res.get("details") or []
                if details and (not res.get("ok") or res.get("changed")):
                    detail_txt = "; ".join(str(d) for d in details[:6])
                    if len(detail_txt) > 360:
                        detail_txt = detail_txt[:357] + "..."
                    append_guard_log(f"[{item['name']} · детали] {detail_txt}")
                launch_note = _post_patch_one_launch(
                    tid,
                    item["name"],
                    item.get("path", ""),
                    res,
                    auto_close=auto_close,
                    auto_launch=auto_launch,
                )
                auto_rep = None
                if not res.get("ok"):
                    auto_rep = export_diagnostic_report(
                        trigger_reason=f"Ошибка обработки {item['name']}: {res.get('message', '')}",
                        copy_clipboard=False,
                    )
                return res, self._collect_state(), auto_rep, launch_note

            def _done(payload):
                res, st, auto_rep, launch_note = payload
                self._render_state(st)
                if auto_rep is not None:
                    copied = copy_to_clipboard(auto_rep["report_text"], tk_root=self.root)
                    tail = " Отчёт скопирован в буфер (Ctrl+V)." if copied else f" Отчёт сохранён: {os.path.basename(auto_rep['report_path'])}"
                    self._set_status(f"{res.get('message', 'Ошибка.')}{tail}", THEME["err"])
                else:
                    col = THEME["ok"] if res.get("ok") else THEME["err"]
                    self._set_status(f"{res.get('message', 'Готово.')}{launch_note}", col)

            self._run_async(
                f"Обработка {item['name']}...",
                _work,
                _done,
                active_targets={tid},
                action_label="Обработка",
            )

        def _on_restore_one(self, item):
            if not self._can_start_action():
                return
            self._dialog_open = True
            try:
                ok_confirm = messagebox.askyesno(
                    "Откат изменений",
                    f"Восстановить оригинальный файл «{item['name']}» из резервной копии?",
                    parent=self.root,
                )
            except tk.TclError:
                return
            finally:
                self._dialog_open = False
            if not ok_confirm or not self._can_start_action():
                return
            tid = item["id"]

            def _work():
                res = restore_target(tid)
                append_guard_log(f"[Откат: {item['name']}] {res.get('message', '')}")
                return res, self._collect_state()

            def _done(payload):
                res, st = payload
                self._render_state(st)
                col = THEME["ok"] if res.get("ok") else THEME["err"]
                self._set_status(res.get("message", "Откат выполнен."), col)

            self._run_async(
                f"Восстановление {item['name']}...",
                _work,
                _done,
                active_targets={tid},
                action_label="Откат",
            )

        def _on_patch_all(self):
            if not self._can_start_action():
                return
            auto_close = bool(self._auto_close_var.get())
            auto_launch = bool(self._auto_launch_var.get())
            pending_ids = {
                t["id"]
                for t in ((self._state or {}).get("targets") or [])
                if t.get("found") and t.get("status") != "patched"
            }

            def _work():
                res = patch_all(auto_close=auto_close)
                for item_res in res.get("results") or []:
                    if not item_res.get("ok") or item_res.get("changed"):
                        append_guard_log(f"[{item_res.get('name', item_res.get('id', '?'))}] {item_res.get('message', '')}")
                append_guard_log(f"[Все компоненты] {res.get('message', '')}")
                launched_names, restarted_names = _post_patch_all_launches(res, auto_launch=auto_launch)
                auto_rep = None
                if not res.get("ok"):
                    auto_rep = export_diagnostic_report(
                        trigger_reason=f"Ошибка пакетной обработки: {res.get('message', '')}",
                        copy_clipboard=False,
                    )
                return res, self._collect_state(), auto_rep, launched_names, restarted_names

            def _done(payload):
                res, st, auto_rep, launched_names, restarted_names = payload
                self._render_state(st)
                notes = []
                if launched_names:
                    notes.append(f"Запущено: {', '.join(launched_names)}.")
                if restarted_names:
                    notes.append(f"Перезапущено: {', '.join(restarted_names)}.")
                launch_note = (" " + " ".join(notes)) if notes else ""
                if auto_rep is not None:
                    copied = copy_to_clipboard(auto_rep["report_text"], tk_root=self.root)
                    tail = " Умный отчёт скопирован в буфер." if copied else ""
                    self._set_status(f"{res.get('message', 'Есть ошибки.')}{tail}", THEME["warn"])
                else:
                    col = THEME["ok"] if res.get("ok") else THEME["warn"]
                    self._set_status(f"{res.get('message', 'Готово.')}{launch_note}", col)

            self._run_async(
                "Применение ко всем найденным компонентам...",
                _work,
                _done,
                active_targets=pending_ids,
                action_label="Обработка",
            )

        def _on_pick_path(self, item):
            if not self._can_start_action():
                return
            tid = item["id"]
            real_home = get_real_user_home()
            init_dir = os.path.dirname(item["path"]) if item.get("path") else real_home
            ftypes_map = {
                "manager": [("language_server", "language_server*"), ("Все файлы", "*.*")],
                "ide": [("JavaScript (main.js)", "main.js"), ("Все файлы", "*.*")],
                "agy": [("Исполняемый файл agy", "agy*"), ("Все файлы", "*.*")],
                "vscode": [("JavaScript (extension.js)", "extension.js"), ("Все файлы", "*.*")],
            }
            dlg_kwargs = {
                "parent": self.root,
                "title": f"Выберите файл для {item['name']}",
                "initialdir": init_dir if os.path.isdir(init_dir) else real_home,
            }
            # На macOS Finder может делать неактивными бинари без расширения при наличии фильтра filetypes
            if not (sys.platform == "darwin" and tid in ("manager", "agy")):
                dlg_kwargs["filetypes"] = ftypes_map.get(tid, [("Все файлы", "*.*")])
            self._dialog_open = True
            try:
                chosen = filedialog.askopenfilename(**dlg_kwargs)
            except tk.TclError:
                return
            finally:
                self._dialog_open = False
            if not chosen or not self._can_start_action():
                return

            def _work():
                res = set_custom_path(tid, chosen)
                append_guard_log(f"[Путь: {item['name']}] {res.get('message', '')}")
                return res, self._collect_state()

            def _done(payload):
                res, st = payload
                self._render_state(st)
                col = THEME["ok"] if res.get("ok") else THEME["err"]
                self._set_status(res.get("message", ""), col)

            self._run_async("Проверка пути...", _work, _done, active_targets={tid}, action_label="Проверка")

        def _on_reset_path(self, tid):
            if not self._can_start_action():
                return

            def _work():
                res = set_custom_path(tid, "")
                append_guard_log(f"[Путь: {tid}] {res.get('message', 'Автопоиск восстановлен.')}")
                return res, self._collect_state()

            def _done(payload):
                res, st = payload
                self._render_state(st)
                self._set_status(res.get("message", "Автопоиск восстановлен."), THEME["text_sec"])

            self._run_async("Сброс пути...", _work, _done, active_targets={tid}, action_label="Сброс")

        def _on_guard_toggle(self):
            if not self._can_start_action():
                return
            enabled = bool(self._state and self._state.get("guard", {}).get("enabled"))

            def _work():
                res = uninstall_autostart() if enabled else install_autostart()
                return res, self._collect_state()

            def _done(payload):
                res, st = payload
                self._render_state(st)
                col = THEME["ok"] if res.get("ok") else THEME["err"]
                self._set_status(res.get("message", ""), col)

            action_lbl = "Отключение авто-защиты..." if enabled else "Включение авто-защиты..."
            self._run_async(action_lbl, _work, _done)

        def _refresh_flow_status(self):
            try:
                from patcher.flow import get_flow_extension_status
                st = get_flow_extension_status()
                br = st.get("browser") or {}
                if br.get("connected") and br.get("enabled"):
                    bname = br.get("browser") or "Chrome"
                    if st.get("needs_update"):
                        self._flow_status_lbl.configure(
                            text=f"Обнови в {bname} (v{st['installed_version']} → v{st['bundled_version']})",
                            fg=THEME["warn"],
                        )
                        self._btn_flow_install.set_text("Обновить")
                        self._btn_flow_install.set_variant("primary")
                    else:
                        self._flow_status_lbl.configure(
                            text=f"Подключено в {bname} (v{st['installed_version']})", fg=THEME["ok"]
                        )
                        self._btn_flow_install.set_text("Обновить")
                        self._btn_flow_install.set_variant("secondary")
                elif br.get("connected"):
                    bname = br.get("browser") or "Chrome"
                    self._flow_status_lbl.configure(
                        text=f"Выключено в {bname}", fg=THEME["warn"]
                    )
                    self._btn_flow_install.set_text("Подключить")
                    self._btn_flow_install.set_variant("primary")
                elif st["installed"]:
                    self._flow_status_lbl.configure(
                        text=f"Готово (подключи в Chrome · v{st['installed_version']})", fg=THEME["warn"]
                    )
                    self._btn_flow_install.set_text("Подключить")
                    self._btn_flow_install.set_variant("primary")
                else:
                    self._flow_status_lbl.configure(text="Не подключено", fg=THEME["text_sec"])
                    self._btn_flow_install.set_text("Подключить")
                    self._btn_flow_install.set_variant("primary")
            except Exception:
                self._flow_status_lbl.configure(text="Ошибка", fg=THEME["err"])

        def _copy_flow_path(self, ext_path):
            try:
                self.root.clipboard_clear()
                self.root.clipboard_append(ext_path)
                self.root.update_idletasks()
            except Exception:
                pass

        def _show_flow_connect_dialog(self, ext_path):
            dlg = tk.Toplevel(self.root)
            dlg.title("DePatch — Подключение к Chrome")
            dlg.configure(bg=THEME["bg"])
            dlg.resizable(False, False)
            dlg.transient(self.root)
            dlg.grab_set()

            wrap = tk.Frame(dlg, bg=THEME["bg"], padx=20, pady=16)
            wrap.pack(fill="both", expand=True)

            tk.Label(
                wrap,
                text="Как подключить расширение DePatch — Google Flow",
                bg=THEME["bg"],
                fg=THEME["text"],
                font=fonts["card_title"],
            ).pack(anchor="w")

            path_card = tk.Frame(
                wrap,
                bg=THEME["surface"],
                highlightbackground=THEME["border"],
                highlightthickness=1,
                padx=12,
                pady=8,
            )
            path_card.pack(fill="x", pady=(10, 10))

            tk.Label(
                path_card,
                text="Путь к расширению (уже скопирован в буфер обмена):",
                bg=THEME["surface"],
                fg=THEME["text_sec"],
                font=fonts["small"],
            ).pack(anchor="w")

            p_row = tk.Frame(path_card, bg=THEME["surface"])
            p_row.pack(fill="x", pady=(5, 0))
            tk.Label(
                p_row,
                text=ext_path,
                bg=THEME["surface_alt"],
                fg=THEME["ok"],
                font=fonts["small"],
                padx=8,
                pady=4,
            ).pack(side="left", fill="x", expand=True)

            def _copy_dir():
                self._copy_flow_path(ext_path)
                b_copy_dir.set_text("Скопировано!")

            b_copy_dir = FlatButton(
                p_row, "Скопировать путь", command=_copy_dir, variant="primary", padx=12, pady=4
            )
            b_copy_dir.pack(side="right", padx=(10, 0))

            steps_card = tk.Frame(
                wrap,
                bg=THEME["surface"],
                highlightbackground=THEME["border"],
                highlightthickness=1,
                padx=12,
                pady=10,
            )
            steps_card.pack(fill="x")

            paste_key = "Cmd+V" if sys.platform == "darwin" else "Ctrl+V"
            steps_lines = [
                "1. Скопируй путь выше (он уже в буфере обмена).",
                "2. Зайди в Расширения в браузере (⋮ → Расширения → Управление расширениями).",
                "3. Включи «Режим разработчика» (переключатель справа сверху).",
                f"4. Нажми «Загрузить распакованное расширение», вставь путь ({paste_key}) и нажми Enter.",
                "5. В панели расширений появится «DePatch — Google Flow» — нажми на него и открой Flow.",
            ]
            for idx, line in enumerate(steps_lines):
                tk.Label(
                    steps_card,
                    text=line,
                    bg=THEME["surface"],
                    fg=THEME["text"],
                    font=fonts["body"],
                    justify="left",
                    wraplength=580,
                ).pack(anchor="w", pady=(0 if idx == 0 else 4, 0))

            live_lbl = tk.Label(
                wrap,
                text="Ожидание подключения расширения в браузере...",
                bg=THEME["bg"],
                fg=THEME["warn"],
                font=fonts["small"],
            )
            live_lbl.pack(anchor="w", pady=(10, 8))

            btns = tk.Frame(wrap, bg=THEME["bg"])
            btns.pack(fill="x")

            poll_state = {"after_id": None, "closed": False}

            def _poll_attach():
                if poll_state["closed"]:
                    return
                try:
                    from patcher.flow import get_browser_flow_status
                    br = get_browser_flow_status()
                    if br.get("connected"):
                        bname = br.get("browser") or "Chrome"
                        live_lbl.configure(
                            text=f"✓ Расширение подключено в {bname}! Открой его в панели расширений и перейди на flow.google.com.",
                            fg=THEME["ok"],
                        )
                        self._refresh_flow_status()
                except Exception:
                    pass
                if not poll_state["closed"]:
                    poll_state["after_id"] = dlg.after(1000, _poll_attach)

            def _close_dlg():
                poll_state["closed"] = True
                if poll_state["after_id"] is not None:
                    try:
                        dlg.after_cancel(poll_state["after_id"])
                    except Exception:
                        pass
                self._dialog_open = False
                self._refresh_flow_status()
                dlg.destroy()

            b_close = FlatButton(btns, "Готово", command=_close_dlg, variant="secondary", padx=14, pady=4)
            b_close.pack(side="right")

            self._copy_flow_path(ext_path)

            dlg.protocol("WM_DELETE_WINDOW", _close_dlg)
            _apply_windows_dark_titlebar(dlg)
            dlg.update_idletasks()
            dw, dh = 640, 355
            rx = self.root.winfo_rootx()
            ry = self.root.winfo_rooty()
            rw = self.root.winfo_width() or 790
            rh = self.root.winfo_height() or 870
            dlg.geometry(f"{dw}x{dh}+{max(0, rx + (rw - dw) // 2)}+{max(0, ry + (rh - dh) // 2)}")
            self._dialog_open = True
            poll_state["after_id"] = dlg.after(1000, _poll_attach)
            self.root.wait_window(dlg)

        def _on_flow_install(self):
            if not self._can_start_action():
                return
            try:
                from patcher.flow import install_flow_extension
                st = install_flow_extension()
                ext_path = st["installed_path"]
                self._copy_flow_path(ext_path)
                self._refresh_flow_status()
                append_guard_log(f"[DePatch · Flow] Файлы v{st['installed_version']} установлены -> {ext_path}")
                self._render_state(self._collect_state())
                br = st.get("browser") or {}
                if br.get("connected"):
                    bname = br.get("browser") or "Chrome"
                    self._set_status(
                        f"DePatch Flow v{st['installed_version']} обновлён ({bname}). Обнови расширение/вкладку flow.google.com.",
                        THEME["ok"],
                    )
                else:
                    self._set_status("Путь скопирован в буфер — подключи в chrome://extensions.", THEME["ok"])
                    if _test_hook is None:
                        self._show_flow_connect_dialog(ext_path)
            except Exception as exc:
                append_guard_log(f"[DePatch · Flow] Ошибка установки: {exc}")
                self._set_status(f"Ошибка установки Flow: {exc}", THEME["err"])

        def _on_flow_open_site(self):
            try:
                webbrowser.open("https://flow.google.com/")
                append_guard_log("[DePatch · Flow] Открыт https://flow.google.com/")
                self._render_state(self._collect_state())
            except Exception as exc:
                append_guard_log(f"[DePatch · Flow] Не удалось открыть сайт: {exc}")
                self._set_status(f"Ошибка: {exc}", THEME["err"])

        def _on_flow_check(self):
            if not self._can_start_action():
                return

            def _work():
                from patcher.flow import check_flow_domains, sync_chrome_flow_logs
                sync_chrome_flow_logs(append_guard_log)
                results = check_flow_domains()
                for item in results:
                    ok = f"OK ({item['ip']})" if item["tcp_443_ok"] else f"FAIL ({item['error']})"
                    append_guard_log(f"[DePatch · Flow · Сеть] {item['domain']} -> {ok}")
                return results, self._collect_state()

            def _done(payload):
                results, st = payload
                self._render_state(st)
                all_ok = all(r.get("tcp_443_ok") for r in results)
                if all_ok:
                    self._set_status("Все домены Google Flow доступны (DNS + TCP:443 OK).", THEME["ok"])
                else:
                    failed = ", ".join(r["domain"] for r in results if not r.get("tcp_443_ok"))
                    self._set_status(f"Недоступны домены Flow: {failed}", THEME["warn"])

            self._run_async("Проверка доменов Google Flow...", _work, _done)

        def _on_guard_once(self):
            if not self._can_start_action():
                return
            auto_close = bool(self._auto_close_var.get())
            auto_launch = bool(self._auto_launch_var.get())

            def _work():
                res = run_guard_once(auto_close=auto_close)
                restarted_names = _post_guard_once_launches(res, auto_launch=auto_launch)
                return res, self._collect_state(), restarted_names

            def _done(payload):
                res, st, restarted_names = payload
                self._render_state(st)
                restart_tail = f" Перезапущено: {', '.join(restarted_names)}." if restarted_names else ""
                if res.get("repatched"):
                    msg = f"Восстановлено компонентов после обновления: {len(res['repatched'])}.{restart_tail}"
                    col = THEME["ok"]
                elif res.get("ok"):
                    msg = f"Проверка завершена — все компоненты защищены.{restart_tail}"
                    col = THEME["ok"]
                else:
                    msg = f"Проверка завершена с ошибками — см. журнал.{restart_tail}"
                    col = THEME["err"]
                self._set_status(msg, col)

            self._run_async("Проверка файлов Update Guard...", _work, _done)

        def _on_cleanup_legacy(self):
            if not self._can_start_action():
                return
            self._dialog_open = True
            try:
                ok_confirm = messagebox.askyesno(
                    "Очистка следов прошлых патчеров",
                    "DePatch найдёт и безопасно удалит конфликтующие следы прошлых реализаций:\n\n"
                    "•  Старые задачи Планировщика и автозапуск (OpenAGPatcher, EligibilityPatcher и др.)\n"
                    "•  Старые каталоги настроек и ярлыки прошлых патчеров\n"
                    "•  Временные хвосты обновлений и горячей замены\n"
                    "•  Конфликтующие loopback-записи (127.x) googleapis.com в hosts (с бэкапом)\n\n"
                    "Рабочие резервные копии DePatch (.agybak / .bak) останутся нетронутыми.\n"
                    "Выполнить очистку?",
                    parent=self.root,
                )
            except tk.TclError:
                return
            finally:
                self._dialog_open = False
            if not ok_confirm or not self._can_start_action():
                return

            def _work():
                from patcher.core.cleanup import cleanup_legacy_traces
                targets = [t.get("path") for t in ((self._state or {}).get("targets") or []) if t.get("path")]
                res = cleanup_legacy_traces(
                    target_paths=targets,
                    remove_legacy_dirs=True,
                    kill_legacy_processes=True,
                    remove_legacy_autostart=True,
                    clean_loopback_hosts=True,
                )
                for act in res.get("actions") or []:
                    append_guard_log(f"[Очистка] {act}")
                for er in res.get("errors") or []:
                    append_guard_log(f"[Очистка · ошибка] {er}")
                net = check_network_diagnostics(timeout=2.5)
                return res, net, self._collect_state()

            def _done(payload):
                res, net, st = payload
                self._render_state(st)
                self._render_net_banner(net)
                cnt = res.get("count", 0)
                if not res.get("ok"):
                    self._set_status(f"Очистка завершена с предупреждениями (удалено: {cnt}).", THEME["warn"])
                elif cnt > 0:
                    self._set_status(f"Конфликты и следы прошлых патчеров очищены (элементов: {cnt}).", THEME["ok"])
                else:
                    self._set_status("Следов прошлых патчеров и конфликтов не найдено — система чиста.", THEME["ok"])

            self._run_async("Очистка следов прошлых патчеров...", _work, _done)

        def _on_check_network(self):
            if not self._can_start_action():
                return

            def _work():
                res = check_network_diagnostics()
                append_guard_log(f"[Сеть] {res['message']}")
                for line in res.get("details", []):
                    append_guard_log(f"  · {line}")
                auto_rep = None
                if not res.get("ok"):
                    auto_rep = export_diagnostic_report(
                        trigger_reason=f"Сбой диагностики сети: {res['message']}",
                        copy_clipboard=False,
                    )
                return res, self._collect_state(), auto_rep

            def _done(payload):
                res, st, auto_rep = payload
                self._render_state(st)
                self._render_net_banner(res)
                if auto_rep is not None:
                    copied = copy_to_clipboard(auto_rep["report_text"], tk_root=self.root)
                    tail = " Отчёт скопирован в буфер (Ctrl+V)." if copied else ""
                    self._set_status(f"{res['message']}{tail}", THEME["err"])
                else:
                    self._set_status(res["message"], THEME["ok"])

            self._run_async("Проверка DNS и подключения к серверам Google...", _work, _done)

        def _on_fix_dns(self):
            if not self._can_start_action():
                return
            self._dialog_open = True
            try:
                ok_confirm = messagebox.askyesno(
                    "Исправление DNS для Google Antigravity",
                    "DePatch безопасно проверит и исправит сбой DNS:\n\n"
                    "1. Закомментирует конфликтующие строки googleapis.com в hosts (с бэкапом).\n"
                    "2. Очистит системный DNS-кэш (flushdns).\n"
                    "3. При необходимости переключит DNS активного адаптера на 1.1.1.1 / 8.8.8.8.\n\n"
                    "Если проблема не исчезнет — настройки автоматически откатятся назад.\n"
                    "Также в любой момент будет доступна кнопка «Вернуть мой DNS».\n\n"
                    "Продолжить?",
                    parent=self.root,
                )
            except tk.TclError:
                return
            finally:
                self._dialog_open = False
            if not ok_confirm or not self._can_start_action():
                return

            def _work():
                res = repair_network_dns()
                append_guard_log(f"[Сеть · DNS] {res.get('message', '')}")
                for act in res.get("actions") or []:
                    append_guard_log(f"  · {act}")
                return res, self._collect_state()

            def _done(payload):
                res, st = payload
                self._render_state(st)
                if res.get("network"):
                    self._render_net_banner(res["network"])
                col = THEME["ok"] if res.get("ok") else THEME["warn"]
                self._set_status(res.get("message", "Готово."), col)

            self._run_async("Исправление DNS и проверка серверов Google...", _work, _done)

        def _on_restore_dns(self):
            if not self._can_start_action():
                return
            self._dialog_open = True
            try:
                ok_confirm = messagebox.askyesno(
                    "Возврат настроек DNS",
                    "Вернуть прежние настройки DNS адаптера и файла hosts из резервной копии DePatch?",
                    parent=self.root,
                )
            except tk.TclError:
                return
            finally:
                self._dialog_open = False
            if not ok_confirm or not self._can_start_action():
                return

            def _work():
                res = restore_network_dns()
                append_guard_log(f"[Сеть · Откат DNS] {res.get('message', '')}")
                net = check_network_diagnostics(timeout=2.5)
                return res, net, self._collect_state()

            def _done(payload):
                res, net, st = payload
                self._render_state(st)
                self._render_net_banner(net)
                col = THEME["ok"] if res.get("ok") else THEME["err"]
                self._set_status(res.get("message", ""), col)

            self._run_async("Восстановление прежних настроек DNS...", _work, _done)

        def _on_export_report(self):
            if not self._can_start_action():
                return

            def _work():
                rep = export_diagnostic_report(
                    trigger_reason="Ручной запрос из GUI (Умный отчёт)",
                    copy_clipboard=False,
                )
                return rep, self._collect_state()

            def _done(payload):
                rep, st = payload
                self._render_state(st)
                copied = copy_to_clipboard(rep["report_text"], tk_root=self.root)
                sev = rep["analysis"]["severity"]
                col = THEME["err"] if sev == "error" else (THEME["warn"] if sev == "warn" else THEME["ok"])
                parts = []
                if copied:
                    parts.append("скопирован в буфер (Ctrl+V)")
                if rep.get("saved") and rep.get("report_path"):
                    parts.append(f"сохранён: {os.path.basename(rep['report_path'])}")
                tail = " и ".join(parts) if parts else "готов"
                self._set_status(f"{rep['analysis']['summary']} Отчёт {tail}.", col)

            self._run_async("Сбор умной диагностики и логов входа Antigravity...", _work, _done)

        def _on_save_report_as(self):
            if not self._can_start_action():
                return
            import time as _time
            real_home = get_real_user_home()
            init_dir = os.path.join(real_home, "Downloads")
            if not os.path.isdir(init_dir):
                init_dir = real_home
            default_name = f"DePatch_log_{_time.strftime('%Y%m%d_%H%M%S')}.txt"
            self._dialog_open = True
            try:
                dest = filedialog.asksaveasfilename(
                    parent=self.root,
                    title="Сохранить умный лог диагностики DePatch",
                    initialdir=init_dir,
                    initialfile=default_name,
                    defaultextension=".txt",
                    filetypes=[("Текстовый отчёт (*.txt)", "*.txt"), ("Все файлы", "*.*")],
                )
            except tk.TclError:
                return
            finally:
                self._dialog_open = False
            if not dest or not self._can_start_action():
                return

            def _work():
                rep = export_diagnostic_report(
                    trigger_reason="Экспорт лога в файл пользователем (Сохранить лог...)",
                    copy_clipboard=False,
                )
                with open(dest, "w", encoding="utf-8", newline="\n") as f:
                    f.write(rep["report_text"])
                fix_posix_permissions(dest)
                return rep, self._collect_state()

            def _done(payload):
                rep, st = payload
                self._render_state(st)
                copied = copy_to_clipboard(rep["report_text"], tk_root=self.root)
                extra = " и скопирован в буфер (Ctrl+V)" if copied else ""
                self._set_status(f"Умный лог сохранён: {os.path.basename(dest)}{extra}.", THEME["ok"])

            self._run_async("Сохранение умного диагностического лога...", _work, _done)

        def _on_clear_logs(self):
            if not self._can_start_action():
                return

            def _work():
                res = clear_diagnostic_logs(remove_reports=False)
                return res, self._collect_state()

            def _done(payload):
                res, st = payload
                self._render_state(st)
                self._set_status(res.get("message", "Журнал очищен."), THEME["ok"])

            self._run_async("Очистка журнала...", _work, _done)

        def _refresh_state_quiet(self):
            """Тихо обновляет карточки целей в фоне (например, после обновления Antigravity)."""
            if not self._can_start_action():
                return

            def _bg():
                try:
                    if self._closed:
                        return
                    st = self._collect_state()
                    self._post_ui(lambda: self._render_state(st) if self._can_start_action() else None)
                except Exception:
                    pass

            threading.Thread(target=_bg, daemon=True).start()

        def _sync_watch_ui(self, active):
            self._watch_active = bool(active)
            if not self._ui_alive():
                return
            try:
                if self._watch_active:
                    self._log_state_lbl.configure(text="· активны", fg=THEME["ok"])
                    self._btn_watch.set_text("Выкл. логи")
                    self._btn_watch.set_variant("secondary")
                else:
                    self._log_state_lbl.configure(text="· выключены", fg=THEME["text_muted"])
                    self._btn_watch.set_text("Вкл. логи")
                    self._btn_watch.set_variant("secondary")
            except tk.TclError:
                pass

        def _stop_log_poll(self):
            if self._log_poll_after_id is not None:
                try:
                    self.root.after_cancel(self._log_poll_after_id)
                except Exception:
                    pass
                self._log_poll_after_id = None

        def _schedule_log_poll(self):
            self._stop_log_poll()
            if not self._ui_alive():
                return
            self._log_poll_after_id = self._post_ui(self._poll_external_guard_log, delay_ms=1800)

        def _poll_external_guard_log(self):
            """Синхронизирует журнал и карточки GUI, если фоновый Update Guard обновил guard.log."""
            self._log_poll_after_id = None
            if not self._ui_alive():
                return
            try:
                from patcher.flow import get_browser_flow_status, sync_chrome_flow_logs
                synced = sync_chrome_flow_logs(append_guard_log)
                br = get_browser_flow_status()
                br_sig = (bool(br.get("connected")), bool(br.get("enabled")), br.get("browser"))
                if synced > 0 or br_sig != getattr(self, "_last_flow_browser_sig", None):
                    self._last_flow_browser_sig = br_sig
                    self._refresh_flow_status()
            except Exception:
                pass
            try:
                log_path = os.path.join(get_state_dir(), "guard.log")
                sig = None
                if os.path.isfile(log_path):
                    st = os.stat(log_path)
                    sig = (st.st_size, int(st.st_mtime_ns))
                if sig != self._guard_log_sig:
                    self._guard_log_sig = sig
                    logs = read_guard_logs(limit=40)
                    new_tail = logs[-1] if logs else ""
                    if new_tail != self._last_log_tail:
                        self._last_log_tail = new_tail
                        self._render_logs(logs)
                        low_tail = new_tail.lower()
                        if any(
                            k in low_tail
                            for k in (
                                "авто-восстановление",
                                "горячая замена",
                                "обновился",
                                "доступ подтверждён",
                                "успешно пропатчен",
                            )
                        ):
                            self._refresh_state_quiet()
            except Exception:
                pass
            if _test_hook is None and self._ui_alive():
                self._log_poll_after_id = self._post_ui(self._poll_external_guard_log, delay_ms=1800)

        def _start_watch(self, silent=False):
            if not self._ui_alive():
                return
            if (
                self._watch_active
                and self._watch_stop is not None
                and not self._watch_stop.is_set()
                and self._watch_thread is not None
                and self._watch_thread.is_alive()
            ):
                self._sync_watch_ui(True)
                return

            prev_stop = self._watch_stop
            prev_thread = self._watch_thread
            if prev_stop is not None:
                prev_stop.set()

            stop_ev = threading.Event()
            self._watch_stop = stop_ev
            self._sync_watch_ui(True)
            if not silent:
                self._set_status("Умные логи включены — отслеживаю запуск и вход Antigravity.", THEME["ok"])

            def _on_event(ev):
                if stop_ev.is_set() or self._closed:
                    return

                def _ui():
                    if stop_ev.is_set() or not self._watch_active:
                        return
                    logs = read_guard_logs(limit=40)
                    self._last_log_tail = logs[-1] if logs else ""
                    self._render_logs(logs)
                    col = THEME["err"] if ev["kind"] == "error" else (THEME["warn"] if ev["kind"] == "update" else THEME["ok"])
                    self._set_status(f"[{ev['source']}] {ev['title']}", col)
                    if ev["kind"] == "update" or ev["title"] in (
                        "Старт Antigravity 2.0",
                        "Перезапуск language_server после горячей замены",
                        "Доступ подтверждён (get_auth_status valid=true)",
                        "Вход успешен (Auth succeeded)",
                    ):
                        self._refresh_state_quiet()
                    elif ev["kind"] == "error" and "dns" in ev["title"].lower():
                        threading.Thread(target=self._bg_network_check, daemon=True).start()

                self._post_ui(_ui)

            def _on_error_report(rep, ev):
                if stop_ev.is_set() or self._closed:
                    return

                def _ui():
                    if stop_ev.is_set() or not self._watch_active:
                        return
                    copied = copy_to_clipboard(rep["report_text"], tk_root=self.root)
                    self._render_logs(read_guard_logs(limit=40))
                    tail = "скопирован в буфер (Ctrl+V)" if copied else "сохранён в ~/.depatch/reports/"
                    self._set_status(
                        f"Поймана проблема ({ev['source']}) — отчёт автоматически {tail}!",
                        THEME["err"],
                    )

                self._post_ui(_ui)

            def _runner():
                # Дожидаемся освобождения monitor.lock предыдущим потоком при быстром Выкл -> Вкл без блокировки UI
                if prev_thread is not None and prev_thread.is_alive():
                    try:
                        prev_thread.join(timeout=1.5)
                    except Exception:
                        pass
                if stop_ev.is_set() or self._closed:
                    return
                try:
                    watch_antigravity_session(
                        on_event=_on_event,
                        on_error_report=_on_error_report,
                        stop_event=stop_ev,
                        poll_interval=0.5,
                        use_lock=True,
                        quiet_lifecycle=True,
                        auto_copy_clipboard=False,
                    )
                except Exception:
                    pass

            self._watch_thread = threading.Thread(target=_runner, daemon=True)
            self._watch_thread.start()

        def _on_toggle_watch(self):
            if not self._ui_alive() or self._updating_self:
                return
            if self._watch_active:
                set_monitor_enabled(False)
                if self._watch_stop is not None:
                    self._watch_stop.set()
                self._sync_watch_ui(False)
                self._set_status("Умные логи отключены (локальные файлы не отслеживаются).", THEME["text_sec"])
                return

            set_monitor_enabled(True)
            self._start_watch(silent=False)

        def _on_close(self):
            self._closed = True
            self._stop_busy_anim()
            self._stop_log_poll()
            if self._watch_stop is not None:
                self._watch_stop.set()
            try:
                self.root.destroy()
            except Exception:
                pass

        def _exit_for_restart(self):
            self._closed = True
            self._stop_busy_anim()
            self._stop_log_poll()
            if self._watch_stop is not None:
                self._watch_stop.set()
            try:
                self.root.quit()
                self.root.destroy()
            except Exception:
                pass
            release_single_instance_lock("DePatch_GUI")
            os._exit(0)

        def _open_uninstall_dialog(self, _modal=True):
            """Создаёт и отображает тёмное модальное окно подтверждения полного удаления DePatch."""
            dlg = tk.Toplevel(self.root)
            dlg.title(f"Удаление {APP_NAME}")
            dlg.configure(bg=THEME["bg"])
            dlg.resizable(False, False)
            dlg.transient(self.root)
            _apply_windows_dark_titlebar(dlg)

            restore_targets_var = tk.BooleanVar(value=False)
            has_dns_bak = has_dns_fix_backup()
            restore_dns_var = tk.BooleanVar(value=has_dns_bak)

            wrap = tk.Frame(dlg, bg=THEME["bg"], padx=20, pady=16)
            wrap.pack(fill="both", expand=True)

            tk.Label(
                wrap,
                text="Полностью удалить DePatch?",
                bg=THEME["bg"],
                fg=THEME["text"],
                font=fonts["title"],
            ).pack(anchor="w")

            tk.Label(
                wrap,
                text="Будут безопасно остановлены и удалены с этого устройства:",
                bg=THEME["bg"],
                fg=THEME["text_sec"],
                font=fonts["body"],
            ).pack(anchor="w", pady=(6, 8))

            bullets = (
                "•  Фоновый сервис Update Guard (Планировщик / автозапуск)\n"
                "•  Ярлыки на Рабочем столе и в меню Пуск / Приложениях\n"
                "•  Папка настроек, журналов и отчётов (~/.depatch)\n"
                "•  Исполняемые файлы и копии DePatch"
            )
            box_border = tk.Frame(wrap, bg=THEME["border"], padx=1, pady=1)
            box_border.pack(fill="x", pady=(0, 12))
            box = tk.Frame(box_border, bg=THEME["surface"], padx=12, pady=10)
            box.pack(fill="x")
            tk.Label(
                box,
                text=bullets,
                bg=THEME["surface"],
                fg=THEME["text_sec"],
                font=fonts["body"],
                justify="left",
                anchor="w",
            ).pack(anchor="w")

            chk_targets = FlatCheckbox(
                wrap,
                "Откатить изменения Google Antigravity из резервных копий",
                restore_targets_var,
                bg=THEME["bg"],
            )
            chk_targets.pack(anchor="w", pady=(0, 6))

            chk_dns = None
            if has_dns_bak:
                chk_dns = FlatCheckbox(
                    wrap,
                    "Вернуть прежние настройки DNS / hosts из бэкапа DePatch",
                    restore_dns_var,
                    bg=THEME["bg"],
                )
                chk_dns.pack(anchor="w", pady=(0, 6))

            tk.Label(
                wrap,
                text="Действие необратимо. Приложение закроется сразу после удаления.",
                bg=THEME["bg"],
                fg=THEME["warn"],
                font=fonts["small"],
            ).pack(anchor="w", pady=(4, 14))

            confirmed = {"yes": False}

            def _cancel():
                dlg.destroy()

            def _confirm():
                confirmed["yes"] = True
                dlg.destroy()

            btn_row = tk.Frame(wrap, bg=THEME["bg"])
            btn_row.pack(fill="x")

            btn_del = FlatButton(
                btn_row, "Удалить полностью", command=_confirm, variant="danger", padx=14, pady=5
            )
            btn_del.pack(side="right")

            btn_cancel = FlatButton(
                btn_row, "Отмена", command=_cancel, variant="secondary", padx=14, pady=5
            )
            btn_cancel.pack(side="right", padx=(0, 8))

            dlg.protocol("WM_DELETE_WINDOW", _cancel)
            dlg.bind("<Escape>", lambda _e: _cancel())

            dlg.update_idletasks()
            dw = max(470, dlg.winfo_reqwidth())
            dh = dlg.winfo_reqheight()
            rx = self.root.winfo_rootx()
            ry = self.root.winfo_rooty()
            rw = self.root.winfo_width() or 780
            rh = self.root.winfo_height() or 760
            px = max(0, rx + (rw - dw) // 2)
            py = max(0, ry + (rh - dh) // 2)
            dlg.geometry(f"{dw}x{dh}+{px}+{py}")

            if not _modal:
                return {
                    "dialog": dlg,
                    "restore_targets_var": restore_targets_var,
                    "restore_dns_var": restore_dns_var,
                    "chk_targets": chk_targets,
                    "chk_dns": chk_dns,
                }

            dlg.grab_set()
            dlg.focus_force()
            self.root.wait_window(dlg)
            return {
                "confirmed": confirmed["yes"],
                "restore_targets": bool(restore_targets_var.get()),
                "restore_dns": bool(restore_dns_var.get()) if has_dns_bak else False,
            }

        def _on_uninstall_depatch(self):
            if not self._can_start_action():
                return
            self._dialog_open = True
            try:
                choice = self._open_uninstall_dialog(_modal=True)
            except tk.TclError:
                return
            finally:
                self._dialog_open = False
            if not choice.get("confirmed") or not self._can_start_action():
                return

            self._stop_log_poll()
            if self._watch_stop is not None:
                self._watch_stop.set()

            restore_targets = bool(choice.get("restore_targets"))
            restore_dns = bool(choice.get("restore_dns"))

            watch_thread = self._watch_thread

            def _work():
                if watch_thread is not None and watch_thread.is_alive():
                    try:
                        watch_thread.join(timeout=2.0)
                    except Exception:
                        pass
                return perform_full_uninstall(
                    restore_targets=restore_targets,
                    restore_dns=restore_dns,
                )

            def _done(res):
                msg = res.get("message", "DePatch удалён.")
                self._set_status(msg, THEME["ok"] if res.get("ok") else THEME["err"])
                if res.get("ok") and res.get("exit_required"):
                    self._post_ui(self._exit_for_restart, delay_ms=250)

            self._run_async("Полное удаление DePatch...", _work, _done, active_targets=set())

        def _on_self_update(self):
            if not self._can_start_action():
                return
            self._updating_self = True
            tag = self._upd_tag or "новую версию"
            self._upd_btn.set_text("Обновление...")
            self._upd_btn.set_enabled(False)
            self._upd_label.configure(text=f"Загрузка обновления DePatch {tag} с GitHub...")

            def _on_progress(downloaded, total):
                if self._closed:
                    return

                def _ui():
                    if total and total > 0:
                        pct = min(100, int(downloaded * 100 / total))
                        dl_mb = downloaded / (1024 * 1024)
                        tot_mb = total / (1024 * 1024)
                        msg = f"Скачивание DePatch {tag}: {pct}% ({dl_mb:.1f} / {tot_mb:.1f} МБ)"
                    else:
                        dl_mb = downloaded / (1024 * 1024)
                        msg = f"Скачивание DePatch {tag}: {dl_mb:.1f} МБ..."
                    self._upd_label.configure(text=msg)
                    self._set_status(msg, THEME["text_sec"])

                self._post_ui(_ui)

            def _on_status(msg):
                if self._closed:
                    return

                def _ui():
                    self._upd_label.configure(text=msg)
                    self._set_status(msg, THEME["text_sec"])

                self._post_ui(_ui)

            def _work():
                return perform_self_update(
                    release_info=get_last_release_info(),
                    on_progress=_on_progress,
                    on_status=_on_status,
                )

            def _done(res):
                if res.get("ok") and res.get("restart_required"):
                    msg = res.get("message", "Обновление установлено — перезапуск...")
                    self._upd_label.configure(text=msg)
                    self._set_status(msg, THEME["ok"])
                    self._post_ui(self._exit_for_restart, delay_ms=200)
                    return

                self._updating_self = False
                self._upd_btn.set_text("Обновить")
                self._upd_btn.set_enabled(True)
                self._restore_controls_idle()
                if res.get("ok"):
                    self._render_update_banner(get_last_update_result())
                    self._set_status(res.get("message", "Установлена актуальная версия."), THEME["ok"])
                else:
                    self._upd_label.configure(text=f"Доступна новая версия DePatch {tag} (текущая v{VERSION})")
                    err_msg = res.get("message", "Не удалось выполнить самообновление.")
                    self._set_status(err_msg, THEME["err"])
                    self._dialog_open = True
                    try:
                        open_rel = messagebox.askyesno(
                            "Ошибка самообновления",
                            f"{err_msg}\n\nОткрыть страницу релизов GitHub в браузере?",
                            parent=self.root,
                        )
                    except tk.TclError:
                        open_rel = False
                    finally:
                        self._dialog_open = False
                    if open_rel:
                        webbrowser.open(self._upd_url)

            self._run_async(f"Обновление DePatch до {tag}...", _work, _done, active_targets=set())

        def _on_check_updates(self):
            if not self._can_start_action():
                return

            def _work():
                check_for_updates(silent=True)
                return get_last_update_result()

            def _done(res):
                self._render_update_banner(res)
                if isinstance(res, tuple) and res[0] == "update_available":
                    self._set_status(f"Доступна новая версия DePatch {res[1]} — нажмите «Обновить» выше.", THEME["ok"])
                elif res == "up_to_date":
                    self._set_status(f"Установлена актуальная версия DePatch v{VERSION}.", THEME["ok"])
                else:
                    self._set_status("Не удалось проверить обновления (проверьте сеть/VPN).", THEME["warn"])

            self._run_async("Проверка обновлений на GitHub...", _work, _done)

        def run(self):
            self.root.mainloop()

    app = DePatchWindow()
    if _test_hook is not None:
        app.root.withdraw()
        try:
            app.root.update_idletasks()
            _test_hook(app)
        finally:
            app._on_close()
        return
    app.run()
