import os
import sys
import errno
import ctypes
import re
from patcher.constants import (
    APP_NAME, VERSION, COLOR_RESET, COLOR_CYAN, COLOR_GREEN, COLOR_YELLOW, COLOR_RED,
    COLOR_BOLD, COLOR_DIM, COLOR_GRAY, COLOR_WHITE, COLOR_UNDERLINE,
)

USE_COLOR = False
_ANSI_OSC8_RE = re.compile(r"\x1b\]8;;.*?(?:\x1b\\|\x07)")
_ANSI_CSI_RE = re.compile(r"\x1b\[[0-9;]*[a-zA-Z]")

_UNICODE_FALLBACK_MAP = str.maketrans({
    "╔": "+",
    "╗": "+",
    "╚": "+",
    "╝": "+",
    "╟": "+",
    "╢": "+",
    "═": "=",
    "─": "-",
    "║": "|",
    "•": "*",
    "·": ".",
    "✓": "+",
    "✗": "x",
    "★": "*",
    "⚡": "*",
    "→": "->",
    "—": "-",
    "«": '"',
    "»": '"',
})


class _NullStream:
    """Безопасная заглушка для PyInstaller --noconsole (--windowed), когда sys.stdout/stderr равны None."""

    encoding = "utf-8"
    errors = "replace"
    _is_depatch_null = True

    def write(self, data):
        return len(data) if data else 0

    def writelines(self, lines):
        return None

    def flush(self):
        return None

    def isatty(self):
        return False


def ensure_std_streams():
    """Гарантирует, что sys.stdout и sys.stderr никогда не равны None (защита --noconsole сборок)."""
    if sys.stdout is None:
        sys.stdout = _NullStream()
    if sys.stderr is None:
        sys.stderr = _NullStream()


def _fallback_ascii_text(text, encoding):
    mapped = str(text).translate(_UNICODE_FALLBACK_MAP)
    enc = encoding or "ascii"
    try:
        return mapped.encode(enc, errors="replace").decode(enc, errors="replace")
    except Exception:
        return mapped.encode("ascii", errors="replace").decode("ascii", errors="replace")


def safe_print(*args, **kwargs):
    """Безопасный вывод в консоль: устойчив к sys.stdout=None, cp866/cp1251/ascii и обрыву пайпа."""
    has_explicit_file = "file" in kwargs
    stream = kwargs.get("file", sys.stdout)
    if stream is None or getattr(stream, "_is_depatch_null", False) or not hasattr(stream, "write"):
        return
    try:
        print(*args, **kwargs)
    except UnicodeEncodeError:
        enc = getattr(stream, "encoding", None) or "ascii"
        sep = kwargs.get("sep", " ")
        if sep is None:
            sep = " "
        end = kwargs.get("end", "\n")
        if end is None:
            end = "\n"
        joined = _fallback_ascii_text(sep.join(str(a) for a in args), enc)
        end_safe = _fallback_ascii_text(end, enc)
        try:
            stream.write(joined + end_safe)
            if kwargs.get("flush") and hasattr(stream, "flush"):
                stream.flush()
        except BrokenPipeError:
            raise
        except OSError:
            pass
    except BrokenPipeError:
        if not has_explicit_file:
            sys.stdout = _NullStream()
        raise
    except OSError as e:
        # В фоновых/windowed процессах Windows невалидный дескриптор stdout (EBADF/EINVAL/WinError 6) не должен ронять код
        if getattr(e, "errno", None) in (errno.EBADF, errno.EINVAL, errno.EIO) or getattr(e, "winerror", None) in (1, 6):
            return
        raise


def enable_ansi(no_color=False):
    if no_color or os.environ.get("NO_COLOR") is not None or "--no-color" in sys.argv:
        return False
    stream = sys.stdout
    if stream is None or getattr(stream, "_is_depatch_null", False) or not hasattr(stream, "write"):
        return False
    if not hasattr(stream, "isatty") or not stream.isatty():
        return False
    if os.name != "nt":
        term = os.environ.get("TERM", "")
        return term.lower() != "dumb"
    try:
        kernel32 = ctypes.windll.kernel32
        kernel32.GetStdHandle.argtypes = [ctypes.c_int]
        kernel32.GetStdHandle.restype = ctypes.c_void_p
        kernel32.GetConsoleMode.argtypes = [ctypes.c_void_p, ctypes.POINTER(ctypes.c_uint32)]
        kernel32.GetConsoleMode.restype = ctypes.c_int
        kernel32.SetConsoleMode.argtypes = [ctypes.c_void_p, ctypes.c_uint32]
        kernel32.SetConsoleMode.restype = ctypes.c_int

        handle = kernel32.GetStdHandle(-11)  # STD_OUTPUT_HANDLE
        if not handle or handle == ctypes.c_void_p(-1).value:
            return False
        mode = ctypes.c_uint32()
        if not kernel32.GetConsoleMode(handle, ctypes.byref(mode)):
            return False
        new_mode = mode.value | 0x0004  # ENABLE_VIRTUAL_TERMINAL_PROCESSING
        if new_mode == mode.value:
            return True
        return bool(kernel32.SetConsoleMode(handle, new_mode))
    except Exception:
        return False


def setup_console(no_color=False):
    global USE_COLOR
    ensure_std_streams()
    if os.name == "nt" and not getattr(sys.stdout, "_is_depatch_null", False):
        try:
            k32 = ctypes.windll.kernel32
            k32.SetConsoleOutputCP.argtypes = [ctypes.c_uint]
            k32.SetConsoleOutputCP.restype = ctypes.c_int
            k32.SetConsoleCP.argtypes = [ctypes.c_uint]
            k32.SetConsoleCP.restype = ctypes.c_int
            k32.SetConsoleOutputCP(65001)
            k32.SetConsoleCP(65001)
        except Exception:
            pass
    for stream in (sys.stdout, sys.stderr):
        if stream is not None and not getattr(stream, "_is_depatch_null", False) and hasattr(stream, "reconfigure"):
            try:
                stream.reconfigure(encoding="utf-8", errors="replace")
            except Exception:
                pass
    USE_COLOR = enable_ansi(no_color=no_color)


def color(text, *styles):
    if not USE_COLOR or not styles:
        return text
    return "".join(styles) + text + COLOR_RESET


def link(url, text=None, *styles):
    """Format text as an ANSI OSC 8 terminal hyperlink with optional styling."""
    if text is None:
        text = url
    styled_text = color(text, *styles) if styles else text
    if not USE_COLOR:
        return text
    return f"\x1b]8;;{url}\x1b\\{styled_text}\x1b]8;;\x1b\\"


def clear_screen():
    stream = sys.stdout
    if stream is None or getattr(stream, "_is_depatch_null", False) or not hasattr(stream, "write"):
        return
    if not hasattr(stream, "isatty") or not stream.isatty():
        return
    if USE_COLOR:
        try:
            stream.write("\x1b[2J\x1b[H")
            stream.flush()
            return
        except Exception:
            pass
    if os.name == "nt":
        os.system("cls")
    elif os.environ.get("TERM") and os.environ.get("TERM", "").lower() != "dumb":
        os.system("clear")


# Layout constants shared by banner, menu dividers, and summary panels.
# BANNER_INNER_WIDTH is the visible width inside a framed box.
# MENU_WIDTH is the matching outer menu width, including the frame columns.
BANNER_INNER_WIDTH = 47
MENU_WIDTH = BANNER_INNER_WIDTH + 2


def _visible_len(text):
    """Return visible text length without ANSI escape codes (color/link)."""
    if "\x1b" not in text:
        return len(text)
    clean = _ANSI_OSC8_RE.sub("", text)
    clean = _ANSI_CSI_RE.sub("", clean)
    return len(clean)


def _truncate_visible(text, max_width):
    """Truncate text to at most max_width visible chars without breaking ANSI sequences."""
    if _visible_len(text) <= max_width:
        return text
    out = []
    vis = 0
    i = 0
    n = len(text)
    has_ansi = False
    while i < n and vis < max_width:
        if text[i] == "\x1b":
            m = _ANSI_OSC8_RE.match(text, i) or _ANSI_CSI_RE.match(text, i)
            if m:
                out.append(m.group(0))
                i = m.end()
                has_ansi = True
                continue
        out.append(text[i])
        vis += 1
        i += 1
    if has_ansi:
        out.append(COLOR_RESET)
    return "".join(out)


# Shared frame helpers for the banner and operation summary panels.
def _frame_border(left_ch, fill_ch, right_ch, accent=COLOR_CYAN):
    """Build a horizontal frame border."""
    return color(left_ch + fill_ch * BANNER_INNER_WIDTH + right_ch, accent, COLOR_BOLD)


def _frame_row(left, right="", accent=COLOR_CYAN):
    """Build a frame row with left text and optional right-aligned text."""
    left_str = "  " + left
    fill = BANNER_INNER_WIDTH - _visible_len(left_str) - _visible_len(right) - 1
    if fill < 1:
        fill = 1
    body = left_str + (" " * fill) + right + " "
    vis = _visible_len(body)
    if vis < BANNER_INNER_WIDTH:
        body = left_str + (" " * (fill + BANNER_INNER_WIDTH - vis)) + right + " "
    elif vis > BANNER_INNER_WIDTH:
        body = _truncate_visible(body, BANNER_INNER_WIDTH)
        pad = BANNER_INNER_WIDTH - _visible_len(body)
        if pad > 0:
            body += " " * pad
    return color("║", accent, COLOR_BOLD) + body + color("║", accent, COLOR_BOLD)


def print_banner():
    from patcher.utils.update import REPO_URL
    title_left = color(f"{APP_NAME}  •  Google Antigravity", COLOR_BOLD)
    title_right = color(f"v{VERSION}", COLOR_GREEN, COLOR_BOLD)
    repo_short = REPO_URL.replace("https://", "")
    repo_line = color("GitHub".ljust(10), COLOR_YELLOW) + link(REPO_URL, repo_short, COLOR_DIM, COLOR_UNDERLINE)

    safe_print()
    safe_print(f"  {_frame_border('╔', '═', '╗')}")
    safe_print(f"  {_frame_row(title_left, title_right)}")
    safe_print(f"  {_frame_row(color('Снятие региональных ограничений Google', COLOR_CYAN))}")
    safe_print(f"  {_frame_row(color('GUI • Update Guard • Win / Linux / macOS', COLOR_GREEN))}")
    safe_print(f"  {_frame_border('╟', '─', '╢')}")
    safe_print(f"  {_frame_row(repo_line)}")
    safe_print(f"  {_frame_border('╚', '═', '╝')}")
    safe_print()


def print_panel(title, rows, accent=COLOR_GREEN):
    """Render a compact framed summary panel for operation results."""
    safe_print()
    safe_print(f"  {_frame_border('╔', '═', '╗', accent)}")
    safe_print(f"  {_frame_row(color(title, COLOR_BOLD), accent=accent)}")
    safe_print(f"  {_frame_border('╟', '─', '╢', accent)}")
    for label, value in rows:
        val_str = str(value)
        if "\x1b[" not in val_str:
            val_str = color(val_str, COLOR_CYAN)
        label_text = color(f"{label}:", COLOR_WHITE)
        safe_print(f"  {_frame_row(label_text, val_str, accent=accent)}")
    safe_print(f"  {_frame_border('╚', '═', '╝', accent)}")
    safe_print()


# Shared marker helpers for all operation output.
def info(msg):
    """Neutral progress/status line."""
    safe_print(f"  [*] {msg}")


def hint(msg):
    """Dim hint line."""
    safe_print(color(f"  [i] {msg}", COLOR_DIM))


def ok(msg):
    """Green success line."""
    safe_print(color(f"  [+] {msg}", COLOR_GREEN, COLOR_BOLD))


def warn(msg):
    """Yellow warning line."""
    safe_print(color(f"  [!] {msg}", COLOR_YELLOW))


def err(msg):
    """Red error line."""
    safe_print(color(f"  [!] {msg}", COLOR_RED))


def cancel(msg):
    """Dim cancellation line."""
    safe_print(color(f"  [x] {msg}", COLOR_DIM))


def step(name, applied, detail=""):
    """Checklist row: green check, red cross, or dim neutral marker for skipped steps."""
    if applied is None:
        marker = color("•", COLOR_DIM)
    else:
        marker = color("✓", COLOR_GREEN) if applied else color("✗", COLOR_RED)
    line = f"  {marker} {name}"
    if detail:
        line += color(f" — {detail}", COLOR_DIM)
    safe_print(line)


def _center_line(text, width=MENU_WIDTH):
    """Дополняет строку пробелами справа до полной ширины панели меню."""
    visible = _visible_len(text)
    if visible >= width:
        return text
    return text + " " * (width - visible)


# ─── Menu UI helpers ──────────────────────────────────────────────────────────
def print_menu_section(title):
    """Заголовок секции меню, обведённый тонкой линией."""
    label = f" {title} "
    visible = len(label)
    dashes = "─" * max(1, MENU_WIDTH - visible - 1)  # -1 под ведущий «─»
    line = color("─", COLOR_GRAY) + color(label, COLOR_CYAN, COLOR_BOLD) + color(dashes, COLOR_GRAY)
    safe_print(f"  {line}")


def print_menu_row(number, label, hint="", accent=COLOR_GREEN):
    """Строка пункта меню."""
    num_part = color(f"[{number}]", accent, COLOR_BOLD) if number != "" else color("  ", COLOR_GRAY)
    label_part = color(label, COLOR_WHITE)
    left = f"  {num_part}  {label_part}"
    if not hint:
        safe_print(left)
        return

    left_visible = _visible_len(left)
    gap = max(2, MENU_WIDTH + 2 - left_visible - _visible_len(hint))
    safe_print(f"{left}{' ' * gap}{color(hint, COLOR_DIM)}")


def print_menu_divider():
    """Тонкий горизонтальный разделитель."""
    safe_print(f"  {color('─' * MENU_WIDTH, COLOR_GRAY)}")


def print_menu_footer(note=""):
    """Подвал под списком пунктов: тёмная линия и заметка."""
    safe_print(f"  {color('─' * MENU_WIDTH, COLOR_GRAY)}")
    if note:
        safe_print(f"  {color(note, COLOR_DIM)}")
