import os
import re
import sys
import mmap
import errno
import shutil
import contextlib
import filecmp

from patcher.constants import COLOR_CYAN
from patcher.utils.console import (
    color,
    info,
    hint,
    ok,
    warn,
    err,
    step,
    print_panel,
)
from patcher.utils.file import (
    file_hash,
    file_size,
    format_bytes,
    fix_posix_permissions,
    resign_macos_bundle,
    resign_macos_binary,
    ensure_macos_writable,
)
from patcher.utils.update import handle_patch_failure
from patcher.utils.admin import terminate_processes
from patcher.utils.atomic import (
    atomic_patch_file_posix,
    atomic_replace_posix,
)
from patcher.utils.binary import (
    extract_fixed_prefix_anchor,
    find_regex_matches_in_ranges,
    inspect_binary_layout,
)
from patcher.manager.patcher import (
    MANAGER_GATE_X64,
    MANAGER_GATE_X64_DISP32,
    MANAGER_GATE_ARM64,
    MANAGER_GATE_ARM64_WIDE,
    ONBOARD_GATE_X64,
    ONBOARD_GATE_ARM64,
    resolve_manager_gates,
)

BAK_EXT = ".agybak"


# ----------------------------------------------------------------------- Gate --
# Байт-сигнатурный патчинг машинного кода Go-бинаря agy/agy.exe.
# Сигнатуры используют re.S, чтобы '.' захватывала также displacement-байт 0x0a.
class Gate:
    def __init__(self, sig, patched, fix, offset=0, desc="", arch=None):
        self.sig = re.compile(sig, re.S)
        self.patched = re.compile(patched, re.S)
        self.sig_anchor = extract_fixed_prefix_anchor(sig)
        self.patched_anchor = extract_fixed_prefix_anchor(patched)
        self.fix = fix
        self.offset = offset
        self.desc = desc
        if arch is not None:
            self.arch = arch
        else:
            low = desc.lower()
            self.arch = "arm64" if "arm64" in low else ("x64" if "x64" in low else None)

    def find(self, data, ranges=None):
        """('patched'|'unpatched', [file offsets to write at]).
        LookupError, если сигнатура отсутствует (неизвестный билд).
        Несколько unpatched-вхождений допустимы — патчим все (Go может
        компилировать одну функцию в нескольких экземплярах)."""
        scan_ranges = ranges if ranges is not None else [(0, len(data))]
        patched_hits = find_regex_matches_in_ranges(
            data, self.patched, scan_ranges, prefix_anchor=self.patched_anchor
        )
        if patched_hits:
            return ("patched", [h + self.offset for h in patched_hits])
        unpatched_hits = find_regex_matches_in_ranges(
            data, self.sig, scan_ranges, prefix_anchor=self.sig_anchor
        )
        if not unpatched_hits:
            raise LookupError("сигнатура гейта не найдена (возможно, неподдерживаемая версия)")
        return ("unpatched", [h + self.offset for h in unpatched_hits])

    def resolve(self, data, ranges=None):
        """(kind, [write-offsets], concrete-gate). The concrete gate carries the fix bytes
        and label to apply — so a MultiGate can hand back the arch-matching sub-gate."""
        kind, offsets = self.find(data, ranges=ranges)
        return kind, offsets, self

    def resolve_all(self, data, ranges=None):
        return [self.resolve(data, ranges=ranges)]

    def verify_at_offset(self, f, write_offset):
        """Мгновенная (<0.2 мс) проверка реальных байтов файла вокруг известного смещения."""
        match_start = int(write_offset) - self.offset
        if match_start < 0:
            return None
        f.seek(match_start)
        window = f.read(64)
        if not window:
            return None
        if self.patched.match(window, 0) is not None:
            return "patched"
        if self.sig.match(window, 0) is not None:
            return "unpatched"
        return None


class MultiGate:
    """One logical gate whose machine code differs per CPU arch and per build
    (the CLI eligibility check compiles to distinct instructions on amd64 vs
    arm64, and Apple reshaped it again in 1.2.7), so it declares one Gate
    signature per variant. Architectures never overlap, but one binary CAN
    match several same-arch gates at once (arm64 1.2.7 has both the inline w2
    check in the screen function and the w4 check inside the check helper) —
    every unpatched match must be patched, otherwise the screen survives."""

    def __init__(self, *gates, desc=""):
        self.gates = gates
        self.desc = desc

    def resolve_all(self, data, layout=None, ranges=None):
        if layout is None:
            layout = inspect_binary_layout(data)
        arches = layout.get("arches") or set()
        scan_ranges = ranges if ranges is not None else (layout.get("code_ranges") or [(0, len(data))])

        matches = []
        err = None
        for g in self.gates:
            if arches and g.arch and g.arch not in arches:
                continue
            try:
                matches.append(g.resolve(data, ranges=scan_ranges))
            except LookupError as e:
                err = e
        if not matches:
            raise err or LookupError("no gate signature matched")
        return matches


# ---------------------------------------------------------------------------
# Gate 1: CLI eligibility screen (единственный гейт начальной проверки).
# x64:
#   test rax,rax ; je eligible ; cmp byte[rax+8],0 ; jne eligible ; call failure_builder
# Repeating the non-null test keeps ZF=0, so jne always selects eligible.
# Сигнатура ограничена 16-байтным ядром проверки: хвост (call + register spills)
# варьируется между сборками, поэтому в паттерн не включается.
CLI_GATE_X64 = Gate(
    rb"\x48\x85\xc0\x0f\x84....\x80\x78\x08\x00\x0f\x85....",
    rb"\x48\x85\xc0\x0f\x84....\x48\x85\xc0\x90\x0f\x85....",
    b"\x48\x85\xc0\x90",
    offset=9,
    desc="eligibility screen off (x64)",
)

# arm64 (w1):
#   cbnz x1,error ; cbz x0,eligible ; ldrb w1,[x0,#8] ; tbnz w1,#0,eligible ; bl ...
CLI_GATE_ARM64 = Gate(
    rb"...\xb5...\xb4\x01\x20\x40\x39[\x01\x21\x41\x61\x81\xa1\xc1\xe1].[\x00-\x07]\x37...[\x94-\x97](?:\xe0\x4b\x00\xf9\xe1\x33\x00\xf9\xe2\x43\x00\xf9|\xe0\x4f\x00\xf9\xe1\x33\x00\xf9\xe2\x47\x00\xf9\xe3\x2f\x00\xf9)",
    rb"...\xb5...\xb4\x21\x00\x80\x52[\x01\x21\x41\x61\x81\xa1\xc1\xe1].[\x00-\x07]\x37...[\x94-\x97](?:\xe0\x4b\x00\xf9\xe1\x33\x00\xf9\xe2\x43\x00\xf9|\xe0\x4f\x00\xf9\xe1\x33\x00\xf9\xe2\x47\x00\xf9\xe3\x2f\x00\xf9)",
    b"\x21\x00\x80\x52",
    offset=8,
    desc="eligibility screen off (arm64)",
)

# arm64 (w4):
#   cbz x0,eligible ; ldrb w4,[x0,#8] ; tbnz w4,#0,eligible ; ldp x4,x5,...
CLI_GATE_ARM64_W4 = Gate(
    rb"[\x00\x20\x40\x60\x80\xa0\xc0\xe0]..\xb4\x04\x20\x40\x39[\x04\x24\x44\x64\x84\xa4\xc4\xe4].[\x00-\x07]\x37\x04\x94\x44\xa9",
    rb"[\x00\x20\x40\x60\x80\xa0\xc0\xe0]..\xb4\x24\x00\x80\x52[\x04\x24\x44\x64\x84\xa4\xc4\xe4].[\x00-\x07]\x37\x04\x94\x44\xa9",
    b"\x24\x00\x80\x52",
    offset=4,
    desc="eligibility screen off (arm64, w4)",
)

# arm64 (w2):
#   cbnz x1,error ; cbz x0,eligible ; ldrb w2,[x0,#8] ; tbnz w2,#0,eligible ; bl ...
CLI_GATE_ARM64_W2 = Gate(
    rb"[\x01\x21\x41\x61\x81\xa1\xc1\xe1]..\xb5[\x00\x20\x40\x60\x80\xa0\xc0\xe0]..\xb4\x02\x20\x40\x39[\x02\x22\x42\x62\x82\xa2\xc2\xe2].[\x00-\x07]\x37...[\x94-\x97]",
    rb"[\x01\x21\x41\x61\x81\xa1\xc1\xe1]..\xb5[\x00\x20\x40\x60\x80\xa0\xc0\xe0]..\xb4\x22\x00\x80\x52[\x02\x22\x42\x62\x82\xa2\xc2\xe2].[\x00-\x07]\x37...[\x94-\x97]",
    b"\x22\x00\x80\x52",
    offset=8,
    desc="eligibility screen off (arm64, w2)",
)

CLI_GATE = MultiGate(
    CLI_GATE_X64,
    CLI_GATE_ARM64,
    CLI_GATE_ARM64_W2,
    CLI_GATE_ARM64_W4,
    desc="eligibility screen off",
)

ALL_GATES = [
    (CLI_GATE, "eligibility screen off"),
]

_ALL_AGY_CONCRETE_GATES = {
    g.desc: g
    for g in (
        CLI_GATE_X64,
        CLI_GATE_ARM64,
        CLI_GATE_ARM64_W2,
        CLI_GATE_ARM64_W4,
        MANAGER_GATE_X64,
        MANAGER_GATE_X64_DISP32,
        MANAGER_GATE_ARM64,
        MANAGER_GATE_ARM64_WIDE,
        ONBOARD_GATE_X64,
        ONBOARD_GATE_ARM64,
    )
}


def resolve_agy_gates(data):
    """Находит все гейты в объединённом бинаре agy:
    1) CLI eligibility screen (`CLI_GATE`, терминальный режим),
    2) Hub / LanguageServer auth гейты (`hasValidAuth=true` + `onboardUser bypass`, режим `--hub` для IDE v2.8+ и VS Code).

    Возвращает `(overall_kind, matches)`, где `matches = [(kind, write_offset, gate), ...]`.
    """
    layout = inspect_binary_layout(data)
    cli_flat = []
    cli_err = None
    try:
        for kind, offsets, g in CLI_GATE.resolve_all(data, layout=layout):
            for off in offsets:
                cli_flat.append((kind, off, g))
    except LookupError as e:
        cli_err = e

    mgr_matches = []
    mgr_err = None
    try:
        _overall_m, _pk, mgr_matches = resolve_manager_gates(data)
    except LookupError as e:
        mgr_err = e

    # Сохраняем порядок и исключаем теоретические дубли смещений
    seen = set()
    all_matches = []
    for item in cli_flat + list(mgr_matches):
        key = (item[1], item[2].desc)
        if key not in seen:
            seen.add(key)
            all_matches.append(item)

    if not all_matches:
        raise cli_err or mgr_err or LookupError("сигнатура гейта не найдена (возможно, неподдерживаемая версия)")

    overall = "patched" if all(k == "patched" for k, _, _ in all_matches) else "unpatched"
    return overall, all_matches


def verify_agy_gate_hints(path, gate_hints):
    """Быстро проверяет сохранённые смещения гейтов agy чтением 64 байт (без mmap 240 МБ)."""
    if not path or not gate_hints or not os.path.isfile(path):
        return None
    try:
        verified = []
        with open(path, "rb") as f:
            for item in gate_hints:
                desc = item.get("desc", "")
                off = int(item.get("offset", -1))
                gate = _ALL_AGY_CONCRETE_GATES.get(desc)
                if gate is None or off < 0:
                    return None
                kind = gate.verify_at_offset(f, off)
                if kind is None:
                    return None
                verified.append((kind, off, gate))
        if not verified:
            return None
        overall = "patched" if all(k == "patched" for k, _, _ in verified) else "unpatched"
        # Убираем дубли описаний (если один gate встречается в нескольких смещениях)
        descs = []
        for _, _, g in verified:
            if g.desc not in descs:
                descs.append(g.desc)
        full_desc = " + ".join(descs)
        hints_out = [{"desc": g.desc, "offset": o} for _, o, g in verified]
        return overall, full_desc, hints_out
    except Exception:
        return None


def get_detailed_status(path):
    """Возвращает `(overall, full_desc, gate_hints)` без исключений наружу."""
    if not path or not os.path.isfile(path):
        return ("unknown", "", [])
    try:
        with _mapped(path) as d:
            try:
                overall, matches = resolve_agy_gates(d)
                descs = []
                for _, _, g in matches:
                    if g.desc not in descs:
                        descs.append(g.desc)
                full_desc = " + ".join(descs)
                hints = [{"desc": g.desc, "offset": o} for _, o, g in matches]
                return (overall, full_desc, hints)
            except LookupError:
                return ("unknown", "", [])
    except OSError:
        return ("unknown", "", [])


@contextlib.contextmanager
def _scan_data(f):
    """Yields a bytes-like view over open file f (read() on macOS, mmap elsewhere)."""
    if sys.platform == "darwin":
        f.seek(0)
        yield f.read()
        return
    if os.fstat(f.fileno()).st_size == 0:
        yield b""
        return
    mm = mmap.mmap(f.fileno(), 0, access=mmap.ACCESS_READ)
    try:
        yield mm
    finally:
        mm.close()


@contextlib.contextmanager
def _mapped(path):
    """Read-only bytes-view для сканирования сигнатур."""
    with open(path, "rb") as f:
        with _scan_data(f) as data:
            yield data


def is_locked(path):
    """True, если файл занят (только на Windows; POSIX использует atomic replace)."""
    if os.name != "nt":
        return False
    try:
        with open(path, "r+b"):
            return False
    except OSError:
        return True


def get_status(path):
    """('patched'|'unpatched'|'unknown', None) — без исключений наружу.
    'patched' только если ВСЕ обнаруженные гейты (CLI + --hub) применены."""
    if not path or not os.path.isfile(path):
        return ("unknown", None)
    try:
        with _mapped(path) as d:
            try:
                overall, _matches = resolve_agy_gates(d)
                return (overall, None)
            except LookupError:
                return ("unknown", None)
    except OSError:
        return ("unknown", None)


def is_already_patched(path):
    """Совместимый с IDE/asar интерфейс: True только если патч уже применён."""
    return get_status(path)[0] == "patched"


def _make_backup(path):
    """Снимок чистого файла как <path>.agybak.
    Вызывается только когда файл unpatched — живые байты это pristine-оригинал.
    Бэкап, не совпадающий с файлом, устарел (приложение автообновилось) —
    обновляем его, а не храним."""
    bak = path + BAK_EXT
    if os.path.exists(bak):
        if filecmp.cmp(path, bak, shallow=False):
            return  # бэкап уже соответствует этому билду
        info(f"Бэкап устарел (приложение обновилось) — обновляем {os.path.basename(path)}{BAK_EXT}")
    else:
        info(f"Создаём бэкап -> {os.path.basename(path)}{BAK_EXT}")

    if sys.platform == "darwin":
        ensure_macos_writable(path)

    try:
        shutil.copy2(path, bak)
    except (PermissionError, OSError) as e:
        need_retry = (
            sys.platform == "darwin"
            and isinstance(e, OSError)
            and e.errno in (errno.EPERM, errno.EACCES)
        )
        if need_retry:
            warn("Запись бэкапа заблокирована флагами macOS, повторяем после снятия флагов...")
            ensure_macos_writable(path)
            shutil.copy2(path, bak)
        else:
            raise

    fix_posix_permissions(bak)
    ok(f"Бэкап: {os.path.basename(bak)} ({format_bytes(file_size(bak))})")


def _copy_to_user_bin(path):
    from patcher.utils.file import get_posix_invoking_user_home
    user_home = get_posix_invoking_user_home()
    dest_dir = os.path.join(user_home, ".local", "bin") if user_home else os.path.expanduser("~/.local/bin")
    dest_path = os.path.join(dest_dir, "agy")
    if os.path.abspath(path) == os.path.abspath(dest_path):
        return
    info(f"Копируем файл в пользовательскую папку -> {dest_path}")
    try:
        os.makedirs(dest_dir, exist_ok=True)
        if os.path.exists(dest_path):
            try:
                os.remove(dest_path)
            except Exception:
                pass
        shutil.copy2(path, dest_path)
        os.chmod(dest_path, 0o755)
        fix_posix_permissions(dest_dir)
        fix_posix_permissions(dest_path)
        ok(f"Файл успешно скопирован: {dest_path}")
    except Exception as e:
        warn(f"Не удалось скопировать файл в {dest_path}: {e}")


def do_patch_agy(path):
    from patcher.cli import confirmed
    from patcher.utils.captcha import confirm_with_captcha

    if not path or not os.path.isfile(path):
        from patcher.cli import offer_download_and_block
        offer_download_and_block("Antigravity CLI")
        return

    hash_before = file_hash(path)
    info(f"Цель: {color(path, COLOR_CYAN)}")
    hint(f"Размер: {color(format_bytes(file_size(path)), COLOR_CYAN)}")
    print()

    write_success = False
    patches = []  # [(offset, gate), ...] — гейты, требующие записи
    for attempt in range(2):
        if is_locked(path):
            if attempt == 0:
                warn("Бинарь занят (Antigravity CLI сейчас запущен).")
                if confirmed("Закрыть запущенные процессы agy автоматически и повторить?"):
                    terminate_processes(["agy"])
                    import time
                    time.sleep(1.5)
                    continue
            err("Файл заблокирован — сначала закройте Antigravity CLI.")
            return

        # Сканируем в mmap/bytes, закрываем ДО записи
        patches = []
        try:
            with _mapped(path) as d:
                try:
                    overall, matches = resolve_agy_gates(d)
                except LookupError as e:
                    err(f"agy: {e}")
                    handle_patch_failure()
                    return
                if overall == "patched":
                    hint("agy уже пропатчен (все сигнатуры CLI + --hub применены).")
                    if not confirm_with_captcha("Применить патч повторно?"):
                        return
                    patches = [(off, g) for _kind, off, g in matches]
                else:
                    patches = [(off, g) for kind, off, g in matches if kind == "unpatched"]
        except OSError as e:
            err(f"Ошибка чтения: {e}")
            return

        if not patches:
            return

        try:
            all_unpatched = all(kind == "unpatched" for kind, _, _ in matches)
            if all_unpatched:
                _make_backup(path)
        except (PermissionError, OSError) as e:
            err(f"Ошибка создания бэкапа: {e}")
            if sys.platform == "darwin":
                hint("macOS заблокировала запись (Errno 1 Operation not permitted).")
                hint("Закройте Antigravity и перезапустите DePatch через sudo:")
                hint("  sudo python3 main.py   (или sudo ./DePatch_macOS)")
            else:
                hint("Нет прав на запись — запустите от имени администратора/root и закройте agy.")
            handle_patch_failure()
            return

        try:
            if os.name == "nt":
                file_len = os.path.getsize(path)
                for off, g in patches:
                    if off < 0 or off + len(g.fix) > file_len:
                        raise ValueError(f"Смещение за пределами файла: 0x{off:x}")
                with open(path, "r+b") as f:
                    for off, g in patches:
                        f.seek(off)
                        f.write(g.fix)
                    f.flush()
                    os.fsync(f.fileno())
            else:
                if sys.platform == "darwin":
                    ensure_macos_writable(path)
                atomic_patch_file_posix(path, patches)
            write_success = True
            break
        except PermissionError as e:
            if attempt == 0:
                if sys.platform == "darwin":
                    warn(f"Запись заблокирована macOS (флаги/владелец): {e}")
                    ensure_macos_writable(path)
                    import time
                    time.sleep(0.5)
                    continue
                warn(f"Нет доступа на запись (файл занят): {e}")
                if confirmed("Закрыть запущенные процессы agy автоматически и повторить?"):
                    terminate_processes(["agy"])
                    import time
                    time.sleep(1.5)
                    continue
            err(f"Ошибка записи (нет доступа): {e}")
            if sys.platform == "darwin":
                hint("Закройте Antigravity и запустите с sudo: sudo ./DePatch_macOS")
            handle_patch_failure()
            return
        except OSError as e:
            if e.errno in (errno.EPERM, errno.EACCES) and attempt == 0 and sys.platform == "darwin":
                warn(f"Запись заблокирована macOS (флаги/владелец): {e}")
                ensure_macos_writable(path)
                import time
                time.sleep(0.5)
                continue
            err(f"Ошибка записи: {e}")
            handle_patch_failure()
            return
        except Exception as e:
            err(f"Ошибка записи: {e}")
            handle_patch_failure()
            return

    if not write_success:
        handle_patch_failure()
        return

    sig_bin_ok = resign_macos_binary(path)
    sig_app_ok = resign_macos_bundle(path)
    if sys.platform == "darwin" and (not sig_bin_ok or not sig_app_ok):
        warn("Переподпись codesign на macOS завершилась с ошибкой.")
    hash_after = file_hash(path)
    if os.name == "posix":
        _copy_to_user_bin(path)
    print()
    step("Патч бинаря agy", True, f"сигнатур: {len(patches)}")
    print()
    panel_rows = [
        ("Цель", os.path.basename(path)),
    ]
    for off, g in patches:
        panel_rows.append(("Сигнатура", f"{g.desc} @ 0x{off:x}"))
    if hash_before and hash_after:
        panel_rows.append(("До", f"{hash_before[:8]}...{hash_before[56:]}"))
        panel_rows.append(("После", f"{hash_after[:8]}...{hash_after[56:]}"))
    print_panel("ПАТЧ ЗАВЕРШЁН", panel_rows)
    hint("Перезапустите Antigravity CLI, чтобы изменения вступили в силу.")


def do_restore_agy(path):
    from patcher.cli import confirmed

    if not os.path.isfile(path):
        err(f"Цель не является файлом: {path}")
        return

    bak = path + BAK_EXT
    if not os.path.exists(bak):
        warn(f"Нет бэкапа для {os.path.basename(path)} (восстанавливать нечего).")
        return

    status, _ = get_status(path)
    if status != "patched":
        warn("agy не пропатчен — откат пропущен (бэкап может быть от другой сборки).")
        if not confirmed("Восстановить из бэкапа всё равно?"):
            hint("Восстановление отменено.")
            return

    if is_locked(path):
        err("Бинарь занят — сначала закройте Antigravity CLI.")
        return

    if not confirmed("Восстановить agy из бэкапа?"):
        hint("Восстановление отменено.")
        return

    hash_before = file_hash(path)
    try:
        if os.name == "nt":
            shutil.copy2(bak, path)
        else:
            with open(bak, "rb") as f:
                bak_data = f.read()
            atomic_replace_posix(path, bak_data, meta_source=bak)
        fix_posix_permissions(path)
    except Exception as e:
        err(f"Ошибка восстановления: {e}")
        return

    sig_bin_ok = resign_macos_binary(path)
    sig_app_ok = resign_macos_bundle(path)
    if sys.platform == "darwin" and (not sig_bin_ok or not sig_app_ok):
        warn("Переподпись codesign на macOS завершилась с ошибкой.")
    hash_after = file_hash(path)
    if os.name == "posix":
        _copy_to_user_bin(path)
    print()
    panel_rows = [("Цель", os.path.basename(path))]
    if hash_before and hash_after and hash_before != hash_after:
        panel_rows.append(("До", f"{hash_before[:8]}...{hash_before[56:]}"))
        panel_rows.append(("После", f"{hash_after[:8]}...{hash_after[56:]}"))
    print_panel("ОТКАТ ЗАВЕРШЁН", panel_rows)
