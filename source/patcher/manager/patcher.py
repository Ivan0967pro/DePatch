import os
import re
import sys
import mmap
import errno
import shutil
import contextlib
import filecmp
from enum import Enum

from patcher.constants import COLOR_CYAN, MIN_ANTIGRAVITY_VERSION
from patcher.utils.version import parse_version as Version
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
    find_go_function_ranges,
    find_regex_matches_in_ranges,
    inspect_binary_layout,
)

BAK_EXT = ".agybak"


class VersionStatus(Enum):
    OK = "ok"
    TOO_OLD = "too_old"
    NOT_FOUND = "not_found"
    PARSE_ERROR = "parse_error"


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
        scan_ranges = ranges if ranges is not None else [(0, len(data))]
        patched_hits = find_regex_matches_in_ranges(
            data, self.patched, scan_ranges, prefix_anchor=self.patched_anchor, max_matches=1
        )
        if patched_hits:
            return ("patched", patched_hits[0] + self.offset)

        unpatched_hits = find_regex_matches_in_ranges(
            data, self.sig, scan_ranges, prefix_anchor=self.sig_anchor, max_matches=2
        )
        if not unpatched_hits:
            raise LookupError("сигнатура гейта не найдена (возможно, неподдерживаемая версия)")
        if len(unpatched_hits) > 1:
            raise LookupError("сигнатура гейта не уникальна — прерываем во избежание ошибки")
        return ("unpatched", unpatched_hits[0] + self.offset)

    def resolve(self, data, ranges=None):
        """(kind, write-offset, concrete-gate). The concrete gate carries the fix bytes
        and label to apply — so a MultiGate can hand back the arch-matching sub-gate."""
        kind, off = self.find(data, ranges=ranges)
        return kind, off, self

    def verify_at_offset(self, f, write_offset):
        """Мгновенная (<0.2 мс) проверка реальных байтов файла вокруг известного смещения без полного скана."""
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
    """One logical gate whose machine code differs per CPU arch (the Manager's auth check
    compiles to distinct amd64 vs arm64 instructions), so it declares one Gate signature
    per arch. A given binary matches exactly one — different archs share no byte pattern —
    so there's no ambiguity; the first that finds a match wins."""

    def __init__(self, *gates, desc=""):
        self.gates = gates
        self.desc = desc

    def resolve(self, data, layout=None, ranges=None):
        if layout is None:
            layout = inspect_binary_layout(data)
        arches = layout.get("arches") or set()
        scan_ranges = ranges if ranges is not None else (layout.get("code_ranges") or [(0, len(data))])

        err = None
        ambig_err = None
        arch_ranges = layout.get("arch_code_ranges") or {}
        for g in self.gates:
            if arches and g.arch and g.arch not in arches:
                continue
            g_ranges = ranges if ranges is not None else (arch_ranges.get(g.arch) or scan_ranges)
            try:
                return g.resolve(data, ranges=g_ranges)
            except LookupError as e:
                if "не уникальна" in str(e):
                    ambig_err = e
                err = e
        raise ambig_err or err or LookupError("no gate signature matched")


# language_server.exe / language_server (Go binary) auth validator gate:
# cmp byte[rax+8],0 ; je short  ->  mov byte[rax+8],1 ; nop*2 (x64)
# ldrb w3,[x0,#8] ; tbz w3,#0,skip  ->  mov w3,#1 ; strb w3,[x0,#8] (arm64)
# (hasValidAuth=true)
# (wildcarded/re.S displacements)
MANAGER_GATE_X64 = Gate(
    rb"\x80\x78\x08\x00\x74.\x48\x8b.\x24.\x48\x89.\x60",
    rb"\xc6\x40\x08\x01\x90\x90\x48\x8b.\x24.\x48\x89.\x60",
    b"\xc6\x40\x08\x01\x90\x90",
    offset=0,
    desc="hasValidAuth=true (x64)",
)

# Resilient x64 fallback for newer Go compiler builds that emit 32-bit rsp displacement
# (e.g. mov reg,[rsp+disp32] instead of disp8) while keeping the same unique auth sequence.
MANAGER_GATE_X64_DISP32 = Gate(
    rb"\x80\x78\x08\x00\x74.\x48\x8b.\x24....\x48\x89.\x60",
    rb"\xc6\x40\x08\x01\x90\x90\x48\x8b.\x24....\x48\x89.\x60",
    b"\xc6\x40\x08\x01\x90\x90",
    offset=0,
    desc="hasValidAuth=true (x64, disp32)",
)

# arm64: force hasValidAuth and remove the token-attachment branch.
#   ldrb w3,[x0,#8] ; tbz w3,#0,skip  ->  mov w3,#1 ; strb w3,[x0,#8]
# The branch displacement spans the low byte, so accept every encoding that keeps
# Rt=w3. Builds use either one or two setup instructions before the token stp.
_ARM64_TBZ_W3_BIT0 = rb"[\x03\x23\x43\x63\x83\xa3\xc3\xe3]..\x36"
_ARM64_TOKEN_SETUP = rb"(?:....){1,2}\x03\x10\x06\xa9"
MANAGER_GATE_ARM64 = Gate(
    rb"\x03\x20\x40\x39" + _ARM64_TBZ_W3_BIT0 + _ARM64_TOKEN_SETUP,
    rb"\x23\x00\x80\x52\x03\x20\x00\x39" + _ARM64_TOKEN_SETUP,
    b"\x23\x00\x80\x52\x03\x20\x00\x39",
    offset=0,
    desc="hasValidAuth=true (arm64)",
)

# Resilient arm64 fallback accepting 1..3 setup instructions before stp x3,x4,[x0,#0x60]
_ARM64_TOKEN_SETUP_WIDE = rb"(?:....){1,3}\x03\x10\x06\xa9"
MANAGER_GATE_ARM64_WIDE = Gate(
    rb"\x03\x20\x40\x39" + _ARM64_TBZ_W3_BIT0 + _ARM64_TOKEN_SETUP_WIDE,
    rb"\x23\x00\x80\x52\x03\x20\x00\x39" + _ARM64_TOKEN_SETUP_WIDE,
    b"\x23\x00\x80\x52\x03\x20\x00\x39",
    offset=0,
    desc="hasValidAuth=true (arm64, wide)",
)

MANAGER_GATE = MultiGate(
    MANAGER_GATE_X64,
    MANAGER_GATE_X64_DISP32,
    MANAGER_GATE_ARM64,
    MANAGER_GATE_ARM64_WIDE,
    desc="hasValidAuth=true",
)

# Gate 2 (x64): ValidateAndOnboardAccount — пропускает ошибку OnboardUser("free-tier")
# (PERMISSION_DENIED / UNSUPPORTED_LOCATION при первичном входе с аккаунта неподдерживаемого региона),
# чтобы управление не перепрыгивало hasValidAuth=true и OAuth-токен сохранялся.
#   mov esi,9 ; xor r8d,r8d ; xor r9d,r9d ; call OnboardUser ; test rbx,rbx ; jne err ; mov rax,[rsp+...]
#   -> заменяем 2-байтный `jne` (75 xx) на `nop; nop` (90 90).
ONBOARD_GATE_X64 = Gate(
    rb"\xbe\x09\x00\x00\x00\x45\x31\xc0\x45\x31\xc9\xe8....\x48\x85\xdb\x75.\x48\x8b[\x44\x84]\x24",
    rb"\xbe\x09\x00\x00\x00\x45\x31\xc0\x45\x31\xc9\xe8....\x48\x85\xdb\x90\x90\x48\x8b[\x44\x84]\x24",
    b"\x90\x90",
    offset=19,
    desc="onboardUser bypass (x64)",
)

# Gate 2 (x64, v2.40.0+): ValidateAndOnboardAccount — перед call OnboardUser добавлен 4-байтный
# `nop dword ptr [rax]` (0f 1f 40 00) и инвертирован переход: `je ok` (74 xx) вместо `jne err` (75 xx).
# Заменяем `je` (74) на безусловный `jmp` (eb). Вариант без NOP покрывает сборки Linux/macOS x64.
ONBOARD_GATE_X64_JE = Gate(
    rb"\xbe\x09\x00\x00\x00\x45\x31\xc0\x45\x31\xc9\x0f\x1f\x40\x00\xe8....\x48\x85\xdb\x74.",
    rb"\xbe\x09\x00\x00\x00\x45\x31\xc0\x45\x31\xc9\x0f\x1f\x40\x00\xe8....\x48\x85\xdb\xeb.",
    b"\xeb",
    offset=23,
    desc="onboardUser bypass (x64, je->jmp)",
)

ONBOARD_GATE_X64_JE_NONOP = Gate(
    rb"\xbe\x09\x00\x00\x00\x45\x31\xc0\x45\x31\xc9\xe8....\x48\x85\xdb\x74.",
    rb"\xbe\x09\x00\x00\x00\x45\x31\xc0\x45\x31\xc9\xe8....\x48\x85\xdb\xeb.",
    b"\xeb",
    offset=19,
    desc="onboardUser bypass (x64, je->jmp, no-nop)",
)

# Gate 2 (arm64): ValidateAndOnboardAccount — skips OnboardUser("free-tier") error on Apple Silicon / ARM64:
#   mov x4,#9 ; mov x5,xzr ; mov x6,xzr ; bl OnboardUser ; cbnz x1,err ; ldr x0,[sp,#...]
#   -> replace 4-byte `cbnz x1,err` with `nop` (1f 20 03 d5).
ONBOARD_GATE_ARM64 = Gate(
    rb"\x24\x01\x80\xd2\xe5\x03\x1f\xaa\xe6\x03\x1f\xaa...[\x94-\x97][\x01\x21\x41\x61\x81\xa1\xc1\xe1].[\x00-\x07]\xb5\xe0.[\x40-\x7f]\xf9",
    rb"\x24\x01\x80\xd2\xe5\x03\x1f\xaa\xe6\x03\x1f\xaa...[\x94-\x97]\x1f\x20\x03\xd5\xe0.[\x40-\x7f]\xf9",
    b"\x1f\x20\x03\xd5",
    offset=16,
    desc="onboardUser bypass (arm64)",
)

ONBOARD_GATE = MultiGate(
    ONBOARD_GATE_X64,
    ONBOARD_GATE_X64_JE,
    ONBOARD_GATE_X64_JE_NONOP,
    ONBOARD_GATE_ARM64,
    desc="onboardUser bypass",
)

# Gate 3 (x64, v2.40.0+): authclient.unifiedLoginEnabled(defaultVal bool) — в v2.40.0 при не заданной
# AGY_UNIFIED_LOGIN возвращает defaultVal=true (movzx eax, byte ptr [rsp+0x20]).
# Заменяем fallback на `xor eax, eax ; nop ; nop ; nop`, возвращая поведение v2.39.0 (unified=false).
UNIFIED_LOGIN_GATE_X64 = Gate(
    rb"\x81\x38\x74\x72\x75\x65\x75\x07\xb8\x01\x00\x00\x00\xc9\xc3\x31\xc0\xc9\xc3\x0f\xb6\x44\x24.\xc9\xc3",
    rb"\x81\x38\x74\x72\x75\x65\x75\x07\xb8\x01\x00\x00\x00\xc9\xc3\x31\xc0\xc9\xc3\x31\xc0\x90\x90\x90\xc9\xc3",
    b"\x31\xc0\x90\x90\x90",
    offset=19,
    desc="unifiedLogin=false (x64)",
)
UNIFIED_LOGIN_GATE = MultiGate(
    UNIFIED_LOGIN_GATE_X64,
    desc="unifiedLogin=false",
)

# Gate 4 (x64, v2.40.0+): authclient.checkFreeTierEligibility — общая проверка региона для
# ValidateConsumerPlan, ValidateAndOnboardAccount и discoverPlanSourcesWithBusinessCtx.func3.
# Заменяем входную проверку (test rax,rax ; je +0x0a) на немедленный возврат nil (`xor eax,eax ; leave ; ret ; nop`).
FREE_TIER_GATE_X64 = Gate(
    rb"\x48\x85\xc0\x74\x0a\x48\x8b\x50\x10\x48\x8b\x70\x18\xeb\x04\x31\xf6\x31\xd2\x31\xff\xeb\x03\x48\xff\xc7\x48\x39\xfe\x7e.\x4c\x8b\x04\xfa\x4d\x85\xc0",
    rb"\x31\xc0\xc9\xc3\x90\x48\x8b\x50\x10\x48\x8b\x70\x18\xeb\x04\x31\xf6\x31\xd2\x31\xff\xeb\x03\x48\xff\xc7\x48\x39\xfe\x7e.\x4c\x8b\x04\xfa\x4d\x85\xc0",
    b"\x31\xc0\xc9\xc3\x90",
    offset=0,
    desc="freeTierEligibility=ok (x64)",
)
FREE_TIER_GATE = MultiGate(
    FREE_TIER_GATE_X64,
    desc="freeTierEligibility=ok",
)

# Gate 5 (x64, v2.40.0+): authclient.ValidateConsumerPlan — обход ошибки OnboardUser("free-tier")
# в unified-пути (`call OnboardUser ; [nop] ; test rbx,rbx ; jne err ; test rax,rax` -> `nop; nop`).
CONSUMER_ONBOARD_GATE_X64 = Gate(
    rb"\xbe\x09\x00\x00\x00\x45\x31\xc0\x45\x31\xc9\xe8....\x90\x48\x85\xdb\x75.\x48\x85\xc0",
    rb"\xbe\x09\x00\x00\x00\x45\x31\xc0\x45\x31\xc9\xe8....\x90\x48\x85\xdb\x90\x90\x48\x85\xc0",
    b"\x90\x90",
    offset=20,
    desc="onboardConsumer bypass (x64)",
)
CONSUMER_ONBOARD_GATE_X64_NONOP = Gate(
    rb"\xbe\x09\x00\x00\x00\x45\x31\xc0\x45\x31\xc9\xe8....\x48\x85\xdb\x75.\x48\x85\xc0",
    rb"\xbe\x09\x00\x00\x00\x45\x31\xc0\x45\x31\xc9\xe8....\x48\x85\xdb\x90\x90\x48\x85\xc0",
    b"\x90\x90",
    offset=19,
    desc="onboardConsumer bypass (x64, no-nop)",
)
CONSUMER_ONBOARD_GATE = MultiGate(
    CONSUMER_ONBOARD_GATE_X64,
    CONSUMER_ONBOARD_GATE_X64_NONOP,
    desc="onboardConsumer bypass",
)


_ALL_MANAGER_CONCRETE_GATES = {
    g.desc: g
    for g in (
        MANAGER_GATE_X64,
        MANAGER_GATE_X64_DISP32,
        MANAGER_GATE_ARM64,
        MANAGER_GATE_ARM64_WIDE,
        ONBOARD_GATE_X64,
        ONBOARD_GATE_X64_JE,
        ONBOARD_GATE_X64_JE_NONOP,
        ONBOARD_GATE_ARM64,
        UNIFIED_LOGIN_GATE_X64,
        FREE_TIER_GATE_X64,
        CONSUMER_ONBOARD_GATE_X64,
        CONSUMER_ONBOARD_GATE_X64_NONOP,
    )
}

_PRIMARY_FUNC_SUFFIX = b"(*PersonalAuthValidator).Validate"
_ONBOARD_FUNC_SUFFIX = b"authclient.ValidateAndOnboardAccount"
_UNIFIED_LOGIN_FUNC_SUFFIX = b"authclient.unifiedLoginEnabled"
_FREE_TIER_FUNC_SUFFIX = b"authclient.checkFreeTierEligibility"
_CONSUMER_ONBOARD_FUNC_SUFFIX = b"authclient.ValidateConsumerPlan"

_OPTIONAL_MANAGER_GATES = (
    (ONBOARD_GATE, _ONBOARD_FUNC_SUFFIX),
    (UNIFIED_LOGIN_GATE, _UNIFIED_LOGIN_FUNC_SUFFIX),
    (FREE_TIER_GATE, _FREE_TIER_FUNC_SUFFIX),
    (CONSUMER_ONBOARD_GATE, _CONSUMER_ONBOARD_FUNC_SUFFIX),
)


def resolve_manager_gates(data):
    """Находит обязательный гейт hasValidAuth и присутствующие в сборке опциональные гейты
    (обход OnboardUser, отключение unifiedLogin, обход checkFreeTierEligibility и ValidateConsumerPlan).

    Сканирует только секции исполняемого кода (.text) с фильтрацией по архитектуре PE/ELF/Mach-O.
    При коллизии сигнатуры (неуникальность в большой сборке) сужает поиск до границ целевой
    Go-функции через встроенный pclntab.
    Возвращает (overall_kind, primary_kind, matches), где matches = [(kind, off, gate), ...].
    """
    layout = inspect_binary_layout(data)
    code_ranges = layout.get("code_ranges") or [(0, len(data))]
    arches = layout.get("arches") or set()
    go_funcs_cache = None

    def _get_go_ranges(suffix):
        nonlocal go_funcs_cache
        if go_funcs_cache is None:
            suffixes = (_PRIMARY_FUNC_SUFFIX,) + tuple(fn for _, fn in _OPTIONAL_MANAGER_GATES)
            go_funcs_cache = find_go_function_ranges(data, suffixes, layout=layout)
        return go_funcs_cache.get(suffix) or []

    try:
        p_kind, p_off, p_gate = MANAGER_GATE.resolve(data, layout=layout, ranges=code_ranges)
    except LookupError as first_err:
        # Если в будущей сборке сигнатура продублировалась в другом пакете — точечно сужаем через Go pclntab
        fn_ranges = _get_go_ranges(_PRIMARY_FUNC_SUFFIX)
        if not fn_ranges:
            raise first_err
        p_kind, p_off, p_gate = MANAGER_GATE.resolve(data, layout=layout, ranges=fn_ranges)

    matches = [(p_kind, p_off, p_gate)]

    if not arches or "x64" in arches or "arm64" in arches:
        for opt_gate, fn_suffix in _OPTIONAL_MANAGER_GATES:
            try:
                o_kind, o_off, o_gate = opt_gate.resolve(data, layout=layout, ranges=code_ranges)
                matches.append((o_kind, o_off, o_gate))
            except LookupError as o_err:
                if "не уникальна" in str(o_err):
                    fn_ranges = _get_go_ranges(fn_suffix)
                    if fn_ranges:
                        try:
                            o_kind, o_off, o_gate = opt_gate.resolve(data, layout=layout, ranges=fn_ranges)
                            matches.append((o_kind, o_off, o_gate))
                        except LookupError:
                            pass

    overall = "patched" if all(k == "patched" for k, _, _ in matches) else "unpatched"
    return overall, p_kind, matches


def verify_manager_gate_hints(path, gate_hints):
    """Быстро проверяет сохранённые смещения гейтов чтением 64 байт из файла (без mmap всего бинаря).

    gate_hints: список словарей [{"desc": str, "offset": int}, ...].
    Возвращает (overall, primary_gate, full_desc, verified_hints) или None, если проверка не прошла.
    """
    if not path or not gate_hints or not os.path.isfile(path):
        return None
    try:
        verified = []
        primary_gate = None
        with open(path, "rb") as f:
            for item in gate_hints:
                desc = item.get("desc", "")
                off = int(item.get("offset", -1))
                gate = _ALL_MANAGER_CONCRETE_GATES.get(desc)
                if gate is None or off < 0:
                    return None
                kind = gate.verify_at_offset(f, off)
                if kind is None:
                    return None
                if primary_gate is None:
                    primary_gate = gate
                verified.append((kind, off, gate))
        if not verified:
            return None
        overall = "patched" if all(k == "patched" for k, _, _ in verified) else "unpatched"
        full_desc = " + ".join(g.desc for _, _, g in verified)
        hints_out = [{"desc": g.desc, "offset": o} for _, o, g in verified]
        return overall, primary_gate, full_desc, hints_out
    except Exception:
        return None


def get_detailed_status(path):
    """Возвращает (overall, primary_gate, full_desc, gate_hints) без исключений наружу."""
    if not path or not os.path.isfile(path):
        return ("unknown", None, "", [])
    try:
        with _mapped(path) as d:
            try:
                overall, _p_kind, matches = resolve_manager_gates(d)
                full_desc = " + ".join(g.desc for _, _, g in matches)
                hints = [{"desc": g.desc, "offset": o} for _, o, g in matches]
                return (overall, matches[0][2], full_desc, hints)
            except LookupError:
                return ("unknown", None, "", [])
    except OSError:
        return ("unknown", None, "", [])


from patcher.manager.discovery import (
    find_asar_relative_to_manager,
    get_antigravity_version,
    read_package_json_from_asar,
)


def check_antigravity_version(asar_path=None, manager_path=None):
    ver_str = get_antigravity_version(manager_path) if manager_path else None
    if ver_str is None and asar_path:
        ver_str = read_package_json_from_asar(asar_path)
    if ver_str is None:
        return VersionStatus.NOT_FOUND, None

    try:
        detected = Version(ver_str)
        minimum = Version(MIN_ANTIGRAVITY_VERSION)
        status = VersionStatus.OK if detected >= minimum else VersionStatus.TOO_OLD
        return status, ver_str
    except Exception:
        return VersionStatus.PARSE_ERROR, ver_str


@contextlib.contextmanager
def _scan_data(f):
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
    with open(path, "rb") as f:
        with _scan_data(f) as data:
            yield data


def is_locked(path):
    if os.name != "nt":
        return False
    try:
        with open(path, "r+b"):
            return False
    except OSError:
        return True


def get_status(path):
    if not path or not os.path.isfile(path):
        return ("unknown", None)
    try:
        with _mapped(path) as d:
            try:
                overall, _p_kind, matches = resolve_manager_gates(d)
                return (overall, matches[0][2])
            except LookupError:
                return ("unknown", None)
    except OSError:
        return ("unknown", None)


def is_already_patched(path):
    return get_status(path)[0] == "patched"


def _make_backup(path):
    bak = path + BAK_EXT
    if os.path.exists(bak):
        if filecmp.cmp(path, bak, shallow=False):
            return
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


def do_patch_manager(path):
    from patcher.cli import confirmed
    from patcher.utils.captcha import confirm_with_captcha

    if not path or not os.path.isfile(path):
        from patcher.cli import offer_download_and_block
        offer_download_and_block("Antigravity 2.0")
        return

    hash_before = file_hash(path)
    info(f"Цель: {color(path, COLOR_CYAN)}")
    hint(f"Размер: {color(format_bytes(file_size(path)), COLOR_CYAN)}")

    # Проверка версии Antigravity (учитывает как stock app.asar, так и распакованный app/package.json от Rudex)
    asar_path = find_asar_relative_to_manager(path)
    ver_status, ver_str = check_antigravity_version(asar_path=asar_path, manager_path=path)
    if ver_status == VersionStatus.TOO_OLD:
        err(f"Неподдерживаемая версия: {ver_str}")
        err(f"Минимально требуемая: {MIN_ANTIGRAVITY_VERSION}")
        hint("Обновите Antigravity и попробуйте снова.")
        if not confirmed("Продолжить всё равно?"):
            return
    elif ver_status == VersionStatus.NOT_FOUND and asar_path:
        warn("Не удалось определить версию Antigravity (package.json не найден в ASAR).")
        if not confirmed("Продолжить без проверки версии?"):
            return
    elif ver_status == VersionStatus.PARSE_ERROR:
        warn(f"Не удалось разобрать строку версии: {ver_str}")
        if not confirmed("Продолжить всё равно?"):
            return
    print()

    write_success = False
    patches_to_write = []
    matched_desc = ""
    for attempt in range(2):
        if is_locked(path):
            if attempt == 0:
                warn("Бинарь занят (Antigravity 2.0 сейчас запущен).")
                if confirmed("Закрыть запущенные процессы Antigravity автоматически и повторить?"):
                    terminate_processes(["Antigravity", "Antigravity IDE", "antigravity", "antigravity-ide", "language_server"])
                    import time
                    time.sleep(1.5)
                    continue
            err("Файл заблокирован — сначала закройте приложение.")
            return

        patches_to_write = []
        primary_kind = "unpatched"
        try:
            with _mapped(path) as d:
                try:
                    overall, primary_kind, matches = resolve_manager_gates(d)
                except LookupError as e:
                    err(f"{e}")
                    handle_patch_failure()
                    return
                if overall == "patched":
                    hint("Antigravity 2.0 уже пропатчен.")
                    if not confirm_with_captcha("Применить патч повторно?"):
                        return
                    patches_to_write = [(o, g) for _k, o, g in matches]
                else:
                    patches_to_write = [(o, g) for k, o, g in matches if k == "unpatched"]
                matched_desc = " + ".join(f"{g.desc} @ 0x{o:x}" for o, g in patches_to_write)
        except OSError as e:
            err(f"Ошибка чтения: {e}")
            return

        try:
            all_unpatched = all(k == "unpatched" for k, _, _ in matches)
            if all_unpatched:
                _make_backup(path)
        except (PermissionError, OSError) as e:
            err(f"Ошибка создания бэкапа: {e}")
            if sys.platform == "darwin":
                hint("macOS заблокировала запись внутри Antigravity.app (Errno 1 Operation not permitted).")
                hint("Закройте Antigravity и перезапустите DePatch через sudo:")
                hint("  sudo python3 main.py   (или sudo ./DePatch_macOS)")
                hint("Если ошибка сохраняется: проверьте флаги ls -lO (DePatch уже пробовал 'chflags nouchg').")
            else:
                hint("Нет прав на запись — запустите от имени администратора/root и закройте Antigravity.")
            handle_patch_failure()
            return

        try:
            if os.name == "nt":
                file_len = os.path.getsize(path)
                for p_off, p_gate in patches_to_write:
                    if p_off < 0 or p_off + len(p_gate.fix) > file_len:
                        raise ValueError(f"Смещение за пределами файла: 0x{p_off:x}")
                with open(path, "r+b") as f:
                    for p_off, p_gate in patches_to_write:
                        f.seek(p_off)
                        f.write(p_gate.fix)
                    f.flush()
                    os.fsync(f.fileno())
            else:
                if sys.platform == "darwin":
                    ensure_macos_writable(path)
                atomic_patch_file_posix(path, patches_to_write)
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
                if confirmed("Закрыть запущенные процессы Antigravity автоматически и повторить?"):
                    terminate_processes(["Antigravity", "Antigravity IDE", "antigravity", "antigravity-ide", "language_server"])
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

    try:
        from patcher.manager.remote_patcher import patch_ag2_ssh_remote
        ssh_res = patch_ag2_ssh_remote(path)
        if ssh_res.get("changed"):
            step("Патч SSH-хоста Antigravity 2.0", True, ssh_res.get("detail") or "SSH Host")
    except Exception as e:
        warn(f"SSH-хост Antigravity 2.0 не обновлён: {e}")

    sig_bin_ok = resign_macos_binary(path)
    sig_app_ok = resign_macos_bundle(path)
    if sys.platform == "darwin" and (not sig_bin_ok or not sig_app_ok):
        warn("Переподпись codesign на macOS завершилась с ошибкой — проверьте права sudo.")
    hash_after = file_hash(path)
    print()
    step("Патч бинаря Antigravity 2.0", True, matched_desc)
    print()
    panel_rows = [
        ("Цель", os.path.basename(path)),
        ("Сигнатура", matched_desc),
    ]
    if hash_before and hash_after:
        panel_rows.append(("До", f"{hash_before[:8]}...{hash_before[56:]}"))
        panel_rows.append(("После", f"{hash_after[:8]}...{hash_after[56:]}"))
    print_panel("ПАТЧ ЗАВЕРШЁН", panel_rows)
    hint("Перезапустите Antigravity 2.0, чтобы изменения вступили в силу.")


def do_restore_manager(path):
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
        warn("Antigravity 2.0 не пропатчен — откат пропущен (бэкап может быть от другой сборки).")
        if not confirmed("Восстановить из бэкапа всё равно?"):
            hint("Восстановление отменено.")
            return

    if is_locked(path):
        err("Бинарь занят — сначала закройте приложение.")
        return

    if not confirmed("Восстановить Antigravity 2.0 из бэкапа?"):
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

    try:
        from patcher.manager.remote_patcher import restore_ag2_ssh_remote
        if restore_ag2_ssh_remote(path):
            info("SSH-хост Antigravity 2.0 восстановлен из бэкапа.")
    except Exception as e:
        warn(f"Не удалось откатить SSH-хост: {e}")

    sig_bin_ok = resign_macos_binary(path)
    sig_app_ok = resign_macos_bundle(path)
    if sys.platform == "darwin" and (not sig_bin_ok or not sig_app_ok):
        warn("Переподпись codesign на macOS завершилась с ошибкой.")
    hash_after = file_hash(path)
    print()
    panel_rows = [("Цель", os.path.basename(path))]
    if hash_before and hash_after and hash_before != hash_after:
        panel_rows.append(("До", f"{hash_before[:8]}...{hash_before[56:]}"))
        panel_rows.append(("После", f"{hash_after[:8]}...{hash_after[56:]}"))
    print_panel("ОТКАТ ЗАВЕРШЁН", panel_rows)
