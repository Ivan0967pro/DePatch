"""Быстрый анализ формата бинарников (PE / ELF / Mach-O), секций .text и Go pclntab."""

import mmap
import re
import struct

_REGEX_META = set(b".*+?[]()|^${}")
_QUANTIFIERS = set(b"*+?{")

_ANCHOR_CACHE = {}
_LITERAL_RE_CACHE = {}


def _skip_char_class(raw_pattern, start):
    """Возвращает индекс закрывающей ']' для символьного класса '[...]', либо -1."""
    n = len(raw_pattern)
    j = start + 1
    if j < n and raw_pattern[j] == 0x5E:  # [^...]
        j += 1
    if j < n and raw_pattern[j] == 0x5D:  # ведущая ']' трактуется как литерал
        j += 1
    while j < n:
        c = raw_pattern[j]
        if c == 0x5C:  # backslash escape внутри [...]
            j += 2
            continue
        if c == 0x5D:
            return j
        j += 1
    return -1


def _has_top_level_alternation(raw_pattern):
    """Возвращает True, если паттерн содержит неэкранированный '|' на верхнем уровне (вне скобок и [...])."""
    n = len(raw_pattern)
    i = 0
    depth = 0
    while i < n:
        ch = raw_pattern[i]
        if ch == 0x5C:
            if i + 1 < n and raw_pattern[i + 1] == 0x78 and i + 3 < n:
                i += 4
            else:
                i += 2
            continue
        if ch == 0x5B:
            end_cls = _skip_char_class(raw_pattern, i)
            if end_cls == -1:
                break
            i = end_cls + 1
            continue
        if ch == 0x28:  # '('
            depth += 1
        elif ch == 0x29:  # ')'
            if depth > 0:
                depth -= 1
        elif ch == 0x7C and depth == 0:  # top-level '|'
            return True
        i += 1
    return False


def _parse_exact_repeat(raw_pattern, pos):
    """Если в raw_pattern[pos:] записан точный квантификатор '{k}' (k >= 1), возвращает (k, next_pos), иначе None."""
    n = len(raw_pattern)
    if pos >= n or raw_pattern[pos] != 0x7B:
        return None
    end = raw_pattern.find(b"}", pos + 1, min(n, pos + 10))
    if end == -1:
        return None
    inner = raw_pattern[pos + 1 : end]
    if not inner or not inner.isdigit():
        return None
    k = int(inner)
    if k < 1 or k > 64:
        return None
    return k, end + 1


def extract_fixed_prefix_anchor(raw_pattern):
    """Извлекает ведущий литеральный байтовый префикс из raw-regex байтов (для C-уровневого .find()).

    Возвращает bytes (длины >= 3) или b'', если паттерн не начинается с надёжного литерала.
    """
    if not isinstance(raw_pattern, (bytes, bytearray)) or not raw_pattern:
        return b""
    raw_bytes = bytes(raw_pattern)
    if _has_top_level_alternation(raw_bytes):
        return b""

    out = bytearray()
    i = 0
    n = len(raw_bytes)
    while i < n:
        ch = raw_bytes[i]
        if ch in _REGEX_META:
            break
        if ch == 0x5C:  # backslash escape
            if i + 1 >= n:
                break
            nxt = raw_bytes[i + 1]
            if nxt == 0x78 and i + 3 < n:  # \xHH
                hex_part = raw_bytes[i + 2 : i + 4]
                try:
                    val = int(hex_part, 16)
                except ValueError:
                    break
                step = 4
            elif nxt in _REGEX_META or nxt == 0x5C:
                val = nxt
                step = 2
            else:
                # \d, \s, \w, \b, \1 etc. — не фиксированный байт
                break
        else:
            val = ch
            step = 1

        # Если сразу после байта идёт квантификатор (*, +, ?, {), проверяем точный {k}
        if i + step < n and raw_bytes[i + step] in _QUANTIFIERS:
            exact = _parse_exact_repeat(raw_bytes, i + step)
            if exact is None:
                break
            k, next_i = exact
            out.extend([val] * k)
            i = next_i
            continue
        out.append(val)
        i += step

    return bytes(out) if len(out) >= 3 else b""


def _get_fixed_offset_anchor(compiled_regex):
    """Находит самую длинную фиксированную подпоследовательность байтов (>= 3 байт) с точным смещением
    от начала совпадения, даже если паттерн начинается с '.' или '[...]' (например, ARM64 гейты).
    """
    cached = _ANCHOR_CACHE.get(compiled_regex)
    if cached is not None:
        return cached

    raw = getattr(compiled_regex, "pattern", None)
    flags = getattr(compiled_regex, "flags", 0)
    if (
        not isinstance(raw, (bytes, bytearray))
        or not raw
        or (flags & re.IGNORECASE)
        or _has_top_level_alternation(raw)
    ):
        res = (b"", 0)
        if len(_ANCHOR_CACHE) < 256:
            _ANCHOR_CACHE[compiled_regex] = res
        return res

    raw_bytes = bytes(raw)
    has_dotall = bool(flags & re.DOTALL)
    cur_run = bytearray()
    cur_start = 0
    best_anchor = b""
    best_offset = 0
    byte_offset = 0
    i = 0
    n = len(raw_bytes)

    def _flush():
        nonlocal best_anchor, best_offset
        if len(cur_run) > len(best_anchor):
            best_anchor = bytes(cur_run)
            best_offset = cur_start
        cur_run.clear()

    while i < n:
        ch = raw_bytes[i]
        if ch == 0x2E:  # '.'
            if not has_dotall:
                break
            step_end = i + 1
            count = 1
            if step_end < n and raw_bytes[step_end] in _QUANTIFIERS:
                exact = _parse_exact_repeat(raw_bytes, step_end)
                if exact is None:
                    break
                count, step_end = exact
            _flush()
            byte_offset += count
            i = step_end
            continue

        if ch == 0x5B:  # '[...]'
            end_cls = _skip_char_class(raw_bytes, i)
            if end_cls == -1:
                break
            step_end = end_cls + 1
            count = 1
            if step_end < n and raw_bytes[step_end] in _QUANTIFIERS:
                exact = _parse_exact_repeat(raw_bytes, step_end)
                if exact is None:
                    break
                count, step_end = exact
            _flush()
            byte_offset += count
            i = step_end
            continue

        if ch in _REGEX_META:
            break

        if ch == 0x5C:
            if i + 1 >= n:
                break
            nxt = raw_bytes[i + 1]
            if nxt == 0x78 and i + 3 < n:
                try:
                    val = int(raw_bytes[i + 2 : i + 4], 16)
                except ValueError:
                    break
                step = 4
            elif nxt in _REGEX_META or nxt == 0x5C:
                val = nxt
                step = 2
            else:
                break
        else:
            val = ch
            step = 1

        step_end = i + step
        count = 1
        if step_end < n and raw_bytes[step_end] in _QUANTIFIERS:
            exact = _parse_exact_repeat(raw_bytes, step_end)
            if exact is None:
                break
            count, step_end = exact

        if not cur_run:
            cur_start = byte_offset
        cur_run.extend([val] * count)
        byte_offset += count
        i = step_end

    _flush()
    res = (best_anchor, best_offset) if len(best_anchor) >= 3 else (b"", 0)
    if len(_ANCHOR_CACHE) >= 256:
        _ANCHOR_CACHE.clear()
    _ANCHOR_CACHE[compiled_regex] = res
    return res


def _get_literal_re(anchor):
    rx = _LITERAL_RE_CACHE.get(anchor)
    if rx is None:
        if len(_LITERAL_RE_CACHE) >= 256:
            _LITERAL_RE_CACHE.clear()
        rx = re.compile(re.escape(anchor))
        _LITERAL_RE_CACHE[anchor] = rx
    return rx


def _normalize_ranges(ranges, data_len):
    """Нормализует, обрезает по границам [0, data_len] и сливает перекрывающиеся диапазоны."""
    if not ranges or data_len <= 0:
        return []
    clipped = []
    for start, end in ranges:
        s = max(0, int(start))
        e = min(data_len, int(end))
        if s < e:
            clipped.append((s, e))
    if len(clipped) <= 1:
        return clipped
    clipped.sort(key=lambda r: r[0])
    merged = [clipped[0]]
    for s, e in clipped[1:]:
        prev_s, prev_e = merged[-1]
        if s < prev_e:
            if e > prev_e:
                merged[-1] = (prev_s, e)
        else:
            merged.append((s, e))
    return merged


def find_regex_matches_in_ranges(data, compiled_regex, ranges, prefix_anchor=b"", max_matches=None):
    """Ищет совпадения compiled_regex только внутри заданных диапазонов [(start, end), ...].

    При наличии фиксированного байтового якоря (ведущего или со смещением) использует быстрый
    C-уровневый поиск + regex.match() при 100% эквивалентности с compiled_regex.finditer().
    Возвращает список начальных файловых смещений.
    """
    hits = []
    data_len = len(data) if data is not None else 0
    if data_len == 0:
        return hits

    norm_ranges = _normalize_ranges(ranges, data_len)
    if not norm_ranges:
        return hits

    flags = getattr(compiled_regex, "flags", 0)
    raw_pat = getattr(compiled_regex, "pattern", b"")
    anchor = b""
    anchor_off = 0
    if not (flags & re.IGNORECASE):
        if prefix_anchor and not (isinstance(raw_pat, (bytes, bytearray)) and _has_top_level_alternation(raw_pat)):
            anchor = bytes(prefix_anchor)
            anchor_off = 0
        else:
            anchor, anchor_off = _get_fixed_offset_anchor(compiled_regex)

    is_mmap = isinstance(data, mmap.mmap)
    has_find = hasattr(data, "find")
    use_anchor = bool(anchor) and (has_find or is_mmap)
    # На больших mmap-буферах компилированный литерал _sre использует SIMD fastsearch (в 2-3 раза быстрее mmap.find)
    lit_re = _get_literal_re(anchor) if (use_anchor and is_mmap and len(anchor) >= 4) else None

    for s, e in norm_ranges:
        if use_anchor:
            min_start = s
            pos = s + anchor_off
            anchor_len = len(anchor)
            if pos + anchor_len > e:
                continue

            if lit_re is not None:
                while pos + anchor_len <= e:
                    m_lit = lit_re.search(data, pos, e)
                    if m_lit is None:
                        break
                    a_idx = m_lit.start()
                    cand = a_idx - anchor_off
                    if cand < min_start:
                        pos = min_start + anchor_off
                        continue
                    m = compiled_regex.match(data, cand, e)
                    if m is not None:
                        hits.append(cand)
                        if max_matches and len(hits) >= max_matches:
                            return hits
                        min_start = max(cand + 1, m.end())
                        pos = max(a_idx + 1, min_start + anchor_off)
                    else:
                        pos = a_idx + 1
            else:
                while pos + anchor_len <= e:
                    a_idx = data.find(anchor, pos, e)
                    if a_idx == -1:
                        break
                    cand = a_idx - anchor_off
                    if cand < min_start:
                        pos = min_start + anchor_off
                        continue
                    m = compiled_regex.match(data, cand, e)
                    if m is not None:
                        hits.append(cand)
                        if max_matches and len(hits) >= max_matches:
                            return hits
                        min_start = max(cand + 1, m.end())
                        pos = max(a_idx + 1, min_start + anchor_off)
                    else:
                        pos = a_idx + 1
        else:
            for m in compiled_regex.finditer(data, s, e):
                hits.append(m.start())
                if max_matches and len(hits) >= max_matches:
                    return hits

    return hits


def _parse_pe_layout(data):
    n = len(data)
    if n < 64 or bytes(data[:2]) != b"MZ":
        return None
    pe_off = struct.unpack_from("<I", data, 0x3C)[0]
    if pe_off < 0x40 or pe_off + 24 > n:
        return None
    sig, mach, nsec, _ts, _psym, _nsym, opt_sz, _chars = struct.unpack_from("<4sHHIIIHH", data, pe_off)
    if sig != b"PE\x00\x00":
        return None

    arch = "x64" if mach == 0x8664 else ("arm64" if mach == 0xAA64 else None)
    arches = {arch} if arch else set()

    image_base = 0
    opt_off = pe_off + 24
    if opt_sz >= 32 and opt_off + opt_sz <= n:
        opt_magic = struct.unpack_from("<H", data, opt_off)[0]
        if opt_magic == 0x20B:  # PE32+ (64-bit)
            image_base = struct.unpack_from("<Q", data, opt_off + 24)[0]
        elif opt_magic == 0x10B:  # PE32 (32-bit)
            image_base = struct.unpack_from("<I", data, opt_off + 28)[0]

    sec_off = opt_off + opt_sz
    avail_secs = max(0, (n - sec_off) // 40) if sec_off <= n else 0
    sec_count = min(nsec, 128, avail_secs)
    code_ranges = []
    rodata_ranges = []
    data_fallback_ranges = []
    text_raw_offset = None
    text_va = None
    text_vsize = 0

    for i in range(sec_count):
        name, vsz, va, rsz, rptr, _, _, _, _, schars = struct.unpack_from(
            "<8sIIIIIIHHI", data, sec_off + i * 40
        )
        if rsz == 0 or rptr >= n:
            continue
        end = min(n, rptr + rsz)
        if end <= rptr:
            continue
        nm = name.rstrip(b"\x00").lower()
        if schars & 0x20000000:  # IMAGE_SCN_MEM_EXECUTE
            if nm == b".text":
                code_ranges.insert(0, (rptr, end))
                if text_raw_offset is None:
                    text_raw_offset = rptr
                    text_va = image_base + va
                    text_vsize = max(vsz, rsz)
            else:
                code_ranges.append((rptr, end))
        elif nm in (b".gopclntab", b".rdata", b".rodata"):
            if nm == b".gopclntab":
                rodata_ranges.insert(0, (rptr, end))
            else:
                rodata_ranges.append((rptr, end))
        elif nm in (b".data", b".noptrdata"):
            data_fallback_ranges.append((rptr, end))

    all_rodata = rodata_ranges + data_fallback_ranges
    effective_code = code_ranges or [(0, n)]
    slice_info = {
        "arch": arch,
        "slice_offset": 0,
        "slice_size": n,
        "code_ranges": effective_code,
        "rodata_ranges": all_rodata,
        "text_raw_offset": text_raw_offset,
        "text_va": text_va,
        "text_vsize": text_vsize,
    }
    return {
        "format": "pe",
        "arch": arch,
        "arches": arches,
        "code_ranges": effective_code,
        "rodata_ranges": all_rodata,
        "text_raw_offset": text_raw_offset,
        "text_va": text_va,
        "text_vsize": text_vsize,
        "slices": [slice_info],
        "arch_code_ranges": {arch: effective_code} if arch else {},
    }


def _parse_elf_layout(data):
    n = len(data)
    if n < 64 or bytes(data[:4]) != b"\x7fELF":
        return None
    ei_class = data[4]
    ei_data = data[5]
    if ei_class != 2 or ei_data != 1:  # ELF64 Little-Endian
        return None

    e_machine = struct.unpack_from("<H", data, 18)[0]
    arch = "x64" if e_machine == 62 else ("arm64" if e_machine == 183 else None)
    arches = {arch} if arch else set()

    e_phoff, e_shoff = struct.unpack_from("<QQ", data, 32)
    e_phentsize, e_phnum, e_shentsize, e_shnum, e_shstrndx = struct.unpack_from("<HHHHH", data, 54)

    code_ranges = []
    rodata_ranges = []
    relro_ranges = []
    text_raw_offset = None
    text_va = None
    text_vsize = 0

    if e_shoff and e_shentsize >= 64 and 0 < e_shnum <= 4096 and e_shoff + e_shnum * e_shentsize <= n:
        shstr_off = 0
        shstr_sz = 0
        if e_shstrndx < e_shnum:
            _, _, _, _, shstr_off, shstr_sz = struct.unpack_from(
                "<IIQQQQ", data, e_shoff + e_shstrndx * e_shentsize
            )

        for i in range(e_shnum):
            sh_name, sh_type, sh_flags, sh_addr, sh_offset, sh_size = struct.unpack_from(
                "<IIQQQQ", data, e_shoff + i * e_shentsize
            )
            if sh_type == 8 or sh_size == 0 or sh_offset >= n:  # SHT_NOBITS
                continue
            end = min(n, sh_offset + sh_size)
            if end <= sh_offset:
                continue

            sec_name = b""
            if shstr_off and sh_name < shstr_sz and shstr_off + sh_name < n:
                ns = shstr_off + sh_name
                str_limit = min(n, ns + 64, shstr_off + shstr_sz)
                ne = data.find(b"\x00", ns, str_limit)
                if ne != -1:
                    sec_name = bytes(data[ns:ne]).lower()

            if sh_flags & 0x4:  # SHF_EXECINSTR
                if sec_name == b".text":
                    code_ranges.insert(0, (sh_offset, end))
                    if text_raw_offset is None:
                        text_raw_offset = sh_offset
                        text_va = sh_addr
                        text_vsize = sh_size
                else:
                    code_ranges.append((sh_offset, end))
                    if text_raw_offset is None:
                        text_raw_offset = sh_offset
                        text_va = sh_addr
                        text_vsize = sh_size
            elif sec_name in (b".gopclntab", b".data.rel.ro.gopclntab", b".rodata"):
                if b"gopclntab" in sec_name:
                    rodata_ranges.insert(0, (sh_offset, end))
                else:
                    rodata_ranges.append((sh_offset, end))
            elif sec_name in (b".data.rel.ro", b".noptrdata", b".data"):
                relro_ranges.append((sh_offset, end))

    # Fallback для stripped ELF бинарников без таблицы секций (e_shnum == 0): используем PT_LOAD сегменты
    if not code_ranges and e_phoff and e_phentsize >= 56 and 0 < e_phnum <= 256 and e_phoff + e_phnum * e_phentsize <= n:
        for i in range(e_phnum):
            p_type, p_flags, p_offset, p_vaddr, _p_paddr, p_filesz, p_memsz, _p_align = struct.unpack_from(
                "<IIQQQQQQ", data, e_phoff + i * e_phentsize
            )
            if p_type != 1 or p_filesz == 0 or p_offset >= n:  # PT_LOAD == 1
                continue
            end = min(n, p_offset + p_filesz)
            if end <= p_offset:
                continue
            if p_flags & 0x1:  # PF_X
                code_ranges.append((p_offset, end))
                if text_raw_offset is None:
                    text_raw_offset = p_offset
                    text_va = p_vaddr
                    text_vsize = max(p_filesz, p_memsz)
            elif not rodata_ranges:
                relro_ranges.append((p_offset, end))

    all_rodata = rodata_ranges + relro_ranges
    effective_code = code_ranges or [(0, n)]
    slice_info = {
        "arch": arch,
        "slice_offset": 0,
        "slice_size": n,
        "code_ranges": effective_code,
        "rodata_ranges": all_rodata,
        "text_raw_offset": text_raw_offset,
        "text_va": text_va,
        "text_vsize": text_vsize,
    }
    return {
        "format": "elf",
        "arch": arch,
        "arches": arches,
        "code_ranges": effective_code,
        "rodata_ranges": all_rodata,
        "text_raw_offset": text_raw_offset,
        "text_va": text_va,
        "text_vsize": text_vsize,
        "slices": [slice_info],
        "arch_code_ranges": {arch: effective_code} if arch else {},
    }


def _parse_macho64_slice(data, slice_off, slice_end):
    if slice_off < 0 or slice_end > len(data) or slice_end - slice_off < 32:
        return None
    magic = struct.unpack_from("<I", data, slice_off)[0]
    if magic != 0xFEEDFACF:  # MH_MAGIC_64
        return None
    cputype, _cpusub, _ftype, ncmds, sizeofcmds = struct.unpack_from("<IIIII", data, slice_off + 4)
    arch = "x64" if cputype == 0x01000007 else ("arm64" if cputype == 0x0100000C else None)

    code_ranges = []
    rodata_ranges = []
    extra_rodata = []
    text_raw_offset = None
    text_va = None
    text_vsize = 0

    pos = slice_off + 32
    cmds_limit = min(slice_end, pos + sizeofcmds) if sizeofcmds else slice_end
    for _ in range(min(ncmds, 512)):
        if pos + 8 > cmds_limit:
            break
        cmd, cmdsize = struct.unpack_from("<II", data, pos)
        if cmdsize < 8 or pos + cmdsize > cmds_limit:
            break
        if cmd == 0x19 and cmdsize >= 72:  # LC_SEGMENT_64
            nsects = struct.unpack_from("<I", data, pos + 64)[0]
            spos = pos + 72
            for _s in range(min(nsects, 256)):
                if spos + 80 > pos + cmdsize:
                    break
                sectname = bytes(data[spos : spos + 16]).rstrip(b"\x00").lower()
                segname = bytes(data[spos + 16 : spos + 32]).rstrip(b"\x00").lower()
                addr, size, offset, _align, _reloff, _nreloc, sflags = struct.unpack_from(
                    "<QQIIIII", data, spos + 32
                )
                spos += 80
                sect_type = sflags & 0xFF
                # Игнорируем S_ZEROFILL / S_GB_ZEROFILL / S_THREAD_LOCAL_ZEROFILL и нулевые файловые смещения
                if size == 0 or offset == 0 or sect_type in (0x1, 0xC, 0x12):
                    continue
                abs_start = slice_off + offset
                abs_end = min(slice_end, abs_start + size)
                if abs_end <= abs_start:
                    continue
                if sectname == b"__text" and segname == b"__text":
                    code_ranges.insert(0, (abs_start, abs_end))
                    if text_raw_offset is None:
                        text_raw_offset = abs_start
                        text_va = addr
                        text_vsize = size
                elif sflags & 0x80000400:  # S_ATTR_PURE_INSTRUCTIONS | S_ATTR_SOME_INSTRUCTIONS
                    code_ranges.append((abs_start, abs_end))
                elif sectname == b"__gopclntab":
                    rodata_ranges.insert(0, (abs_start, abs_end))
                elif sectname in (b"__rodata", b"__const"):
                    rodata_ranges.append((abs_start, abs_end))
                elif sectname in (b"__noptrdata", b"__data"):
                    extra_rodata.append((abs_start, abs_end))
        pos += cmdsize

    effective_code = code_ranges or [(slice_off, slice_end)]
    return {
        "arch": arch,
        "slice_offset": slice_off,
        "slice_size": slice_end - slice_off,
        "code_ranges": effective_code,
        "rodata_ranges": rodata_ranges + extra_rodata,
        "text_raw_offset": text_raw_offset,
        "text_va": text_va,
        "text_vsize": text_vsize,
    }


def _parse_macho_layout(data):
    n = len(data)
    if n < 32:
        return None
    head4 = bytes(data[:4])
    if head4 == b"\xcf\xfa\xed\xfe":  # 64-bit LE Mach-O (MH_MAGIC_64)
        sl = _parse_macho64_slice(data, 0, n)
        if not sl:
            return None
        arches = {sl["arch"]} if sl["arch"] else set()
        return {
            "format": "macho",
            "arch": sl["arch"],
            "arches": arches,
            "code_ranges": sl["code_ranges"],
            "rodata_ranges": sl["rodata_ranges"],
            "text_raw_offset": sl["text_raw_offset"],
            "text_va": sl["text_va"],
            "text_vsize": sl["text_vsize"],
            "slices": [sl],
            "arch_code_ranges": {sl["arch"]: sl["code_ranges"]} if sl["arch"] else {},
        }

    # Universal / Fat Mach-O:
    #   0xCAFEBABE / 0xBEBAFECA — 32-bit fat_arch (20 bytes per slice)
    #   0xCAFEBABF / 0xBFBAFECA — 64-bit fat_arch_64 (32 bytes per slice)
    fat_spec = None
    if head4 == b"\xca\xfe\xba\xbe":
        fat_spec = (">", False)
    elif head4 == b"\xbe\xba\xfe\xca":
        fat_spec = ("<", False)
    elif head4 == b"\xca\xfe\xba\xbf":
        fat_spec = (">", True)
    elif head4 == b"\xbf\xba\xfe\xca":
        fat_spec = ("<", True)

    if fat_spec is not None:
        endian, is_fat64 = fat_spec
        entry_sz = 32 if is_fat64 else 20
        nfat = struct.unpack_from(f"{endian}I", data, 4)[0]
        hdr_end = 8 + nfat * entry_sz
        if nfat == 0 or nfat > 32 or hdr_end > n:
            return None
        arches = set()
        code_ranges = []
        rodata_ranges = []
        slices = []
        arch_code_ranges = {}
        text_raw_offset = None
        for i in range(nfat):
            ent_off = 8 + i * entry_sz
            if is_fat64:
                _cpu, _sub, offset, size, _align, _res = struct.unpack_from(f"{endian}IIQQII", data, ent_off)
            else:
                _cpu, _sub, offset, size, _align = struct.unpack_from(f"{endian}IIIII", data, ent_off)
            if offset < hdr_end or offset >= n or size == 0:
                continue
            sl = _parse_macho64_slice(data, offset, min(n, offset + size))
            if not sl:
                continue
            slices.append(sl)
            if sl["arch"]:
                arches.add(sl["arch"])
                arch_code_ranges.setdefault(sl["arch"], []).extend(sl["code_ranges"])
            code_ranges.extend(sl["code_ranges"])
            rodata_ranges.extend(sl["rodata_ranges"])
            if text_raw_offset is None and sl["text_raw_offset"] is not None:
                text_raw_offset = sl["text_raw_offset"]

        # Отсеиваем Java .class и прочие не-Mach-O файлы с заголовком 0xCAFEBABE
        if not slices:
            return None

        single_arch = next(iter(arches)) if len(arches) == 1 else None
        return {
            "format": "macho_fat",
            "arch": single_arch,
            "arches": arches,
            "code_ranges": code_ranges or [(0, n)],
            "rodata_ranges": rodata_ranges,
            "text_raw_offset": text_raw_offset,
            "slices": slices,
            "arch_code_ranges": arch_code_ranges,
        }

    return None


def inspect_binary_layout(data):
    """Быстро (<0.2 мс) разбирает заголовок PE / ELF / Mach-O и возвращает карту секций и архитектуры."""
    n = len(data) if data is not None else 0
    if n < 32:
        fallback_ranges = [(0, n)] if n > 0 else []
        return {
            "format": "unknown",
            "arch": None,
            "arches": set(),
            "code_ranges": fallback_ranges,
            "rodata_ranges": [],
            "text_raw_offset": None,
            "slices": [],
            "arch_code_ranges": {},
        }
    try:
        for parser in (_parse_pe_layout, _parse_elf_layout, _parse_macho_layout):
            res = parser(data)
            if res is not None:
                return res
    except Exception:
        pass
    return {
        "format": "unknown",
        "arch": None,
        "arches": set(),
        "code_ranges": [(0, n)],
        "rodata_ranges": [],
        "text_raw_offset": None,
        "slices": [],
        "arch_code_ranges": {},
    }


def _fast_find(data, needle, start, end):
    """Быстрый C-уровневый поиск подстроки: на mmap использует SIMD fastsearch из _sre."""
    if start >= end:
        return -1
    if isinstance(data, mmap.mmap) and len(needle) >= 4:
        m = _get_literal_re(needle).search(data, start, end)
        return m.start() if m is not None else -1
    if hasattr(data, "find"):
        return data.find(needle, start, end)
    m = _get_literal_re(needle).search(data, start, end)
    return m.start() if m is not None else -1


def _find_pclntab_header(data, search_ranges):
    """Находит заголовок Go 1.16 / 1.18 / 1.20–1.24+ pclntab (32/64-bit) за один быстрый проход."""
    n = len(data)
    for s, e in _normalize_ranges(search_ranges, n):
        if e - s < 48:
            continue
        pos = s + 1
        while pos + 47 <= e:
            core_pos = _fast_find(data, b"\xff\xff\xff\x00\x00", pos, e - 2)
            if core_pos == -1:
                break
            hit = core_pos - 1
            magic_byte = data[hit]
            min_lc = data[hit + 6]
            ptr_size = data[hit + 7]
            if magic_byte not in (0xF0, 0xF1, 0xFA) or min_lc not in (1, 2, 4) or ptr_size not in (4, 8):
                pos = core_pos + 1
                continue
            is_go118_plus = magic_byte in (0xF0, 0xF1)
            n_words = 8 if is_go118_plus else 7
            hdr_len = 8 + n_words * ptr_size
            if hit + hdr_len > e:
                break

            word_fmt = f"<{n_words}{'Q' if ptr_size == 8 else 'I'}"
            words = struct.unpack_from(word_fmt, data, hit + 8)
            if is_go118_plus:
                nfunc, _nfiles, text_start, funcname_off, cu_off, filetab_off, pctab_off, pcln_off = words
                ftab_entry_sz = 8  # uint32 entryoff + uint32 funcoff
            else:
                # Go 1.16–1.17: в pcHeader нет поля textStart; functab хранит пары (uintptr entry, uintptr funcoff)
                nfunc, _nfiles, funcname_off, cu_off, filetab_off, pctab_off, pcln_off = words
                text_start = 0
                ftab_entry_sz = 2 * ptr_size

            ftab_bytes = (nfunc + 1) * ftab_entry_sz
            if (
                1 <= nfunc <= 2_000_000
                and hdr_len <= funcname_off < cu_off <= filetab_off <= pctab_off <= pcln_off
                and hit + pcln_off + ftab_bytes <= e
            ):
                return {
                    "version": "1.18+" if is_go118_plus else "1.16",
                    "ptr_size": ptr_size,
                    "base": hit,
                    "range_end": e,
                    "nfunc": nfunc,
                    "text_start": text_start,
                    "funcname_start": hit + funcname_off,
                    "funcname_end": hit + cu_off,
                    "ftab_off": hit + pcln_off,
                    "ftab_entry_sz": ftab_entry_sz,
                }
            pos = core_pos + 1
    return None


def _resolve_pclntab_in_slice(data, needles_map, slice_layout):
    """Разрешает файловые диапазоны Go-функций внутри одного архитектурного среза бинаря."""
    text_raw = slice_layout.get("text_raw_offset")
    if text_raw is None:
        return {}

    slice_off = slice_layout.get("slice_offset", 0)
    slice_end = slice_off + slice_layout.get("slice_size", len(data) - slice_off)
    slice_end = min(len(data), slice_end)
    search_ranges = slice_layout.get("rodata_ranges") or [(slice_off, slice_end)]
    hdr = _find_pclntab_header(data, search_ranges)
    if not hdr:
        return {}

    nfunc = hdr["nfunc"]
    ftab_off = hdr["ftab_off"]
    ftab_entry_sz = hdr["ftab_entry_sz"]
    fname_start = hdr["funcname_start"]
    fname_end = hdr["funcname_end"]
    funcdata_start = ftab_off + (nfunc + 1) * ftab_entry_sz
    range_end = min(slice_end, hdr["range_end"])
    if funcdata_start >= range_end:
        return {}

    # 1. Ищем смещения имён целевых функций в funcnametab через SIMD literal fastsearch
    noff_to_keys = {}
    unique_needles = {}
    for orig_key, nd in needles_map.items():
        unique_needles.setdefault(nd, []).append(orig_key)

    for nd, orig_keys in unique_needles.items():
        pos = fname_start
        while pos < fname_end:
            p = _fast_find(data, nd, pos, fname_end)
            if p == -1:
                break
            if hasattr(data, "rfind"):
                prev_nul = data.rfind(b"\x00", fname_start, p)
            else:
                prev_nul = bytes(data[fname_start:p]).rfind(b"\x00")
                if prev_nul != -1:
                    prev_nul += fname_start
            # Если до p не встретился '\x00', строка началась ровно с fname_start -> смещение имени равно 0!
            name_off = (prev_nul + 1 - fname_start) if prev_nul != -1 else 0
            dst_keys = noff_to_keys.setdefault(name_off, [])
            for ok_item in orig_keys:
                if ok_item not in dst_keys:
                    dst_keys.append(ok_item)
            pos = p + 1

    if not noff_to_keys:
        return {}

    text_va = slice_layout.get("text_va")
    text_vsize = slice_layout.get("text_vsize") or (slice_end - text_raw)
    is_go118 = hdr["version"] == "1.18+"
    ptr_size = hdr["ptr_size"]

    # Учитываем cgo-бинари, где runtime.text (pcHeader.textStart) сдвинут относительно начала секции .text
    go_text_base = text_raw
    if is_go118:
        tstart = hdr["text_start"]
        if tstart and text_va is not None and text_va <= tstart < text_va + text_vsize:
            go_text_base = text_raw + (tstart - text_va)
    else:
        ptr_fmt = "<Q" if ptr_size == 8 else "<I"
        first_entry = struct.unpack_from(ptr_fmt, data, ftab_off)[0]
        if text_va is not None and text_va <= first_entry < text_va + text_vsize:
            va_base = text_va
        else:
            va_base = first_entry

    # Ограничиваем область поиска структур _func концом таблицы функций (отрезая десятки МБ прочих .rdata)
    if is_go118:
        last_foff = struct.unpack_from("<I", data, ftab_off + (nfunc - 1) * 8 + 4)[0]
        fast_end = min(range_end, max(funcdata_start + 64, ftab_off + last_foff + 256))
    else:
        ptr_fmt = "<Q" if ptr_size == 8 else "<I"
        last_foff = struct.unpack_from(ptr_fmt, data, ftab_off + (nfunc - 1) * ftab_entry_sz + ptr_size)[0]
        fast_end = min(range_end, max(funcdata_start + 64, ftab_off + last_foff + 256))

    entry_hdr_sz = 4 if is_go118 else ptr_size
    out = {}
    found_noffs = set()

    def _scan_funcdata_for_noff(noff, win_start, win_end):
        pat = struct.pack("<i", noff)
        cur = max(win_start, funcdata_start + entry_hdr_sz)
        while cur + 4 <= win_end:
            hit = _fast_find(data, pat, cur, win_end)
            if hit == -1:
                break
            func_struct_pos = hit - entry_hdr_sz
            if func_struct_pos >= funcdata_start:
                if is_go118:
                    entry_val = struct.unpack_from("<I", data, func_struct_pos)[0]
                else:
                    entry_val = struct.unpack_from("<Q" if ptr_size == 8 else "<I", data, func_struct_pos)[0]

                # Бинарный поиск по отсортированной таблице functab (с учётом возможных алиасов одного PC)
                lo, hi = 0, nfunc - 1
                matched_idx = -1
                while lo <= hi:
                    mid = (lo + hi) // 2
                    if is_go118:
                        e_val, _ = struct.unpack_from("<II", data, ftab_off + mid * 8)
                    else:
                        e_val, _ = struct.unpack_from(
                            "<QQ" if ptr_size == 8 else "<II", data, ftab_off + mid * ftab_entry_sz
                        )
                    if e_val < entry_val:
                        lo = mid + 1
                    elif e_val > entry_val:
                        hi = mid - 1
                    else:
                        matched_idx = mid
                        break

                if matched_idx != -1:
                    start_k = matched_idx
                    while start_k > 0:
                        prev_e = struct.unpack_from(
                            "<I" if is_go118 else ("<Q" if ptr_size == 8 else "<I"),
                            data,
                            ftab_off + (start_k - 1) * ftab_entry_sz,
                        )[0]
                        if prev_e != entry_val:
                            break
                        start_k -= 1

                    k = start_k
                    while k < nfunc:
                        if is_go118:
                            e_val, f_off = struct.unpack_from("<II", data, ftab_off + k * 8)
                        else:
                            e_val, f_off = struct.unpack_from(
                                "<QQ" if ptr_size == 8 else "<II", data, ftab_off + k * ftab_entry_sz
                            )
                        if e_val != entry_val:
                            break
                        if ftab_off + f_off == func_struct_pos:
                            nxt_k = k + 1
                            nxt_e = entry_val
                            while nxt_k <= nfunc:
                                nxt_e = struct.unpack_from(
                                    "<I" if is_go118 else ("<Q" if ptr_size == 8 else "<I"),
                                    data,
                                    ftab_off + nxt_k * ftab_entry_sz,
                                )[0]
                                if nxt_e > entry_val:
                                    break
                                nxt_k += 1

                            if is_go118:
                                f_start = go_text_base + entry_val
                                f_end = go_text_base + nxt_e
                            else:
                                f_start = text_raw + (entry_val - va_base)
                                f_end = text_raw + (nxt_e - va_base)

                            if slice_off <= f_start < f_end <= slice_end and (f_end - f_start) <= 2 * 1024 * 1024:
                                found_noffs.add(noff)
                                for orig_key in noff_to_keys[noff]:
                                    lst = out.setdefault(orig_key, [])
                                    if (f_start, f_end) not in lst:
                                        lst.append((f_start, f_end))
                            break
                        k += 1
            cur = hit + 1

    for noff in noff_to_keys:
        _scan_funcdata_for_noff(noff, funcdata_start, fast_end)
        if noff not in found_noffs and fast_end < range_end:
            _scan_funcdata_for_noff(noff, max(funcdata_start, fast_end - 8), range_end)

    return out


def find_go_function_ranges(data, func_suffixes, layout=None, arch=None):
    """Находит точные файловые диапазоны [(start, end), ...] Go-функций через встроенную таблицу pclntab.

    Поддерживает PE, ELF, Mach-O и многоархитектурные fat/universal2 контейнеры, а также заголовки
    Go 1.16–1.17, 1.18–1.19 и 1.20–1.24+. Возвращает dict {suffix: [(start, end), ...]}.
    """
    if not data or not func_suffixes:
        return {}
    try:
        if layout is None:
            layout = inspect_binary_layout(data)

        needles_map = {}
        for raw_suffix in func_suffixes:
            suffix = raw_suffix if isinstance(raw_suffix, bytes) else str(raw_suffix).encode("utf-8")
            needles_map[raw_suffix] = suffix if suffix.endswith(b"\x00") else (suffix + b"\x00")

        slices = layout.get("slices")
        if not slices:
            if layout.get("text_raw_offset") is None:
                return {}
            slices = [layout]

        combined = {}
        for sl in slices:
            if arch is not None and sl.get("arch") and sl.get("arch") != arch:
                continue
            sl_res = _resolve_pclntab_in_slice(data, needles_map, sl)
            for k, rngs in sl_res.items():
                dst = combined.setdefault(k, [])
                for r in rngs:
                    if r not in dst:
                        dst.append(r)
        return combined
    except Exception:
        return {}
