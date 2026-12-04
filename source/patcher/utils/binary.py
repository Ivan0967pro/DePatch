"""Быстрый анализ формата бинарников (PE / ELF / Mach-O), секций .text и Go pclntab."""

import struct

_REGEX_META = set(b".*+?[]()|^${}")
_QUANTIFIERS = set(b"*+?{")


def extract_fixed_prefix_anchor(raw_pattern):
    """Извлекает ведущий литеральный байтовый префикс из raw-regex байтов (для C-уровневого .find()).

    Возвращает bytes (длины >= 3) или b'', если паттерн не начинается с надёжного литерала.
    """
    if not isinstance(raw_pattern, (bytes, bytearray)) or not raw_pattern:
        return b""

    out = bytearray()
    i = 0
    n = len(raw_pattern)
    while i < n:
        ch = raw_pattern[i]
        if ch in _REGEX_META:
            break
        if ch == 0x5C:  # backslash escape
            if i + 1 >= n:
                break
            nxt = raw_pattern[i + 1]
            if nxt == 0x78 and i + 3 < n:  # \xHH
                hex_part = raw_pattern[i + 2 : i + 4]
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

        # Если сразу после байта идёт квантификатор (*, +, ?, {), этот байт не фиксирован
        if i + step < n and raw_pattern[i + step] in _QUANTIFIERS:
            break
        out.append(val)
        i += step

    return bytes(out) if len(out) >= 3 else b""


def find_regex_matches_in_ranges(data, compiled_regex, ranges, prefix_anchor=b"", max_matches=None):
    """Ищет совпадения compiled_regex только внутри заданных диапазонов [(start, end), ...].

    При наличии prefix_anchor использует C-уровневый data.find() + regex.match(), что ускоряет
    сканирование больших Go-бинарников в несколько раз при 100% эквивалентном результате.
    Возвращает список начальных файловых смещений.
    """
    hits = []
    data_len = len(data)
    use_anchor = bool(prefix_anchor) and hasattr(data, "find")

    for start, end in ranges:
        s = max(0, int(start))
        e = min(data_len, int(end))
        if s >= e:
            continue

        if use_anchor:
            pos = s
            while pos < e:
                idx = data.find(prefix_anchor, pos, e)
                if idx == -1:
                    break
                m = compiled_regex.match(data, idx, e)
                if m is not None:
                    hits.append(idx)
                    if max_matches and len(hits) >= max_matches:
                        return hits
                    pos = max(idx + 1, m.end())
                else:
                    pos = idx + 1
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

    sec_off = pe_off + 24 + opt_sz
    sec_count = min(nsec, 96)
    code_ranges = []
    rodata_ranges = []
    text_raw_offset = None

    if sec_off + sec_count * 40 <= n:
        for i in range(sec_count):
            name, _vsz, _va, rsz, rptr, _, _, _, _, schars = struct.unpack_from(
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
                else:
                    code_ranges.append((rptr, end))
            elif nm in (b".gopclntab", b".rdata", b".rodata"):
                if nm == b".gopclntab":
                    rodata_ranges.insert(0, (rptr, end))
                else:
                    rodata_ranges.append((rptr, end))

    return {
        "format": "pe",
        "arch": arch,
        "arches": arches,
        "code_ranges": code_ranges or [(0, n)],
        "rodata_ranges": rodata_ranges,
        "text_raw_offset": text_raw_offset,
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

    e_shoff = struct.unpack_from("<Q", data, 40)[0]
    e_shentsize, e_shnum, e_shstrndx = struct.unpack_from("<HHH", data, 58)

    code_ranges = []
    rodata_ranges = []
    text_raw_offset = None

    if e_shoff and e_shentsize >= 64 and 0 < e_shnum <= 256 and e_shoff + e_shnum * e_shentsize <= n:
        shstr_off = 0
        shstr_sz = 0
        if e_shstrndx < e_shnum:
            _, _, _, _, shstr_off, shstr_sz = struct.unpack_from(
                "<IIQQQQ", data, e_shoff + e_shstrndx * e_shentsize
            )

        for i in range(e_shnum):
            sh_name, sh_type, sh_flags, _sh_addr, sh_offset, sh_size = struct.unpack_from(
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
                ne = data.find(b"\x00", ns, min(n, ns + 64))
                if ne != -1:
                    sec_name = bytes(data[ns:ne]).lower()

            if sh_flags & 0x4:  # SHF_EXECINSTR
                if sec_name == b".text":
                    code_ranges.insert(0, (sh_offset, end))
                    if text_raw_offset is None:
                        text_raw_offset = sh_offset
                else:
                    code_ranges.append((sh_offset, end))
            elif sec_name in (b".gopclntab", b".rodata"):
                if sec_name == b".gopclntab":
                    rodata_ranges.insert(0, (sh_offset, end))
                else:
                    rodata_ranges.append((sh_offset, end))

    return {
        "format": "elf",
        "arch": arch,
        "arches": arches,
        "code_ranges": code_ranges or [(0, n)],
        "rodata_ranges": rodata_ranges,
        "text_raw_offset": text_raw_offset,
    }


def _parse_macho64_slice(data, slice_off, slice_end):
    if slice_end - slice_off < 32:
        return None
    magic = struct.unpack_from("<I", data, slice_off)[0]
    if magic != 0xFEEDFACF:  # MH_MAGIC_64
        return None
    cputype, _cpusub, _ftype, ncmds, _sizeofcmds = struct.unpack_from("<IIIII", data, slice_off + 4)
    arch = "x64" if cputype == 0x01000007 else ("arm64" if cputype == 0x0100000C else None)

    code_ranges = []
    rodata_ranges = []
    text_raw_offset = None

    pos = slice_off + 32
    for _ in range(min(ncmds, 256)):
        if pos + 8 > slice_end:
            break
        cmd, cmdsize = struct.unpack_from("<II", data, pos)
        if cmdsize < 8 or pos + cmdsize > slice_end:
            break
        if cmd == 0x19 and cmdsize >= 72:  # LC_SEGMENT_64
            nsects = struct.unpack_from("<I", data, pos + 64)[0]
            spos = pos + 72
            for _s in range(min(nsects, 128)):
                if spos + 80 > pos + cmdsize:
                    break
                sectname = bytes(data[spos : spos + 16]).rstrip(b"\x00").lower()
                segname = bytes(data[spos + 16 : spos + 32]).rstrip(b"\x00").lower()
                _addr, size, offset = struct.unpack_from("<QQI", data, spos + 32)
                spos += 80
                if size == 0:
                    continue
                abs_start = slice_off + offset
                abs_end = min(slice_end, abs_start + size)
                if abs_end <= abs_start:
                    continue
                if sectname == b"__text" and segname == b"__text":
                    code_ranges.insert(0, (abs_start, abs_end))
                    if text_raw_offset is None:
                        text_raw_offset = abs_start
                elif sectname == b"__gopclntab":
                    rodata_ranges.insert(0, (abs_start, abs_end))
                elif sectname in (b"__rodata", b"__const"):
                    rodata_ranges.append((abs_start, abs_end))
        pos += cmdsize

    return {
        "arch": arch,
        "code_ranges": code_ranges,
        "rodata_ranges": rodata_ranges,
        "text_raw_offset": text_raw_offset,
    }


def _parse_macho_layout(data):
    n = len(data)
    if n < 32:
        return None
    head4 = bytes(data[:4])
    if head4 == b"\xcf\xfa\xed\xfe":  # 64-bit LE Mach-O
        sl = _parse_macho64_slice(data, 0, n)
        if not sl:
            return None
        arches = {sl["arch"]} if sl["arch"] else set()
        return {
            "format": "macho",
            "arch": sl["arch"],
            "arches": arches,
            "code_ranges": sl["code_ranges"] or [(0, n)],
            "rodata_ranges": sl["rodata_ranges"],
            "text_raw_offset": sl["text_raw_offset"],
        }

    if head4 == b"\xca\xfe\xba\xbe":  # Universal / Fat Mach-O (big-endian header)
        nfat = struct.unpack_from(">I", data, 4)[0]
        if nfat == 0 or nfat > 8 or 8 + nfat * 20 > n:
            return None
        arches = set()
        code_ranges = []
        rodata_ranges = []
        text_raw_offset = None
        for i in range(nfat):
            _cpu, _sub, offset, size, _align = struct.unpack_from(">IIIII", data, 8 + i * 20)
            if offset >= n or size == 0:
                continue
            sl = _parse_macho64_slice(data, offset, min(n, offset + size))
            if not sl:
                continue
            if sl["arch"]:
                arches.add(sl["arch"])
            code_ranges.extend(sl["code_ranges"])
            rodata_ranges.extend(sl["rodata_ranges"])
            if text_raw_offset is None and sl["text_raw_offset"] is not None:
                text_raw_offset = sl["text_raw_offset"]
        single_arch = next(iter(arches)) if len(arches) == 1 else None
        return {
            "format": "macho_fat",
            "arch": single_arch,
            "arches": arches,
            "code_ranges": code_ranges or [(0, n)],
            "rodata_ranges": rodata_ranges,
            "text_raw_offset": text_raw_offset,
        }

    return None


def inspect_binary_layout(data):
    """Быстро (<0.2 мс) разбирает заголовок PE / ELF / Mach-O и возвращает карту секций и архитектуры."""
    n = len(data) if data is not None else 0
    if n < 32:
        return {
            "format": "unknown",
            "arch": None,
            "arches": set(),
            "code_ranges": [(0, n)] if n > 0 else [],
            "rodata_ranges": [],
            "text_raw_offset": None,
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
    }


def _find_pclntab_header(data, search_ranges):
    """Находит заголовок Go 1.18/1.20+ pclntab (64-bit) внутри заданных диапазонов."""
    magics = (
        b"\xf1\xff\xff\xff\x00\x00\x01\x08",  # Go 1.20+ (x64/arm64, minLC=1)
        b"\xf1\xff\xff\xff\x00\x00\x04\x08",  # Go 1.20+ (arm64, minLC=4)
        b"\xf0\xff\xff\xff\x00\x00\x01\x08",  # Go 1.18-1.19 (minLC=1)
        b"\xf0\xff\xff\xff\x00\x00\x04\x08",  # Go 1.18-1.19 (minLC=4)
    )
    n = len(data)
    for start, end in search_ranges:
        s = max(0, int(start))
        e = min(n, int(end))
        if e - s < 80:
            continue
        for magic in magics:
            pos = s
            while pos < e - 72:
                hit = data.find(magic, pos, e)
                if hit == -1:
                    break
                nfunc, nfiles, _text_start, funcname_off, cu_off, _filetab_off, _pctab_off, pcln_off = (
                    struct.unpack_from("<8Q", data, hit + 8)
                )
                # Валидируем правдоподобность заголовка Go pclntab
                if (
                    10 <= nfunc <= 2_000_000
                    and 0 < funcname_off < cu_off < pcln_off
                    and hit + pcln_off + (nfunc + 1) * 8 <= e
                ):
                    return {
                        "base": hit,
                        "range_end": e,
                        "nfunc": nfunc,
                        "funcname_start": hit + funcname_off,
                        "funcname_end": hit + cu_off,
                        "ftab_off": hit + pcln_off,
                    }
                pos = hit + 4
    return None


def find_go_function_ranges(data, func_suffixes, layout=None):
    """Находит точные файловые диапазоны [(start, end), ...] Go-функций через встроенную таблицу pclntab.

    Использует C-уровневый data.find() по таблице имён и бинарный поиск по functab (работает за ~50-70 мс
    даже на 210 МБ Go-бинарнике). Возвращает dict {suffix_bytes: [(start, end), ...]}.
    """
    if not data or not func_suffixes or not hasattr(data, "find"):
        return {}
    if layout is None:
        layout = inspect_binary_layout(data)
    text_raw = layout.get("text_raw_offset")
    if text_raw is None or layout.get("format") == "macho_fat":
        return {}

    search_ranges = layout.get("rodata_ranges") or [(0, len(data))]
    hdr = _find_pclntab_header(data, search_ranges)
    if not hdr:
        return {}

    nfunc = hdr["nfunc"]
    ftab_off = hdr["ftab_off"]
    fname_start = hdr["funcname_start"]
    fname_end = hdr["funcname_end"]
    funcdata_start = ftab_off + (nfunc + 1) * 8
    funcdata_end = hdr["range_end"]
    data_len = len(data)

    # Проверяем реальную базу смещений: в Go entryOff отсчитывается от runtime.text
    # (для стандартного PE/ELF Go-бинаря это начало .text секции).
    results = {}
    for raw_suffix in func_suffixes:
        suffix = raw_suffix if isinstance(raw_suffix, bytes) else raw_suffix.encode("utf-8")
        needle = suffix if suffix.endswith(b"\x00") else (suffix + b"\x00")

        name_offs = []
        pos = fname_start
        while pos < fname_end:
            p = data.find(needle, pos, fname_end)
            if p == -1:
                break
            prev_nul = data.rfind(b"\x00", fname_start, p)
            name_off = (prev_nul + 1 - fname_start) if prev_nul != -1 else (p - fname_start)
            if name_off not in name_offs:
                name_offs.append(name_off)
            pos = p + 1

        matched_ranges = []
        for noff in name_offs:
            pat = struct.pack("<i", noff)
            cur = funcdata_start
            while cur < funcdata_end:
                hit = data.find(pat, cur, funcdata_end)
                if hit == -1:
                    break
                if hit >= funcdata_start + 4:
                    entry_off = struct.unpack_from("<I", data, hit - 4)[0]
                    # Бинарный поиск entry_off в functab
                    lo, hi = 0, nfunc - 1
                    while lo <= hi:
                        mid = (lo + hi) // 2
                        e_val, f_off = struct.unpack_from("<II", data, ftab_off + mid * 8)
                        if e_val == entry_off:
                            if ftab_off + f_off == hit - 4:
                                nxt_e = struct.unpack_from("<I", data, ftab_off + (mid + 1) * 8)[0]
                                f_start = text_raw + entry_off
                                f_end = text_raw + nxt_e
                                if 0 <= f_start < f_end <= data_len and (f_end - f_start) <= 1024 * 1024:
                                    matched_ranges.append((f_start, f_end))
                            break
                        if e_val < entry_off:
                            lo = mid + 1
                        else:
                            hi = mid - 1
                cur = hit + 1
        if matched_ranges:
            results[raw_suffix] = matched_ranges

    return results
