import json
import os
import plistlib
import re
import struct
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

REPO_ROOT = Path(__file__).resolve().parent.parent
SRC_DIR = REPO_ROOT / "source"
if str(SRC_DIR) not in sys.path:
    sys.path.insert(0, str(SRC_DIR))

from patcher.core import engine
from patcher.ide import discovery as ide_discovery
from patcher.ide import patcher as ide_patcher
from patcher.manager import discovery as mgr_discovery
from patcher.manager import patcher as mgr_patcher
from patcher.utils import atomic, binary as bin_utils, file as file_utils, version as ver_utils
from patcher.vscode import discovery as vs_discovery
from patcher.vscode import patcher as vs_patcher


class _PatchSpec:
    def __init__(self, fix, orig=None):
        self.fix = fix
        if orig is not None:
            self.orig = orig


def _build_macho64_slice(cputype, text_off=0x200, text_sz=0x300, pcln_off=0x500, pcln_sz=0x200, total_sz=0x800):
    buf = bytearray(total_sz)
    # mach_header_64: magic=0xFEEDFACF, cputype, cpusubtype=0, filetype=2 (MH_EXECUTE), ncmds=1, sizeofcmds=72+160
    cmdsize = 72 + 2 * 80
    struct.pack_into("<IIIIIIII", buf, 0, 0xFEEDFACF, cputype, 0, 2, 1, cmdsize, 0, 0)
    # LC_SEGMENT_64 (0x19) with 2 sections: __TEXT,__text and __DATA,__gopclntab
    struct.pack_into(
        "<II16sQQQQIIII",
        buf,
        32,
        0x19,
        cmdsize,
        b"__TEXT".ljust(16, b"\x00"),
        0,
        total_sz,
        0,
        total_sz,
        5,
        5,
        2,
        0,
    )
    s0 = 32 + 72
    struct.pack_into(
        "<16s16sQQIIIIIIII",
        buf,
        s0,
        b"__text".ljust(16, b"\x00"),
        b"__TEXT".ljust(16, b"\x00"),
        0x1000,
        text_sz,
        text_off,
        2,
        0,
        0,
        0x80000000,
        0,
        0,
        0,
    )
    s1 = s0 + 80
    struct.pack_into(
        "<16s16sQQIIIIIIII",
        buf,
        s1,
        b"__gopclntab".ljust(16, b"\x00"),
        b"__DATA".ljust(16, b"\x00"),
        0x2000,
        pcln_sz,
        pcln_off,
        2,
        0,
        0,
        0,
        0,
        0,
        0,
    )
    return buf


class TestBinaryFormatParsersAndPclntab(unittest.TestCase):
    def test_anchor_extraction_and_ranged_regex_equivalence(self):
        # Short (<3 bytes), top-level alternation, or variable-quantified prefix returns empty anchor
        self.assertEqual(bin_utils.extract_fixed_prefix_anchor(b""), b"")
        self.assertEqual(bin_utils.extract_fixed_prefix_anchor(None), b"")
        self.assertEqual(bin_utils.extract_fixed_prefix_anchor(rb"ab"), b"")
        self.assertEqual(bin_utils.extract_fixed_prefix_anchor(rb"abc*def"), b"")
        self.assertEqual(bin_utils.extract_fixed_prefix_anchor(rb"ab?cdef"), b"")
        self.assertEqual(bin_utils.extract_fixed_prefix_anchor(rb"ABCD|EFGH"), b"")
        # Exact {k} quantifier produces exact literal prefix
        self.assertEqual(bin_utils.extract_fixed_prefix_anchor(rb"A{3}BC"), b"AAABC")

        # Valid literal & hex-escaped prefixes >= 3 bytes
        self.assertEqual(bin_utils.extract_fixed_prefix_anchor(rb"ABCD.EF"), b"ABCD")
        self.assertEqual(bin_utils.extract_fixed_prefix_anchor(rb"\x41\x42\x43\.\x44.+"), b"ABC.D")

        # Verify anchored .find() and unanchored finditer() return identical offsets (including 0x0a newline wildcard)
        pat_raw = rb"TAG.\x00END"
        rx = re.compile(pat_raw, re.S)
        anc = bin_utils.extract_fixed_prefix_anchor(pat_raw)
        self.assertEqual(anc, b"TAG")
        blob = b"xxTAG\n\x00ENDyyTAGA\x00ENDzzTAGB\x99ENDww"
        ranges = [(0, 12), (12, len(blob))]
        hits_anchored = bin_utils.find_regex_matches_in_ranges(blob, rx, ranges, prefix_anchor=anc)
        hits_plain = bin_utils.find_regex_matches_in_ranges(blob, rx, ranges, prefix_anchor=b"")
        self.assertEqual(hits_anchored, [2, 12])
        self.assertEqual(hits_plain, [2, 12])

        # max_matches stops early
        self.assertEqual(bin_utils.find_regex_matches_in_ranges(blob, rx, [(0, len(blob))], prefix_anchor=anc, max_matches=1), [2])

    def test_pe64_arm64_and_corrupted_pe_fallbacks(self):
        pe_arm = bytearray(0x600)
        pe_arm[0:2] = b"MZ"
        struct.pack_into("<I", pe_arm, 0x3C, 0x80)
        # Machine = 0xAA64 (IMAGE_FILE_MACHINE_ARM64), 2 sections
        struct.pack_into("<4sHHIIIHH", pe_arm, 0x80, b"PE\x00\x00", 0xAA64, 2, 0, 0, 0, 0, 0)
        sec = 0x80 + 24
        struct.pack_into("<8sIIIIIIHHI", pe_arm, sec, b".text\x00\x00\x00", 0x200, 0x1000, 0x200, 0x200, 0, 0, 0, 0, 0x60000020)
        struct.pack_into("<8sIIIIIIHHI", pe_arm, sec + 40, b".gopclntab"[:8], 0x100, 0x2000, 0x100, 0x400, 0, 0, 0, 0, 0x40000040)

        lay = bin_utils.inspect_binary_layout(bytes(pe_arm))
        self.assertEqual(lay["format"], "pe")
        self.assertEqual(lay["arch"], "arm64")
        self.assertEqual(lay["arches"], {"arm64"})
        self.assertEqual(lay["code_ranges"], [(0x200, 0x400)])
        self.assertEqual(lay["text_raw_offset"], 0x200)

        # Truncated / invalid PE headers fall back safely without raising
        for bad in (
            b"",
            b"MZ" + b"\x00" * 10,
            b"MZ" + b"\x00" * 0x3A + struct.pack("<I", 0x999999) + b"\x00" * 64,
            b"MZ" + b"\x00" * 0x3A + struct.pack("<I", 0x40) + b"NOPE" + b"\x00" * 64,
        ):
            res = bin_utils.inspect_binary_layout(bad)
            self.assertEqual(res["format"], "unknown")

    def test_elf64_sections_shstrtab_and_nobits_handling(self):
        elf = bytearray(0x900)
        elf[0:4] = b"\x7fELF"
        elf[4] = 2  # ELFCLASS64
        elf[5] = 1  # ELFDATA2LSB
        struct.pack_into("<H", elf, 18, 62)  # EM_X86_64

        shstr_off = 0x100
        shstr = b"\x00.shstrtab\x00.text\x00.gopclntab\x00.bss\x00"
        elf[shstr_off : shstr_off + len(shstr)] = shstr
        idx_shstr = shstr.index(b".shstrtab")
        idx_text = shstr.index(b".text")
        idx_pcln = shstr.index(b".gopclntab")
        idx_bss = shstr.index(b".bss")

        shoff = 0x200
        shent = 64
        shnum = 5
        struct.pack_into("<Q", elf, 40, shoff)
        struct.pack_into("<HHH", elf, 58, shent, shnum, 1)

        # [1] .shstrtab (SHT_STRTAB=3)
        struct.pack_into("<IIQQQQ", elf, shoff + 1 * shent, idx_shstr, 3, 0, 0, shstr_off, len(shstr))
        # [2] .text (SHT_PROGBITS=1, SHF_EXECINSTR=0x4)
        struct.pack_into("<IIQQQQ", elf, shoff + 2 * shent, idx_text, 1, 0x6, 0x401000, 0x400, 0x200)
        # [3] .gopclntab (SHT_PROGBITS=1, non-exec)
        struct.pack_into("<IIQQQQ", elf, shoff + 3 * shent, idx_pcln, 1, 0x2, 0x500000, 0x600, 0x200)
        # [4] .bss (SHT_NOBITS=8, even with huge size must be ignored!)
        struct.pack_into("<IIQQQQ", elf, shoff + 4 * shent, idx_bss, 8, 0x4, 0x600000, 0x800, 0x99999)

        lay = bin_utils.inspect_binary_layout(bytes(elf))
        self.assertEqual(lay["format"], "elf")
        self.assertEqual(lay["arch"], "x64")
        self.assertEqual(lay["code_ranges"], [(0x400, 0x600)])
        self.assertEqual(lay["rodata_ranges"], [(0x600, 0x800)])
        self.assertEqual(lay["text_raw_offset"], 0x400)

        # Big-endian ELF (ei_data = 2) falls back to unknown
        elf_be = bytearray(elf)
        elf_be[5] = 2
        self.assertEqual(bin_utils.inspect_binary_layout(bytes(elf_be))["format"], "unknown")

    def test_macho64_and_universal2_fat_layout_and_adversarial_headers(self):
        # Single-arch x64 & ARM64 slices
        sl_x64 = _build_macho64_slice(0x01000007)
        sl_arm = _build_macho64_slice(0x0100000C)

        lay_x64 = bin_utils.inspect_binary_layout(bytes(sl_x64))
        self.assertEqual(lay_x64["format"], "macho")
        self.assertEqual(lay_x64["arch"], "x64")
        self.assertEqual(lay_x64["code_ranges"], [(0x200, 0x500)])
        self.assertEqual(lay_x64["rodata_ranges"], [(0x500, 0x700)])

        # Universal2 Fat container (0xCAFEBABE big-endian, 2 slices at 0x1000 and 0x2000)
        fat = bytearray(0x3000)
        struct.pack_into(">II", fat, 0, 0xCAFEBABE, 2)
        struct.pack_into(">IIIII", fat, 8, 0x01000007, 3, 0x1000, len(sl_x64), 12)
        struct.pack_into(">IIIII", fat, 28, 0x0100000C, 0, 0x2000, len(sl_arm), 12)
        fat[0x1000 : 0x1000 + len(sl_x64)] = sl_x64
        fat[0x2000 : 0x2000 + len(sl_arm)] = sl_arm

        lay_fat = bin_utils.inspect_binary_layout(bytes(fat))
        self.assertEqual(lay_fat["format"], "macho_fat")
        self.assertIsNone(lay_fat["arch"])
        self.assertEqual(lay_fat["arches"], {"x64", "arm64"})
        self.assertEqual(lay_fat["code_ranges"], [(0x1200, 0x1500), (0x2200, 0x2500)])
        self.assertEqual(lay_fat["rodata_ranges"], [(0x1500, 0x1700), (0x2500, 0x2700)])

        # Adversarial Mach-O with cmdsize=0 must terminate immediately without hanging
        bad_macho = bytearray(0x100)
        struct.pack_into("<IIIIIIII", bad_macho, 0, 0xFEEDFACF, 0x0100000C, 0, 2, 100, 64, 0, 0)
        struct.pack_into("<II", bad_macho, 32, 0x19, 0)  # invalid cmdsize=0
        res_bad = bin_utils.inspect_binary_layout(bytes(bad_macho))
        self.assertEqual(res_bad["format"], "macho")
        self.assertEqual(res_bad["code_ranges"], [(0, 0x100)])

        # Adversarial Fat headers (nfat=0, nfat=99) fall back safely
        bad_fat0 = struct.pack(">II", 0xCAFEBABE, 0) + b"\x00" * 64
        bad_fat99 = struct.pack(">II", 0xCAFEBABE, 99) + b"\x00" * 64
        java_class = struct.pack(">IIHH", 0xCAFEBABE, 1, 0, 55) + b"\x00" * 128  # Java .class magic collision, 0 valid Mach-O slices
        self.assertEqual(bin_utils.inspect_binary_layout(bad_fat0)["format"], "unknown")
        self.assertEqual(bin_utils.inspect_binary_layout(bad_fat99)["format"], "unknown")
        self.assertEqual(bin_utils.inspect_binary_layout(java_class)["format"], "unknown")

        # 64-bit Fat Mach-O (FAT_MAGIC_64 = 0xCAFEBABF, 32-byte fat_arch_64 entries >IIQQII)
        fat64 = bytearray(0x3000)
        struct.pack_into(">II", fat64, 0, 0xCAFEBABF, 2)
        struct.pack_into(">IIQQII", fat64, 8, 0x01000007, 3, 0x1000, len(sl_x64), 12, 0)
        struct.pack_into(">IIQQII", fat64, 40, 0x0100000C, 0, 0x2000, len(sl_arm), 12, 0)
        fat64[0x1000 : 0x1000 + len(sl_x64)] = sl_x64
        fat64[0x2000 : 0x2000 + len(sl_arm)] = sl_arm
        lay_fat64 = bin_utils.inspect_binary_layout(bytes(fat64))
        self.assertEqual(lay_fat64["format"], "macho_fat")
        self.assertEqual(lay_fat64["arches"], {"x64", "arm64"})

    def test_universal2_fat_end_to_end_multiarch_patch_idempotency_and_exact_rollback(self):
        sl_x64 = _build_macho64_slice(0x01000007)
        sl_arm = _build_macho64_slice(0x0100000C)

        # Place unpatched x64 gate in slice 0 and unpatched ARM64 gate in slice 1
        gx = mgr_patcher.MANAGER_GATE_X64
        ga = mgr_patcher.MANAGER_GATE_ARM64
        x64_sample = gx.sig_anchor + b"\x12\x48\x8b\x44\x24\x18\x48\x89\x44\x60"
        arm_sample = ga.sig_anchor + b"\x23\x01\x00\x36\x1f\x20\x03\xd5\x03\x10\x06\xa9"
        sl_x64[0x240 : 0x240 + len(x64_sample)] = x64_sample
        sl_arm[0x260 : 0x260 + len(arm_sample)] = arm_sample

        fat = bytearray(0x3000)
        struct.pack_into(">II", fat, 0, 0xCAFEBABE, 2)
        struct.pack_into(">IIIII", fat, 8, 0x01000007, 3, 0x1000, len(sl_x64), 12)
        struct.pack_into(">IIIII", fat, 28, 0x0100000C, 0, 0x2000, len(sl_arm), 12)
        fat[0x1000 : 0x1000 + len(sl_x64)] = sl_x64
        fat[0x2000 : 0x2000 + len(sl_arm)] = sl_arm
        pristine_bytes = bytes(fat)

        with tempfile.TemporaryDirectory() as tmp:
            state_dir = Path(tmp) / "state"
            state_dir.mkdir()
            fat_bin = Path(tmp) / "language_server"
            fat_bin.write_bytes(pristine_bytes)

            with (
                mock.patch.object(engine, "get_state_dir", return_value=str(state_dir)),
                mock.patch.object(engine, "resign_macos_binary", return_value=True),
                mock.patch.object(engine, "resign_macos_bundle", return_value=True),
            ):
                engine.invalidate_scan_cache()
                st0, _ = engine._scan_manager_fast(str(fat_bin))
                self.assertEqual(st0, "unpatched")

                # Patch must update BOTH x64 and arm64 slices in one pass!
                res1 = engine._patch_manager_core(str(fat_bin), force=False, auto_close=False)
                self.assertTrue(res1["ok"] and res1["changed"])
                self.assertEqual(len(res1["details"]), 2)

                patched_bytes = fat_bin.read_bytes()
                self.assertEqual(len(patched_bytes), len(pristine_bytes))
                self.assertEqual(mgr_patcher.MANAGER_GATE.resolve(patched_bytes[0x1000 : 0x1000 + len(sl_x64)])[0], "patched")
                self.assertEqual(mgr_patcher.MANAGER_GATE.resolve(patched_bytes[0x2000 : 0x2000 + len(sl_arm)])[0], "patched")
                self.assertEqual(engine._scan_manager_fast(str(fat_bin))[0], "patched")

                # Repeat call is 100% idempotent and preserves pristine .agybak
                res2 = engine._patch_manager_core(str(fat_bin), force=False, auto_close=False)
                self.assertTrue(res2["ok"] and not res2["changed"])
                self.assertEqual((Path(f"{fat_bin}.agybak")).read_bytes(), pristine_bytes)

                # Rollback restores exact byte-for-byte original universal2 binary
                rb = engine.restore_target("manager", path=str(fat_bin))
                self.assertTrue(rb["ok"] and rb["changed"])
                self.assertEqual(fat_bin.read_bytes(), pristine_bytes)

    def test_go_116_pclntab_and_first_symbol_lookup(self):
        # Go 1.16-1.17 (0xFFFFFFFA): 7-word pcHeader (no textStart), 64-bit (uintptr, uintptr) functab entries
        buf = bytearray(0x2000)
        buf[0:2] = b"MZ"
        struct.pack_into("<I", buf, 0x3C, 0x80)
        struct.pack_into("<4sHHIIIHH", buf, 0x80, b"PE\x00\x00", 0x8664, 2, 0, 0, 0, 0, 0)
        sec = 0x80 + 24
        struct.pack_into("<8sIIIIIIHHI", buf, sec, b".text\x00\x00\x00", 0x600, 0x1000, 0x600, 0x200, 0, 0, 0, 0, 0x60000020)
        struct.pack_into("<8sIIIIIIHHI", buf, sec + 40, b".rdata\x00\x00", 0x1000, 0x2000, 0x1000, 0x800, 0, 0, 0, 0, 0x40000040)

        pbase = 0x840
        nfunc = 3
        fname_rel = 0x60
        # Target is the VERY FIRST symbol in funcnametab (prev_nul == -1, name_off == 0)
        names = b"auth.(*PersonalAuthValidator).Validate\x00other.fn1\x00other.fn2\x00"
        cu_rel = fname_rel + len(names) + 8
        pcln_rel = (cu_rel + 32 + 7) & ~7
        ftab_abs = pbase + pcln_rel
        fdata_abs = ftab_abs + (nfunc + 1) * 16

        # 7x uint64: nfunc, nfiles, funcnameOffset, cuOffset, filetabOffset, pctabOffset, pclnOffset
        struct.pack_into("<8s7Q", buf, pbase, b"\xfa\xff\xff\xff\x00\x00\x01\x08", nfunc, 1, fname_rel, cu_rel, cu_rel + 8, cu_rel + 16, pcln_rel)
        buf[pbase + fname_rel : pbase + fname_rel + len(names)] = names
        text_va = 0x140001000
        for idx in range(nfunc):
            entry_va = text_va + idx * 0x100
            fi_abs = fdata_abs + idx * 24
            struct.pack_into("<QQ", buf, ftab_abs + idx * 16, entry_va, fi_abs - ftab_abs)
            noff = 0 if idx == 0 else names.index(f"other.fn{idx}".encode("ascii"))
            struct.pack_into("<Qi", buf, fi_abs, entry_va, noff)
        struct.pack_into("<QQ", buf, ftab_abs + nfunc * 16, text_va + nfunc * 0x100, 0)

        ranges = bin_utils.find_go_function_ranges(bytes(buf), (b"(*PersonalAuthValidator).Validate",))
        self.assertEqual(ranges.get(b"(*PersonalAuthValidator).Validate"), [(0x200, 0x300)])

    def test_go_pclntab_118_and_120_function_narrowing_disambiguates_duplicate_gates(self):
        # Verify BOTH Go 1.18 (0xFFFFFFF0, minLC=4) and Go 1.20+ (0xFFFFFFF1, minLC=1) magics
        for magic in (b"\xf0\xff\xff\xff\x00\x00\x04\x08", b"\xf1\xff\xff\xff\x00\x00\x01\x08"):
            buf = bytearray(0x4000)
            buf[0:2] = b"MZ"
            struct.pack_into("<I", buf, 0x3C, 0x80)
            struct.pack_into("<4sHHIIIHH", buf, 0x80, b"PE\x00\x00", 0x8664, 2, 0, 0, 0, 0, 0)
            sec = 0x80 + 24
            text_off, text_sz = 0x200, 0x1800
            ro_off, ro_sz = 0x1A00, 0x2000
            struct.pack_into("<8sIIIIIIHHI", buf, sec, b".text\x00\x00\x00", text_sz, 0x1000, text_sz, text_off, 0, 0, 0, 0, 0x60000020)
            struct.pack_into("<8sIIIIIIHHI", buf, sec + 40, b".rdata\x00\x00", ro_sz, 0x3000, ro_sz, ro_off, 0, 0, 0, 0, 0x40000040)

            nfunc = 12
            pbase = ro_off + 0x40
            fname_rel = 0x60
            names = bytearray()
            target_idx = 7
            target_noff = 0
            for idx in range(nfunc):
                if idx == target_idx:
                    target_noff = len(names)
                    names.extend(b"pkg.(*PersonalAuthValidator).Validate\x00")
                else:
                    names.extend(f"other.func_{idx}\x00".encode("ascii"))

            cu_rel = fname_rel + len(names) + 8
            pcln_rel = (cu_rel + 32 + 7) & ~7
            ftab_abs = pbase + pcln_rel
            fdata_abs = ftab_abs + (nfunc + 1) * 8

            struct.pack_into("<8s8Q", buf, pbase, magic, nfunc, 2, 0, fname_rel, cu_rel, cu_rel + 8, cu_rel + 16, pcln_rel)
            buf[pbase + fname_rel : pbase + fname_rel + len(names)] = names
            for idx in range(nfunc):
                e_rel = idx * 0x100
                fi_abs = fdata_abs + idx * 16
                struct.pack_into("<II", buf, ftab_abs + idx * 8, e_rel, fi_abs - ftab_abs)
                struct.pack_into("<Ii", buf, fi_abs, e_rel, target_noff if idx == target_idx else 0)
            struct.pack_into("<II", buf, ftab_abs + nfunc * 8, nfunc * 0x100, 0)

            gate = mgr_patcher.MANAGER_GATE_X64
            sample = gate.sig_anchor + b"\x18\x48\x8b\x44\x24\x20\x48\x89\x44\x60"
            real_pos = text_off + target_idx * 0x100 + 0x20
            decoy_pos = text_off + 1 * 0x100 + 0x20  # Inside another function in .text!
            buf[real_pos : real_pos + len(sample)] = sample
            buf[decoy_pos : decoy_pos + len(sample)] = sample

            # Without pclntab, raw .text scan has 2 matches -> LookupError; WITH pclntab, resolve_manager_gates narrows to real_pos!
            with self.assertRaises(LookupError):
                gate.find(bytes(buf), ranges=[(text_off, text_off + text_sz)])

            overall, pk, matches = mgr_patcher.resolve_manager_gates(bytes(buf))
            self.assertEqual(overall, "unpatched")
            self.assertEqual(pk, "unpatched")
            self.assertEqual(matches[0][1], real_pos)

            # Adversarial check: if TWO matches appear inside the SAME narrowed function, LookupError MUST still be raised!
            buf[real_pos + 0x40 : real_pos + 0x40 + len(sample)] = sample
            with self.assertRaises(LookupError):
                mgr_patcher.resolve_manager_gates(bytes(buf))


class TestAtomicFileVersionAndAsarUtils(unittest.TestCase):
    def test_atomic_posix_streaming_and_error_cleanup(self):
        with tempfile.TemporaryDirectory() as tmp:
            # Directory rejected
            with self.assertRaises(ValueError):
                atomic.atomic_replace_posix(tmp, b"x")
            with self.assertRaises(ValueError):
                atomic.atomic_patch_file_posix(tmp, [])

            # Stream patch across >4 MB chunk boundary + rollback on orig mismatch
            big = Path(tmp) / "stream.bin"
            orig_bytes = b"A" * (4 * 1024 * 1024 + 512)
            big.write_bytes(orig_bytes)

            with (
                mock.patch.object(atomic, "fsync_dir"),
                mock.patch.object(atomic.os, "fchown", create=True),
                mock.patch.object(atomic.os, "fchmod", create=True),
            ):
                # Mismatched orig leaves target untouched and removes .tmp
                with self.assertRaises(ValueError):
                    atomic.atomic_patch_file_posix(str(big), [(100, _PatchSpec(b"XY", orig=b"ZZ"))])
                self.assertEqual(big.read_bytes(), orig_bytes)
                self.assertEqual(list(Path(tmp).glob("*.tmp")), [])

                # Valid multi-offset patch across 4 MB boundary succeeds
                end_off = len(orig_bytes) - 4
                atomic.atomic_patch_file_posix(
                    str(big),
                    [(0, _PatchSpec(b"HEAD", orig=b"AAAA")), (end_off, _PatchSpec(b"TAIL", orig=b"AAAA"))],
                )
                updated = big.read_bytes()
                self.assertEqual(len(updated), len(orig_bytes))
                self.assertEqual(updated[:4], b"HEAD")
                self.assertEqual(updated[-4:], b"TAIL")
                self.assertEqual(list(Path(tmp).glob("*.tmp")), [])

                # Also verify atomic_replace_posix replaces file atomically and cleans up .tmp
                small = Path(tmp) / "small.txt"
                small.write_bytes(b"old")
                atomic.atomic_replace_posix(str(small), b"new-atomic-payload")
                self.assertEqual(small.read_bytes(), b"new-atomic-payload")
                self.assertEqual(list(Path(tmp).glob("*.tmp")), [])

    def test_asar_package_json_reader_and_corrupt_asar_safety(self):
        with tempfile.TemporaryDirectory() as tmp:
            res = Path(tmp) / "resources"
            bin_d = res / "bin"
            bin_d.mkdir(parents=True)
            ls_p = bin_d / "language_server.exe"
            ls_p.write_bytes(b"stub")

            pkg_bytes = b'{"name":"antigravity","version":"2.41.0"}'
            hdr_dict = {"files": {"package.json": {"offset": "0", "size": len(pkg_bytes)}}}
            hdr_json = json.dumps(hdr_dict).encode("utf-8")
            # Pickle/Chromium ASAR framing: <IIII (4, header_size, header_size-4, len(hdr_json))
            pad_json = hdr_json + (b"\x00" * ((4 - len(hdr_json) % 4) % 4))
            header_size = 8 + len(pad_json)
            asar_blob = struct.pack("<IIII", 4, header_size, header_size - 4, len(hdr_json)) + pad_json + pkg_bytes

            orig_asar = res / "app.asar.orig-20261205"
            orig_asar.write_bytes(asar_blob)
            self.assertEqual(mgr_discovery.get_antigravity_version(str(ls_p)), "2.41.0")

            # Truncated / corrupt / 4GB header-bomb ASAR files return None without raising or allocating 4GB
            bad_asar = Path(tmp) / "corrupt.asar"
            for payload in (
                b"",
                b"short",
                struct.pack("<IIII", 4, 100, 96, 50) + b"{not-json",
                struct.pack("<IIII", 4, 0xFFFFFFFF, 0xFFFFFFFB, 0xFFFFFFFF) + b"\x00" * 32,
            ):
                bad_asar.write_bytes(payload)
                self.assertIsNone(mgr_discovery.read_package_json_from_asar(str(bad_asar)))

            # ASAR with unpacked: true reads from app.asar.unpacked/package.json
            unp_asar = res / "app.asar"
            unp_dir = res / "app.asar.unpacked"
            unp_dir.mkdir()
            (unp_dir / "package.json").write_text('{"version":"2.42.0"}', encoding="utf-8")
            unp_hdr = json.dumps({"files": {"package.json": {"unpacked": True}}}).encode("utf-8")
            unp_pad = unp_hdr + (b"\x00" * ((4 - len(unp_hdr) % 4) % 4))
            unp_hsz = 8 + len(unp_pad)
            unp_asar.write_bytes(struct.pack("<IIII", 4, unp_hsz, unp_hsz - 4, len(unp_hdr)) + unp_pad)
            self.assertEqual(ver_utils.read_package_json_from_asar(str(unp_asar)), "2.42.0")

    def test_simple_version_fallback_and_macos_bundle_helpers(self):
        with mock.patch.object(ver_utils, "_PackagingVersion", None):
            v1 = ver_utils.parse_version("1.10.0")
            v2 = ver_utils.parse_version("1.9.0")
            self.assertGreater(v1, v2)
            a = ver_utils.parse_version("v2.5")
            b = ver_utils.parse_version("2.5.0")
            self.assertEqual(a, b)
            self.assertEqual(hash(a), hash(b))
            with self.assertRaises(ValueError):
                ver_utils.parse_version("")
            with self.assertRaises(ValueError):
                ver_utils._SimpleVersion("invalid")

        self.assertEqual(file_utils.find_app_bundle(""), "")
        self.assertEqual(
            file_utils.find_app_bundle("/Applications/Antigravity.app/Contents/Resources/bin/language_server"),
            os.path.abspath("/Applications/Antigravity.app"),
        )
        self.assertEqual(file_utils.find_app_bundle("/opt/antigravity/resources/bin/language_server"), "")
        self.assertEqual(file_utils.format_bytes(512), "512 B")
        self.assertEqual(file_utils.format_bytes(2048), "2.0 KB")
        self.assertEqual(file_utils.format_bytes(5 * 1024 * 1024), "5.0 MB")

        # Conflicting overlapping patches raise ValueError
        buf_ov = bytearray(b"0123456789")
        with self.assertRaises(ValueError):
            atomic.apply_patches_to_data(buf_ov, [(2, _PatchSpec(b"ABCD")), (4, _PatchSpec(b"XY"))])

    def test_sudo_invoking_user_home_and_ide_cache_sudo_guard(self):
        fake_pw = mock.MagicMock(pw_dir="/home/realuser")
        fake_pwd = mock.MagicMock()
        fake_pwd.getpwuid.return_value = fake_pw
        with (
            mock.patch.object(file_utils.os, "name", "posix"),
            mock.patch.object(file_utils, "pwd", fake_pwd),
            mock.patch.dict(os.environ, {"SUDO_UID": "1000", "SUDO_USER": "realuser", "XDG_CONFIG_HOME": "/root/.config"}),
        ):
            self.assertEqual(file_utils.get_posix_invoking_user_home(), "/home/realuser")
            with (
                mock.patch.object(ide_patcher.os, "name", "posix"),
                mock.patch.object(ide_patcher.sys, "platform", "linux"),
                mock.patch.object(ide_patcher.os, "getuid", return_value=0, create=True),
            ):
                cdirs = ide_patcher._ide_cache_dirs()
                self.assertTrue(all("/home/realuser/.config" in d.replace("\\", "/") for d in cdirs))
                self.assertTrue(all(not d.replace("\\", "/").startswith("/root") for d in cdirs))

    def test_ide_macos_plist_version_and_unsafe_backup_warning(self):
        with tempfile.TemporaryDirectory() as tmp:
            app_root = Path(tmp) / "Antigravity IDE.app"
            contents = app_root / "Contents"
            out_dir = contents / "Resources" / "app" / "out"
            out_dir.mkdir(parents=True)
            main_js = out_dir / "main.js"
            main_js.write_text("X" * 10000, encoding="utf-8")

            plist_file = contents / "Info.plist"
            plist_file.write_bytes(plistlib.dumps({"CFBundleShortVersionString": "1.108.2"}))

            with mock.patch.object(ide_discovery.sys, "platform", "darwin"):
                ver, is_pkg = ide_discovery.get_ag_version(str(main_js))
                self.assertEqual((ver, is_pkg), ("1.108.2", False))
                st, _ = ide_discovery.check_ag_version(str(main_js))
                self.assertEqual(st, ide_discovery.VersionStatus.OK)

            # Tiny suspicious backup triggers warning flag
            bak = out_dir / "main.js.bak"
            bak.write_text("tiny", encoding="utf-8")
            with mock.patch.object(ide_patcher, "warn"):
                ok_flag, had_warn = ide_patcher.warn_about_unsafe_backup(str(main_js))
            self.assertEqual((ok_flag, had_warn), (True, True))

    def test_vscode_partial_states_and_corrupted_backup_self_heal(self):
        sample_ext = (
            'async function td(a){let m=a.outputChannel;'
            'm.appendLine(`[INSTALL] Initializing update check.`);return a;}'
            'class Srv{async spawnAndWaitForPort(a){return a.binaryPath;}}'
        )
        with tempfile.TemporaryDirectory() as tmp:
            state_dir = Path(tmp) / "state"
            state_dir.mkdir()
            ext_js = Path(tmp) / "extension.js"
            bak_js = Path(tmp) / "extension.js.vscodebak"
            agy_bin = Path(tmp) / "agy.exe"

            # Simulate a corrupted .vscodebak where an old guard wrote markers into .vscodebak
            patched_v3, _ = vs_patcher._apply_part1(sample_ext)
            bak_js.write_text(patched_v3, encoding="utf-8")
            ext_js.write_text(patched_v3.replace(vs_patcher.EXT_REV_MARKER, "/*DEPATCH_EXT_REV1*/"), encoding="utf-8")

            with mock.patch.object(engine, "get_state_dir", return_value=str(state_dir)):
                res = engine._patch_extension_js_file(str(ext_js))
                self.assertTrue(res["ok"])
                # .vscodebak must have been self-healed back to clean original sample_ext!
                self.assertEqual(bak_js.read_text(encoding="utf-8"), sample_ext)
                self.assertTrue(vs_patcher.is_already_patched(ext_js.read_text(encoding="utf-8")))

                # Partial state: extension.js is patched, but companion agy binary is unpatched -> overall 'unpatched'
                gate = mgr_patcher.MANAGER_GATE_X64
                agy_bin.write_bytes(b"\x00" * 64 + gate.sig_anchor + b"\x12\x48\x8b\x44\x24\x18\x48\x89\x44\x60" + b"\x00" * 64)
                engine.invalidate_scan_cache()
                items = engine.discover_all(overrides={"vscode": str(ext_js), "vscode_agy": str(agy_bin)})
                vs_item = next(it for it in items if it["id"] == "vscode")
                self.assertEqual(vs_item["extra"]["js_status"], "patched")
                self.assertEqual(vs_item["extra"]["agy_status"], "unpatched")
                self.assertEqual(vs_item["status"], "unpatched")


if __name__ == "__main__":
    unittest.main()
