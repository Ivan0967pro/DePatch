import base64
import filecmp
import os
import plistlib
import re
import shutil
import stat
import sys
import tempfile
import time
import zlib

from patcher.utils.asar import compute_asar_header_sha256, patch_asar_files, read_asar_files


BOOTSTRAP_REL = "dist/remote/bootstrapScript.js"
SSH_CONN_REL = "dist/remote/sshConnection.js"

AG2_REMOTE_MARKER = "# DEPATCH_AG2_REMOTE_V1"
AG2_REMOTE_END = "# END_DEPATCH_AG2_REMOTE_V1"
AG2_ATTACH_MARKER = "# DEPATCH_AG2_ATTACH_V1"
AG2_ATTACH_END = "# END_DEPATCH_AG2_ATTACH_V1"
AG2_FUNC_MARKER = "# DEPATCH_AG2_BIN_V3"
AG2_FUNC_END = "# END_DEPATCH_AG2_BIN_V3"
AG2_FAST_MARKER = "# DEPATCH_AG2_FAST_V2"
AG2_LOG_MARKER = "# DEPATCH_AG2_LOG_V3"
AG2_LOG_END = "# END_DEPATCH_AG2_LOG_V3"

AG2_SSH_RELAY_MARKER = "/*DEPATCH_AG2_SSH_RELAY_V1*/"
AG2_SSH_RELAY_END = "/*END_DEPATCH_AG2_SSH_RELAY_V1*/"
AG2_SSH_REV_MARKER = "/*DEPATCH_AG2_REV3*/"
AG2_SSH_STDIN_MARKER = "/*DEPATCH_AG2_SSH_STDIN_V1*/"
AG2_SSH_STDIN_END = "/*END_DEPATCH_AG2_SSH_STDIN_V1*/"
AG2_SSH_LOG_MARKER = "/*DEPATCH_AG2_SSH_LOG_V2*/"
AG2_SSH_LOG_END = "/*END_DEPATCH_AG2_SSH_LOG_V2*/"

_REMOTE_BLOCK_RE = re.compile(
    r"\n?[ \t]*# DEPATCH_AG2_REMOTE_V1[\s\S]*?# END_DEPATCH_AG2_REMOTE_V1"
)
_FUNC_BLOCK_RE = re.compile(
    r"\n?# DEPATCH_AG2_BIN_V[123][\s\S]*?# END_DEPATCH_AG2_BIN_V[123]\n?"
)
_LOG_BLOCK_RE = re.compile(
    r"[ \t]*# DEPATCH_AG2_LOG_V[23][\s\S]*?# END_DEPATCH_AG2_LOG_V[23]\r?\n"
)
_FAST_PATCHED_RE = re.compile(
    r'if \[ -z "\$agy_rep_pid" \] && agy_read_disc && agy_is_ls_pid "\$agy_dpid" && \{ \[ "\$agy_attach_only" = 1 \] \|\| ! agy_depatch_need_restart "\$agy_dpid"; \}; then # DEPATCH_AG2_FAST_V2'
)
_PREPARE_CALL_RE = re.compile(r"\n?[ \t]*agy_depatch_prepare \|\| true|\n?[ \t]*agy_depatch_bin \|\| true")

_SSH_RELAY_BLOCK_RE = re.compile(
    r"/\*DEPATCH_AG2_SSH_RELAY_V\d+\*/[\s\S]*?/\*END_DEPATCH_AG2_SSH_RELAY_V\d+\*/"
)
_SSH_STDIN_BLOCK_RE = re.compile(
    r"/\*DEPATCH_AG2_SSH_STDIN_V\d+\*/[\s\S]*?/\*END_DEPATCH_AG2_SSH_STDIN_V\d+\*/"
)
_SSH_LOG_BLOCK_RE = re.compile(
    r"/\*DEPATCH_AG2_SSH_LOG_V\d+\*/[\s\S]*?/\*END_DEPATCH_AG2_SSH_LOG_V\d+\*/"
)

_EXEC_LS_ANCHOR_RE = re.compile(
    r'(agy_exec_ls\(\)\s*\{[\s\S]*?)(\n[ \t]*exec\b[^\n]*"\$agy_bin")'
)
_FAST_ANCHOR_RE = re.compile(
    r'if \[ -z "\$agy_rep_pid" \] && agy_read_disc && agy_is_ls_pid "\$agy_dpid"; then'
)
_PREPARE_ANCHOR_RE = re.compile(
    r'(agy_prepare\(\)\s*\{[\s\S]*?\n\})'
)
_ATTACH_ANCHOR_RE = re.compile(
    r'(if agy_is_ls_pid "\$agy_dpid"; then\r?\n)'
    r'([ \t]*if \[ -z "\$agy_rep_pid" \] \|\| \[ "\$agy_dpid" != "\$agy_rep_pid" \] \|\|\r?\n'
    r'[ \t]*\[ "\$agy_dver" != "\$agy_rep_ver" \]; then\r?\n'
    r'[ \t]*agy_attached\r?\n'
    r'[ \t]*return 0\r?\n'
    r'[ \t]*fi\r?\n)'
)
_FILTER_LOG_ANCHOR_RE = re.compile(
    r'([ \t]*)(if \(\$0 !~ /\^ANTIGRAVITY_OPEN_URL: \[\^ \\t\]\+\$/\) next)'
)

_SSH_ARGS_ANCHOR_RE = re.compile(
    r'(const\s+args\s*=\s*argsFor\([^)]+\)\s*;)'
)
_SSH_STDIN_ANCHOR_RE = re.compile(
    r'child\.stdin\.write\s*\(\s*script\s*\)\s*;'
)
_SSH_PARSE_LINE_ANCHOR_RE = re.compile(
    r'(const\s+ev\s*=\s*\(0,\s*bootstrapProtocol_1\.parseBootstrapLine\)\s*\(\s*line\s*,\s*marker\s*\)\s*;)'
)


# Self-contained ELF x64/ARM64 patcher executed on the remote SSH host via python3/python.
# Scans mmap directly (no full .text RAM copy), validates ELF bounds, supports PT_LOAD PF_X fallback,
# requires primary MANAGER_GATE before writing, checks free disk space, and avoids ETXTBSY via atomic replace.
_REMOTE_ELF_PATCHER_SOURCE = r'''import mmap, os, re, shutil, stat, struct, sys

def _run():
    p = os.path.realpath(sys.argv[1])
    if not os.path.isfile(p):
        return 0
    fsize = os.path.getsize(p)
    if fsize < 64:
        return 0

    with open(p, "rb") as f:
        eh = f.read(64)
    if len(eh) < 64 or eh[:4] != b"\x7fELF" or eh[4] != 2 or eh[5] != 1:
        return 0

    e_machine = struct.unpack_from("<H", eh, 18)[0]
    if e_machine == 62:
        GATES = [
            (True, re.compile(rb"\x80\x78\x08\x00\x74.\x48\x8b.\x24.\x48\x89.\x60", re.S),
                   re.compile(rb"\xc6\x40\x08\x01\x90\x90\x48\x8b.\x24.\x48\x89.\x60", re.S),
                   0, b"\xc6\x40\x08\x01\x90\x90"),
            (True, re.compile(rb"\x80\x78\x08\x00\x74.\x48\x8b.\x24....\x48\x89.\x60", re.S),
                   re.compile(rb"\xc6\x40\x08\x01\x90\x90\x48\x8b.\x24....\x48\x89.\x60", re.S),
                   0, b"\xc6\x40\x08\x01\x90\x90"),
            (False, re.compile(rb"\xbe\x09\x00\x00\x00\x45\x31\xc0\x45\x31\xc9\xe8....\x48\x85\xdb\x75.\x48\x8b[\x44\x84]\x24", re.S),
                    re.compile(rb"\xbe\x09\x00\x00\x00\x45\x31\xc0\x45\x31\xc9\xe8....\x48\x85\xdb\x90\x90\x48\x8b[\x44\x84]\x24", re.S),
                    19, b"\x90\x90"),
            (False, re.compile(rb"\xbe\x09\x00\x00\x00\x45\x31\xc0\x45\x31\xc9\x0f\x1f\x40\x00\xe8....\x48\x85\xdb\x74.", re.S),
                    re.compile(rb"\xbe\x09\x00\x00\x00\x45\x31\xc0\x45\x31\xc9\x0f\x1f\x40\x00\xe8....\x48\x85\xdb\xeb.", re.S),
                    23, b"\xeb"),
            (False, re.compile(rb"\xbe\x09\x00\x00\x00\x45\x31\xc0\x45\x31\xc9\xe8....\x48\x85\xdb\x74.", re.S),
                    re.compile(rb"\xbe\x09\x00\x00\x00\x45\x31\xc0\x45\x31\xc9\xe8....\x48\x85\xdb\xeb.", re.S),
                    19, b"\xeb"),
            (False, re.compile(rb"\x81\x38\x74\x72\x75\x65\x75\x07\xb8\x01\x00\x00\x00\xc9\xc3\x31\xc0\xc9\xc3\x0f\xb6\x44\x24.\xc9\xc3", re.S),
                    re.compile(rb"\x81\x38\x74\x72\x75\x65\x75\x07\xb8\x01\x00\x00\x00\xc9\xc3\x31\xc0\xc9\xc3\x31\xc0\x90\x90\x90\xc9\xc3", re.S),
                    19, b"\x31\xc0\x90\x90\x90"),
            (False, re.compile(rb"\x48\x85\xc0\x74\x0a\x48\x8b\x50\x10\x48\x8b\x70\x18\xeb\x04\x31\xf6\x31\xd2\x31\xff\xeb\x03\x48\xff\xc7\x48\x39\xfe\x7e.\x4c\x8b\x04\xfa\x4d\x85\xc0", re.S),
                    re.compile(rb"\x31\xc0\xc9\xc3\x90\x48\x8b\x50\x10\x48\x8b\x70\x18\xeb\x04\x31\xf6\x31\xd2\x31\xff\xeb\x03\x48\xff\xc7\x48\x39\xfe\x7e.\x4c\x8b\x04\xfa\x4d\x85\xc0", re.S),
                    0, b"\x31\xc0\xc9\xc3\x90"),
            (False, re.compile(rb"\xbe\x09\x00\x00\x00\x45\x31\xc0\x45\x31\xc9\xe8....\x90\x48\x85\xdb\x75.\x48\x85\xc0", re.S),
                    re.compile(rb"\xbe\x09\x00\x00\x00\x45\x31\xc0\x45\x31\xc9\xe8....\x90\x48\x85\xdb\x90\x90\x48\x85\xc0", re.S),
                    20, b"\x90\x90"),
            (False, re.compile(rb"\xbe\x09\x00\x00\x00\x45\x31\xc0\x45\x31\xc9\xe8....\x48\x85\xdb\x75.\x48\x85\xc0", re.S),
                    re.compile(rb"\xbe\x09\x00\x00\x00\x45\x31\xc0\x45\x31\xc9\xe8....\x48\x85\xdb\x90\x90\x48\x85\xc0", re.S),
                    19, b"\x90\x90"),
        ]
    elif e_machine == 183:
        GATES = [
            (True, re.compile(rb"\x03\x20\x40\x39[\x03\x23\x43\x63\x83\xa3\xc3\xe3]..\x36(?:....){1,2}\x03\x10\x06\xa9", re.S),
                   re.compile(rb"\x23\x00\x80\x52\x03\x20\x00\x39(?:....){1,2}\x03\x10\x06\xa9", re.S),
                   0, b"\x23\x00\x80\x52\x03\x20\x00\x39"),
            (True, re.compile(rb"\x03\x20\x40\x39[\x03\x23\x43\x63\x83\xa3\xc3\xe3]..\x36(?:....){1,3}\x03\x10\x06\xa9", re.S),
                   re.compile(rb"\x23\x00\x80\x52\x03\x20\x00\x39(?:....){1,3}\x03\x10\x06\xa9", re.S),
                   0, b"\x23\x00\x80\x52\x03\x20\x00\x39"),
            (False, re.compile(rb"\x24\x01\x80\xd2\xe5\x03\x1f\xaa\xe6\x03\x1f\xaa...[\x94-\x97][\x01\x21\x41\x61\x81\xa1\xc1\xe1].[\x00-\x07\xf8-\xff]\xb5\xe0.[\x40-\x7f]\xf9", re.S),
                    re.compile(rb"\x24\x01\x80\xd2\xe5\x03\x1f\xaa\xe6\x03\x1f\xaa...[\x94-\x97]\x1f\x20\x03\xd5\xe0.[\x40-\x7f]\xf9", re.S),
                    16, b"\x1f\x20\x03\xd5"),
        ]
    else:
        return 0

    e_phoff, e_shoff = struct.unpack_from("<QQ", eh, 32)
    e_phentsize, e_phnum, e_shentsize, e_shnum, e_shstrndx = struct.unpack_from("<HHHHH", eh, 54)
    scan_ranges = []

    with open(p, "rb") as f:
        mm = mmap.mmap(f.fileno(), 0, access=mmap.ACCESS_READ)
        try:
            if (
                e_shoff > 0 and e_shentsize >= 64 and e_shnum > 0
                and e_shstrndx < e_shnum and e_shoff + e_shnum * e_shentsize <= fsize
            ):
                shstr_off = e_shoff + e_shstrndx * e_shentsize
                str_off, str_sz = struct.unpack_from("<QQ", mm, shstr_off + 24)
                if str_off + str_sz <= fsize and str_sz > 0:
                    names = mm[str_off:str_off + str_sz]
                    for i in range(e_shnum):
                        off = e_shoff + i * e_shentsize
                        sh_name = struct.unpack_from("<I", mm, off)[0]
                        if sh_name >= str_sz:
                            continue
                        end = names.find(b"\x00", sh_name)
                        nm = names[sh_name:end] if end != -1 else b""
                        if nm == b".text":
                            so, ss = struct.unpack_from("<QQ", mm, off + 24)
                            if 0 < so < fsize and ss > 0 and so + ss <= fsize:
                                scan_ranges.append((so, so + ss))
                            break

            if not scan_ranges and e_phoff > 0 and e_phentsize >= 56 and e_phnum > 0 and e_phoff + e_phnum * e_phentsize <= fsize:
                for i in range(e_phnum):
                    off = e_phoff + i * e_phentsize
                    p_type, p_flags = struct.unpack_from("<II", mm, off)
                    if p_type == 1 and (p_flags & 1):
                        po = struct.unpack_from("<Q", mm, off + 8)[0]
                        pfz = struct.unpack_from("<Q", mm, off + 32)[0]
                        if po < fsize and pfz > 0 and po + pfz <= fsize:
                            scan_ranges.append((po, po + pfz))

            if not scan_ranges:
                scan_ranges.append((0, fsize))

            writes = []
            primary_done = False
            any_already_patched = False
            for is_pri, sig_re, pat_re, rel_off, fix_bytes in GATES:
                if is_pri and primary_done:
                    continue
                uh = []
                ph = []
                for s0, s1 in scan_ranges:
                    for m in sig_re.finditer(mm, s0, s1):
                        uh.append(m.start())
                        if len(uh) > 1:
                            break
                    if not ph:
                        pm = pat_re.search(mm, s0, s1)
                        if pm is not None:
                            ph.append(pm.start())
                if len(uh) == 1:
                    writes.append((uh[0] + rel_off, fix_bytes))
                    if is_pri:
                        primary_done = True
                elif ph and not uh:
                    any_already_patched = True
                    if is_pri:
                        primary_done = True
        finally:
            mm.close()

    if not primary_done:
        print("[DePatch] Remote language_server gate signature not matched; skipped.")
        return 0
    if not writes:
        print("[DePatch] Remote language_server already patched.")
        return 0

    parent = os.path.dirname(p) or "."
    free_bytes = None
    if hasattr(os, "statvfs"):
        try:
            sv = os.statvfs(parent)
            free_bytes = sv.f_bavail * sv.f_frsize
        except OSError:
            pass
    if free_bytes is not None and free_bytes < fsize + 16 * 1024 * 1024:
        print("[DePatch] Insufficient disk space on remote host for patching language_server.")
        return 0

    bak = p + ".agybak"
    if not any_already_patched:
        need_bak = (not os.path.exists(bak)) or (os.path.getsize(bak) != fsize)
        if need_bak and (free_bytes is None or free_bytes >= fsize * 2 + 16 * 1024 * 1024):
            bak_tmp = bak + ".tmp." + str(os.getpid())
            try:
                shutil.copy2(p, bak_tmp)
                os.replace(bak_tmp, bak)
            except OSError:
                pass
            finally:
                if os.path.exists(bak_tmp):
                    try:
                        os.remove(bak_tmp)
                    except OSError:
                        pass

    st = os.stat(p)
    tmp = p + ".depatch_tmp." + str(os.getpid())
    try:
        shutil.copy2(p, tmp)
        with open(tmp, "r+b") as wf:
            for woff, wbytes in writes:
                wf.seek(woff)
                wf.write(wbytes)
            wf.flush()
            os.fsync(wf.fileno())
        os.chmod(tmp, stat.S_IMODE(st.st_mode))
        os.replace(tmp, p)
        print("[DePatch] Remote language_server patched (" + str(len(writes)) + " gate(s)).")
        return 10
    finally:
        if os.path.exists(tmp):
            try:
                os.remove(tmp)
            except OSError:
                pass

try:
    sys.exit(_run())
except Exception as exc:
    print("[DePatch] Remote language_server patch error: " + str(exc))
    sys.exit(0)
'''


_B64_CACHE = ""


def _remote_elf_patcher_b64():
    global _B64_CACHE
    if not _B64_CACHE:
        comp = zlib.compress(_REMOTE_ELF_PATCHER_SOURCE.encode("utf-8"), 9)
        _B64_CACHE = base64.b64encode(comp).decode("ascii")
    return _B64_CACHE


def _build_remote_func_block():
    b64 = _remote_elf_patcher_b64()
    return (
        f"\n{AG2_FUNC_MARKER}\n"
        "agy_depatch_log() {\n"
        '  printf \'%s\\n\' "$1" 2>/dev/null || true\n'
        '  if [ -n "\\${agy_datadir:-}" ]; then mkdir -p "$agy_datadir" 2>/dev/null || true; fi\n'
        '  if [ -n "\\${agy_log:-}" ]; then printf \'%s\\n\' "$1" >>"$agy_log" 2>/dev/null || true; fi\n'
        "}\n"
        "agy_depatch_bin_sig() {\n"
        '  [ -n "\\${agy_bin:-}" ] && [ -f "$agy_bin" ] || { printf \'\'; return 1; }\n'
        '  stat -c \'%i:%s:%Y\' "$agy_bin" 2>/dev/null || ls -li "$agy_bin" 2>/dev/null | awk \'{print $1":"$6}\'\n'
        "}\n"
        "agy_depatch_port_ok() {\n"
        '  [ -n "\\${1:-}" ] || return 1\n'
        "  for agy_py in python3 python; do\n"
        '    if command -v "$agy_py" >/dev/null 2>&1; then\n'
        '      "$agy_py" -c \'import socket,sys;s=socket.create_connection(("127.0.0.1",int(sys.argv[1])),0.4);s.close()\' "$1" </dev/null >/dev/null 2>&1 && return 0\n'
        "      return 1\n"
        "    fi\n"
        "  done\n"
        "  if command -v nc >/dev/null 2>&1; then\n"
        '    nc -z -w 1 127.0.0.1 "$1" </dev/null >/dev/null 2>&1 && return 0\n'
        "    return 1\n"
        "  fi\n"
        "  return 1\n"
        "}\n"
        "agy_depatch_bin() {\n"
        '  [ -n "\\${agy_bin:-}" ] && [ -f "$agy_bin" ] || return 0\n'
        f'  agy_dp_b64="{b64}"\n'
        "  for agy_py in python3 python; do\n"
        '    if command -v "$agy_py" >/dev/null 2>&1 && "$agy_py" -c \'import sys;raise SystemExit(0 if sys.version_info[0]>=3 else 1)\' </dev/null 2>/dev/null; then\n'
        '      agy_dp_out=$("$agy_py" -c \'import base64,sys,zlib;c=zlib.decompress(base64.b64decode(sys.argv.pop(1))).decode("utf-8");exec(c)\' "$agy_dp_b64" "$agy_bin" </dev/null 2>&1)\n'
        "      agy_dprc=$?\n"
        '      case $agy_dp_out in *"[DePatch]"*) agy_depatch_log "$agy_dp_out" ;; esac\n'
        '      agy_dp_checked_sig=$(agy_depatch_bin_sig)\n'
        '      if [ "$agy_dprc" -eq 10 ]; then agy_dp_restart=1; fi\n'
        '      return "$agy_dprc"\n'
        "    fi\n"
        "  done\n"
        '  agy_depatch_log "[DePatch] python3 not found on remote host; skipped language_server patch."\n'
        "  return 0\n"
        "}\n"
        "agy_depatch_prepare() {\n"
        '  agy_dp_cur=$(agy_depatch_bin_sig) || return 0\n'
        '  if [ -n "\\${agy_dp_checked_sig:-}" ] && [ "$agy_dp_cur" = "$agy_dp_checked_sig" ]; then return 0; fi\n'
        "  agy_depatch_bin || true\n"
        "}\n"
        "agy_depatch_need_restart() {\n"
        '  if [ "\\${agy_dp_restart:-0}" = 1 ]; then return 0; fi\n'
        '  if [ -r "/proc/$1/exe" ]; then\n'
        '    agy_dp_exe=$(readlink "/proc/$1/exe" 2>/dev/null) || agy_dp_exe=\n'
        '    case $agy_dp_exe in *" (deleted)")\n'
        "      agy_dp_restart=1\n"
        '      agy_depatch_log "[DePatch] Restarting remote language_server (running deleted binary)..."\n'
        "      return 0 ;;\n"
        "    esac\n"
        "  fi\n"
        "  agy_depatch_bin\n"
        "  if [ $? -eq 10 ]; then\n"
        '    agy_depatch_log "[DePatch] Restarting remote language_server to load patched binary..."\n'
        "    return 0\n"
        "  fi\n"
        '  if [ -n "\\${DEPATCH_SSH_RELAY_PORT:-}" ] && [ -r "/proc/$1/environ" ] && agy_depatch_port_ok "$DEPATCH_SSH_RELAY_PORT"; then\n'
        '    agy_dp_old_px=$(tr \'\\0\' \'\\n\' <"/proc/$1/environ" 2>/dev/null | sed -n \'s/^HTTPS_PROXY=http:\\/\\/127\\.0\\.0\\.1:\\([0-9][0-9]*\\)$/\\1/p\' | head -n 1)\n'
        '    if [ -z "$agy_dp_old_px" ] || ! agy_depatch_port_ok "$agy_dp_old_px"; then\n'
        "      agy_dp_restart=1\n"
        '      agy_depatch_log "[DePatch] Restarting remote language_server to attach SSH VPN tunnel..."\n'
        "      return 0\n"
        "    fi\n"
        "  fi\n"
        "  return 1\n"
        "}\n"
        f"{AG2_FUNC_END}\n"
    )


def _build_ssh_relay_block():
    return (
        f"{AG2_SSH_RELAY_MARKER}{AG2_SSH_REV_MARKER}"
        "let __dpRelayPort=0;try{"
        'if(typeof globalThis.__depatchEnsureLocalRelay!=="function"){'
        "globalThis.__depatchEnsureLocalRelay=function(){"
        "if(globalThis.__depatchLocalRelayPort&&globalThis.__depatchLocalRelaySrv&&globalThis.__depatchLocalRelaySrv.listening)"
        "return Promise.resolve(globalThis.__depatchLocalRelayPort);"
        "if(globalThis.__depatchLocalRelayPromise)return globalThis.__depatchLocalRelayPromise;"
        'const http=require("http"),net=require("net");'
        "globalThis.__depatchLocalRelayPromise=new Promise(res=>{"
        "const srv=http.createServer((q,s)=>{try{s.writeHead(405);s.end();}catch{}});"
        'const refreshWinProxy=()=>{if(process.platform!=="win32")return;const now=Date.now();const st=globalThis.__depatchWinProxy||(globalThis.__depatchWinProxy={val:"",ts:0,busy:false});if(st.busy||now-st.ts<60000)return;st.busy=true;try{require("child_process").execFile("reg",["query","HKCU\\\\Software\\\\Microsoft\\\\Windows\\\\CurrentVersion\\\\Internet Settings"],{encoding:"utf8",timeout:1200,windowsHide:true},(err,out)=>{st.busy=false;if(err||!out){st.ts=Date.now()-50000;return;}st.ts=Date.now();let val="";const en=/(?:^|\\r?\\n)[ \\t]+ProxyEnable\\s+REG_DWORD\\s+0x([0-9a-f]+)/i.exec(out);const sv=/(?:^|\\r?\\n)[ \\t]+ProxyServer\\s+REG_(?:EXPAND_)?SZ\\s+([^\\r\\n]+)/i.exec(out);if(en&&parseInt(en[1],16)!==0&&sv&&sv[1].trim()){let raw=sv[1].trim();if(raw.includes("=")){const ps=raw.split(";").map(s=>s.trim()).filter(Boolean);const pick=rx=>{const hit=ps.find(s=>rx.test(s));return hit?hit.replace(rx,"").trim():"";};raw=pick(/^https\\s*=\\s*/i)||pick(/^http\\s*=\\s*/i)||"";}if(raw&&!/^socks/i.test(raw))val=/^https?:\\/\\//i.test(raw)?raw:"http://"+raw;}st.val=val;});}catch{st.busy=false;}};'
        "refreshWinProxy();"
        'srv.on("connect",(req,cSock,head)=>{'
        "let clientClosed=false,activePreq=null;"
        'const onClientGone=()=>{clientClosed=true;if(activePreq){try{activePreq.destroy();}catch{}activePreq=null;}};'
        'cSock.on("error",onClientGone);cSock.on("close",onClientGone);'
        'const m=/^([A-Za-z0-9.-]+):(\\d+)$/.exec(String(req.url||"").trim());'
        'const host=m?m[1].toLowerCase():"";'
        "const port=m?Number(m[2]):0;"
        'const okHost=/(?:^|\\.)(?:googleapis\\.com|google\\.com|gstatic\\.com|googleusercontent\\.com|gvt1\\.com|antigravity\\.google|pki\\.goog)$/i.test(host)||/^antigravity-[a-z0-9-]+(?:\\.[a-z0-9-]+)?\\.run\\.app$/i.test(host);'
        'if(!host||!(port===443||port===80)||!okHost){'
        'try{cSock.write("HTTP/1.1 403 Forbidden\\r\\n\\r\\n");cSock.destroy();}catch{}return;'
        "}"
        "const direct=()=>{if(clientClosed||cSock.destroyed)return;const up=net.connect({host,port},()=>{"
        "if(clientClosed||cSock.destroyed){try{up.destroy();}catch{}return;}"
        "try{cSock.setNoDelay(true);up.setNoDelay(true);cSock.setKeepAlive(true,30000);up.setKeepAlive(true,30000);}catch{}"
        'try{cSock.write("HTTP/1.1 200 Connection Established\\r\\n\\r\\n");if(head&&head.length)up.write(head);up.pipe(cSock);cSock.pipe(up);}catch{try{up.destroy();cSock.destroy();}catch{}}'
        "});"
        'up.on("error",()=>{try{cSock.destroy();}catch{}});'
        'up.on("close",()=>{try{cSock.destroy();}catch{}});'
        'cSock.on("error",()=>{try{up.destroy();}catch{}});'
        'cSock.on("close",()=>{try{up.destroy();}catch{}});'
        "};"
        "refreshWinProxy();"
        'const envP=String(process.env.HTTPS_PROXY||process.env.https_proxy||process.env.HTTP_PROXY||process.env.http_proxy||(globalThis.__depatchWinProxy&&globalThis.__depatchWinProxy.val)||"").trim();'
        "if(/^http:\\/\\//i.test(envP)){"
        "try{"
        "const pu=new URL(envP);"
        'const pHost=pu.hostname.replace(/^\\[|\\]$/g,"");'
        "const pPort=Number(pu.port)||80;"
        "const ownPort=globalThis.__depatchLocalRelayPort||0;"
        'if((pHost==="127.0.0.1"||pHost==="localhost"||pHost==="::1")&&pPort===ownPort){direct();return;}'
        'const hdrs={Host:host+":"+port};'
        'if(pu.username||pu.password){hdrs["Proxy-Authorization"]="Basic "+Buffer.from(decodeURIComponent(pu.username)+":"+decodeURIComponent(pu.password)).toString("base64");}'
        'const preq=http.request({host:pHost,port:pPort,method:"CONNECT",path:host+":"+port,headers:hdrs});'
        "activePreq=preq;"
        "let handled=false;"
        "preq.setTimeout(3000,()=>{if(!handled){handled=true;activePreq=null;try{preq.destroy();}catch{}direct();}});"
        'preq.on("connect",(pres,psock,phead)=>{'
        "handled=true;activePreq=null;"
        "if(clientClosed||cSock.destroyed){try{psock.destroy();}catch{}return;}"
        "if(pres.statusCode===200){"
        'try{cSock.setNoDelay(true);psock.setNoDelay(true);cSock.write("HTTP/1.1 200 Connection Established\\r\\n\\r\\n");if(phead&&phead.length)cSock.write(phead);if(head&&head.length)psock.write(head);psock.pipe(cSock);cSock.pipe(psock);}catch{try{psock.destroy();cSock.destroy();}catch{}}'
        'psock.on("error",()=>{try{cSock.destroy();}catch{}});psock.on("close",()=>{try{cSock.destroy();}catch{}});cSock.on("error",()=>{try{psock.destroy();}catch{}});cSock.on("close",()=>{try{psock.destroy();}catch{}});'
        "}else{try{psock.destroy();}catch{}direct();}"
        "});"
        'preq.on("error",()=>{if(!handled){handled=true;activePreq=null;direct();}});'
        "preq.end();return;"
        "}catch{}"
        "}"
        "direct();"
        "});"
        'srv.on("error",()=>{globalThis.__depatchLocalRelayPromise=null;res(0);});'
        'srv.listen(0,"127.0.0.1",()=>{try{srv.unref();}catch{}const a=srv.address();globalThis.__depatchLocalRelaySrv=srv;globalThis.__depatchLocalRelayPort=a&&typeof a==="object"?a.port:0;globalThis.__depatchLocalRelayPromise=null;res(globalThis.__depatchLocalRelayPort);});'
        "});return globalThis.__depatchLocalRelayPromise;};}"
        "const __dpLocalPort=await globalThis.__depatchEnsureLocalRelay();"
        "if(__dpLocalPort>0){"
        "const __dpRemPort=40000+Math.floor(Math.random()*20000);"
        'const __dpDash=args.indexOf("--");'
        "if(__dpDash!==-1){"
        'const __dpEf=args.indexOf("ExitOnForwardFailure=yes");'
        'if(__dpEf!==-1)args[__dpEf]="ExitOnForwardFailure=no";'
        'args.splice(__dpDash,0,"-R","127.0.0.1:"+__dpRemPort+":127.0.0.1:"+__dpLocalPort);'
        "__dpRelayPort=__dpRemPort;"
        'try{this.log&&this.log("[DePatch] SSH API relay ready: local 127.0.0.1:"+__dpLocalPort+" <- remote 127.0.0.1:"+__dpRemPort);}catch{}'
        "}"
        "}"
        f"}}catch{{}}{AG2_SSH_RELAY_END}"
    )


def _build_ssh_stdin_block():
    return (
        f"{AG2_SSH_STDIN_MARKER}"
        'child.stdin.write(__dpRelayPort?script.replace("set +aCefmvx\\n","set +aCefmvx\\nDEPATCH_SSH_RELAY_PORT="+__dpRelayPort+"\\n"):script);'
        f"{AG2_SSH_STDIN_END}"
    )


def _build_ssh_log_block():
    return (
        f"{AG2_SSH_LOG_MARKER}"
        'if(typeof line==="string"&&line.startsWith("[DePatch]")){try{this.log(line.slice(0,260));}catch{}return;}'
        f"{AG2_SSH_LOG_END}"
    )


def is_bootstrap_patched(content):
    if not content:
        return False
    b64 = _remote_elf_patcher_b64()
    return (
        AG2_REMOTE_MARKER in content
        and AG2_REMOTE_END in content
        and AG2_FUNC_MARKER in content
        and AG2_FUNC_END in content
        and AG2_ATTACH_MARKER in content
        and AG2_ATTACH_END in content
        and AG2_FAST_MARKER in content
        and (not _FILTER_LOG_ANCHOR_RE.search(content) or (AG2_LOG_MARKER in content and AG2_LOG_END in content))
        and b64 in content
    )


def strip_bootstrap_markers(content):
    if not content:
        return content
    cleaned = _REMOTE_BLOCK_RE.sub("", content)
    cleaned = _FUNC_BLOCK_RE.sub("", cleaned)
    cleaned = _LOG_BLOCK_RE.sub("", cleaned)
    cleaned = _PREPARE_CALL_RE.sub("", cleaned)
    cleaned = _FAST_PATCHED_RE.sub(
        'if [ -z "$agy_rep_pid" ] && agy_read_disc && agy_is_ls_pid "$agy_dpid"; then',
        cleaned,
    )
    m_att = re.search(
        r"[ \t]*# DEPATCH_AG2_ATTACH_V1[\s\S]*?# END_DEPATCH_AG2_ATTACH_V1\r?\n",
        cleaned,
    )
    if m_att:
        after = cleaned[m_att.end():]
        after = re.sub(r'^([ \t]*)elif (?=\[ -z "\$agy_rep_pid" \])', r'\1if ', after, count=1)
        cleaned = cleaned[:m_att.start()] + after
    return cleaned


def can_patch_bootstrap_js(content):
    if not content:
        return False
    if is_bootstrap_patched(content):
        return True
    w = strip_bootstrap_markers(content)
    return bool(
        _EXEC_LS_ANCHOR_RE.search(w)
        and _FAST_ANCHOR_RE.search(w)
        and _PREPARE_ANCHOR_RE.search(w)
        and _ATTACH_ANCHOR_RE.search(w)
    )


def patch_bootstrap_js(content):
    if not content:
        return content, "not-found"
    if is_bootstrap_patched(content):
        return content, "already"

    working = strip_bootstrap_markers(content)

    m_exec = _EXEC_LS_ANCHOR_RE.search(working)
    if not m_exec:
        return content, "not-found"
    exec_inject = (
        f"\n  {AG2_REMOTE_MARKER}\n"
        '  if [ -n "\\${DEPATCH_SSH_RELAY_PORT:-}" ] && agy_depatch_port_ok "$DEPATCH_SSH_RELAY_PORT"; then\n'
        '    HTTPS_PROXY="http://127.0.0.1:$DEPATCH_SSH_RELAY_PORT"\n'
        '    https_proxy="$HTTPS_PROXY"\n'
        '    NO_PROXY="\\${NO_PROXY:+\\${NO_PROXY},}localhost,127.0.0.1,::1"\n'
        '    no_proxy="$NO_PROXY"\n'
        "    export HTTPS_PROXY https_proxy NO_PROXY no_proxy\n"
        '    printf \'[DePatch] SSH API tunnel active on 127.0.0.1:%s\\n\' "$DEPATCH_SSH_RELAY_PORT" >>"$agy_log" 2>/dev/null || true\n'
        "  fi\n"
        f"  {AG2_REMOTE_END}"
    )
    ins_exec = m_exec.start(2)
    working = working[:ins_exec] + exec_inject + working[ins_exec:]

    m_fast = _FAST_ANCHOR_RE.search(working)
    if not m_fast:
        return content, "not-found"
    working = (
        working[:m_fast.start()]
        + 'if [ -z "$agy_rep_pid" ] && agy_read_disc && agy_is_ls_pid "$agy_dpid" && { [ "$agy_attach_only" = 1 ] || ! agy_depatch_need_restart "$agy_dpid"; }; then '
        + AG2_FAST_MARKER
        + working[m_fast.end():]
    )

    m_prep = _PREPARE_ANCHOR_RE.search(working)
    if not m_prep:
        return content, "not-found"
    prep_body = m_prep.group(1)
    prep_patched = prep_body[:-1] + "  agy_depatch_prepare || true\n}"
    working = (
        working[:m_prep.start(1)]
        + prep_patched
        + _build_remote_func_block()
        + working[m_prep.end(1):]
    )

    m_att = _ATTACH_ANCHOR_RE.search(working)
    if not m_att:
        return content, "not-found"
    orig_if = m_att.group(2)
    attach_inject = (
        f"    {AG2_ATTACH_MARKER}\n"
        '    if agy_depatch_need_restart "$agy_dpid"; then\n'
        "      :\n"
        f"    {AG2_ATTACH_END}\n"
        + re.sub(r"^([ \t]*)if ", r"\1elif ", orig_if, count=1)
    )
    working = working[:m_att.start(2)] + attach_inject + working[m_att.end(2):]

    m_log = _FILTER_LOG_ANCHOR_RE.search(working)
    if m_log:
        indent = m_log.group(1)
        log_inject = (
            f"{indent}{AG2_LOG_MARKER}\n"
            f'{indent}if (index($0, "[DePatch] ") == 1) {{ print substr($0, 1, 240); fflush(); next }}\n'
            f'{indent}if ($0 ~ /LOCATION_NOT_ELIGIBLE|UNSUPPORTED_LOCATION|not eligible for|Auth succeeded|PERMISSION_DENIED.*location|proxyconnect|no such host|TLS handshake timeout|#3501|failed to generate content|HTTP (403|429|451)/) {{ printf "[DePatch] [remote-ls] %s\\n", substr(redact(redact($0, ENVIRON["AGY_T1"]), ENVIRON["AGY_T2"]), 1, 220); fflush(); next }}\n'
            f"{indent}{AG2_LOG_END}\n"
        )
        working = working[:m_log.start()] + log_inject + working[m_log.start():]

    return working, "applied"


def is_ssh_connection_patched(content):
    if not content:
        return False
    has_base = (
        AG2_SSH_RELAY_MARKER in content
        and AG2_SSH_RELAY_END in content
        and AG2_SSH_REV_MARKER in content
        and AG2_SSH_STDIN_MARKER in content
        and AG2_SSH_STDIN_END in content
    )
    if not has_base:
        return False
    if _SSH_PARSE_LINE_ANCHOR_RE.search(content):
        return AG2_SSH_LOG_MARKER in content and AG2_SSH_LOG_END in content
    return True


def strip_ssh_connection_markers(content):
    if not content:
        return content
    cleaned = _SSH_RELAY_BLOCK_RE.sub("", content)
    cleaned = _SSH_LOG_BLOCK_RE.sub("", cleaned)
    cleaned = _SSH_STDIN_BLOCK_RE.sub("child.stdin.write(script);", cleaned)
    return cleaned


def can_patch_ssh_connection_js(content):
    if not content:
        return False
    if is_ssh_connection_patched(content):
        return True
    w = strip_ssh_connection_markers(content)
    return bool(_SSH_ARGS_ANCHOR_RE.search(w) and _SSH_STDIN_ANCHOR_RE.search(w))


def patch_ssh_connection_js(content):
    if not content:
        return content, "not-found"
    if is_ssh_connection_patched(content):
        return content, "already"

    working = strip_ssh_connection_markers(content)
    m_args = _SSH_ARGS_ANCHOR_RE.search(working)
    if not m_args:
        return content, "not-found"
    ins_at = m_args.end(1)
    working = working[:ins_at] + _build_ssh_relay_block() + working[ins_at:]

    m_parse = _SSH_PARSE_LINE_ANCHOR_RE.search(working)
    if m_parse:
        working = working[:m_parse.start(1)] + _build_ssh_log_block() + working[m_parse.start(1):]

    m_stdin = _SSH_STDIN_ANCHOR_RE.search(working)
    if not m_stdin:
        return content, "not-found"
    working = working[:m_stdin.start()] + _build_ssh_stdin_block() + working[m_stdin.end():]
    return working, "applied"


def _resolve_ag2_remote_layout(mgr_binary_path):
    """Given `<app>/resources/bin/language_server[.exe]`, finds unpacked `app/dist/remote` or `app.asar`."""
    if not mgr_binary_path:
        return None
    bin_dir = os.path.dirname(os.path.abspath(mgr_binary_path))
    res_dir = os.path.dirname(bin_dir)
    if not os.path.isdir(res_dir):
        return None

    unpacked_boot = os.path.join(res_dir, "app", "dist", "remote", "bootstrapScript.js")
    unpacked_conn = os.path.join(res_dir, "app", "dist", "remote", "sshConnection.js")
    if os.path.isfile(unpacked_boot) and os.path.isfile(unpacked_conn):
        return ("unpacked", res_dir, unpacked_boot, unpacked_conn)

    asar_path = os.path.join(res_dir, "app.asar")
    if os.path.isfile(asar_path):
        return ("asar", res_dir, asar_path, None)

    return None


def get_ag2_remote_watch_paths(mgr_binary_path):
    """Returns existing Antigravity 2.0 remote JS / ASAR paths for stat-fingerprinting in Update Guard."""
    layout = _resolve_ag2_remote_layout(mgr_binary_path)
    if not layout:
        return []
    if layout[0] == "unpacked":
        return [layout[2], layout[3]]
    return [layout[2]]


def has_ag2_ssh_backup(mgr_binary_path):
    """Returns True if any `.depatchbak` backup exists for Antigravity 2.0 SSH remote files."""
    layout = _resolve_ag2_remote_layout(mgr_binary_path)
    if not layout:
        return False
    if layout[0] == "unpacked":
        return os.path.isfile(layout[2] + ".depatchbak") or os.path.isfile(layout[3] + ".depatchbak")
    return os.path.isfile(layout[2] + ".depatchbak")


def get_ag2_ssh_status(mgr_binary_path):
    """Returns 'patched', 'unpatched', or 'not_applicable' for Antigravity 2.0 SSH Remote."""
    layout = _resolve_ag2_remote_layout(mgr_binary_path)
    if not layout:
        return "not_applicable"
    kind = layout[0]
    try:
        if kind == "unpacked":
            _, _, boot_p, conn_p = layout
            with open(boot_p, "r", encoding="utf-8", errors="ignore") as f:
                boot_txt = f.read()
            with open(conn_p, "r", encoding="utf-8", errors="ignore") as f:
                conn_txt = f.read()
        else:
            _, _, asar_p, _ = layout
            files = read_asar_files(asar_p, [BOOTSTRAP_REL, SSH_CONN_REL])
            if BOOTSTRAP_REL not in files or SSH_CONN_REL not in files:
                return "not_applicable"
            boot_txt = files[BOOTSTRAP_REL].decode("utf-8", errors="ignore")
            conn_txt = files[SSH_CONN_REL].decode("utf-8", errors="ignore")
    except Exception:
        return "not_applicable"

    if is_bootstrap_patched(boot_txt) and is_ssh_connection_patched(conn_txt):
        return "patched"
    if can_patch_bootstrap_js(boot_txt) and can_patch_ssh_connection_js(conn_txt):
        return "unpatched"
    return "not_applicable"


def _replace_with_retry(src, dst, retries=6, delay=0.06):
    last_err = None
    for i in range(retries):
        try:
            os.replace(src, dst)
            return
        except PermissionError as e:
            last_err = e
            if os.name != "nt" or i == retries - 1:
                raise
            time.sleep(delay * (i + 1))
    if last_err:
        raise last_err


def _atomic_write_bytes(path, data, preserve_from=None):
    if os.path.islink(path):
        raise ValueError(f"Refusing to overwrite symlink: {path}")
    if sys.platform == "darwin":
        from patcher.utils.file import ensure_macos_writable
        if os.path.exists(path):
            ensure_macos_writable(path)
    meta_src = preserve_from or (path if os.path.isfile(path) else None)
    orig_st = os.lstat(meta_src) if meta_src and os.path.isfile(meta_src) else None
    parent_dir = os.path.dirname(os.path.abspath(path))
    base_name = os.path.basename(path)
    fd, tmp = tempfile.mkstemp(prefix=f".{base_name}.depatch_tmp.", dir=parent_dir)
    os.close(fd)
    try:
        with open(tmp, "wb") as f:
            f.write(data)
            f.flush()
            if os.name == "posix" and orig_st is not None:
                try:
                    os.fchmod(f.fileno(), stat.S_IMODE(orig_st.st_mode))
                except OSError:
                    pass
                if hasattr(os, "fchown"):
                    try:
                        os.fchown(f.fileno(), orig_st.st_uid, orig_st.st_gid)
                    except OSError:
                        pass
            try:
                os.fsync(f.fileno())
            except OSError:
                pass
        _replace_with_retry(tmp, path)
        if os.name == "posix":
            from patcher.utils.file import fix_posix_permissions
            fix_posix_permissions(path)
    finally:
        if os.path.isfile(tmp):
            try:
                os.remove(tmp)
            except OSError:
                pass


def _atomic_write_utf8(path, text):
    _atomic_write_bytes(path, text.encode("utf-8"))


def _atomic_copy_file(src, dst):
    if os.path.islink(dst):
        raise ValueError(f"Refusing to overwrite symlink: {dst}")
    if sys.platform == "darwin" and os.path.exists(dst):
        from patcher.utils.file import ensure_macos_writable
        ensure_macos_writable(dst)
    orig_st = os.lstat(src)
    parent_dir = os.path.dirname(os.path.abspath(dst))
    base_name = os.path.basename(dst)
    fd, tmp = tempfile.mkstemp(prefix=f".{base_name}.depatch_tmp.", dir=parent_dir)
    os.close(fd)
    try:
        shutil.copy2(src, tmp)
        if os.name == "posix":
            try:
                os.chmod(tmp, stat.S_IMODE(orig_st.st_mode))
            except OSError:
                pass
        _replace_with_retry(tmp, dst)
        if os.name == "posix":
            from patcher.utils.file import fix_posix_permissions
            fix_posix_permissions(dst)
    finally:
        if os.path.isfile(tmp):
            try:
                os.remove(tmp)
            except OSError:
                pass


def _refresh_clean_backup(src_path, bak_path):
    """Creates or refreshes `.depatchbak` atomically when `src_path` is a verified clean (unpatched) file."""
    if os.path.isfile(bak_path):
        try:
            if filecmp.cmp(src_path, bak_path, shallow=False):
                return
        except OSError:
            pass
    _atomic_copy_file(src_path, bak_path)


def _sync_macos_info_plist_asar_integrity(res_dir, new_header_sha256):
    """Updates `ElectronAsarIntegrity -> Resources/app.asar -> hash` inside macOS Info.plist when present."""
    if sys.platform != "darwin":
        return False
    plist_path = os.path.join(os.path.dirname(res_dir), "Info.plist")
    if not os.path.isfile(plist_path):
        return False
    try:
        with open(plist_path, "rb") as f:
            raw = f.read()
        data = plistlib.loads(raw)
        integrity = data.get("ElectronAsarIntegrity")
        if not isinstance(integrity, dict):
            return False
        entry = integrity.get("Resources/app.asar")
        if not isinstance(entry, dict) or entry.get("hash") == new_header_sha256:
            return False
        bak = plist_path + ".depatchbak"
        if not os.path.isfile(bak):
            _atomic_write_bytes(bak, raw, preserve_from=plist_path)
        entry["hash"] = new_header_sha256
        out = plistlib.dumps(data, fmt=plistlib.FMT_XML)
        _atomic_write_bytes(plist_path, out, preserve_from=plist_path)
        return True
    except Exception:
        return False


def _restore_macos_info_plist(res_dir, asar_path=None):
    if sys.platform != "darwin":
        return False
    plist_path = os.path.join(os.path.dirname(res_dir), "Info.plist")
    bak = plist_path + ".depatchbak"
    if os.path.isfile(bak):
        _atomic_copy_file(bak, plist_path)
        try:
            os.remove(bak)
        except OSError:
            pass
        return True
    if asar_path and os.path.isfile(asar_path):
        try:
            return _sync_macos_info_plist_asar_integrity(res_dir, compute_asar_header_sha256(asar_path))
        except Exception:
            return False
    return False


def _has_any_ag2_marker(text):
    return (
        AG2_REMOTE_MARKER in text
        or "# DEPATCH_AG2_BIN_V" in text
        or AG2_ATTACH_MARKER in text
        or AG2_FAST_MARKER in text
        or "# DEPATCH_AG2_LOG_V" in text
        or AG2_SSH_RELAY_MARKER in text
        or AG2_SSH_STDIN_MARKER in text
        or AG2_SSH_LOG_MARKER in text
    )


def patch_ag2_ssh_remote(mgr_binary_path):
    """Applies Antigravity 2.0 SSH Host remote binary patch + VPN relay atomically."""
    layout = _resolve_ag2_remote_layout(mgr_binary_path)
    if not layout:
        return {"applicable": False, "changed": False, "detail": ""}

    kind = layout[0]
    if kind == "unpacked":
        _, _, boot_p, conn_p = layout
        with open(boot_p, "r", encoding="utf-8") as f:
            boot_orig = f.read()
        with open(conn_p, "r", encoding="utf-8") as f:
            conn_orig = f.read()
        boot_new, boot_st = patch_bootstrap_js(boot_orig)
        conn_new, conn_st = patch_ssh_connection_js(conn_orig)
        if boot_st == "not-found" or conn_st == "not-found":
            return {"applicable": False, "changed": False, "detail": ""}
        changed = False
        if boot_st == "applied":
            if not _has_any_ag2_marker(boot_orig):
                _refresh_clean_backup(boot_p, boot_p + ".depatchbak")
            _atomic_write_utf8(boot_p, boot_new)
            changed = True
        if conn_st == "applied":
            if not _has_any_ag2_marker(conn_orig):
                _refresh_clean_backup(conn_p, conn_p + ".depatchbak")
            _atomic_write_utf8(conn_p, conn_new)
            changed = True
        return {
            "applicable": True,
            "changed": changed,
            "detail": "SSH Host (unpacked)",
        }

    # Packed app.asar
    _, res_dir, asar_p, _ = layout
    entries = read_asar_files(asar_p, [BOOTSTRAP_REL, SSH_CONN_REL])
    if BOOTSTRAP_REL not in entries or SSH_CONN_REL not in entries:
        return {"applicable": False, "changed": False, "detail": ""}
    boot_orig = entries[BOOTSTRAP_REL].decode("utf-8")
    conn_orig = entries[SSH_CONN_REL].decode("utf-8")
    boot_new, boot_st = patch_bootstrap_js(boot_orig)
    conn_new, conn_st = patch_ssh_connection_js(conn_orig)
    if boot_st == "not-found" or conn_st == "not-found":
        return {"applicable": False, "changed": False, "detail": ""}
    if boot_st != "applied" and conn_st != "applied":
        return {"applicable": True, "changed": False, "detail": "SSH Host (asar)"}

    if not _has_any_ag2_marker(boot_orig) and not _has_any_ag2_marker(conn_orig):
        _refresh_clean_backup(asar_p, asar_p + ".depatchbak")

    repl = {}
    if boot_st == "applied":
        repl[BOOTSTRAP_REL] = boot_new.encode("utf-8")
    if conn_st == "applied":
        repl[SSH_CONN_REL] = conn_new.encode("utf-8")
    new_hdr_hash = patch_asar_files(asar_p, repl)
    if isinstance(new_hdr_hash, str) and new_hdr_hash:
        _sync_macos_info_plist_asar_integrity(res_dir, new_hdr_hash)
    return {"applicable": True, "changed": True, "detail": "SSH Host (asar)"}


def restore_ag2_ssh_remote(mgr_binary_path):
    """Restores Antigravity 2.0 SSH Host files safely without downgrading clean updated files."""
    layout = _resolve_ag2_remote_layout(mgr_binary_path)
    if not layout:
        return False

    kind = layout[0]
    restored = False
    if kind == "unpacked":
        _, _, boot_p, conn_p = layout
        for fp, strip_fn in ((boot_p, strip_bootstrap_markers), (conn_p, strip_ssh_connection_markers)):
            if not os.path.isfile(fp):
                continue
            with open(fp, "r", encoding="utf-8", errors="ignore") as f:
                cur = f.read()
            if not _has_any_ag2_marker(cur):
                continue
            bak = fp + ".depatchbak"
            if os.path.isfile(bak):
                _atomic_copy_file(bak, fp)
                restored = True
            else:
                stripped = strip_fn(cur)
                if stripped != cur:
                    _atomic_write_utf8(fp, stripped)
                    restored = True
        return restored

    _, res_dir, asar_p, _ = layout
    if not os.path.isfile(asar_p):
        return False
    entries = read_asar_files(asar_p, [BOOTSTRAP_REL, SSH_CONN_REL])
    cur_b = entries.get(BOOTSTRAP_REL, b"").decode("utf-8", errors="ignore")
    cur_c = entries.get(SSH_CONN_REL, b"").decode("utf-8", errors="ignore")
    if not _has_any_ag2_marker(cur_b) and not _has_any_ag2_marker(cur_c):
        return False

    bak = asar_p + ".depatchbak"
    if os.path.isfile(bak):
        _atomic_copy_file(bak, asar_p)
        _restore_macos_info_plist(res_dir, asar_p)
        return True
    repl = {}
    if cur_b:
        str_b = strip_bootstrap_markers(cur_b)
        if str_b != cur_b:
            repl[BOOTSTRAP_REL] = str_b.encode("utf-8")
    if cur_c:
        str_c = strip_ssh_connection_markers(cur_c)
        if str_c != cur_c:
            repl[SSH_CONN_REL] = str_c.encode("utf-8")
    if repl:
        new_hdr_hash = patch_asar_files(asar_p, repl)
        if isinstance(new_hdr_hash, str) and new_hdr_hash:
            _sync_macos_info_plist_asar_integrity(res_dir, new_hdr_hash)
        return True
    return False
