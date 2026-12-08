import hashlib
import json
import os
import struct
import subprocess
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "source")))

from patcher.manager.remote_patcher import (  # noqa: E402
    _REMOTE_ELF_PATCHER_SOURCE,
    _remote_elf_patcher_b64,
    get_ag2_ssh_status,
    is_bootstrap_patched,
    is_ssh_connection_patched,
    patch_ag2_ssh_remote,
    patch_bootstrap_js,
    patch_ssh_connection_js,
    restore_ag2_ssh_remote,
    strip_bootstrap_markers,
    strip_ssh_connection_markers,
)
from patcher.utils.asar import patch_asar_files, read_asar_files  # noqa: E402


_SAMPLE_BOOTSTRAP = (
    'function buildBootstrapScript(p) {\n'
    '  const header = sh `#!/bin/sh\n'
    'set +aCefmvx\n'
    'agy_exec_ls() {\n'
    '  set --${lsArgs}\n'
    '  exec ${agy_ss:+"$agy_ss"} ${agy_nh:+"$agy_nh"} "$agy_bin" "$@" \\\n'
    '    </dev/null >>"$agy_log" 2>&1\n'
    '}\n'
    '`;\n'
    '  return header + SCRIPT_BODY;\n'
    '}\n'
    'const SCRIPT_BODY = sh `\n'
    'agy_run() {\n'
    '  if [ -z "$agy_rep_pid" ] && agy_read_disc && agy_is_ls_pid "$agy_dpid"; then\n'
    '    agy_attached\n'
    '  else\n'
    '    agy_attach_or_start\n'
    '  fi\n'
    '}\n'
    'agy_attach_or_start() {\n'
    '  agy_read_disc_settled\n'
    '  if agy_is_ls_pid "$agy_dpid"; then\n'
    '    if [ -z "$agy_rep_pid" ] || [ "$agy_dpid" != "$agy_rep_pid" ] ||\n'
    '      [ "$agy_dver" != "$agy_rep_ver" ]; then\n'
    '      agy_attached\n'
    '      return 0\n'
    '    fi\n'
    '    agy_check_other_host strict\n'
    '  fi\n'
    '}\n'
    'agy_prepare() {\n'
    '  agy_install\n'
    '}\n'
    'agy_filter_log() {\n'
    '  awk \'\n'
    '    {\n'
    '      if ($0 !~ /^ANTIGRAVITY_OPEN_URL: [^ \\t]+$/) next\n'
    '    }\'\n'
    '}\n'
    '`;\n'
)

_SAMPLE_SSH_CONN = (
    'async function connect() {\n'
    '    const args = argsFor(!this.opts.askpass || !proxied);\n'
    '    return await new Promise((resolve, reject) => {\n'
    '        const ev = (0, bootstrapProtocol_1.parseBootstrapLine)(line, marker);\n'
    '        child.stdin.write(script);\n'
    '    });\n'
    '}\n'
)


def _build_test_asar(path, files_dict):
    offset = 0
    payloads = []
    tree = {"files": {}}
    for rel, content in sorted(files_dict.items()):
        parts = rel.split("/")
        cur = tree["files"]
        for d in parts[:-1]:
            cur = cur.setdefault(d, {"files": {}})["files"]
        h = hashlib.sha256(content).hexdigest()
        cur[parts[-1]] = {
            "size": len(content),
            "offset": str(offset),
            "integrity": {
                "algorithm": "SHA256",
                "hash": h,
                "blockSize": 4194304,
                "blocks": [h],
            },
        }
        payloads.append(content)
        offset += len(content)

    jb = json.dumps(tree, separators=(",", ":")).encode("utf-8")
    pad = (4 - (len(jb) % 4)) % 4
    aln = len(jb) + pad
    hdr = struct.pack("<IIII", 4, aln + 8, aln + 4, len(jb))
    with open(path, "wb") as f:
        f.write(hdr)
        f.write(jb)
        if pad:
            f.write(b"\x00" * pad)
        for p in payloads:
            f.write(p)


def _build_min_elf64(e_machine, text_payload):
    ehdr_size = 64
    shdr_size = 64
    shstr = b"\x00.text\x00.shstrtab\x00"
    text_off = ehdr_size
    shstr_off = text_off + len(text_payload)
    shoff = shstr_off + len(shstr)

    ehdr = bytearray(ehdr_size)
    ehdr[0:4] = b"\x7fELF"
    ehdr[4] = 2  # ELFCLASS64
    ehdr[5] = 1  # ELFDATA2LSB
    ehdr[6] = 1
    struct.pack_into("<HHIQQQIHHHHHH", ehdr, 16, 2, e_machine, 1, 0, 0, shoff, 0, ehdr_size, 0, 0, shdr_size, 3, 2)

    sh0 = bytearray(shdr_size)
    sh1 = bytearray(shdr_size)
    struct.pack_into("<IIQQQQIIQQ", sh1, 0, 1, 1, 6, 0, text_off, len(text_payload), 0, 0, 16, 0)
    sh2 = bytearray(shdr_size)
    struct.pack_into("<IIQQQQIIQQ", sh2, 0, 7, 3, 0, 0, shstr_off, len(shstr), 0, 0, 1, 0)

    return bytes(ehdr) + text_payload + shstr + bytes(sh0) + bytes(sh1) + bytes(sh2)


class TestAg2SshAndAsar(unittest.TestCase):
    def test_asar_read_and_atomic_patch_updates_integrity(self):
        with tempfile.TemporaryDirectory() as td:
            asar_p = os.path.join(td, "app.asar")
            _build_test_asar(
                asar_p,
                {
                    "dist/remote/bootstrapScript.js": _SAMPLE_BOOTSTRAP.encode("utf-8"),
                    "dist/remote/sshConnection.js": _SAMPLE_SSH_CONN.encode("utf-8"),
                    "package.json": b'{"name":"antigravity"}',
                },
            )
            got = read_asar_files(asar_p, ["dist/remote/bootstrapScript.js", "package.json"])
            self.assertEqual(got["package.json"], b'{"name":"antigravity"}')
            self.assertEqual(got["dist/remote/bootstrapScript.js"].decode("utf-8"), _SAMPLE_BOOTSTRAP)

            new_boot = (_SAMPLE_BOOTSTRAP + "\n// extra\n").encode("utf-8")
            self.assertTrue(patch_asar_files(asar_p, {"dist/remote/bootstrapScript.js": new_boot}))

            got2 = read_asar_files(asar_p, ["dist/remote/bootstrapScript.js", "dist/remote/sshConnection.js", "package.json"])
            self.assertEqual(got2["dist/remote/bootstrapScript.js"], new_boot)
            self.assertEqual(got2["dist/remote/sshConnection.js"].decode("utf-8"), _SAMPLE_SSH_CONN)
            self.assertEqual(got2["package.json"], b'{"name":"antigravity"}')

    def test_bootstrap_and_ssh_conn_patch_idempotency_and_roundtrip(self):
        b1, st1 = patch_bootstrap_js(_SAMPLE_BOOTSTRAP)
        self.assertEqual(st1, "applied")
        self.assertTrue(is_bootstrap_patched(b1))
        b2, st2 = patch_bootstrap_js(b1)
        self.assertEqual(st2, "already")
        self.assertEqual(strip_bootstrap_markers(b1), _SAMPLE_BOOTSTRAP)

        c1, cst1 = patch_ssh_connection_js(_SAMPLE_SSH_CONN)
        self.assertEqual(cst1, "applied")
        self.assertTrue(is_ssh_connection_patched(c1))
        c2, cst2 = patch_ssh_connection_js(c1)
        self.assertEqual(cst2, "already")
        self.assertEqual(strip_ssh_connection_markers(c1), _SAMPLE_SSH_CONN)

    def test_patch_and_restore_both_unpacked_and_asar_layouts(self):
        for kind in ("unpacked", "asar"):
            with tempfile.TemporaryDirectory() as td:
                res_dir = os.path.join(td, "resources")
                bin_dir = os.path.join(res_dir, "bin")
                os.makedirs(bin_dir, exist_ok=True)
                mgr_bin = os.path.join(bin_dir, "language_server.exe")
                with open(mgr_bin, "wb") as f:
                    f.write(b"MZ")

                if kind == "unpacked":
                    rem_dir = os.path.join(res_dir, "app", "dist", "remote")
                    os.makedirs(rem_dir, exist_ok=True)
                    with open(os.path.join(rem_dir, "bootstrapScript.js"), "w", encoding="utf-8") as f:
                        f.write(_SAMPLE_BOOTSTRAP)
                    with open(os.path.join(rem_dir, "sshConnection.js"), "w", encoding="utf-8") as f:
                        f.write(_SAMPLE_SSH_CONN)
                else:
                    _build_test_asar(
                        os.path.join(res_dir, "app.asar"),
                        {
                            "dist/remote/bootstrapScript.js": _SAMPLE_BOOTSTRAP.encode("utf-8"),
                            "dist/remote/sshConnection.js": _SAMPLE_SSH_CONN.encode("utf-8"),
                        },
                    )

                self.assertEqual(get_ag2_ssh_status(mgr_bin), "unpatched")
                res = patch_ag2_ssh_remote(mgr_bin)
                self.assertTrue(res["applicable"] and res["changed"])
                self.assertEqual(get_ag2_ssh_status(mgr_bin), "patched")

                res_again = patch_ag2_ssh_remote(mgr_bin)
                self.assertFalse(res_again["changed"])

                self.assertTrue(restore_ag2_ssh_remote(mgr_bin))
                self.assertEqual(get_ag2_ssh_status(mgr_bin), "unpatched")

    def test_remote_elf_patcher_script_patches_x64_and_arm64(self):
        x64_text = (
            b"\x90" * 16
            + b"\x80\x78\x08\x00\x74\x12\x48\x8b\x44\x24\x18\x48\x89\x40\x60"
            + b"\x90" * 16
            + b"\xbe\x09\x00\x00\x00\x45\x31\xc0\x45\x31\xc9\xe8\x11\x22\x33\x44\x48\x85\xdb\x75\x05\x48\x8b\x44\x24\x10"
        )
        arm64_text = (
            b"\x00" * 16
            + b"\x03\x20\x40\x39\x83\x00\x00\x36\x04\x00\x80\xd2\x03\x10\x06\xa9"
            + b"\x00" * 16
            + b"\x24\x01\x80\xd2\xe5\x03\x1f\xaa\xe6\x03\x1f\xaa\x01\x00\x00\x94\x41\x01\x00\xb5\xe0\x03\x40\xf9"
        )
        for machine, payload, expected in (
            (62, x64_text, b"\xc6\x40\x08\x01\x90\x90"),
            (183, arm64_text, b"\x23\x00\x80\x52\x03\x20\x00\x39"),
        ):
            with tempfile.TemporaryDirectory() as td:
                elf_p = os.path.join(td, "language_server")
                with open(elf_p, "wb") as f:
                    f.write(_build_min_elf64(machine, payload))

                rc = subprocess.run([sys.executable, "-c", _REMOTE_ELF_PATCHER_SOURCE, elf_p], capture_output=True)
                self.assertEqual(rc.returncode, 10, rc.stderr.decode(errors="ignore"))
                self.assertTrue(os.path.isfile(elf_p + ".agybak"))
                with open(elf_p, "rb") as f:
                    self.assertIn(expected, f.read())

                rc2 = subprocess.run([sys.executable, "-c", _REMOTE_ELF_PATCHER_SOURCE, elf_p], capture_output=True)
                self.assertEqual(rc2.returncode, 0)

    def test_remote_elf_patcher_b64_wrapper_matches_shell_invocation(self):
        x64_text = (
            b"\x90" * 16
            + b"\x80\x78\x08\x00\x74\x12\x48\x8b\x44\x24\x18\x48\x89\x40\x60"
            + b"\x90" * 16
            + b"\xbe\x09\x00\x00\x00\x45\x31\xc0\x45\x31\xc9\xe8\x11\x22\x33\x44\x48\x85\xdb\x75\x05\x48\x8b\x44\x24\x10"
        )
        wrapper = 'import base64,sys,zlib;c=zlib.decompress(base64.b64decode(sys.argv.pop(1))).decode("utf-8");exec(c)'
        with tempfile.TemporaryDirectory() as td:
            elf_p = os.path.join(td, "language_server")
            with open(elf_p, "wb") as f:
                f.write(_build_min_elf64(62, x64_text))
            b64 = _remote_elf_patcher_b64()
            rc = subprocess.run([sys.executable, "-c", wrapper, b64, elf_p], capture_output=True)
            self.assertEqual(rc.returncode, 10, rc.stderr.decode(errors="ignore"))
            with open(elf_p, "rb") as f:
                data = f.read()
            self.assertIn(b"\xc6\x40\x08\x01\x90\x90", data)
            self.assertIn(b"\x48\x85\xdb\x90\x90\x48\x8b\x44\x24\x10", data)
            rc2 = subprocess.run([sys.executable, "-c", wrapper, b64, elf_p], capture_output=True)
            self.assertEqual(rc2.returncode, 0)

    def test_diagnostics_classifies_ag2_ssh_host_events_and_stages(self):
        from patcher.core.diagnostics import _parse_ag2_stages, classify_live_log_line

        ev_conn = classify_live_log_line("main", "[2026-12-08 01:15:50.078] [info] [ssh 185.63.191.60] Connecting to 185.63.191.60...")
        self.assertIsNotNone(ev_conn)
        self.assertIn("SSH", ev_conn["title"])

        ev_err = classify_live_log_line(
            "main",
            "[2026-12-08 01:16:19.096] [info] [ssh 185.63.191.60] [DePatch] [remote-ls] PERMISSION_DENIED (code 403): LOCATION_NOT_ELIGIBLE Detected location: RU.",
        )
        self.assertEqual(ev_err["kind"], "error")
        self.assertIn("SSH", ev_err["title"])

        ev_pat = classify_live_log_line(
            "main",
            "[2026-12-08 01:15:51.000] [info] [ssh 185.63.191.60] [DePatch] Remote language_server patched (2 gate(s)).",
        )
        self.assertEqual(ev_pat["kind"], "stage")

        stages, errors, _ = _parse_ag2_stages(
            [
                "[2026-12-08 01:15:18.504] [info] Starting app (v2.38.0) with dynamic port",
                "[2026-12-08 01:15:50.119] [info] [ssh 185.63.191.60] $ ssh -T -R 127.0.0.1:43295:127.0.0.1:57736 -- 185.63.191.60 sh -s",
                "[2026-12-08 01:15:50.845] [info] [ssh 185.63.191.60] Remote server ready (pid 582737, version 2.38.0).",
                "[2026-12-08 01:15:50.891] [info] [SSH] Connected to 185.63.191.60 at https://127.0.0.1:17343/",
            ],
            [],
        )
        ssh_stage = next((s for s in stages if s["id"] == "ag2_ssh_remote"), None)
        self.assertIsNotNone(ssh_stage)
        self.assertEqual(ssh_stage["status"], "warn")
        self.assertEqual(errors, [])

        stages2, errors2, _ = _parse_ag2_stages(
            [
                "[2026-12-08 01:15:50.100] [info] [ssh 185.63.191.60] [DePatch] SSH API relay ready: local 127.0.0.1:50000 <- remote 127.0.0.1:43295",
                "[2026-12-08 01:15:51.000] [info] [ssh 185.63.191.60] [DePatch] Remote language_server patched (2 gate(s)).",
                "[2026-12-08 01:15:51.500] [info] [ssh 185.63.191.60] [DePatch] SSH API tunnel active on 127.0.0.1:43295",
            ],
            [],
        )
        ssh_stage2 = next((s for s in stages2 if s["id"] == "ag2_ssh_remote"), None)
        self.assertEqual(ssh_stage2["status"], "ok")
        self.assertEqual(errors2, [])

    def test_v3_markers_fail_closed_port_multiwindow_and_v2_upgrade(self):
        from patcher.manager.remote_patcher import (
            AG2_FUNC_MARKER,
            AG2_LOG_MARKER,
            AG2_SSH_REV_MARKER,
        )

        b_v3, st = patch_bootstrap_js(_SAMPLE_BOOTSTRAP)
        self.assertEqual(st, "applied")
        self.assertIn(AG2_FUNC_MARKER, b_v3)
        self.assertIn(AG2_LOG_MARKER, b_v3)
        self.assertIn("/proc/$1/environ", b_v3)
        self.assertIn("agy_depatch_port_ok", b_v3)
        self.assertIn("nc -z", b_v3)
        self.assertIn("agy_dp_checked_sig", b_v3)
        self.assertNotIn("export HTTP_PROXY=", b_v3)

        c_v3, cst = patch_ssh_connection_js(_SAMPLE_SSH_CONN)
        self.assertEqual(cst, "applied")
        self.assertIn(AG2_SSH_REV_MARKER, c_v3)
        self.assertIn("__depatchLocalRelayPromise", c_v3)
        self.assertIn("antigravity-[a-z0-9-]+", c_v3)

        # Simulated V2 downgrade -> re-patching must cleanly upgrade to V3 without doubling blocks
        b_v2 = b_v3.replace("DEPATCH_AG2_BIN_V3", "DEPATCH_AG2_BIN_V2").replace(
            "DEPATCH_AG2_LOG_V3", "DEPATCH_AG2_LOG_V2"
        )
        self.assertFalse(is_bootstrap_patched(b_v2))
        b_upg, st_upg = patch_bootstrap_js(b_v2)
        self.assertEqual(st_upg, "applied")
        self.assertEqual(b_upg, b_v3)

        c_v2 = c_v3.replace("DEPATCH_AG2_REV3", "DEPATCH_AG2_REV2")
        self.assertFalse(is_ssh_connection_patched(c_v2))
        c_upg, cst_upg = patch_ssh_connection_js(c_v2)
        self.assertEqual(cst_upg, "applied")
        self.assertEqual(c_upg, c_v3)

    def test_stale_backup_refresh_safe_restore_and_macos_info_plist_integrity_sync(self):
        import plistlib
        from unittest import mock
        from patcher.manager import remote_patcher as _rp_mod
        from patcher.utils.asar import compute_asar_header_sha256

        with tempfile.TemporaryDirectory() as td:
            contents = os.path.join(td, "Antigravity.app", "Contents")
            res_dir = os.path.join(contents, "Resources")
            bin_dir = os.path.join(res_dir, "bin")
            os.makedirs(bin_dir, exist_ok=True)
            mgr_bin = os.path.join(bin_dir, "language_server")
            with open(mgr_bin, "wb") as f:
                f.write(b"\xcf\xfa\xed\xfe")

            asar_p = os.path.join(res_dir, "app.asar")
            _build_test_asar(
                asar_p,
                {
                    "dist/remote/bootstrapScript.js": _SAMPLE_BOOTSTRAP.encode("utf-8"),
                    "dist/remote/sshConnection.js": _SAMPLE_SSH_CONN.encode("utf-8"),
                },
            )
            orig_hash = compute_asar_header_sha256(asar_p)
            plist_p = os.path.join(contents, "Info.plist")
            with open(plist_p, "wb") as f:
                plistlib.dump(
                    {
                        "CFBundleName": "Antigravity",
                        "ElectronAsarIntegrity": {
                            "Resources/app.asar": {"algorithm": "SHA256", "hash": orig_hash}
                        },
                    },
                    f,
                )

            with mock.patch.object(_rp_mod.sys, "platform", "darwin"):
                # Pre-seed a stale backup; clean app.asar MUST NOT be overwritten by restore_ag2_ssh_remote
                bak_p = asar_p + ".depatchbak"
                with open(bak_p, "wb") as f:
                    f.write(b"STALE_OLD_BACKUP")
                self.assertFalse(restore_ag2_ssh_remote(mgr_bin))
                self.assertEqual(compute_asar_header_sha256(asar_p), orig_hash)

                # Patching clean target MUST refresh stale .depatchbak and update Info.plist hash
                res = patch_ag2_ssh_remote(mgr_bin)
                self.assertTrue(res["changed"])
                new_hash = compute_asar_header_sha256(asar_p)
                self.assertNotEqual(new_hash, orig_hash)
                with open(plist_p, "rb") as f:
                    pl_after = plistlib.load(f)
                self.assertEqual(pl_after["ElectronAsarIntegrity"]["Resources/app.asar"]["hash"], new_hash)
                self.assertEqual(compute_asar_header_sha256(bak_p), orig_hash)

                # Restoring patched target restores original ASAR AND Info.plist hash
                self.assertTrue(restore_ag2_ssh_remote(mgr_bin))
                self.assertEqual(compute_asar_header_sha256(asar_p), orig_hash)
                with open(plist_p, "rb") as f:
                    pl_rest = plistlib.load(f)
                self.assertEqual(pl_rest["ElectronAsarIntegrity"]["Resources/app.asar"]["hash"], orig_hash)

    def test_vscode_remote_bootstrap_can_patch_with_legacy_marker_and_arm64_onboard(self):
        from patcher.vscode.patcher import (
            _build_node_agy_patcher_js,
            can_patch_remote_bootstrap_js,
            patch_remote_bootstrap_js,
        )

        node_src = _build_node_agy_patcher_js()
        self.assertIn("aOnbA64", node_src)
        self.assertIn("fOnbA64", node_src)
        self.assertIn("0xcafebabf", node_src.lower())

        sample_remote = (
            'function boot(opts) {\n'
            '  const extra = `\n'
            '  echo "Server did not start successfully"\n'
            '  "$SERVER_SCRIPT" $SERVER_ARGS\n'
            '  `;\n'
            '  return extra;\n'
            '}\n'
        )
        if can_patch_remote_bootstrap_js(sample_remote):
            patched, _st = patch_remote_bootstrap_js(sample_remote)
            legacy = patched.replace("DEPATCH_SSH_RELAY_REV2", "DEPATCH_SSH_RELAY_REV1")
            self.assertTrue(can_patch_remote_bootstrap_js(legacy))

    def test_sanitize_text_phase2_privacy_edges(self):
        from patcher.core.diagnostics import sanitize_text

        raw = (
            "[SSH] Opened a window on 185.63.191.60.\n"
            "[ssh 185.63.191.60] Connecting to 185.63.191.60...\n"
            "http://185.63.191.60:8080/api\n"
            "OID 1.2.3.4.5 and app v2.38.0.1\n"
            "nameserver 192.168.1.1 server: 10.0.0.1 dev: 172.16.0.5\n"
            "IPv6 trailing 2001:db8::1: zone fe80::1%eth0 mapped ::ffff:192.0.2.1\n"
            "login root@185.63.191.60\n"
            "[ssh my-prod-vps] Connecting to my-prod-vps...\n"
            "$ ssh -T -R 127.0.0.1:41234:127.0.0.1:51234 -- my-prod-vps sh -s\n"
            "authority ssh-remote+my-prod-vps\n"
            r"Path C:\Users\Иван Петров\Рабочий стол\doc.txt" + "\n"
            r"UNC \\CORPSRV01\Users\alice\file.txt" + "\n"
            "Cookie: sid=secret123; csrf=tok456; pref=dark\n"
            "Set-Cookie: session=xyz987; HttpOnly; Secure\n"
            "wss://wsuser:wspass@relay.internal:9443/sock?state=oauthStateSecret99\n"
            "x-api-key: mySecretApiKey000\n"
        )
        cleaned = sanitize_text(raw)
        for leak in (
            "185.63.191.60",
            "192.168.1.1",
            "10.0.0.1",
            "172.16.0.5",
            "2001:db8::1",
            "fe80::1",
            "eth0",
            "192.0.2.1",
            "root@",
            "my-prod-vps",
            "Иван Петров",
            "CORPSRV01",
            "alice",
            "secret123",
            "tok456",
            "xyz987",
            "wsuser",
            "wspass",
            "oauthStateSecret99",
            "mySecretApiKey000",
        ):
            self.assertNotIn(leak, cleaned, f"Privacy leak in sanitize_text: {leak!r}\n{cleaned}")
        self.assertIn("Opened a window on <IP>.", cleaned)
        self.assertIn("http://<IP>:8080/api", cleaned)
        self.assertIn("OID 1.2.3.4.5", cleaned)
        self.assertIn("v2.38.0.1", cleaned)
        self.assertIn("<USER>@<IP>", cleaned)
        self.assertIn("[ssh <SSH_HOST>]", cleaned)
        self.assertIn("ssh-remote+<REDACTED>", cleaned)
        self.assertIn(r"\\<HOST>\Users\<USER>", cleaned)
        self.assertIn("wss://<CREDENTIALS>@", cleaned)

    def test_diagnostics_noise_filters_auth_priority_and_problem_classification(self):
        from patcher.core.diagnostics import (
            _classify_auth_status_line,
            _parse_ag2_stages,
            _parse_ide_stages,
            classify_live_log_line,
            classify_problems,
        )

        # Benign noise must be filtered
        self.assertIsNone(
            classify_live_log_line(
                "LS",
                "E1208 01:30:08.123456 1234 rules.go:42] Invalid rule trigger: CORTEX_MEMORY_TRIGGER_UNSPECIFIED",
            )
        )
        self.assertIsNone(classify_live_log_line("AG2", "[2026-12-08 01:30:00] [info] typeof check ok, non-fatal warning, fatal=false"))
        self.assertIsNone(classify_live_log_line("AG2", "[2026-12-08 01:30:00] [error] [AutoUpdater] temporary 502"))

        # valid=false takes precedence over has_token=true
        self.assertEqual(
            _classify_auth_status_line("[auth-status] has_token=true valid=false reason=ineligible"),
            "eligibility",
        )
        self.assertEqual(
            _classify_auth_status_line("[auth-status] has_token=true valid=false http_status=403"),
            "http_403",
        )

        # streamGenerateContent error must NOT mark chat ok
        ag2_stages, ag2_errs, _ = _parse_ag2_stages(
            [],
            [
                "E1208 01:30:08.000 1 rules.go:1] Invalid rule trigger: CORTEX_MEMORY_TRIGGER_UNSPECIFIED",
                "E1208 01:30:09.000 1 cc.go:2] POST v1internal:streamGenerateContent failed HTTP 403 Forbidden",
            ],
        )
        chat_st = next(s for s in ag2_stages if s["id"] == "ag2_chat_ready")
        self.assertNotEqual(chat_st["status"], "ok")
        self.assertFalse(any("CORTEX_MEMORY_TRIGGER_UNSPECIFIED" in e for e in ag2_errs))

        # IDE non-error 3501 port & positive valid license message must NOT be flagged
        _ide_st, ide_errs = _parse_ide_stages(
            ["2026-12-08 01:00:00 [info] listening on port 3501"],
            ["2026-12-08 01:00:01 [info] account has a valid license (port 3501)"],
            [],
            [],
        )
        self.assertEqual(ide_errs, [])

        # classify_problems: disconnected IDE SSH warn != unpatched; AG2 SSH warn -> AG2_SSH_REMOTE_UNPATCHED; STAGE trace ignored
        probs = classify_problems(
            [],
            {"ok": True},
            [{"id": "ag2_ssh_remote", "label": "SSH", "status": "warn", "detail": "без автопатча"}],
            [{"id": "ide_ssh_remote", "label": "IDE SSH", "status": "warn", "detail": "соединение прервано"}],
            [],
            session_trace=["[2026-12-08 01:00:00] [STAGE · LS] fake http_status=403 note"],
        )
        codes = {p["code"] for p in probs}
        self.assertNotIn("IDE_SSH_REMOTE_SESSION", codes)
        self.assertNotIn("API_HTTP_403_BLOCK", codes)
        self.assertIn("AG2_SSH_REMOTE_UNPATCHED", codes)

    def test_network_restore_preserves_backup_on_failure_and_rejects_bad_ip(self):
        from patcher.core import network

        self.assertFalse(network.apply_windows_dns([{"index": 1}], dns_servers=("1.1.1.1'; calc.exe; #",)))
        with tempfile.TemporaryDirectory() as td:
            bp = network.save_dns_backup(td, {"platform": "windows", "adapters": [{"index": 1, "is_dhcp": True}]})
            self.assertTrue(os.path.isfile(bp))
            orig_name = network.os.name
            try:
                network.os.name = "nt"
                res = network.restore_network_dns(
                    td,
                    is_admin_fn=lambda: True,
                    restore_dns_fn=lambda _ads: False,
                    flush_fn=lambda: None,
                )
            finally:
                network.os.name = orig_name
            self.assertFalse(res["ok"])
            self.assertTrue(os.path.isfile(bp))

    def test_resolve_watch_paths_includes_ag2_remote_files(self):
        from patcher.core.engine import resolve_watch_paths

        with tempfile.TemporaryDirectory() as td:
            res_dir = os.path.join(td, "resources")
            bin_dir = os.path.join(res_dir, "bin")
            rem_dir = os.path.join(res_dir, "app", "dist", "remote")
            os.makedirs(bin_dir, exist_ok=True)
            os.makedirs(rem_dir, exist_ok=True)
            mgr_bin = os.path.join(bin_dir, "language_server.exe")
            boot_js = os.path.join(rem_dir, "bootstrapScript.js")
            conn_js = os.path.join(rem_dir, "sshConnection.js")
            for p, data in ((mgr_bin, b"MZ"), (boot_js, b"// boot"), (conn_js, b"// conn")):
                with open(p, "wb") as f:
                    f.write(data)
            watched = resolve_watch_paths(overrides={"manager": mgr_bin}, only_targets=["manager"])
            normed = {os.path.normcase(os.path.abspath(p)) for p in watched}
            self.assertIn(os.path.normcase(os.path.abspath(mgr_bin)), normed)
            self.assertIn(os.path.normcase(os.path.abspath(boot_js)), normed)
            self.assertIn(os.path.normcase(os.path.abspath(conn_js)), normed)

    def test_windows_install_autostart_uses_hkcu_run_without_schtasks(self):
        from unittest import mock
        from patcher.core import engine, guard

        with tempfile.TemporaryDirectory() as td:
            with (
                mock.patch.object(guard.os, "name", "nt"),
                mock.patch.object(guard, "get_state_dir", return_value=td),
                mock.patch.object(engine, "get_state_dir", return_value=td),
                mock.patch.object(guard, "_guard_launch_command", return_value=[r"C:\DePatch\DePatch_Windows_x64.exe", "--guard"]),
                mock.patch.object(guard, "_stop_running_guard", return_value=False),
                mock.patch.object(guard, "_clear_guard_stop_signal"),
                mock.patch.object(guard, "_windows_startup_vbs", return_value=""),
                mock.patch.object(guard, "_set_windows_run_entry", return_value=True) as mock_run_key,
                mock.patch.object(guard.subprocess, "run") as mock_sub_run,
                mock.patch.object(guard.subprocess, "Popen") as mock_popen,
            ):
                res = guard.install_autostart()
            self.assertTrue(res["ok"])
            mock_run_key.assert_called_once()
            mock_sub_run.assert_not_called()
            mock_popen.assert_called_once()

    def test_windows_maybe_elevate_skips_uac_for_user_local_targets(self):
        from unittest import mock
        import patcher.__main__ as pkg_main
        from patcher.core import engine

        user_paths = {"manager": r"C:\Users\alice\AppData\Local\Programs\antigravity\resources\bin\language_server.exe"}
        sys_paths = {"manager": r"C:\Program Files\Antigravity\resources\bin\language_server.exe"}
        with mock.patch.dict(os.environ, {"ProgramFiles": r"C:\Program Files", "SKIP_ELEVATION": ""}, clear=False):
            with (
                mock.patch.object(pkg_main.os, "name", "nt"),
                mock.patch.object(pkg_main, "is_admin", return_value=False),
                mock.patch.object(engine, "_resolve_target_paths", return_value=user_paths),
                mock.patch.object(pkg_main, "run_as_admin") as mock_uac_user,
            ):
                pkg_main._maybe_elevate(gui_mode=True)
                mock_uac_user.assert_not_called()

            with (
                mock.patch.object(pkg_main.os, "name", "nt"),
                mock.patch.object(pkg_main, "is_admin", return_value=False),
                mock.patch.object(engine, "_resolve_target_paths", return_value=sys_paths),
                mock.patch.object(pkg_main, "run_as_admin", return_value=False) as mock_uac_sys,
            ):
                pkg_main._maybe_elevate(gui_mode=True)
                mock_uac_sys.assert_called_once()


if __name__ == "__main__":
    unittest.main()
