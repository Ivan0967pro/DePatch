import os
import sys
import json
import threading
import tempfile
import unittest
import urllib.request
import urllib.error
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
SRC_DIR = REPO_ROOT / "source"
if str(SRC_DIR) not in sys.path:
    sys.path.insert(0, str(SRC_DIR))

from patcher import constants
from patcher.utils import atomic, console, update as update_utils, version as ver_utils
from patcher.ide import discovery as ide_discovery
from patcher.ide import patcher as ide_patcher
from patcher.agy import patcher as agy_patcher
from patcher.manager import patcher as mgr_patcher
from patcher.vscode import discovery as vs_discovery
from patcher.vscode import patcher as vs_patcher
from patcher.core import engine, guard
from patcher.web import server as web_server
from unittest import mock


class DummyGate:
    def __init__(self, fix, orig=None):
        self.fix = fix
        if orig is not None:
            self.orig = orig


class TestConstantsAndAtomic(unittest.TestCase):
    def test_versions(self):
        self.assertEqual(constants.APP_NAME, "DePatch")
        self.assertEqual(constants.VERSION, "2.0.1")
        self.assertEqual(constants.MIN_AG_VERSION, "2.5.5")
        self.assertEqual(constants.MIN_ANTIGRAVITY_VERSION, "2.15.0")

    def test_apply_patches_to_data_ok(self):
        buf = bytearray(b"0123456789")
        atomic.apply_patches_to_data(buf, [(2, DummyGate(b"AB")), (6, DummyGate(b"CD", orig=b"67"))])
        self.assertEqual(bytes(buf), b"01AB45CD89")

    def test_validate_rejects_invalid(self):
        buf = bytearray(b"012345")
        with self.assertRaises(ValueError):
            atomic.validate_patch_params(buf, [(-1, DummyGate(b"A"))])
        with self.assertRaises(ValueError):
            atomic.validate_patch_params(buf, [(5, DummyGate(b"AB"))])
        with self.assertRaises(ValueError):
            atomic.validate_patch_params(buf, [(0, DummyGate(b"XX", orig=b"99"))])
        with self.assertRaises(ValueError):
            atomic.validate_patch_params(buf, [(0, DummyGate(b"XXX", orig=b"01"))])


class TestConsoleHelpers(unittest.TestCase):
    def test_ansi_safe_truncation(self):
        styled = f"{constants.COLOR_CYAN}abcdefghijklmnopqrstuvwxyz0123456789ABCDEFGHIJKLMNOP{constants.COLOR_RESET}"
        truncated = console._truncate_visible(styled, 20)
        self.assertEqual(console._visible_len(truncated), 20)
        self.assertTrue(truncated.endswith(constants.COLOR_RESET))


class TestIdePatcherAndDiscovery(unittest.TestCase):
    def test_dpkg_version_normalization(self):
        self.assertEqual(ide_discovery._normalize_version_str("1:2.5.5-1ubuntu1"), "2.5.5")
        self.assertEqual(ide_discovery._normalize_version_str("2.5.5-1731523200"), "2.5.5")
        self.assertEqual(ide_discovery._normalize_version_str("v2.15.0~beta1"), "2.15.0")
        self.assertGreaterEqual(ver_utils.parse_version("2.15.0"), ver_utils.parse_version("2.5.5"))
        self.assertEqual(ver_utils._SimpleVersion("2.5"), ver_utils._SimpleVersion("2.5.0"))
        self.assertLess(ver_utils._SimpleVersion("2.5.4"), ver_utils._SimpleVersion("2.5.5"))

    def test_ide_js_patch_and_resilient_patterns(self):
        samples = [
            "function a(){return resetIsTierGCPTos(),this.authSvc.isGoogleInternal}",
            "function b(){return resetIsTierGCPTos(), this.a.b.isGoogleInternal}",
            "function c(){return resetIsTierGCPTos(),e.isGoogleInternal}",
        ]
        for sample in samples:
            self.assertFalse(ide_patcher.is_already_patched(sample))
            patched, results = ide_patcher.apply_patches(sample)
            self.assertTrue(results[0]["Applied"])
            self.assertTrue(ide_patcher.is_already_patched(patched))


class TestBinaryGates(unittest.TestCase):
    def test_agy_x64_gate(self):
        sample = b"\x90\x90\x48\x85\xc0\x0f\x84\x11\x22\x33\x44\x80\x78\x08\x00\x0f\x85\x55\x66\x77\x88\x90"
        matches = agy_patcher.CLI_GATE.resolve_all(sample)
        self.assertEqual(len(matches), 1)
        kind, offsets, gate = matches[0]
        self.assertEqual(kind, "unpatched")
        self.assertEqual(offsets, [11])

        buf = bytearray(sample)
        atomic.apply_patches_to_data(buf, [(off, gate) for off in offsets])
        matches2 = agy_patcher.CLI_GATE.resolve_all(bytes(buf))
        self.assertEqual(matches2[0][0], "patched")

    def test_agy_arm64_multi_w2_and_w4(self):
        w2 = b"\x01\x10\x00\xb5\x00\x20\x00\xb4\x02\x20\x40\x39\x02\x01\x00\x37\x00\x00\x00\x94"
        w4 = b"\x00\x10\x00\xb4\x04\x20\x40\x39\x04\x01\x00\x37\x04\x94\x44\xa9"
        blob = b"\x00" * 16 + w2 + b"\x00" * 16 + w4 + b"\x00" * 16

        matches = agy_patcher.CLI_GATE.resolve_all(blob)
        self.assertEqual(len(matches), 2)
        patches = [(off, g) for _k, offs, g in matches for off in offs]

        buf = bytearray(blob)
        atomic.apply_patches_to_data(buf, patches)
        matches2 = agy_patcher.CLI_GATE.resolve_all(bytes(buf))
        self.assertTrue(all(k == "patched" for k, _, _ in matches2))

    def test_manager_x64_disp32_and_arm64_gates(self):
        x64 = b"\x80\x78\x08\x00\x74\x12\x48\x8b\x44\x24\x18\x48\x89\x44\x60"
        kind, off, gate = mgr_patcher.MANAGER_GATE.resolve(x64)
        self.assertEqual((kind, off), ("unpatched", 0))
        buf = bytearray(x64)
        atomic.apply_patches_to_data(buf, [(off, gate)])
        self.assertEqual(mgr_patcher.MANAGER_GATE.resolve(bytes(buf))[0], "patched")

        # Resilient disp32 variant for newer Go builds
        x64_d32 = b"\x80\x78\x08\x00\x74\x12\x48\x8b\x84\x24\x90\x00\x00\x00\x48\x89\x44\x60"
        kind, off, gate = mgr_patcher.MANAGER_GATE.resolve(x64_d32)
        self.assertEqual((kind, off), ("unpatched", 0))
        buf = bytearray(x64_d32)
        atomic.apply_patches_to_data(buf, [(off, gate)])
        self.assertEqual(mgr_patcher.MANAGER_GATE.resolve(bytes(buf))[0], "patched")

        arm64 = b"\x03\x20\x40\x39\x23\x01\x00\x36\xaa\xbb\xcc\xdd\x03\x10\x06\xa9"
        kind, off, gate = mgr_patcher.MANAGER_GATE.resolve(arm64)
        self.assertEqual((kind, off), ("unpatched", 0))
        buf = bytearray(arm64)
        atomic.apply_patches_to_data(buf, [(off, gate)])
        self.assertEqual(mgr_patcher.MANAGER_GATE.resolve(bytes(buf))[0], "patched")


class TestVscodePatcherAndDiscovery(unittest.TestCase):
    def test_vscode_extension_js_patch_and_idempotency(self):
        sample = (
            "async function run(){\n"
            "  outputChannel.appendLine('[INSTALL] Checking Antigravity releases...');\n"
            "  const isChannelChanged = manifestFetched && lastInstalledUrl !== releaseBaseUrl;\n"
            "}\n"
        )
        self.assertFalse(vs_patcher.is_already_patched(sample))
        out1, s1 = vs_patcher._apply_part1(sample)
        out2, s2 = vs_patcher._apply_part2(out1)
        self.assertEqual((s1, s2), ("applied", "applied"))
        self.assertTrue(vs_patcher.is_already_patched(out2))

        _, s1b = vs_patcher._apply_part1(out2)
        _, s2b = vs_patcher._apply_part2(out2)
        self.assertEqual((s1b, s2b), ("already", "already"))

    def test_resolve_extension_path(self):
        with tempfile.TemporaryDirectory() as tmp:
            ext_dir = Path(tmp) / "google.google-antigravity-1.2.3"
            ext_dir.mkdir()
            ext_js = ext_dir / "extension.js"
            ext_js.write_text("console.log('ok');", encoding="utf-8")

            self.assertEqual(vs_discovery.resolve_extension_path(str(ext_js)), str(ext_js))
            self.assertEqual(vs_discovery.resolve_extension_path(str(ext_dir)), str(ext_js))
            self.assertEqual(vs_discovery.resolve_extension_path(tmp), str(ext_js))


class TestEngineAndWebUI(unittest.TestCase):
    def test_antigravity_2_is_first_in_priority(self):
        self.assertEqual(engine.TARGET_ORDER[0], "manager")
        items = engine.discover_all()
        self.assertEqual(items[0]["id"], "manager")
        self.assertEqual(items[0]["name"], "Antigravity 2.0")
        self.assertTrue(items[0]["featured"])

    def test_web_ui_server_html_and_api(self):
        srv, token, _ev = web_server.create_server("127.0.0.1", 0)
        port = srv.server_address[1]
        t = threading.Thread(target=srv.serve_forever, kwargs={"poll_interval": 0.1}, daemon=True)
        t.start()
        try:
            with urllib.request.urlopen(f"http://127.0.0.1:{port}/", timeout=5) as resp:
                html = resp.read().decode("utf-8")
                self.assertEqual(resp.status, 200)
                self.assertIn("DePatch", html)
                self.assertIn("Antigravity 2.0", html)

            # Without token -> 403
            with self.assertRaises(urllib.error.HTTPError) as ctx:
                urllib.request.urlopen(f"http://127.0.0.1:{port}/api/state", timeout=5)
            try:
                self.assertEqual(ctx.exception.code, 403)
            finally:
                ctx.exception.close()

            # With token -> 200 JSON with Antigravity 2.0 first
            req = urllib.request.Request(
                f"http://127.0.0.1:{port}/api/state",
                headers={"X-DePatch-Token": token},
            )
            with urllib.request.urlopen(req, timeout=5) as resp:
                payload = json.loads(resp.read().decode("utf-8"))
                self.assertTrue(payload["ok"])
                self.assertEqual(payload["app"]["name"], "DePatch")
                self.assertEqual(payload["targets"][0]["id"], "manager")
        finally:
            srv.shutdown()
            srv.server_close()


class TestLauncherScriptsLineEndings(unittest.TestCase):
    def test_posix_scripts_use_lf_only(self):
        scripts = [
            REPO_ROOT / "run_ubuntu.sh",
            REPO_ROOT / "run_linux.sh",
            REPO_ROOT / "run_macos.command",
            REPO_ROOT / "scripts" / "install_ubuntu.sh",
            REPO_ROOT / "scripts" / "build_linux.sh",
            REPO_ROOT / "scripts" / "build_macos.sh",
            REPO_ROOT / "scripts" / "quick_install_linux.sh",
            REPO_ROOT / "scripts" / "quick_install_macos.sh",
        ]
        for script in scripts:
            self.assertTrue(script.is_file(), f"Missing launcher script: {script}")
            raw = script.read_bytes()
            self.assertTrue(raw.startswith(b"#!/usr/bin/env bash\n"), f"Bad shebang in {script}")
            self.assertNotIn(b"\r\n", raw, f"CRLF found in POSIX script: {script}")


class TestUpdateGuardAndLocalization(unittest.TestCase):
    def test_windows_task_xml_elevated_and_no_timeout(self):
        xml = guard._build_windows_task_xml([r"C:\Program Files\DePatch\DePatch.exe", "--guard"])
        self.assertIn("<RunLevel>HighestAvailable</RunLevel>", xml)
        self.assertIn("<ExecutionTimeLimit>PT0S</ExecutionTimeLimit>", xml)
        self.assertIn("<DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries>", xml)
        self.assertIn("<MultipleInstancesPolicy>IgnoreNew</MultipleInstancesPolicy>", xml)
        self.assertIn("<Command>C:\\Program Files\\DePatch\\DePatch.exe</Command>", xml)
        self.assertIn("<Arguments>--guard</Arguments>", xml)

    def test_guard_loop_uses_stat_without_rescanning_unchanged_files(self):
        with tempfile.TemporaryDirectory() as tmp:
            sample = Path(tmp) / "target.bin"
            sample.write_bytes(b"abc123")
            with (
                mock.patch.object(guard, "resolve_watch_paths", return_value=[str(sample)]),
                mock.patch.object(guard, "run_guard_once") as mock_once,
                mock.patch.object(guard, "append_guard_log"),
                mock.patch.object(guard, "_write_guard_pid"),
                mock.patch.object(guard, "_clear_guard_pid"),
                mock.patch.object(guard.time, "sleep"),
            ):
                guard.run_guard_loop(interval=1, max_iterations=3)
                # Должен отработать только один стартовый прогон, без повторного скана при неизменных файлах
                self.assertEqual(mock_once.call_count, 1)

    def test_update_module_uses_depatch_branding(self):
        src = (SRC_DIR / "patcher" / "utils" / "update.py").read_text(encoding="utf-8")
        self.assertIn("DePatch/{VERSION}", src)
        self.assertNotIn("OpenAGPatcher", src)
        self.assertNotIn("Open Antigravity Patcher", src)
        self.assertEqual(update_utils._parse_version("v2.0.1"), (2, 0, 1))


if __name__ == "__main__":
    unittest.main()
