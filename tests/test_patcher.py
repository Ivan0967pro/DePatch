import os
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

REPO_ROOT = Path(__file__).resolve().parent.parent
SRC_DIR = REPO_ROOT / "source"
if str(SRC_DIR) not in sys.path:
    sys.path.insert(0, str(SRC_DIR))

from patcher import constants
from patcher.utils import atomic, console, update as update_utils, version as ver_utils
from patcher.ide import discovery as ide_discovery
from patcher.ide import patcher as ide_patcher
from patcher.agy import patcher as agy_patcher
from patcher.manager import discovery as mgr_discovery
from patcher.manager import patcher as mgr_patcher
from patcher.vscode import discovery as vs_discovery
from patcher.vscode import patcher as vs_patcher
from patcher.core import diagnostics, engine, guard, uninstall
from patcher.gui import app as gui_app


class DummyGate:
    def __init__(self, fix, orig=None):
        self.fix = fix
        if orig is not None:
            self.orig = orig


class TestConstantsAndAtomic(unittest.TestCase):
    def test_versions(self):
        self.assertEqual(constants.APP_NAME, "DePatch")
        self.assertEqual(constants.VERSION, "1.6.0")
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


class TestEngineAndDesktopGUI(unittest.TestCase):
    def test_antigravity_2_is_first_in_priority(self):
        self.assertEqual(engine.TARGET_ORDER[0], "manager")
        empty_paths = {"manager": "", "ide": "", "agy": "", "vscode": "", "vscode_agy": ""}
        with mock.patch.object(engine, "_resolve_target_paths", return_value=empty_paths):
            items = engine.discover_all()
        self.assertEqual(items[0]["id"], "manager")
        self.assertEqual(items[0]["name"], "Antigravity 2.0")
        self.assertTrue(items[0]["featured"])

    def test_desktop_gui_module_helpers_and_no_web_module(self):
        self.assertFalse((SRC_DIR / "patcher" / "web").exists())
        self.assertTrue(callable(gui_app.run_gui))
        self.assertTrue(callable(gui_app.has_gui_support))
        self.assertTrue(gui_app._resource_path("icon.ico").endswith("icon.ico"))
        short = gui_app._shorten_path(r"C:\Users\User\AppData\Local\Programs\antigravity\resources\bin\language_server.exe", 50)
        self.assertLessEqual(len(short), 50)
        self.assertIn("...", short)
        self.assertTrue(short.endswith("language_server.exe"))
        self.assertIn("patched", gui_app.STATUS_LABELS)
        self.assertIn("unpatched", gui_app.STATUS_LABELS)

    def test_manager_version_detects_rudex_unpacked_package_json(self):
        with tempfile.TemporaryDirectory() as tmp:
            res_dir = Path(tmp) / "resources"
            bin_dir = res_dir / "bin"
            app_dir = res_dir / "app"
            bin_dir.mkdir(parents=True)
            app_dir.mkdir(parents=True)
            ls_bin = bin_dir / "language_server.exe"
            ls_bin.write_bytes(b"stub")
            (app_dir / "package.json").write_text('{"name":"antigravity","version":"2.37.0"}', encoding="utf-8")

            self.assertEqual(mgr_discovery.get_antigravity_version(str(ls_bin)), "2.37.0")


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

    def test_powershell_scripts_have_no_utf8_bom(self):
        for name in ("quick_install_windows.ps1", "build_windows.ps1"):
            script = REPO_ROOT / "scripts" / name
            self.assertTrue(script.is_file(), f"Missing PS1 script: {script}")
            raw = script.read_bytes()
            self.assertFalse(raw.startswith(b"\xef\xbb\xbf"), f"UTF-8 BOM breaks irm|iex in {script}")
        ps1_text = (REPO_ROOT / "scripts" / "quick_install_windows.ps1").read_text(encoding="utf-8")
        self.assertIn("LOCALAPPDATA", ps1_text)
        self.assertIn("installed_release.txt", ps1_text)
        self.assertIn("Ensure-DesktopEntry", ps1_text)
        self.assertIn("DePatch.lnk", ps1_text)
        self.assertIn("guard.stop", ps1_text)
        self.assertNotIn("schtasks", ps1_text)

    def test_posix_quick_installers_use_atomic_move(self):
        for name in ("quick_install_linux.sh", "quick_install_macos.sh"):
            text = (REPO_ROOT / "scripts" / name).read_text(encoding="utf-8")
            self.assertIn("TMP_TARGET=", text)
            self.assertIn('mv -f "$TMP_TARGET" "$TARGET"', text)
            self.assertIn("Downloads", text)
            self.assertIn("installed_release.txt", text)


class TestUpdateGuardAndLocalization(unittest.TestCase):
    def test_windows_task_xml_elevated_and_no_timeout(self):
        xml = guard._build_windows_task_xml([r"C:\Program Files\DePatch\DePatch.exe", "--guard"])
        self.assertIn("<RunLevel>HighestAvailable</RunLevel>", xml)
        self.assertIn("<ExecutionTimeLimit>PT0S</ExecutionTimeLimit>", xml)
        self.assertIn("<DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries>", xml)
        self.assertIn("<MultipleInstancesPolicy>IgnoreNew</MultipleInstancesPolicy>", xml)
        self.assertIn("<Hidden>false</Hidden>", xml)
        self.assertNotIn("<Hidden>true</Hidden>", xml)
        self.assertIn("<Command>C:\\Program Files\\DePatch\\DePatch.exe</Command>", xml)
        self.assertIn("<Arguments>--guard</Arguments>", xml)

    def test_guard_loop_uses_stat_without_rescanning_unchanged_files(self):
        with tempfile.TemporaryDirectory() as tmp:
            sample = Path(tmp) / "target.bin"
            sample.write_bytes(b"abc123")
            with (
                mock.patch.object(guard, "get_protected_targets", return_value=["manager"]),
                mock.patch.object(guard, "resolve_watch_paths", return_value=[str(sample)]),
                mock.patch.object(guard, "run_guard_once", return_value={"ok": True}) as mock_once,
                mock.patch.object(guard, "append_guard_log"),
                mock.patch.object(guard, "_write_guard_pid"),
                mock.patch.object(guard, "_clear_guard_pid"),
                mock.patch.object(guard.time, "sleep"),
            ):
                guard.run_guard_loop(interval=1, max_iterations=3)
                # Должен отработать только один стартовый прогон, без повторного скана при неизменных файлах
                self.assertEqual(mock_once.call_count, 1)

    def test_guard_only_protects_selected_targets_not_all(self):
        fake_targets = [
            {"id": "manager", "name": "Antigravity 2.0", "found": True, "status": "unpatched"},
            {"id": "ide", "name": "Antigravity IDE", "found": True, "status": "unpatched"},
        ]
        with (
            mock.patch.object(guard, "discover_all", return_value=fake_targets),
            mock.patch.object(guard, "get_protected_targets", return_value=["manager"]),
            mock.patch.object(guard, "patch_target", return_value={"ok": True, "changed": True, "message": "ok"}) as mock_patch,
            mock.patch.object(guard, "append_guard_log"),
        ):
            res = guard.run_guard_once(auto_close=False)
            self.assertTrue(res["ok"])
            # Guard должен трогать ТОЛЬКО manager, оставляя unpatched ide нетронутым!
            mock_patch.assert_called_once_with("manager", auto_close=False)

    def test_guard_enabled_by_default_and_respects_opt_out(self):
        # On Windows (default allow_silent_install=None), Guard is strictly opt-in and must not auto-install when disabled
        if os.name == "nt":
            with (
                mock.patch.object(guard, "load_config", return_value={"guard_opt_out": False}),
                mock.patch.object(guard, "ensure_protected_targets_initialized", return_value=[]),
                mock.patch.object(guard, "get_autostart_status", return_value={"enabled": False, "platform": "windows", "method": "не настроено"}),
                mock.patch.object(guard, "install_autostart") as mock_nt_install,
            ):
                res_nt = guard.ensure_guard_enabled_by_default()
                self.assertFalse(res_nt["auto_installed"])
                mock_nt_install.assert_not_called()

        # When allow_silent_install=True (POSIX default or explicit opt-in), installs if not opted out
        with (
            mock.patch.object(guard, "load_config", return_value={"guard_opt_out": False}),
            mock.patch.object(guard, "ensure_protected_targets_initialized", return_value=[]),
            mock.patch.object(guard, "get_autostart_status", side_effect=[
                {"enabled": False, "platform": "windows", "method": "не настроено"},
                {"enabled": True, "platform": "windows", "method": "Планировщик задач Windows (без UAC)"},
            ]),
            mock.patch.object(guard, "install_autostart", return_value={"ok": True, "message": "ok"}) as mock_install,
            mock.patch.object(guard, "append_guard_log"),
        ):
            res = guard.ensure_guard_enabled_by_default(allow_silent_install=True)
            self.assertTrue(res["auto_installed"])
            mock_install.assert_called_once()

        # Already-enabled Guard on Windows still upgrades silently when exe signature/version changes
        with (
            mock.patch.object(guard, "load_config", return_value={"guard_opt_out": False, "guard_version": "1.0.0"}),
            mock.patch.object(guard, "ensure_protected_targets_initialized", return_value=[]),
            mock.patch.object(guard, "get_autostart_status", side_effect=[
                {"enabled": True, "platform": "windows", "method": "Планировщик задач Windows (без UAC)"},
                {"enabled": True, "platform": "windows", "method": "Планировщик задач Windows (без UAC)"},
            ]),
            mock.patch.object(guard, "_is_existing_guard_newer", return_value=False),
            mock.patch.object(guard, "_needs_autostart_upgrade", return_value=True),
            mock.patch.object(guard, "install_autostart", return_value={"ok": True, "message": "upgraded"}) as mock_upg,
            mock.patch.object(guard, "append_guard_log"),
        ):
            res_upg = guard.ensure_guard_enabled_by_default()
            self.assertTrue(res_upg["auto_installed"])
            mock_upg.assert_called_once()

        with (
            mock.patch.object(guard, "load_config", return_value={"guard_opt_out": True}),
            mock.patch.object(guard, "get_autostart_status", return_value={"enabled": False}),
            mock.patch.object(guard, "install_autostart") as mock_install2,
        ):
            res2 = guard.ensure_guard_enabled_by_default(allow_silent_install=True)
            self.assertFalse(res2["auto_installed"])
            mock_install2.assert_not_called()

    def test_update_module_uses_depatch_branding(self):
        src = (SRC_DIR / "patcher" / "utils" / "update.py").read_text(encoding="utf-8")
        self.assertIn("DePatch/{VERSION}", src)
        self.assertNotIn("OpenAGPatcher", src)
        self.assertNotIn("Open Antigravity Patcher", src)
        self.assertEqual(update_utils._parse_version("v2.5.0"), (2, 5, 0))

    def test_network_diagnostics_reports_dns_failure(self):
        with mock.patch.object(engine.socket, "getaddrinfo", side_effect=engine.socket.gaierror("no such host")):
            res = engine.check_network_diagnostics(timeout=1.0)
            self.assertFalse(res["ok"])
            self.assertIn("DNS", res["message"])
            self.assertIn("cloudcode-pa.googleapis.com", res["message"])


class TestOpenSourceMetadata(unittest.TestCase):
    def test_required_oss_files_exist(self):
        required = [
            "LICENSE",
            "NOTICE",
            "README.md",
            "README.en.md",
            "CONTRIBUTING.md",
            "CODE_OF_CONDUCT.md",
            "SECURITY.md",
            "CHANGELOG.md",
            "pyproject.toml",
            ".editorconfig",
            "docs/ARCHITECTURE.md",
            ".github/PULL_REQUEST_TEMPLATE.md",
            ".github/dependabot.yml",
            ".github/ISSUE_TEMPLATE/bug_report.yml",
            ".github/ISSUE_TEMPLATE/new_signature.yml",
            ".github/ISSUE_TEMPLATE/feature_request.yml",
            ".github/ISSUE_TEMPLATE/config.yml",
            "source/patcher/__main__.py",
            "source/patcher/manager/__init__.py",
        ]
        for rel in required:
            self.assertTrue((REPO_ROOT / rel).is_file(), f"Missing open-source file: {rel}")

    def test_versions_stay_in_sync(self):
        import re
        version = constants.VERSION
        pyproject_text = (REPO_ROOT / "pyproject.toml").read_text(encoding="utf-8")
        self.assertIn(f'version = "{version}"', pyproject_text)

        ver_txt = (SRC_DIR / "version.txt").read_text(encoding="utf-8")
        self.assertIn(f"StringStruct('FileVersion', '{version}')", ver_txt)
        self.assertIn(f"StringStruct('ProductVersion', '{version}')", ver_txt)
        parts = tuple(int(x) for x in version.split(".")) + (0,)
        self.assertIn(f"filevers={parts}", ver_txt)

        readme_ru = (REPO_ROOT / "README.md").read_text(encoding="utf-8")
        readme_en = (REPO_ROOT / "README.en.md").read_text(encoding="utf-8")
        self.assertRegex(readme_ru, rf"# DePatch \(`v{re.escape(version)}`\)")
        self.assertRegex(readme_en, rf"# DePatch \(`v{re.escape(version)}`\)")

    def test_package_entrypoint_and_no_personal_paths(self):
        import re
        from patcher import __main__ as pkg_main
        self.assertTrue(callable(pkg_main.main))
        allowed_placeholders = {"user", "name", "username", "example", "yourname", "public", "default", "alice"}
        pattern = re.compile(r"C:\\Users\\([A-Za-z0-9._-]+)\\", re.IGNORECASE)
        for folder in (SRC_DIR, REPO_ROOT / "tests"):
            for py_file in folder.rglob("*.py"):
                text = py_file.read_text(encoding="utf-8")
                for match in pattern.finditer(text):
                    self.assertIn(
                        match.group(1).lower(),
                        allowed_placeholders,
                        f"Personal user path leaked in {py_file}: {match.group(0)}",
                    )


class TestSmartDiagnostics(unittest.TestCase):
    def test_sanitize_text_redacts_secrets_and_usernames(self):
        raw = (
            "User alice.dev@example.com opened C:\\Users\\SecretPerson\\AppData\\Antigravity "
            "and /home/alice/logs and /Users/bob/Library "
            "Authorization: Bearer ya29.a0AfH6SMB_secretToken123456 "
            "URL https://127.0.0.1:5000/?token=abcdef123456&conversationId=9981e8a2-8e5b-4342-9eed-d50d75512b6d"
        )
        cleaned = diagnostics.sanitize_text(raw)
        self.assertNotIn("alice.dev@example.com", cleaned)
        self.assertNotIn("SecretPerson", cleaned)
        self.assertNotIn("/home/alice/", cleaned)
        self.assertNotIn("/Users/bob/", cleaned)
        self.assertNotIn("ya29.a0AfH6SMB_secretToken123456", cleaned)
        self.assertNotIn("abcdef123456", cleaned)
        self.assertNotIn("9981e8a2-8e5b-4342-9eed-d50d75512b6d", cleaned)
        self.assertIn("<EMAIL>", cleaned)
        self.assertIn("<USER>", cleaned)
        self.assertIn("<REDACTED>", cleaned)

    def test_analyze_launch_stages_and_problem_detection(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            ag2_logs = root / "ag2" / "logs"
            ide_sess = root / "ide" / "logs" / "20261203T050000"
            gemini_dir = root / "gemini"
            ag2_logs.mkdir(parents=True)
            ide_sess.mkdir(parents=True)
            (gemini_dir / "crashes").mkdir(parents=True)

            (ag2_logs / "main.log").write_text(
                "[2026-12-03 05:00:01.100] [info]  Starting app (v2.37.0) with dynamic port...\n"
                "[2026-12-03 05:00:01.200] [info]  Spawning: C:\\Users\\Alice\\AppData\\language_server.exe\n"
                "[2026-12-03 05:00:01.500] [info]  [Auto-Restart] Port changed! Reloading all windows with URL: https://127.0.0.1:58805/\n"
                "[2026-12-03 05:00:01.700] [info]  [AuthBootstrap] Loading Hub window URL: https://127.0.0.1:58805/#t=SECRETTOKEN12345\n",
                encoding="utf-8",
            )
            (ag2_logs / "language_server.log").write_text(
                "2026-12-03 05:00:02 ERROR HTTP 400 User location is not supported for test@example.com\n",
                encoding="utf-8",
            )
            (ide_sess / "main.log").write_text(
                "2026-12-03 05:00:01.000 [info] [BrowserOnboardingClientServer] Browser onboarding server started on http://localhost:65274\n",
                encoding="utf-8",
            )
            (ide_sess / "auth.log").write_text(
                "2026-12-03 05:00:02.000 [info] [Auth] Auth state changed to: validatingLogin\n",
                encoding="utf-8",
            )
            (ide_sess / "cloudcode.log").write_text(
                "2026-12-03 05:00:03.000 [info] [CloudCode] POST v1internal:loadCodeAssist traceId: abc\n",
                encoding="utf-8",
            )

            fake_targets = [
                {"id": "manager", "name": "Antigravity 2.0", "found": True, "status": "unknown", "version": "2.37.0", "size_human": "205 MB", "has_backup": False, "path": r"C:\Users\Alice\language_server.exe"},
            ]
            roots = {"ag2": str(root / "ag2"), "ide": str(root / "ide"), "gemini": str(gemini_dir)}

            with (
                mock.patch.object(diagnostics, "get_autostart_status", return_value={"enabled": True, "method": "test"}),
                mock.patch.object(diagnostics, "get_protected_targets", return_value=["manager"]),
                mock.patch.object(diagnostics, "_list_running_antigravity_processes", return_value={"Antigravity.exe": 1}),
                mock.patch.object(diagnostics, "read_guard_logs", return_value=["[2026-12-03 05:00:00] test"]),
            ):
                analysis = diagnostics.analyze_antigravity_launch(roots=roots, targets=fake_targets, check_network=False)

            ag2_map = {s["id"]: s["status"] for s in analysis["ag2_stages"]}
            self.assertEqual(ag2_map["ag2_start"], "ok")
            self.assertEqual(ag2_map["ag2_ls_spawn"], "ok")
            self.assertEqual(ag2_map["ag2_hub_port"], "ok")
            self.assertEqual(ag2_map["ag2_auth_bootstrap"], "ok")

            ide_map = {s["id"]: s["status"] for s in analysis["ide_stages"]}
            self.assertEqual(ide_map["ide_onboarding"], "ok")
            self.assertEqual(ide_map["ide_auth_validate"], "ok")
            self.assertEqual(ide_map["ide_auth_signed_in"], "error")

            codes = {p["code"] for p in analysis["problems"]}
            self.assertIn("SIGNATURE_UNKNOWN", codes)
            self.assertIn("REGION_OR_ELIGIBILITY_BLOCK", codes)
            self.assertEqual(analysis["severity"], "error")

            report_dir = root / "reports"
            report_dir.mkdir()
            with (
                mock.patch.object(diagnostics, "get_reports_dir", return_value=str(report_dir)),
                mock.patch.object(diagnostics, "copy_to_clipboard", return_value=True) as mock_clip,
                mock.patch.object(diagnostics, "append_guard_log"),
            ):
                rep = diagnostics.export_diagnostic_report(analysis=analysis, trigger_reason="unit test", copy_clipboard=True)
                self.assertTrue(rep["saved"])
                self.assertTrue(rep["copied"])
                mock_clip.assert_called_once()
                saved_txt = Path(rep["report_path"]).read_text(encoding="utf-8")
                self.assertNotIn("test@example.com", saved_txt)
                self.assertNotIn("SECRETTOKEN12345", saved_txt)
                self.assertNotIn("\\Alice\\", saved_txt)
                self.assertIn("SIGNATURE_UNKNOWN", saved_txt)
                self.assertIn("REGION_OR_ELIGIBILITY_BLOCK", saved_txt)
                self.assertIn("УСТРОЙСТВО И ОКРУЖЕНИЕ (АНОНИМНО)", saved_txt)

    def test_glog_auth_chat_success_and_eligibility_errors(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            ag2_logs = root / "ag2" / "logs"
            ag2_logs.mkdir(parents=True)
            (ag2_logs / "main.log").write_text(
                "[2026-12-03 05:37:38.113] [info]  Starting app (v2.37.0) with dynamic port...\n"
                "[2026-12-03 05:37:38.122] [info]  Spawning: C:\\Users\\Alice\\language_server.exe\n"
                "[2026-12-03 05:37:38.278] [info]  [Auto-Restart] Port changed! Reloading all windows with URL: https://127.0.0.1:55199/\n"
                "[2026-12-03 05:37:38.379] [info]  [AuthBootstrap] Loading Hub window URL: https://127.0.0.1:55199/#t=SECRET\n",
                encoding="utf-8",
            )
            (ag2_logs / "language_server.log").write_text(
                "ERROR: logging before google.Init: W1203 05:37:38.304036 1 defaults.go:713] failed to get cs path: cs path /usr/bin/cs invalid\n"
                "ERROR: logging before google.Init: I1203 05:37:38.358595 174 server.go:5261] Auth succeeded, refreshing features and managers\n"
                "ERROR: logging before google.Init: I1203 05:37:39.643657 100 http_helpers.go:787] URL: https://daily-cloudcode-pa.googleapis.com/v1internal:loadCodeAssist Trace: 0x1\n"
                "ERROR: logging before google.Init: I1203 05:37:40.040496 71 http_helpers.go:787] URL: https://daily-cloudcode-pa.googleapis.com/v1internal:fetchAvailableModels Trace: 0x2\n"
                "ERROR: logging before google.Init: I1203 05:37:40.487721 174 auth_status_telemetry.go:58] [auth-status] rpc=has_auth_token has_token=true\n"
                "ERROR: logging before google.Init: I1203 05:37:40.498720 646 reconcile_summaries.go:94] [Summaries] reconcile checked 42 conversations\n"
                "ERROR: logging before google.Init: I1203 05:37:42.000000 100 http_helpers.go:787] URL: https://daily-cloudcode-pa.googleapis.com/v1internal:streamGenerateContent?alt=sse\n",
                encoding="utf-8",
            )
            roots = {"ag2": str(root / "ag2"), "ide": str(root / "ide"), "gemini": str(root / "gemini")}
            with (
                mock.patch.object(diagnostics, "get_autostart_status", return_value={"enabled": True, "method": "test"}),
                mock.patch.object(diagnostics, "get_protected_targets", return_value=["manager"]),
                mock.patch.object(diagnostics, "_list_running_antigravity_processes", return_value={}),
                mock.patch.object(diagnostics, "read_guard_logs", return_value=[]),
                mock.patch.object(diagnostics, "read_session_trace", return_value=[]),
            ):
                an = diagnostics.analyze_antigravity_launch(roots=roots, targets=[], check_network=False)

            st = {s["id"]: s["status"] for s in an["ag2_stages"]}
            self.assertEqual(st["ag2_auth_result"], "ok")
            self.assertEqual(st["ag2_cloudcode"], "ok")
            self.assertEqual(st["ag2_chat_ready"], "ok")
            self.assertEqual(an["recent_errors"], [])
            # has_token=true must stay visible after sanitize_text
            self.assertIn("has_token=true", diagnostics.sanitize_text("[auth-status] rpc=has_auth_token has_token=true"))

    def test_classify_live_log_line(self):
        ev1 = diagnostics.classify_live_log_line("AG2", "[2026-12-03 05:00:01] [info] Starting app (v2.37.0)")
        self.assertIsNotNone(ev1)
        self.assertEqual(ev1["kind"], "stage")

        ev2 = diagnostics.classify_live_log_line(
            "LS", "ERROR: logging before google.Init: I1203 05:37:38.358595 174 server.go:5261] Auth succeeded, refreshing features and managers"
        )
        self.assertIsNotNone(ev2)
        self.assertEqual(ev2["kind"], "stage")

        ev3 = diagnostics.classify_live_log_line(
            "LS", "ERROR: logging before google.Init: I1203 05:37:40.498720 646 reconcile_summaries.go:94] [Summaries] reconcile checked 10 conversations"
        )
        self.assertIsNotNone(ev3)
        self.assertEqual(ev3["kind"], "stage")

        ev4 = diagnostics.classify_live_log_line(
            "LS", "ERROR: logging before google.Init: I1203 05:37:06.100 10 auth.go:99] This account is not eligible for Antigravity (location_not_eligible)"
        )
        self.assertIsNotNone(ev4)
        self.assertEqual(ev4["kind"], "error")

        ev5 = diagnostics.classify_live_log_line(
            "LS", "ERROR: logging before google.Init: I1203 06:00:10.100 10 auth_status_telemetry.go:58] [auth-status] rpc=get_auth_status valid=true"
        )
        self.assertIsNotNone(ev5)
        self.assertEqual(ev5["kind"], "stage")

        ev6 = diagnostics.classify_live_log_line(
            "LS", "ERROR: logging before google.Init: I1203 06:00:10.100 10 auth_status_telemetry.go:58] [auth-status] rpc=get_auth_status valid=false"
        )
        self.assertIsNotNone(ev6)
        self.assertEqual(ev6["kind"], "error")

        ev_noise = diagnostics.classify_live_log_line(
            "LS", "ERROR: logging before google.Init: W1203 05:37:38.304036 1 defaults.go:713] failed to get cs path: cs path /usr/bin/cs invalid"
        )
        self.assertIsNone(ev_noise)

        ev_llm_noise = diagnostics.classify_live_log_line(
            "LS", "ERROR: logging before google.Init: I1203 05:18:26.712360 123 llm_monitor.go:447] info"
        )
        self.assertIsNone(ev_llm_noise)

    def test_device_profile_and_clear_logs(self):
        dev = diagnostics.collect_device_profile(targets=[])
        self.assertIn("os", dev)
        self.assertIn("cpu", dev)
        self.assertIn("ram_gb", dev)
        self.assertIn("device_model", dev)
        self.assertIn("form_factor", dev)

        with tempfile.TemporaryDirectory() as tmp:
            with (
                mock.patch.object(diagnostics, "get_state_dir", return_value=tmp),
                mock.patch.object(diagnostics, "append_guard_log") as mock_log,
            ):
                glog = Path(tmp) / "guard.log"
                tlog = Path(tmp) / "session_trace.log"
                glog.write_text("old guard line\n", encoding="utf-8")
                tlog.write_text("old trace line\n", encoding="utf-8")
                res = diagnostics.clear_diagnostic_logs(remove_reports=False)
                self.assertTrue(res["ok"])
                self.assertEqual(glog.read_text(encoding="utf-8"), "")
                self.assertEqual(tlog.read_text(encoding="utf-8"), "")
                mock_log.assert_called_once()

    def test_watch_session_auto_exports_on_live_error(self):
        import threading
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            ag2_logs = root / "ag2" / "logs"
            ag2_logs.mkdir(parents=True)
            main_log = ag2_logs / "main.log"
            main_log.write_text("[2026-12-03 05:00:00] [info] old line\n", encoding="utf-8")
            roots = {"ag2": str(root / "ag2"), "ide": str(root / "ide"), "gemini": str(root / "gemini")}

            seen_events = []
            seen_reports = []
            stop_ev = threading.Event()

            def _writer():
                import time
                time.sleep(0.15)
                with open(main_log, "a", encoding="utf-8") as f:
                    f.write("[2026-12-03 05:00:01] [info] Starting app (v2.37.0)\n")
                    f.write("[2026-12-03 05:00:01] [info] Starting app (v2.37.0)\n")
                    f.write("[2026-12-03 05:00:02] [error] HTTP 400 User location is not supported\n")
                time.sleep(0.25)
                stop_ev.set()

            t = threading.Thread(target=_writer, daemon=True)
            t.start()
            with (
                mock.patch.object(diagnostics, "append_guard_log"),
                mock.patch.object(diagnostics, "append_session_trace"),
                mock.patch.object(
                    diagnostics,
                    "export_diagnostic_report",
                    return_value={"ok": True, "report_text": "demo", "report_path": "r.txt", "saved": True, "copied": True},
                ) as mock_exp,
            ):
                res = diagnostics.watch_antigravity_session(
                    on_event=seen_events.append,
                    on_error_report=lambda rep, ev: seen_reports.append((rep, ev)),
                    stop_event=stop_ev,
                    poll_interval=0.05,
                    roots=roots,
                    use_lock=False,
                )
            t.join(timeout=2)
            self.assertTrue(res["auto_reported"])
            self.assertEqual(mock_exp.call_count, 1)
            self.assertEqual(len(seen_reports), 1)
            # Duplicate identical 'Starting app' lines within 3s must be deduplicated to 1!
            self.assertEqual(len(seen_events), 2)

    def test_monitor_enabled_by_default_and_opt_out(self):
        with mock.patch.object(diagnostics, "load_config", return_value={"monitor_opt_out": False}):
            self.assertTrue(diagnostics.is_monitor_enabled())
        with mock.patch.object(diagnostics, "load_config", return_value={"monitor_opt_out": True}):
            self.assertFalse(diagnostics.is_monitor_enabled())

    def test_antigravity_update_tracking_in_live_logs_and_history(self):
        ev_avail = diagnostics.classify_live_log_line(
            "AG2", "[2026-12-03 06:00:01] [info] [AutoUpdater] Update available: 2.38.0"
        )
        self.assertIsNotNone(ev_avail)
        self.assertEqual(ev_avail["kind"], "update")
        self.assertIn("2.38.0", ev_avail["title"])

        ev_dl = diagnostics.classify_live_log_line(
            "AG2", "[2026-12-03 06:00:05] [info] [AutoUpdater] Update downloaded: 2.38.0"
        )
        self.assertIsNotNone(ev_dl)
        self.assertEqual(ev_dl["kind"], "update")
        self.assertIn("2.38.0", ev_dl["title"])

        hist = diagnostics._extract_ag2_update_history([
            "[2026-12-03 05:00:00] [info] Starting app (v2.36.0) with dynamic port",
            "[2026-12-03 05:10:00] [info] [AutoUpdater] Update available: 2.37.0",
            "[2026-12-03 05:11:00] [info] [AutoUpdater] Update downloaded: 2.37.0",
            "[2026-12-03 05:15:00] [info] Starting app (v2.37.0) with dynamic port",
        ])
        self.assertTrue(any("v2.36.0 → v2.37.0" in ln for ln in hist))
        self.assertTrue(any("2.37.0" in ln and "скачано" in ln for ln in hist))

    def test_watch_session_detects_version_change_from_seeded_log(self):
        import threading
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            ag2_logs = root / "ag2" / "logs"
            ag2_logs.mkdir(parents=True)
            main_log = ag2_logs / "main.log"
            main_log.write_text("[2026-12-03 05:00:00] [info] Starting app (v2.36.0)\n", encoding="utf-8")
            roots = {"ag2": str(root / "ag2"), "ide": str(root / "ide"), "gemini": str(root / "gemini")}

            seen = []
            stop_ev = threading.Event()

            def _writer():
                import time
                time.sleep(0.12)
                with open(main_log, "a", encoding="utf-8") as f:
                    f.write("[2026-12-03 05:05:00] [info] Starting app (v2.37.0)\n")
                time.sleep(0.20)
                stop_ev.set()

            t = threading.Thread(target=_writer, daemon=True)
            t.start()
            with (
                mock.patch.object(diagnostics, "append_guard_log"),
                mock.patch.object(diagnostics, "append_session_trace"),
            ):
                diagnostics.watch_antigravity_session(
                    on_event=seen.append,
                    stop_event=stop_ev,
                    poll_interval=0.05,
                    roots=roots,
                    use_lock=False,
                )
            t.join(timeout=2)
            self.assertTrue(any(ev["kind"] == "update" and "v2.36.0 → v2.37.0" in ev["title"] for ev in seen))


class TestV250Features(unittest.TestCase):
    def test_compute_card_loading_states_targets_only_selected(self):
        ids = ["manager", "ide", "agy", "vscode"]
        st = gui_app.compute_card_loading_states(ids, {"manager"}, action_label="Обработка", anim_step=0)
        self.assertTrue(st["manager"]["loading"])
        self.assertEqual(st["manager"]["label"], "Обработка.")
        for other in ("ide", "agy", "vscode"):
            self.assertFalse(st[other]["loading"])
            self.assertEqual(st[other]["label"], "")

        st2 = gui_app.compute_card_loading_states(ids, {"ide"}, action_label="Откат", anim_step=2)
        self.assertTrue(st2["ide"]["loading"])
        self.assertEqual(st2["ide"]["label"], "Откат...")
        self.assertFalse(st2["manager"]["loading"])

        st_none = gui_app.compute_card_loading_states(ids, set(), action_label="Обработка", anim_step=1)
        self.assertTrue(all(not v["loading"] for v in st_none.values()))

    def test_self_update_asset_selection_sha256_and_zip_apply(self):
        import zipfile
        self.assertEqual(update_utils.get_expected_asset_name("win32", "AMD64"), "DePatch_Windows_x64.exe")
        self.assertEqual(update_utils.get_expected_asset_name("win32", "ARM64"), "DePatch_Windows_arm64.exe")
        self.assertEqual(update_utils.get_expected_asset_name("linux", "x86_64"), "DePatch_Linux_x64")
        self.assertEqual(update_utils.get_expected_asset_name("linux", "aarch64"), "DePatch_Linux_arm64")
        self.assertEqual(update_utils.get_expected_asset_name("darwin", "arm64"), "DePatch_macOS")

        rel = {
            "tag": "v2.6.0",
            "html_url": "https://example.com/v2.6.0",
            "assets": [
                {"name": "DePatch_Windows_x64.exe", "url": "https://example.com/win.exe", "size": 2000000},
                {"name": "SHA256SUMS.txt", "url": "https://example.com/SHA256SUMS.txt", "size": 128},
            ],
        }
        asset, sums_url = update_utils.select_release_asset(rel, expected_name="DePatch_Windows_x64.exe")
        self.assertEqual(asset["url"], "https://example.com/win.exe")
        self.assertEqual(sums_url, "https://example.com/SHA256SUMS.txt")

        digest = "a" * 64
        self.assertEqual(
            update_utils._parse_sha256sums(f"{digest}  DePatch_Windows_x64.exe\n", "DePatch_Windows_x64.exe"),
            digest,
        )

        # Up-to-date check does not download anything
        res_same = update_utils.perform_self_update(release_info={"tag": f"v{constants.VERSION}", "assets": []})
        self.assertTrue(res_same["ok"])
        self.assertFalse(res_same["updated"])
        self.assertFalse(res_same["restart_required"])

        # Source archive update + zip-slip safety
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            proj = root / "proj"
            (proj / "source" / "patcher").mkdir(parents=True)
            (proj / "source" / "patcher" / "constants.py").write_text('VERSION = "2.4.1"\n', encoding="utf-8")

            good_zip = root / "good.zip"
            with zipfile.ZipFile(good_zip, "w") as zf:
                zf.writestr("DePatch-2.6.0/source/patcher/constants.py", 'VERSION = "2.6.0"\n')
                zf.writestr("DePatch-2.6.0/README.md", "# DePatch v2.6.0\n")
            cnt = update_utils._apply_source_zip_update(str(good_zip), str(proj))
            self.assertEqual(cnt, 2)
            self.assertIn("2.6.0", (proj / "source" / "patcher" / "constants.py").read_text(encoding="utf-8"))

            bad_zip = root / "bad.zip"
            with zipfile.ZipFile(bad_zip, "w") as zf:
                zf.writestr("../escape.txt", "bad")
            with self.assertRaises(ValueError):
                update_utils._apply_source_zip_update(str(bad_zip), str(proj))

    def test_auto_launch_discovery_and_behavior(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            app_root = root / "antigravity"
            bin_dir = app_root / "resources" / "bin"
            bin_dir.mkdir(parents=True)
            ls_exe = bin_dir / ("language_server.exe" if os.name == "nt" else "language_server")
            ls_exe.write_bytes(b"stub")

            if os.name == "nt":
                ag_exe = app_root / "Antigravity.exe"
                ag_exe.write_bytes(b"stub")
                found = engine.find_target_app_executable("manager", target_path=str(ls_exe))
                self.assertEqual(os.path.normcase(found), os.path.normcase(str(ag_exe)))

                with (
                    mock.patch.object(engine, "is_target_app_running", return_value=True),
                    mock.patch.object(engine.subprocess, "Popen") as mock_popen,
                ):
                    r_run = engine.launch_target_app("manager", target_path=str(ls_exe), skip_if_running=True)
                    self.assertTrue(r_run["ok"])
                    self.assertFalse(r_run["launched"])
                    self.assertTrue(r_run["already_running"])
                    mock_popen.assert_not_called()

                with (
                    mock.patch.object(engine, "is_admin", return_value=False),
                    mock.patch.object(engine, "is_target_app_running", return_value=False),
                    mock.patch.object(engine.subprocess, "Popen") as mock_popen2,
                ):
                    r_go = engine.launch_target_app("manager", target_path=str(ls_exe), skip_if_running=True)
                    self.assertTrue(r_go["ok"])
                    self.assertTrue(r_go["launched"])
                    mock_popen2.assert_called_once()

            r_cli = engine.launch_target_app("agy")
            self.assertFalse(r_cli["launched"])
            self.assertTrue(r_cli.get("skipped"))

    def test_windows_hot_swap_and_cleanup(self):
        with tempfile.TemporaryDirectory() as tmp:
            bin_path = Path(tmp) / "language_server.exe"
            bin_path.write_bytes(b"0123456789")
            old_path = engine._swap_locked_windows_binary(str(bin_path), [(2, DummyGate(b"AB"))])
            self.assertEqual(bin_path.read_bytes(), b"01AB456789")
            self.assertTrue(os.path.isfile(old_path))
            removed = engine.cleanup_stale_swap_files(str(bin_path))
            self.assertGreaterEqual(removed, 1)
            self.assertFalse(os.path.exists(old_path))

    def test_guard_tracks_version_change_and_retries_transient_unknown(self):
        fake_targets = [
            {"id": "manager", "name": "Antigravity 2.0", "found": True, "status": "unknown", "version": "2.38.0", "path": ""},
        ]
        cfg_store = {"last_versions": {"manager": "2.37.0"}}
        with (
            mock.patch.object(guard, "discover_all", return_value=fake_targets),
            mock.patch.object(guard, "get_protected_targets", return_value=["manager"]),
            mock.patch.object(guard, "load_config", return_value=dict(cfg_store)),
            mock.patch.object(guard, "save_config") as mock_save,
            mock.patch.object(guard, "append_guard_log") as mock_log,
            mock.patch.object(guard, "_record_update_trace") as mock_trace,
        ):
            res = guard.run_guard_once(auto_close=False)
            self.assertFalse(res["ok"])
            self.assertTrue(any("v2.37.0 → v2.38.0" in str(c) for c in mock_log.call_args_list))
            self.assertTrue(any("v2.37.0 → v2.38.0" in str(c) for c in mock_trace.call_args_list))
            mock_save.assert_called_once()

    def test_gui_window_builds_and_renders_cards_without_tcl_error(self):
        if not gui_app.has_gui_support():
            self.skipTest("No GUI display available in headless test environment")

        checked = {}

        def _verify(win):
            fake_state = {
                "targets": [
                    {
                        "id": "manager",
                        "priority": 1,
                        "featured": True,
                        "name": "Antigravity 2.0",
                        "path": r"C:\Users\User\AppData\Local\Programs\antigravity\resources\bin\language_server.exe",
                        "found": True,
                        "status": "unpatched",
                        "version": "2.37.0",
                        "size_human": "205.2 MB",
                        "has_backup": True,
                    },
                    {
                        "id": "ide",
                        "priority": 2,
                        "featured": False,
                        "name": "Antigravity IDE",
                        "path": r"C:\Users\User\AppData\Local\Programs\Antigravity IDE\resources\app\out\main.js",
                        "found": True,
                        "status": "unpatched",
                        "version": "2.8.0",
                        "size_human": "12.3 MB",
                        "has_backup": True,
                    },
                ],
                "guard": {"enabled": True, "method": "test"},
                "protected": ["manager"],
                "logs": ["[2026-12-03 06:00:00] test ok"],
                "custom_paths": {},
                "update": ("update_available", "v2.6.0", "https://example.com/v2.6.0"),
            }
            win._render_state(fake_state)
            win._set_busy(True, "Обработка Antigravity 2.0...", active_targets={"manager"}, action_label="Обработка")
            win.root.update_idletasks()
            checked["targets_rendered"] = sorted(win._target_widgets.keys())
            checked["active_targets"] = set(win._active_targets)
            checked["upd_btn_text"] = win._upd_btn._label.cget("text")
            win._render_net_banner({
                "ok": False,
                "dns_failed": ["daily-cloudcode-pa.googleapis.com"],
                "suspected_proxy_dns": True,
                "hosts_overrides": [],
            })
            win._sync_dns_restore_link(True)
            win._set_status(
                "Поймана проблема (LS) — отчёт автоматически скопирован в буфер (Ctrl+V)!",
                gui_app.THEME["err"],
            )
            win.root.update_idletasks()
            checked["net_btn_text"] = win._net_fix_btn._label.cget("text")
            checked["net_banner_shown"] = bool(win._net_wrap.winfo_manager())
            checked["restore_dns_shown"] = bool(win._link_restore_dns.winfo_manager())
            footer_inner_w = max(1, win._footer.winfo_width() - 40)
            checked["footer_links_fit"] = win._footer_links.winfo_reqwidth() <= footer_inner_w
            checked["footer_no_overlap"] = (
                win._status_lbl.winfo_y() + win._status_lbl.winfo_height()
                <= win._footer_links.master.winfo_y() + 1
            )
            win._set_busy(False)
            win.root.update_idletasks()

        with tempfile.TemporaryDirectory() as gui_tmp:
            with (
                mock.patch.object(engine, "get_state_dir", return_value=gui_tmp),
                mock.patch.object(gui_app, "get_state_dir", return_value=gui_tmp),
            ):
                gui_app.run_gui(skip_update_check=True, _test_hook=_verify)
        self.assertEqual(checked["targets_rendered"], ["ide", "manager"])
        self.assertEqual(checked["active_targets"], {"manager"})
        self.assertEqual(checked["upd_btn_text"], "Обновить")
        self.assertEqual(checked["net_btn_text"], "Починить DNS")
        self.assertTrue(checked["net_banner_shown"])
        self.assertTrue(checked["restore_dns_shown"])
        self.assertTrue(checked["footer_links_fit"])
        self.assertTrue(checked["footer_no_overlap"])

    def test_v252_diagnostics_dns_vs_403_noise_filters_and_hotswap(self):
        # 1. net_error=dns valid=false must classify as DNS/network, NOT region eligibility!
        ev_dns = diagnostics.classify_live_log_line(
            "LS",
            "ERROR: logging before google.Init: I1203 10:52:31.100 10 auth.go:58] [auth-status] ms=46 net_error=dns reason=transient rpc=get_auth_status valid=false",
        )
        self.assertEqual(ev_dns["kind"], "error")
        self.assertIn("DNS", ev_dns["title"])

        # 2. http_status=403 reason=other must classify as HTTP 403, NOT region eligibility!
        ev_403 = diagnostics.classify_live_log_line(
            "LS",
            "ERROR: logging before google.Init: I1203 10:51:36.100 10 auth.go:58] [auth-status] http_status=403 ms=471 reason=other rpc=get_auth_status valid=false",
        )
        self.assertEqual(ev_403["kind"], "error")
        self.assertIn("403", ev_403["title"])

        # 3. Pre-login noise and Windows 10 WSL noise must not trigger errors
        self.assertIsNone(diagnostics.classify_live_log_line(
            "AG2", "[2026-12-03 10:52:30.250] [error] Failed to list WSL distros: Error: wsl.exe --list --verbose failed"
        ))
        self.assertIsNone(diagnostics.classify_live_log_line(
            "LS", "ERROR: logging before google.Init: W1203 15:35:36.100 10 a.go:1] error getting token source: You are not logged into Antigravity."
        ))
        self.assertIsNone(diagnostics.classify_live_log_line(
            "LS", "ERROR: logging before google.Init: W1203 15:36:14.100 10 a.go:1] Failed to refresh cache in background: admin controls not applicable"
        ))
        ev_unauth = diagnostics.classify_live_log_line(
            "LS", "ERROR: logging before google.Init: I1203 15:36:00.100 10 auth.go:58] [auth-status] rpc=has_auth_token has_token=false"
        )
        self.assertEqual(ev_unauth["kind"], "stage")

        # 4. classify_problems separates DNS, 403, and eligibility cleanly
        probs_dns = diagnostics.classify_problems(
            targets=[],
            network_res=None,
            ag2_stages=[],
            ide_stages=[],
            recent_errors=["[AG2 language_server.log] [auth-status] ms=46 net_error=dns reason=transient rpc=get_auth_status valid=false"],
        )
        codes_dns = {p["code"] for p in probs_dns}
        self.assertIn("LOG_NETWORK_ERROR", codes_dns)
        self.assertNotIn("REGION_OR_ELIGIBILITY_BLOCK", codes_dns)

        probs_403 = diagnostics.classify_problems(
            targets=[],
            network_res=None,
            ag2_stages=[],
            ide_stages=[],
            recent_errors=["[AG2 language_server.log] [auth-status] http_status=403 ms=471 reason=other rpc=get_auth_status valid=false"],
        )
        codes_403 = {p["code"] for p in probs_403}
        self.assertIn("API_HTTP_403_BLOCK", codes_403)
        self.assertNotIn("REGION_OR_ELIGIBILITY_BLOCK", codes_403)

        # 5. Stale IDE logs ignored when IDE target is not_found
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            ide_sess = root / "ide" / "logs" / "20261016T112105"
            ide_sess.mkdir(parents=True)
            (ide_sess / "auth.log").write_text("2026-10-16 11:21:05 [info] [Auth] Auth state changed to: validatingLogin\n", encoding="utf-8")
            fake_targets = [{"id": "ide", "name": "Antigravity IDE", "found": False, "status": "not_found"}]
            roots = {"ag2": str(root / "ag2"), "ide": str(root / "ide"), "gemini": str(root / "gemini")}
            with (
                mock.patch.object(diagnostics, "get_autostart_status", return_value={"enabled": True, "method": "test"}),
                mock.patch.object(diagnostics, "get_protected_targets", return_value=[]),
                mock.patch.object(diagnostics, "_list_running_antigravity_processes", return_value={}),
                mock.patch.object(diagnostics, "read_guard_logs", return_value=[]),
                mock.patch.object(diagnostics, "read_session_trace", return_value=[]),
            ):
                an = diagnostics.analyze_antigravity_launch(roots=roots, targets=fake_targets, check_network=False)
            self.assertEqual(an["ide_stages"], [])
            self.assertEqual(an["problems"], [])

        # 6. Proxy-DNS mismatch detection + hosts file inspection
        with tempfile.TemporaryDirectory() as tmp:
            hosts_f = Path(tmp) / "hosts"
            hosts_f.write_text("# comment\n147.45.157.50 cloudcode-pa.googleapis.com\n", encoding="utf-8")
            ov = engine._inspect_hosts_file_overrides(str(hosts_f))
            self.assertEqual(ov, ["147.45.157.50 cloudcode-pa.googleapis.com"])

        def _fake_getaddrinfo(host, port, type=0):
            if host == "cloudcode-pa.googleapis.com":
                return [(0, 0, 0, "", ("147.45.157.50", 443))]
            if host == "daily-cloudcode-pa.googleapis.com":
                raise engine.socket.gaierror("no such host")
            return [(0, 0, 0, "", ("172.217.119.4", 443))]

        class _DummySock:
            def __enter__(self):
                return self
            def __exit__(self, *a):
                return False

        with (
            mock.patch.object(engine.socket, "getaddrinfo", side_effect=_fake_getaddrinfo),
            mock.patch.object(engine.socket, "create_connection", return_value=_DummySock()),
            mock.patch.object(engine, "_inspect_hosts_file_overrides", return_value=[]),
            mock.patch.object(engine, "_get_system_dns_servers", return_value=["147.45.157.50"]),
        ):
            net = engine.check_network_diagnostics(timeout=1.0)
            self.assertFalse(net["ok"])
            self.assertTrue(net["suspected_proxy_dns"])
            self.assertIn("147.45.157.50", net["message"])
            self.assertIn("daily-cloudcode-pa.googleapis.com", net["message"])

        # 7. Hot-swap window marker suppresses false crash reports
        with tempfile.TemporaryDirectory() as tmp:
            with mock.patch.object(engine, "get_state_dir", return_value=tmp):
                self.assertFalse(engine.is_hotswap_window(grace_sec=8.0))
                engine.mark_hotswap_restart()
                self.assertTrue(engine.is_hotswap_window(grace_sec=8.0))

    def test_v260_safe_dns_hosts_repair_rollback_and_restore(self):
        # 1. Surgical hosts commenting + backup preserves unrelated lines
        with tempfile.TemporaryDirectory() as tmp:
            hosts_f = Path(tmp) / "hosts"
            bak_f = Path(tmp) / "hosts.depatch.bak"
            hosts_f.write_text(
                "127.0.0.1 localhost\n"
                "147.45.157.50 cloudcode-pa.googleapis.com\n"
                "10.0.0.5 intranet.local\n",
                encoding="utf-8",
            )
            commented = engine._comment_hosts_google_overrides(str(hosts_f), str(bak_f))
            self.assertEqual(commented, ["147.45.157.50 cloudcode-pa.googleapis.com"])
            new_txt = hosts_f.read_text(encoding="utf-8")
            self.assertIn("# [DePatch] 147.45.157.50 cloudcode-pa.googleapis.com", new_txt)
            self.assertIn("10.0.0.5 intranet.local", new_txt)
            self.assertTrue(bak_f.is_file())

            # Restore brings exact original hosts back
            with (
                mock.patch.object(engine, "get_state_dir", return_value=tmp),
                mock.patch.object(engine, "_default_hosts_path", return_value=str(hosts_f)),
                mock.patch.object(engine, "_flush_dns_cache", return_value=True),
            ):
                r_rest = engine.restore_network_dns()
                self.assertTrue(r_rest["ok"])
                self.assertNotIn("# [DePatch]", hosts_f.read_text(encoding="utf-8"))
                self.assertFalse(bak_f.is_file())

        # 2. Adapter DNS repair succeeds -> saves backup and restarts language_server if running
        if os.name == "nt":
            with tempfile.TemporaryDirectory() as tmp:
                fake_adapters = [{"index": 12, "alias": "Wi-Fi", "is_dhcp": False, "static_servers": ["147.45.157.50"]}]
                bad_net = {"ok": False, "dns_failed": ["daily-cloudcode-pa.googleapis.com"], "hosts_overrides": []}
                good_net = {"ok": True, "dns_failed": [], "hosts_overrides": []}
                with (
                    mock.patch.object(engine, "get_state_dir", return_value=tmp),
                    mock.patch.object(engine, "is_admin", return_value=True),
                    mock.patch.object(engine, "check_network_diagnostics", side_effect=[bad_net, bad_net, good_net]),
                    mock.patch.object(engine, "_flush_dns_cache", return_value=True),
                    mock.patch.object(engine, "_snapshot_windows_active_dns", return_value=fake_adapters),
                    mock.patch.object(engine, "_apply_windows_dns", return_value=True) as mock_apply,
                    mock.patch.object(engine, "is_target_app_running", return_value=True),
                    mock.patch.object(engine, "terminate_processes") as mock_term,
                    mock.patch.object(engine.time, "sleep"),
                ):
                    res = engine.repair_network_dns()
                    self.assertTrue(res["ok"])
                    self.assertTrue(res["changed"])
                    self.assertFalse(res["rolled_back"])
                    mock_apply.assert_called_once()
                    mock_term.assert_called_once_with(["language_server"])
                    self.assertTrue(engine.has_dns_fix_backup())

                # 3. Auto-rollback when DNS switch still fails!
                with (
                    mock.patch.object(engine, "get_state_dir", return_value=tmp),
                    mock.patch.object(engine, "is_admin", return_value=True),
                    mock.patch.object(engine, "check_network_diagnostics", side_effect=[bad_net, bad_net, bad_net]),
                    mock.patch.object(engine, "_flush_dns_cache", return_value=True),
                    mock.patch.object(engine, "_snapshot_windows_active_dns", return_value=fake_adapters),
                    mock.patch.object(engine, "_apply_windows_dns", return_value=True),
                    mock.patch.object(engine, "_restore_windows_dns", return_value=True) as mock_rb,
                    mock.patch.object(engine.time, "sleep"),
                ):
                    res_rb = engine.repair_network_dns()
                    self.assertFalse(res_rb["ok"])
                    self.assertTrue(res_rb["rolled_back"])
                    mock_rb.assert_called_once_with(fake_adapters)

    def test_v261_windows_self_replace_no_detached_flag_and_copy_sync(self):
        with tempfile.TemporaryDirectory() as tmp:
            src = Path(tmp) / "DePatch_Windows_x64.exe.update_new"
            dst = Path(tmp) / "DePatch_Windows_x64.exe"
            old_copy = Path(tmp) / "legacy_copy.exe"
            src.write_bytes(b"NEW_VER_261")
            dst.write_bytes(b"OLD_VER_260")
            old_copy.write_bytes(b"OLD_COPY")

            captured = {}

            def _fake_popen(cmd, **kw):
                captured["cmd"] = cmd
                captured["flags"] = kw.get("creationflags", 0)
                captured["env"] = kw.get("env", {})
                return mock.MagicMock()

            with (
                mock.patch.object(update_utils, "_known_windows_install_copies", return_value=[str(old_copy)]),
                mock.patch.object(update_utils.subprocess, "Popen", side_effect=_fake_popen),
            ):
                update_utils._spawn_windows_self_replace(str(src), str(dst))

            # DETACHED_PROCESS (0x00000008) MUST NOT be set for PowerShell 5.1!
            self.assertEqual(captured["flags"] & 0x00000008, 0)
            self.assertNotEqual(captured["flags"] & 0x08000000, 0)
            self.assertEqual(captured["env"]["DEPATCH_UPD_SRC"], str(src))
            self.assertEqual(captured["env"]["DEPATCH_UPD_DST"], str(dst))
            self.assertEqual(captured["env"]["DEPATCH_UPD_SYNC"], str(old_copy))

            if os.name == "nt":
                # Verify sync_desktop_shortcuts updates stale copies cleanly
                with (
                    mock.patch.object(update_utils, "_known_windows_install_copies", return_value=[str(old_copy)]),
                    mock.patch.object(update_utils.subprocess, "run", return_value=mock.MagicMock(returncode=0, stdout="1")),
                ):
                    res = update_utils.sync_desktop_shortcuts(str(src), create_if_missing=False, sync_copies=True)
                    self.assertTrue(res["ok"])
                    self.assertEqual(res["synced_copies"], 1)
                    self.assertEqual(old_copy.read_bytes(), b"NEW_VER_261")

    def test_v100_scan_cache_hit_and_invalidation(self):
        with tempfile.TemporaryDirectory() as tmp:
            fp = Path(tmp) / "sample.bin"
            fp.write_bytes(b"hello-world")
            calls = {"n": 0}

            def _scan(p):
                calls["n"] += 1
                return f"scan-{calls['n']}"

            engine.invalidate_scan_cache(str(fp))
            self.assertEqual(engine._cached_target_scan("test", str(fp), _scan), "scan-1")
            self.assertEqual(engine._cached_target_scan("test", str(fp), _scan), "scan-1")
            self.assertEqual(calls["n"], 1)

            engine.invalidate_scan_cache(str(fp))
            self.assertEqual(engine._cached_target_scan("test", str(fp), _scan), "scan-2")
            self.assertEqual(calls["n"], 2)

            fp.write_bytes(b"hello-world-modified-size")
            self.assertEqual(engine._cached_target_scan("test", str(fp), _scan), "scan-3")
            self.assertEqual(calls["n"], 3)

    def test_v100_full_uninstall_self_delete_and_execution(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            state_dir = root / ".depatch"
            state_dir.mkdir()
            (state_dir / "config.json").write_text("{}", encoding="utf-8")
            fake_sc = root / "DePatch.lnk"
            fake_sc.write_text("shortcut", encoding="utf-8")
            fake_bin = root / "DePatch_test.bin"
            fake_bin.write_bytes(b"bin")

            # Verify _spawn_windows_self_delete never uses DETACHED_PROCESS
            captured = {}

            def _fake_popen(cmd, **kw):
                captured["cmd"] = cmd
                captured["flags"] = kw.get("creationflags", 0)
                captured["env"] = kw.get("env", {})
                return mock.MagicMock()

            fake_plan = {
                "frozen": True,
                "current_exe": str(fake_bin),
                "shortcuts": [str(fake_sc)],
                "binaries": [str(fake_bin)],
                "dirs": [str(state_dir)],
            }
            with mock.patch.object(uninstall.subprocess, "Popen", side_effect=_fake_popen):
                uninstall._spawn_windows_self_delete(fake_plan)
            try:
                self.assertEqual(captured["flags"] & 0x00000008, 0)
                self.assertNotEqual(captured["flags"] & 0x08000000, 0)
                self.assertNotIn("-EncodedCommand", captured["cmd"])
                self.assertIn("-File", captured["cmd"])
                ps_text = Path(captured["cmd"][captured["cmd"].index("-File") + 1]).read_text(encoding="utf-8")
                self.assertNotIn("Add-Type", ps_text)
                self.assertIn(str(fake_bin), captured["env"]["DEPATCH_UNINST_FILES"])
                self.assertIn(str(state_dir), captured["env"]["DEPATCH_UNINST_DIRS"])
            finally:
                try:
                    Path(captured["cmd"][captured["cmd"].index("-File") + 1]).unlink()
                except OSError:
                    pass

            # Verify full uninstall non-frozen flow removes shortcuts, state dir, and calls rollbacks when requested
            fake_targets = [{"id": "manager", "name": "Antigravity 2.0", "found": True, "has_backup": True}]
            non_frozen_plan = dict(fake_plan, frozen=False, current_exe="")
            with (
                mock.patch.object(uninstall, "discover_all", return_value=fake_targets),
                mock.patch.object(uninstall, "restore_target", return_value={"ok": True, "message": "restored"}) as mock_rt,
                mock.patch.object(uninstall, "has_dns_fix_backup", return_value=True),
                mock.patch.object(uninstall, "restore_network_dns", return_value={"ok": True, "message": "dns ok"}) as mock_rdns,
                mock.patch.object(uninstall, "uninstall_autostart", return_value={"ok": True, "message": "guard off"}) as mock_ug,
                mock.patch.object(uninstall, "collect_uninstall_paths", return_value=non_frozen_plan),
            ):
                res = uninstall.perform_full_uninstall(restore_targets=True, restore_dns=True)
            self.assertTrue(res["ok"])
            self.assertTrue(res["exit_required"])
            mock_rt.assert_called_once_with("manager")
            mock_rdns.assert_called_once()
            mock_ug.assert_called_once()
            self.assertFalse(fake_sc.exists())
            self.assertFalse(fake_bin.exists())
            self.assertFalse(state_dir.exists())

    def test_v100_guard_bg_monitor_and_gui_uninstall_dialog(self):
        import threading
        called = threading.Event()
        seen_kw = {}

        def _fake_watch(**kw):
            seen_kw.update(kw)
            called.set()
            return {"events": [], "auto_reported": False, "already_running": False}

        stop = threading.Event()
        with (
            mock.patch.object(diagnostics, "is_monitor_enabled", return_value=True),
            mock.patch.object(diagnostics, "watch_antigravity_session", side_effect=_fake_watch),
        ):
            t = guard._start_bg_log_monitor(stop)
            self.assertTrue(called.wait(timeout=3.0))
            stop.set()
            t.join(timeout=3.0)

        self.assertEqual(seen_kw.get("auto_report_errors"), False)
        self.assertEqual(seen_kw.get("use_lock"), True)
        self.assertEqual(seen_kw.get("quiet_lifecycle"), True)

        if gui_app.has_gui_support():
            dlg_checked = {}

            def _verify_uninstall_ui(win):
                info = win._open_uninstall_dialog(_modal=False)
                dlg = info["dialog"]
                dlg.update_idletasks()
                dlg_checked["title"] = dlg.title()
                dlg_checked["restore_default"] = bool(info["restore_targets_var"].get())
                dlg_checked["has_link"] = bool(win._link_uninstall.winfo_manager())
                dlg.destroy()

            with tempfile.TemporaryDirectory() as gui_tmp:
                with (
                    mock.patch.object(engine, "get_state_dir", return_value=gui_tmp),
                    mock.patch.object(gui_app, "get_state_dir", return_value=gui_tmp),
                ):
                    gui_app.run_gui(skip_update_check=True, _test_hook=_verify_uninstall_ui)
            self.assertIn("Удаление", dlg_checked["title"])
            self.assertFalse(dlg_checked["restore_default"])
            self.assertTrue(dlg_checked["has_link"])

    def test_v101_onboard_user_second_gate_and_clean_backup_preservation(self):
        # Gate 1 (hasValidAuth x64) + Gate 2 (OnboardUser error bypass x64) in one binary
        g1_orig = b"\x80\x78\x08\x00\x74\x41\x48\x8b\x54\x24\x70\x48\x89\x50\x60"
        g2_orig = b"\xbe\x09\x00\x00\x00\x45\x31\xc0\x45\x31\xc9\xe8\x99\xb5\xb7\xff\x48\x85\xdb\x75\x68\x48\x8b\x84\x24"
        blob = b"\x90" * 32 + g1_orig + b"\xcc" * 32 + g2_orig + b"\x90" * 32

        overall, p_kind, matches = mgr_patcher.resolve_manager_gates(blob)
        self.assertEqual(overall, "unpatched")
        self.assertEqual(p_kind, "unpatched")
        self.assertEqual(len(matches), 2)

        with tempfile.TemporaryDirectory() as tmp:
            bin_path = Path(tmp) / "language_server.exe"
            bak_path = Path(tmp) / ("language_server.exe" + mgr_patcher.BAK_EXT)
            bin_path.write_bytes(blob)

            # Simulate upgrading from v1.0.0 (Gate 1 already patched, original clean backup exists)
            bak_path.write_bytes(blob)
            g1_patched = b"\xc6\x40\x08\x01\x90\x90\x48\x8b\x54\x24\x70\x48\x89\x50\x60"
            partially_patched = b"\x90" * 32 + g1_patched + b"\xcc" * 32 + g2_orig + b"\x90" * 32
            bin_path.write_bytes(partially_patched)

            # get_status must report unpatched so Update Guard / GUI applies Gate 2 automatically
            st, _ = mgr_patcher.get_status(str(bin_path))
            self.assertEqual(st, "unpatched")

            res = engine._patch_manager_core(str(bin_path), force=False, auto_close=False)
            self.assertTrue(res["ok"])
            self.assertTrue(res["changed"])
            self.assertIn("onboardUser bypass", res["message"])

            # After patching, both gates are patched and original clean backup was NOT overwritten!
            st_after, _ = mgr_patcher.get_status(str(bin_path))
            self.assertEqual(st_after, "patched")
            self.assertEqual(bak_path.read_bytes(), blob)

            # Idempotent repeat call does nothing
            res2 = engine._patch_manager_core(str(bin_path), force=False, auto_close=False)
            self.assertTrue(res2["ok"])
            self.assertFalse(res2["changed"])

        # Diagnostic classifier recognizes UNSUPPORTED_LOCATION on onboardUser
        ev = diagnostics.classify_live_log_line(
            "LS",
            "E1204 01:13:46.000 1 a.go:1] API Error: Your current account is not eligible for Gemini Code Assist for individuals. Reason:UNSUPPORTED_LOCATION",
        )
        self.assertEqual(ev["kind"], "error")
        self.assertIn("региону", ev["title"].lower())

    def test_binary_layout_pe_elf_macho_and_fast_anchor(self):
        import struct
        from patcher.utils import binary as bin_utils

        # 1. Anchor extraction on real gates
        self.assertEqual(mgr_patcher.MANAGER_GATE_X64.sig_anchor, b"\x80\x78\x08\x00\x74")
        self.assertEqual(mgr_patcher.MANAGER_GATE_X64.patched_anchor, b"\xc6\x40\x08\x01\x90\x90\x48\x8b")
        self.assertEqual(mgr_patcher.ONBOARD_GATE_X64.sig_anchor, b"\xbe\x09\x00\x00\x00\x45\x31\xc0\x45\x31\xc9\xe8")

        # 2. Synthetic PE64 with .text (exec) and .rdata (non-exec):
        # duplicate signature in .rdata MUST NOT cause non-unique collision because only .text is scanned!
        g1_orig = b"\x80\x78\x08\x00\x74\x41\x48\x8b\x54\x24\x70\x48\x89\x50\x60"
        pe = bytearray(0x600)
        pe[0:2] = b"MZ"
        struct.pack_into("<I", pe, 0x3C, 0x80)
        # COFF header at 0x80: PE\0\0, Machine=0x8664 (x64), NumSections=2, OptHdrSize=0
        struct.pack_into("<4sHHIIIHH", pe, 0x80, b"PE\x00\x00", 0x8664, 2, 0, 0, 0, 0, 0)
        sec_off = 0x80 + 24
        # sec[0] .text: raw_off=0x200, raw_sz=0x200, IMAGE_SCN_MEM_EXECUTE=0x20000000
        struct.pack_into("<8sIIIIIIHHI", pe, sec_off, b".text\x00\x00\x00", 0x200, 0x1000, 0x200, 0x200, 0, 0, 0, 0, 0x60000020)
        # sec[1] .rdata: raw_off=0x400, raw_sz=0x200, non-exec
        struct.pack_into("<8sIIIIIIHHI", pe, sec_off + 40, b".rdata\x00\x00", 0x200, 0x2000, 0x200, 0x400, 0, 0, 0, 0, 0x40000040)
        pe[0x220 : 0x220 + len(g1_orig)] = g1_orig
        pe[0x420 : 0x420 + len(g1_orig)] = g1_orig  # noise copy inside .rdata

        layout = bin_utils.inspect_binary_layout(bytes(pe))
        self.assertEqual(layout["format"], "pe")
        self.assertEqual(layout["arch"], "x64")
        self.assertEqual(layout["code_ranges"], [(0x200, 0x400)])
        self.assertEqual(layout["rodata_ranges"], [(0x400, 0x600)])

        overall, p_kind, matches = mgr_patcher.resolve_manager_gates(bytes(pe))
        self.assertEqual(overall, "unpatched")
        self.assertEqual(p_kind, "unpatched")
        self.assertEqual(matches[0][1], 0x220)

        # 3. Synthetic ELF64 ARM64
        elf = bytearray(0x200)
        elf[0:4] = b"\x7fELF"
        elf[4] = 2  # 64-bit
        elf[5] = 1  # LE
        struct.pack_into("<H", elf, 18, 183)  # EM_AARCH64
        elf_layout = bin_utils.inspect_binary_layout(bytes(elf))
        self.assertEqual(elf_layout["format"], "elf")
        self.assertEqual(elf_layout["arch"], "arm64")

        # 4. Synthetic Mach-O 64-bit ARM64
        macho = bytearray(0x100)
        struct.pack_into("<IIIII", macho, 0, 0xFEEDFACF, 0x0100000C, 0, 2, 0)
        macho_layout = bin_utils.inspect_binary_layout(bytes(macho))
        self.assertEqual(macho_layout["format"], "macho")
        self.assertEqual(macho_layout["arch"], "arm64")

    def test_verified_disk_scan_cache_and_tamper_detection(self):
        g1_orig = b"\x80\x78\x08\x00\x74\x41\x48\x8b\x54\x24\x70\x48\x89\x50\x60"
        g1_pat = b"\xc6\x40\x08\x01\x90\x90\x48\x8b\x54\x24\x70\x48\x89\x50\x60"
        g2_orig = b"\xbe\x09\x00\x00\x00\x45\x31\xc0\x45\x31\xc9\xe8\x99\xb5\xb7\xff\x48\x85\xdb\x75\x68\x48\x8b\x84\x24"
        g2_pat = b"\xbe\x09\x00\x00\x00\x45\x31\xc0\x45\x31\xc9\xe8\x99\xb5\xb7\xff\x48\x85\xdb\x90\x90\x48\x8b\x84\x24"
        blob_orig = b"\x90" * 32 + g1_orig + b"\xcc" * 32 + g2_orig + b"\x90" * 32
        blob_pat = b"\x90" * 32 + g1_pat + b"\xcc" * 32 + g2_pat + b"\x90" * 32

        with tempfile.TemporaryDirectory() as tmp:
            state_dir = Path(tmp) / "state"
            state_dir.mkdir()
            bin_path = Path(tmp) / "language_server.exe"
            bin_path.write_bytes(blob_orig)

            with mock.patch.object(engine, "get_state_dir", return_value=str(state_dir)):
                engine.invalidate_scan_cache()
                # Cold scan populates scan_cache.json with both gate hints
                st1, desc1 = engine._scan_manager_fast(str(bin_path))
                self.assertEqual(st1, "unpatched")
                self.assertIn("hasValidAuth=true (x64)", desc1)
                self.assertIn("onboardUser bypass (x64)", desc1)
                self.assertTrue((state_dir / "scan_cache.json").is_file())

                # Simulated cold restart: full scan MUST NOT run when disk hints verify cleanly!
                with mock.patch.object(
                    engine, "get_mgr_detailed_status", side_effect=AssertionError("full scan should not run on cache hit")
                ):
                    st2, desc2 = engine._scan_manager_fast(str(bin_path))
                self.assertEqual(st2, "unpatched")
                self.assertEqual(desc2, desc1)

                # Even if file bytes change in-place with identical size & forced identical mtime,
                # byte verification detects the change immediately!
                orig_st = os.stat(bin_path)
                bin_path.write_bytes(blob_pat)
                os.utime(bin_path, ns=(orig_st.st_atime_ns, orig_st.st_mtime_ns))
                st3, desc3 = engine._scan_manager_fast(str(bin_path))
                self.assertEqual(st3, "patched")
                self.assertIn("onboardUser bypass (x64)", desc3)

    def test_cleanup_legacy_traces_and_loopback_hijack_conflict(self):
        from patcher.core import cleanup as cleanup_mod

        # 1. Loopback hijack (e.g. 127.65.71.1 / 127.65.71.2 from old local proxy patcher)
        def _fake_loopback_gai(host, port, type=0):
            if host == "cloudcode-pa.googleapis.com":
                return [(0, 0, 0, "", ("127.65.71.1", 443))]
            if host == "daily-cloudcode-pa.googleapis.com":
                return [(0, 0, 0, "", ("127.65.71.2", 443))]
            return [(0, 0, 0, "", ("172.217.116.4", 443))]

        class _OkSock:
            def __enter__(self):
                return self
            def __exit__(self, *a):
                return False

        with (
            mock.patch.object(engine.socket, "getaddrinfo", side_effect=_fake_loopback_gai),
            mock.patch.object(engine.socket, "create_connection", return_value=_OkSock()),
            mock.patch.object(engine, "_inspect_hosts_file_overrides", return_value=["127.65.71.1 cloudcode-pa.googleapis.com"]),
            mock.patch.object(engine, "_get_system_dns_servers", return_value=["1.1.1.1"]),
        ):
            net = engine.check_network_diagnostics(timeout=1.0)
        self.assertFalse(net["ok"])
        self.assertEqual(len(net["loopback_hijack"]), 2)
        self.assertIn("127.65.71.1", net["message"])

        probs = diagnostics.classify_problems(
            targets=[], network_res=net, ag2_stages=[], ide_stages=[], recent_errors=[]
        )
        self.assertIn("LOOPBACK_PROXY_CONFLICT", {p["code"] for p in probs})

        # 2. Legacy traces scan & safe cleanup preserves DePatch working backups (.agybak)
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            home = root / "home"
            state_dir = home / ".depatch"
            state_dir.mkdir(parents=True)
            (state_dir / "stale.tmp").write_text("x", encoding="utf-8")

            legacy_dir = home / ".openagpatcher"
            legacy_dir.mkdir(parents=True)
            (legacy_dir / "config.json").write_text("{}", encoding="utf-8")

            desktop = home / "Desktop"
            desktop.mkdir(parents=True)
            legacy_lnk = desktop / "OpenAGPatcher.lnk"
            legacy_lnk.write_bytes(b"LNK")

            app_dir = root / "antigravity" / "bin"
            app_dir.mkdir(parents=True)
            target_bin = app_dir / "language_server.exe"
            depatch_bak = app_dir / "language_server.exe.agybak"
            orphan_swap = app_dir / "language_server.exe.depatch_old.123"
            orphan_old = app_dir / "language_server.exe.old.99"
            legacy_bak = app_dir / "language_server.exe.openagbak"
            for f in (target_bin, depatch_bak, orphan_swap, orphan_old, legacy_bak):
                f.write_bytes(b"data")

            hosts_f = root / "hosts"
            hosts_bak = state_dir / "hosts.depatch.bak"
            hosts_f.write_text(
                "127.0.0.1 localhost\n"
                "127.65.71.1 cloudcode-pa.googleapis.com\n"
                "127.65.71.2 daily-cloudcode-pa.googleapis.com\n",
                encoding="utf-8",
            )

            with (
                mock.patch.object(cleanup_mod, "_real_home", return_value=str(home)),
                mock.patch.object(cleanup_mod, "get_state_dir", return_value=str(state_dir)),
                mock.patch.object(cleanup_mod, "_flush_dns_cache", return_value=True),
                mock.patch.dict(os.environ, {"LOCALAPPDATA": str(root / "localapp"), "APPDATA": str(root / "appdata")}),
            ):
                scanned = cleanup_mod.scan_legacy_traces(
                    target_paths=[str(target_bin)], check_tasks=False, hosts_path=str(hosts_f)
                )
                self.assertEqual(len(scanned["loopback_hosts"]), 2)
                self.assertGreaterEqual(scanned["total"], 5)

                res = cleanup_mod.cleanup_legacy_traces(
                    target_paths=[str(target_bin)],
                    remove_legacy_dirs=True,
                    kill_legacy_processes=False,
                    remove_legacy_autostart=True,
                    clean_loopback_hosts=True,
                    hosts_path=str(hosts_f),
                    hosts_backup_path=str(hosts_bak),
                )

            self.assertTrue(res["ok"])
            self.assertFalse(legacy_dir.exists())
            self.assertFalse(orphan_swap.exists())
            self.assertFalse(orphan_old.exists())
            self.assertFalse(legacy_bak.exists())
            self.assertFalse((state_dir / "stale.tmp").exists())
            # DePatch's own target and working .agybak backup MUST survive untouched
            self.assertTrue(target_bin.exists())
            self.assertTrue(depatch_bak.exists())
            self.assertTrue(hosts_bak.is_file())
            self.assertIn("# [DePatch] 127.65.71.1 cloudcode-pa.googleapis.com", hosts_f.read_text(encoding="utf-8"))

    def test_update_redirect_fallback_and_single_instance_lock(self):
        from patcher.utils.admin import acquire_single_instance_lock, release_single_instance_lock

        # 1. GitHub API 403 rate-limit fallback via /releases/latest redirect
        class _FakeRedirectResp:
            def geturl(self):
                return "https://github.com/Ivan0967pro/DePatch/releases/tag/v1.0.2"
            def __enter__(self):
                return self
            def __exit__(self, *a):
                return False

        def _fake_urlopen(req, timeout=5):
            if "api.github.com" in req.full_url:
                raise update_utils.urllib.error.URLError("HTTP 403 rate limit")
            return _FakeRedirectResp()

        with mock.patch.object(update_utils.urllib.request, "urlopen", side_effect=_fake_urlopen):
            rel = update_utils._fetch_latest_release_info(timeout=2)
        self.assertIsNotNone(rel)
        self.assertEqual(rel["tag"], "v1.0.2")
        self.assertTrue(any(a["name"] == "SHA256SUMS.txt" for a in rel["assets"]))

        # 2. _spawn_windows_self_replace avoids slow C# Add-Type and sets DEPATCH_RELAUNCH=1
        with tempfile.TemporaryDirectory() as tmp:
            src = Path(tmp) / "DePatch.exe.update_new"
            dst = Path(tmp) / "DePatch.exe"
            src.write_bytes(b"N")
            dst.write_bytes(b"O")
            captured = {}

            def _fake_popen(cmd, **kw):
                captured["cmd"] = cmd
                return mock.MagicMock()

            with (
                mock.patch.object(update_utils, "_known_windows_install_copies", return_value=[]),
                mock.patch.object(update_utils.subprocess, "Popen", side_effect=_fake_popen),
            ):
                update_utils._spawn_windows_self_replace(str(src), str(dst))
            self.assertNotIn("-EncodedCommand", captured["cmd"])
            ps_file = Path(captured["cmd"][captured["cmd"].index("-File") + 1])
            try:
                ps_decoded = ps_file.read_text(encoding="utf-8")
                self.assertNotIn("Add-Type", ps_decoded)
                self.assertIn("DEPATCH_RELAUNCH", ps_decoded)
            finally:
                try:
                    ps_file.unlink()
                except OSError:
                    pass

        # 3. Single-instance lock blocks duplicates cleanly
        lock_name = f"DePatch_UnitTest_{os.getpid()}"
        self.assertTrue(acquire_single_instance_lock(lock_name, wait_sec=0.0))
        # Calling again in a fresh tracking slot simulates another instance holding the OS lock
        from patcher.utils import admin as admin_mod
        saved = admin_mod._INSTANCE_LOCKS.pop(lock_name)
        try:
            self.assertFalse(acquire_single_instance_lock(lock_name, wait_sec=0.0))
        finally:
            admin_mod._INSTANCE_LOCKS[lock_name] = saved
            release_single_instance_lock(lock_name)
        self.assertTrue(acquire_single_instance_lock(lock_name, wait_sec=0.0))
        release_single_instance_lock(lock_name)


class TestIdeV28AndUnifiedAgyV103(unittest.TestCase):
    def test_closure_minified_v112_extension_js_patch_and_idempotency(self):
        minified = (
            'async function td(a){let m=a.outputChannel,Yc="1.12.0";'
            'm.appendLine(`[INSTALL] Initializing update check. Platform: ${process.platform}-${process.arch}, Extension Version: ${Yc}`);'
            'let pj=Eb&&Zc&&!a&&!Kl;return ta;}'
            'class Srv{async spawnAndWaitForPort(a){return a.binaryPath;}}'
        )
        self.assertFalse(vs_patcher.is_already_patched(minified))
        out1, s1 = vs_patcher._apply_part1(minified)
        out2, s2 = vs_patcher._apply_part2(out1)
        self.assertEqual((s1, s2), ("applied", "already"))
        self.assertIn(vs_patcher.V3_MARKER, out2)
        self.assertIn(vs_patcher.V3_SPAWN_MARKER, out2)
        self.assertIn('m.appendLine("[INSTALL] Existing binary found at "+__p+', out2)
        self.assertTrue(vs_patcher.is_already_patched(out2))

        out3, s1b = vs_patcher._apply_part1(out2)
        out4, s2b = vs_patcher._apply_part2(out3)
        self.assertEqual((s1b, s2b), ("already", "already"))
        self.assertEqual(out4, out2)

        # Legacy V2_MARKER (exact real brace structure) must be stripped cleanly without corrupting clean .vscodebak
        v2_legacy = (
            'async function td(a){let m=a.outputChannel;'
            'm.appendLine(`[INSTALL] Initializing update check.`);'
            '/*DEPATCH_VSCODE_V2*/{const __fs=require("fs");for(const __n of["agy"]){const __p=__n;try{if(__fs.existsSync(__p)){return __p;}}catch{}}}'
            'return ta;}'
            'class Srv{async spawnAndWaitForPort(a){return a.binaryPath;}}'
        )
        self.assertFalse(vs_patcher.is_already_patched(v2_legacy))
        self.assertNotIn(vs_patcher.LEGACY_V2_MARKER, vs_patcher.strip_legacy_depatch_markers(v2_legacy))
        with tempfile.TemporaryDirectory() as tmp:
            ext_p = Path(tmp) / "extension.js"
            bak_p = Path(tmp) / "extension.js.vscodebak"
            bak_p.write_text(minified, encoding="utf-8")
            ext_p.write_text(v2_legacy, encoding="utf-8")
            res = engine._patch_extension_js_file(str(ext_p))
            self.assertTrue(res["ok"])
            self.assertTrue(res["changed"])
            updated = ext_p.read_text(encoding="utf-8")
            self.assertIn(vs_patcher.V3_MARKER, updated)
            self.assertIn(vs_patcher.V3_SPAWN_MARKER, updated)
            self.assertNotIn(vs_patcher.LEGACY_V2_MARKER, updated)
            # Clean original backup MUST remain untouched!
            self.assertEqual(bak_p.read_text(encoding="utf-8"), minified)

    def test_unified_agy_binary_requires_both_cli_and_hub_gates(self):
        cli_unpatched = b"\x48\x85\xc0\x0f\x84\x11\x22\x33\x44\x80\x78\x08\x00\x0f\x85\x55\x66\x77\x88"
        cli_patched = b"\x48\x85\xc0\x0f\x84\x11\x22\x33\x44\x48\x85\xc0\x90\x0f\x85\x55\x66\x77\x88"
        mgr_unpatched = b"\x80\x78\x08\x00\x74\x12\x48\x8b\x44\x24\x18\x48\x89\x44\x60"
        onb_unpatched = b"\xbe\x09\x00\x00\x00\x45\x31\xc0\x45\x31\xc9\xe8\x11\x22\x33\x44\x48\x85\xdb\x75\x10\x48\x8b\x44\x24\x20"

        with tempfile.TemporaryDirectory() as tmp:
            bin_path = Path(tmp) / ("agy.exe" if os.name == "nt" else "agy")
            # Simulate old v1.0.2 half-patched binary: CLI_GATE patched, but --hub gates still unpatched
            half_blob = b"\x90" * 64 + cli_patched + b"\x90" * 64 + mgr_unpatched + b"\x90" * 64 + onb_unpatched + b"\x90" * 64
            bin_path.write_bytes(half_blob)

            self.assertEqual(agy_patcher.get_status(str(bin_path))[0], "unpatched")
            res = engine._patch_agy_core(str(bin_path), force=False, auto_close=False, copy_user_bin=False)
            self.assertTrue(res["ok"])
            self.assertTrue(res["changed"])
            self.assertEqual(agy_patcher.get_status(str(bin_path))[0], "patched")

            overall, desc, hints = agy_patcher.get_detailed_status(str(bin_path))
            self.assertEqual(overall, "patched")
            self.assertIn("hasValidAuth=true", desc)
            self.assertIn("onboardUser bypass", desc)
            self.assertEqual(len(hints), 3)
            verified = agy_patcher.verify_agy_gate_hints(str(bin_path), hints)
            self.assertIsNotNone(verified)
            self.assertEqual(verified[0], "patched")

            # Also confirm fresh all-unpatched binary patches all 3 gates in one pass
            fresh_path = Path(tmp) / ("agy_fresh.exe" if os.name == "nt" else "agy_fresh")
            fresh_path.write_bytes(b"\x90" * 64 + cli_unpatched + b"\x90" * 64 + mgr_unpatched + b"\x90" * 64 + onb_unpatched + b"\x90" * 64)
            res2 = engine._patch_agy_core(str(fresh_path), force=False, auto_close=False, copy_user_bin=False)
            self.assertTrue(res2["ok"])
            self.assertEqual(len(res2["details"]), 3)
            self.assertEqual(agy_patcher.get_status(str(fresh_path))[0], "patched")

    def test_ide_v28_companions_staged_update_and_restore(self):
        cli_unp = b"\x48\x85\xc0\x0f\x84\x11\x22\x33\x44\x80\x78\x08\x00\x0f\x85\x55\x66\x77\x88"
        mgr_unp = b"\x80\x78\x08\x00\x74\x12\x48\x8b\x44\x24\x18\x48\x89\x44\x60"
        onb_unp = b"\xbe\x09\x00\x00\x00\x45\x31\xc0\x45\x31\xc9\xe8\x11\x22\x33\x44\x48\x85\xdb\x75\x10\x48\x8b\x44\x24\x20"
        ext_js_sample = (
            'async function td(a){let m=a.outputChannel,Yc="1.12.0";'
            'm.appendLine(`[INSTALL] Initializing update check. Platform: ${process.platform}-${process.arch}, Extension Version: ${Yc}`);'
            'return ta;}'
        )
        main_js_unp = "function f(){if(this._cloudCodeMainService.resetIsTierGCPTos(),this._productService.isGoogleInternal){return 1;}}"
        main_js_patched = "function f(){if(this._cloudCodeMainService.resetIsTierGCPTos(),true){return 1;}}"

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "Antigravity IDE"
            app_dir = root / "resources" / "app"
            staged_app = root / "_" / "resources" / "app"
            (app_dir / "out").mkdir(parents=True)
            (app_dir / "extensions" / "agy" / "vscode").mkdir(parents=True)
            (staged_app / "out").mkdir(parents=True)
            (staged_app / "extensions" / "agy" / "vscode").mkdir(parents=True)

            main_js = app_dir / "out" / "main.js"
            # Simulate main.js already patched, while extensions/agy, staged v2.9.0 and agy.exe are unpatched
            main_js.write_text(main_js_patched, encoding="utf-8")
            (app_dir / "out" / "main.js.bak").write_text(main_js_unp, encoding="utf-8")
            (app_dir / "product.json").write_text('{"ideVersion":"2.8.0"}', encoding="utf-8")
            builtin_ext = app_dir / "extensions" / "agy" / "vscode" / "extension.js"
            builtin_ext.write_text(ext_js_sample, encoding="utf-8")

            staged_main = staged_app / "out" / "main.js"
            staged_main.write_text(main_js_unp, encoding="utf-8")
            staged_ext = staged_app / "extensions" / "agy" / "vscode" / "extension.js"
            staged_ext.write_text(ext_js_sample, encoding="utf-8")

            gemini_agy = Path(tmp) / ("agy.exe" if os.name == "nt" else "agy")
            gemini_agy.write_bytes(b"\x90" * 32 + cli_unp + b"\x90" * 32 + mgr_unp + b"\x90" * 32 + onb_unp + b"\x90" * 32)

            comp = ide_discovery.find_ide_companion_files(str(main_js))
            self.assertEqual(comp["builtin_agy_js"], str(builtin_ext))
            self.assertEqual(comp["staged_main_js"], str(staged_main))
            self.assertEqual(comp["staged_agy_js"], str(staged_ext))
            self.assertEqual(ide_discovery._read_product_ide_version(str(main_js)), "2.8.0")

            with (
                mock.patch.object(engine, "find_gemini_antigravity_binary", return_value=str(gemini_agy)),
                mock.patch.object(engine, "_ide_cache_dirs", return_value=[]),
                mock.patch.object(engine, "get_protected_targets", return_value=[]),
            ):
                res = engine._patch_ide_core(str(main_js), force=False, auto_close=False)
                self.assertTrue(res["ok"])
                self.assertTrue(res["changed"])
                self.assertEqual(res["status"], "patched")
                self.assertTrue(vs_patcher.is_already_patched(builtin_ext.read_text(encoding="utf-8")))
                self.assertTrue(ide_patcher.is_already_patched(staged_main.read_text(encoding="utf-8")))
                self.assertTrue(vs_patcher.is_already_patched(staged_ext.read_text(encoding="utf-8")))
                self.assertEqual(agy_patcher.get_status(str(gemini_agy))[0], "patched")

                rest_msgs = engine._restore_ide_companions(str(main_js))
                self.assertTrue(len(rest_msgs) >= 3)
                self.assertFalse(vs_patcher.is_already_patched(builtin_ext.read_text(encoding="utf-8")))
                self.assertFalse(ide_patcher.is_already_patched(staged_main.read_text(encoding="utf-8")))
                self.assertEqual(agy_patcher.get_status(str(gemini_agy))[0], "unpatched")

            # Also confirm IDE patches cleanly WITHOUT ~/.gemini/bin/agy on disk (no unsolicited download)
            with (
                mock.patch.object(engine, "find_gemini_antigravity_binary", return_value=""),
                mock.patch.object(engine, "_ide_cache_dirs", return_value=[]),
            ):
                res_no_agy = engine._patch_ide_core(str(main_js), force=False, auto_close=False)
                self.assertTrue(res_no_agy["ok"])
                self.assertEqual(res_no_agy["status"], "patched")

            # And standalone Antigravity CLI discovery must NEVER report ~/.gemini/bin/agy
            from patcher.agy import discovery as agy_disc
            with tempfile.TemporaryDirectory() as fake_home:
                gem_bin = Path(fake_home) / ".gemini" / "bin"
                gem_bin.mkdir(parents=True)
                (gem_bin / ("agy.exe" if os.name == "nt" else "agy")).write_bytes(b"stub")
                with (
                    mock.patch.object(agy_disc, "_user_home", return_value=fake_home),
                    mock.patch.object(agy_disc.shutil, "which", return_value=None),
                    mock.patch.object(agy_disc, "_win_candidate_dirs", return_value=[]),
                    mock.patch.object(agy_disc, "_posix_candidate_dirs", return_value=[]),
                ):
                    self.assertEqual(agy_disc.find_agy_binary(), "")

    def test_remote_ssh_server_extension_discovery(self):
        with tempfile.TemporaryDirectory() as tmp:
            home = Path(tmp)
            srv_ext = home / ".antigravity-ide-server" / "bin" / "2.8.0-abc123" / "extensions" / "agy" / "vscode" / "extension.js"
            srv_ext.parent.mkdir(parents=True)
            srv_ext.write_text("console.log('remote');", encoding="utf-8")

            with (
                mock.patch.object(vs_discovery, "_user_home", return_value=str(home)),
                mock.patch.object(vs_discovery, "_extension_roots", return_value=[]),
            ):
                found_all = vs_discovery.find_all_extension_js()
                self.assertEqual(found_all, [str(srv_ext)])
                self.assertEqual(vs_discovery.find_extension_js(), str(srv_ext))

    def test_diagnostics_skips_empty_ide_session_ignores_exit0_and_detects_ssh_remote(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            ide_logs = root / "ide" / "logs"
            real_sess = ide_logs / "20261204T213746"
            empty_sess = ide_logs / "20261204T213848"
            (real_sess / "window1" / "exthost").mkdir(parents=True)
            empty_sess.mkdir(parents=True)

            (real_sess / "auth.log").write_text(
                "2026-12-04 21:37:46.994 [info] [Auth] Auth state changed to: validatingLogin\n"
                "2026-12-04 21:37:50.503 [info] [Auth] Auth state changed to: signedIn\n",
                encoding="utf-8",
            )
            (real_sess / "main.log").write_text(
                "2026-12-04 21:37:46.971 [info] [BrowserOnboardingClientServer] Browser onboarding server started on http://localhost:59049\n"
                "2026-12-04 21:37:53.439 [info] Extension host with pid 21028 exited with code: 0, signal: unknown.\n"
                "2026-12-04 21:39:42.699 [info] update#setState ready\n",
                encoding="utf-8",
            )
            (real_sess / "window1" / "renderer.log").write_text(
                "2026-12-04 21:38:17.220 [error] at /root/.antigravity-ide-server/bin/2.8.0-abc/extensions/agy/vscode/extension.js:1:1\n",
                encoding="utf-8",
            )
            (real_sess / "window1" / "exthost" / "exthost.log").write_text(
                "2026-12-04 21:37:54.576 [info] [resolveAuthority(ssh-remote,1)][0ms] activating resolver\n",
                encoding="utf-8",
            )

            roots = {"ag2": str(root / "ag2"), "ide": str(root / "ide"), "gemini": str(root / "gemini")}
            sources = diagnostics.discover_antigravity_log_sources(roots=roots)
            self.assertEqual(Path(sources["ide_session_dir"]).name, "20261204T213746")
            self.assertTrue(sources["ide_renderer"].endswith("renderer.log"))
            self.assertTrue(sources["ide_exthost"].endswith("exthost.log"))

            # Benign exit code 0 must not trigger error; non-zero exit code must
            self.assertIsNone(
                diagnostics.classify_live_log_line(
                    "IDE/main",
                    "2026-12-04 21:37:35.064 [info] Extension host with pid 23488 exited with code: 0, signal: unknown.",
                )
            )
            nonzero = diagnostics.classify_live_log_line(
                "AG2",
                "[2026-12-04 21:37:35.064] [info] Language server crashed: exited with code 1",
            )
            self.assertIsNotNone(nonzero)
            self.assertEqual(nonzero["kind"], "error")

            fake_targets = [
                {"id": "ide", "name": "Antigravity IDE", "found": True, "status": "patched", "version": "2.8.0", "size_human": "12 MB", "has_backup": True, "path": "main.js"},
            ]
            with (
                mock.patch.object(diagnostics, "get_autostart_status", return_value={"enabled": True, "method": "test"}),
                mock.patch.object(diagnostics, "get_protected_targets", return_value=["ide"]),
                mock.patch.object(diagnostics, "_list_running_antigravity_processes", return_value={}),
                mock.patch.object(diagnostics, "read_guard_logs", return_value=[]),
                mock.patch.object(diagnostics, "read_session_trace", return_value=[]),
            ):
                analysis = diagnostics.analyze_antigravity_launch(roots=roots, targets=fake_targets, check_network=False)

            codes = [p["code"] for p in analysis["problems"]]
            self.assertIn("IDE_SSH_REMOTE_SESSION", codes)
            stage_ids = [s["id"] for s in analysis["ide_stages"]]
            self.assertIn("ide_ssh_remote", stage_ids)
            self.assertIn("ide_updater", stage_ids)

    def test_locksafe_copy_sync_and_guard_downgrade_protection(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            src = root / "DePatch_Windows_x64 (1).exe"
            dst = root / "DePatch_Windows_x64.exe"
            src.write_bytes(b"NEW_VERSION_PAYLOAD")
            dst.write_bytes(b"OLD_VERSION")

            # Normal lock-safe replace works cleanly
            self.assertTrue(update_utils._replace_windows_file_locksafe(str(src), str(dst)))
            self.assertEqual(dst.read_bytes(), b"NEW_VERSION_PAYLOAD")

            # Simulated WinError 32 on os.replace triggers rename-aside fallback
            dst.write_bytes(b"LOCKED_OLD")
            real_replace = os.replace
            calls = {"n": 0}

            def _flaky_replace(a, b):
                calls["n"] += 1
                if calls["n"] == 1:
                    raise PermissionError("locked by running --guard")
                return real_replace(a, b)

            with mock.patch.object(update_utils.os, "replace", side_effect=_flaky_replace):
                self.assertTrue(update_utils._replace_windows_file_locksafe(str(src), str(dst)))
            self.assertEqual(dst.read_bytes(), b"NEW_VERSION_PAYLOAD")
            self.assertEqual(calls["n"], 2)

            # _known_windows_install_copies finds canonical DePatch_Windows_x64.exe even if run as "(1).exe"
            if os.name == "nt":
                with mock.patch.object(update_utils, "_known_windows_install_dirs", return_value=[str(root)]):
                    copies = update_utils._known_windows_install_copies("DePatch_Windows_x64 (1).exe", exclude_path=str(src))
                    self.assertIn(str(dst), copies)

        # Older binary must never downgrade a newer installed Update Guard
        with (
            mock.patch.object(guard, "load_config", return_value={"guard_opt_out": False, "guard_version": "9.9.9"}),
            mock.patch.object(guard, "ensure_protected_targets_initialized", return_value=[]),
            mock.patch.object(guard, "get_autostart_status", return_value={"enabled": True, "method": "test"}),
            mock.patch.object(guard, "install_autostart") as mock_inst,
        ):
            res = guard.ensure_guard_enabled_by_default()
            self.assertFalse(res["auto_installed"])
            mock_inst.assert_not_called()

    def test_remote_ssh_wsl_bootstrap_patch_and_restore(self):
        sample_ssh = (
            'const s = `\\n# Server installation script\\n'
            'if [[ ! -f $SERVER_SCRIPT ]]; then\\n\\techo install\\n'
            'else\\n\\techo "Server script already installed in $SERVER_SCRIPT"\\nfi\\n\\n'
            '# Try to find if server is already running\\n'
            'echo done\\n`;'
        )
        self.assertTrue(vs_patcher.can_patch_remote_bootstrap_js(sample_ssh))
        self.assertFalse(vs_patcher.is_remote_bootstrap_patched(sample_ssh))

        patched, st = vs_patcher.patch_remote_bootstrap_js(sample_ssh)
        self.assertEqual(st, "applied")
        self.assertTrue(vs_patcher.is_remote_bootstrap_patched(patched))
        self.assertIn("# DEPATCH_REMOTE_V3", patched)
        self.assertIn("# END_DEPATCH_REMOTE_V3", patched)

        # Idempotent repeat
        patched2, st2 = vs_patcher.patch_remote_bootstrap_js(patched)
        self.assertEqual(st2, "already")
        self.assertEqual(patched2, patched)

        # Companion discovery includes SSH & WSL remote extensions and restores cleanly
        main_unp = "function f(){if(this._cloudCodeMainService.resetIsTierGCPTos(),this._productService.isGoogleInternal){return 1;}}"
        ext_sample = (
            'async function td(a){let m=a.outputChannel;'
            'm.appendLine(`[INSTALL] Initializing update check.`);return a;}'
            'class Srv{async spawnAndWaitForPort(a){return a.binaryPath;}}'
        )
        with tempfile.TemporaryDirectory() as tmp:
            app_dir = Path(tmp) / "Antigravity IDE" / "resources" / "app"
            (app_dir / "out").mkdir(parents=True)
            (app_dir / "extensions" / "agy" / "vscode").mkdir(parents=True)
            (app_dir / "extensions" / "antigravity-remote-openssh" / "dist").mkdir(parents=True)
            (app_dir / "extensions" / "antigravity-remote-wsl" / "dist").mkdir(parents=True)

            main_js = app_dir / "out" / "main.js"
            agy_js = app_dir / "extensions" / "agy" / "vscode" / "extension.js"
            ssh_js = app_dir / "extensions" / "antigravity-remote-openssh" / "dist" / "extension.js"
            wsl_js = app_dir / "extensions" / "antigravity-remote-wsl" / "dist" / "extension.js"
            main_js.write_text(main_unp, encoding="utf-8")
            agy_js.write_text(ext_sample, encoding="utf-8")
            ssh_js.write_text(sample_ssh, encoding="utf-8")
            wsl_js.write_text(sample_ssh, encoding="utf-8")

            comp = ide_discovery.find_ide_companion_files(str(main_js))
            self.assertEqual(comp["builtin_openssh_js"], str(ssh_js))
            self.assertEqual(comp["builtin_wsl_js"], str(wsl_js))

            with (
                mock.patch.object(engine, "find_gemini_antigravity_binary", return_value=""),
                mock.patch.object(engine, "_ide_cache_dirs", return_value=[]),
                mock.patch.object(engine, "get_protected_targets", return_value=[]),
            ):
                res = engine._patch_ide_core(str(main_js), force=False, auto_close=False)
                self.assertTrue(res["ok"])
                self.assertIn("SSH/WSL Remote", res["message"])
                self.assertTrue(vs_patcher.is_remote_bootstrap_patched(ssh_js.read_text(encoding="utf-8")))
                self.assertTrue(vs_patcher.is_remote_bootstrap_patched(wsl_js.read_text(encoding="utf-8")))

                engine._restore_ide_companions(str(main_js))
                self.assertEqual(ssh_js.read_text(encoding="utf-8"), sample_ssh)
                self.assertEqual(wsl_js.read_text(encoding="utf-8"), sample_ssh)

    def test_node_agy_patcher_and_remote_payload_execution(self):
        import struct
        import shutil
        import subprocess

        # Find Node runtime (node on PATH, or Antigravity IDE Electron with ELECTRON_RUN_AS_NODE=1)
        node_cmd = None
        node_env = dict(os.environ)
        node_exe = shutil.which("node")
        if node_exe:
            node_cmd = [node_exe]
        elif os.name == "nt":
            ag_ide_exe = Path(os.environ.get("LOCALAPPDATA", "")) / "Programs" / "Antigravity IDE" / "Antigravity IDE.exe"
            if ag_ide_exe.is_file():
                node_cmd = [str(ag_ide_exe)]
                node_env["ELECTRON_RUN_AS_NODE"] = "1"
        if not node_cmd:
            self.skipTest("Node.js runtime not available in test environment")

        cli_x64 = b"\x48\x85\xc0\x0f\x84\x11\x22\x33\x44\x80\x78\x08\x00\x0f\x85\x55\x66\x77\x88"
        mgr_x64 = b"\x80\x78\x08\x00\x74\x12\x48\x8b\x44\x24\x18\x48\x89\x44\x60"
        onb_x64 = b"\xbe\x09\x00\x00\x00\x45\x31\xc0\x45\x31\xc9\xe8\x11\x22\x33\x44\x48\x85\xdb\x75\x10\x48\x8b\x44\x24"
        cli_a64_w4 = b"\x20\x01\x00\xb4\x04\x20\x40\x39\x44\x01\x00\x37\x04\x94\x44\xa9"
        mgr_a64 = b"\x03\x20\x40\x39\x43\x01\x00\x36\x1f\x20\x03\xd5\x03\x10\x06\xa9"

        def _make_pe_x64():
            buf = bytearray(1056768)  # > 1 MB
            buf[0:2] = b"MZ"
            struct.pack_into("<I", buf, 0x3C, 0x80)
            struct.pack_into("<4sHHIIIHH", buf, 0x80, b"PE\x00\x00", 0x8664, 2, 0, 0, 0, 0, 0)
            sec = 0x80 + 24
            struct.pack_into("<8sIIIIIIHHI", buf, sec, b".text\x00\x00\x00", 0x1000, 0x1000, 0x1000, 0x200, 0, 0, 0, 0, 0x60000020)
            struct.pack_into("<8sIIIIIIHHI", buf, sec + 40, b".rdata\x00\x00", 0x1000, 0x2000, 0x1000, 0x1200, 0, 0, 0, 0, 0x40000040)
            buf[0x240 : 0x240 + len(cli_x64)] = cli_x64
            buf[0x300 : 0x300 + len(mgr_x64)] = mgr_x64
            buf[0x380 : 0x380 + len(onb_x64)] = onb_x64
            # Duplicate inside non-exec .rdata must be ignored by Node PE parser just like Python!
            buf[0x1300 : 0x1300 + len(mgr_x64)] = mgr_x64
            return bytes(buf)

        def _make_elf_x64():
            buf = bytearray(1056768)
            buf[0:4] = b"\x7fELF"
            buf[4] = 2  # ELF64
            buf[5] = 1  # LE
            struct.pack_into("<H", buf, 18, 62)  # EM_X86_64
            struct.pack_into("<Q", buf, 32, 64)  # e_phoff
            struct.pack_into("<H", buf, 54, 56)  # e_phentsize
            struct.pack_into("<H", buf, 56, 1)   # e_phnum
            # PT_LOAD (1), PF_X|PF_R (5), p_offset=0x200, p_filesz=0x1000
            struct.pack_into("<IIQQQQQQ", buf, 64, 1, 5, 0x200, 0x400200, 0x400200, 0x1000, 0x1000, 0x1000)
            buf[0x260 : 0x260 + len(cli_x64)] = cli_x64
            buf[0x320 : 0x320 + len(mgr_x64)] = mgr_x64
            buf[0x3a0 : 0x3a0 + len(onb_x64)] = onb_x64
            return bytes(buf)

        def _make_macho_arm64():
            buf = bytearray(1056768)
            # MH_MAGIC_64=0xfeedfacf, CPU_TYPE_ARM64=0x0100000c, ncmds=1, sizeofcmds=152
            struct.pack_into("<IIIIIIII", buf, 0, 0xFEEDFACF, 0x0100000C, 0, 2, 1, 152, 0, 0)
            # LC_SEGMENT_64 (0x19), cmdsize=72+80=152, nsects=1
            struct.pack_into("<II16sQQQQIIII", buf, 32, 0x19, 152, b"__TEXT".ljust(16, b"\x00"), 0, 0x2000, 0, 0x2000, 5, 5, 1, 0)
            # section_64: __text at offset 0x200, size 0x1000, S_ATTR_PURE_INSTRUCTIONS (0x80000000)
            struct.pack_into("<16s16sQQIIIIIIII", buf, 32 + 72, b"__text".ljust(16, b"\x00"), b"__TEXT".ljust(16, b"\x00"), 0, 0x1000, 0x200, 2, 0, 0, 0x80000000, 0, 0, 0)
            buf[0x280 : 0x280 + len(cli_a64_w4)] = cli_a64_w4
            buf[0x340 : 0x340 + len(mgr_a64)] = mgr_a64
            return bytes(buf)

        with tempfile.TemporaryDirectory() as tmp:
            home = Path(tmp) / "home"
            srv = Path(tmp) / "srv"
            (home / ".gemini" / "bin").mkdir(parents=True)
            (srv / "extensions" / "agy" / "vscode").mkdir(parents=True)

            pe_p = Path(tmp) / "agy_pe.exe"
            elf_p = home / ".gemini" / "bin" / "agy"
            mac_p = Path(tmp) / "agy_mac"
            pe_p.write_bytes(_make_pe_x64())
            elf_p.write_bytes(_make_elf_x64())
            mac_p.write_bytes(_make_macho_arm64())

            ext_p = srv / "extensions" / "agy" / "vscode" / "extension.js"
            orig_ext = (
                'async function td(a){let m=a.outputChannel;'
                'm.appendLine(`[INSTALL] Initializing update check.`);return a;}'
                'class Srv{async spawnAndWaitForPort(a){return a.binaryPath;}}'
            )
            ext_p.write_text(orig_ext, encoding="utf-8")

            env_run = dict(node_env)
            env_run["USERPROFILE"] = str(home)
            env_run["HOME"] = str(home)

            # 1. Verify __depatchEnsureAgy on PE x64 + Mach-O ARM64 + cache hit on repeat
            runner_js = (
                vs_patcher._build_node_agy_patcher_js()
                + "\nconst r1=globalThis.__depatchEnsureAgy(process.argv[1],null);"
                + "\nconst r2=globalThis.__depatchEnsureAgy(process.argv[1],null);"
                + "\nconst r3=globalThis.__depatchEnsureAgy(process.argv[2],null);"
                + "\nconsole.log(JSON.stringify({r1,r2,r3}));\n"
            )
            p_res = subprocess.run(
                node_cmd + ["-e", runner_js, str(pe_p), str(mac_p)],
                capture_output=True,
                text=True,
                env=env_run,
                timeout=20,
            )
            self.assertEqual(p_res.returncode, 0, msg=p_res.stderr)
            import json as _json
            out_lines = [ln for ln in p_res.stdout.splitlines() if ln.strip().startswith("{")]
            self.assertTrue(out_lines, msg=p_res.stdout)
            parsed = _json.loads(out_lines[-1])
            self.assertTrue(parsed["r1"]["ok"] and parsed["r1"]["changed"])
            self.assertEqual(parsed["r1"]["gates"], 3)
            self.assertTrue(parsed["r2"]["ok"] and not parsed["r2"]["changed"] and parsed["r2"].get("cached"))
            self.assertTrue(parsed["r3"]["ok"] and parsed["r3"]["changed"])
            self.assertEqual(parsed["r3"]["gates"], 2)

            # Verify Python's resolve_agy_gates agrees 100% that both PE x64 and Mach-O ARM64 are patched!
            self.assertEqual(agy_patcher.get_status(str(pe_p))[0], "patched")
            self.assertEqual(agy_patcher.get_status(str(mac_p))[0], "patched")

            # 2. Verify remote bootstrap zlib+Base64 payload patches $SERVER_DIR/extensions/agy + ~/.gemini/bin/agy (exit 10 -> exit 0)
            b64_str = vs_patcher._current_remote_bootstrap_b64()
            eval_code = f'eval(require("zlib").inflateSync(Buffer.from("{b64_str}","base64")).toString("utf8"))'

            r_first = subprocess.run(
                node_cmd + ["-e", eval_code, str(srv)],
                capture_output=True,
                text=True,
                env=env_run,
                timeout=20,
            )
            self.assertEqual(r_first.returncode, 10, msg=r_first.stdout + r_first.stderr)
            self.assertIn("[DePatch] Remote server patched:", r_first.stdout)
            self.assertTrue(vs_patcher.is_already_patched(ext_p.read_text(encoding="utf-8")))
            self.assertEqual(agy_patcher.get_status(str(elf_p))[0], "patched")
            self.assertEqual((srv / "extensions" / "agy" / "vscode" / "extension.js.vscodebak").read_text(encoding="utf-8"), orig_ext)

            r_second = subprocess.run(
                node_cmd + ["-e", eval_code, str(srv)],
                capture_output=True,
                text=True,
                env=env_run,
                timeout=20,
            )
            self.assertEqual(r_second.returncode, 0, msg=r_second.stdout + r_second.stderr)
            self.assertIn("[DePatch] Remote server already patched.", r_second.stdout)

    def test_diagnostics_filters_telemetry_eof_slices_ls_and_tracks_patched_ssh(self):
        # 1. Benign telemetry / listExperiments / cascadeNuxes EOF must NOT fail ag2_cloudcode
        ls_lines = [
            "I1204 22:00:00.000 1 main.go:1] Starting language server process with pid 1000",
            'E1204 22:00:05.000 1 a.go:1] Post "https://daily-cloudcode-pa.googleapis.com/v1internal:loadCodeAssist": EOF',
            "I1204 22:32:49.000 1 main.go:1] Starting language server process with pid 7868",
            "I1204 22:33:06.000 1 a.go:1] POST https://daily-cloudcode-pa.googleapis.com/v1internal:loadCodeAssist",
            "I1204 22:33:08.000 1 a.go:1] POST https://daily-cloudcode-pa.googleapis.com/v1internal:fetchAvailableModels",
            'W1204 22:41:50.000 1 a.go:1] AICode request for fetch_config failed (Get "https://aicode.googleapis.com/v1alpha:fetchConfig": context deadline exceeded); falling back to CCPA',
            'E1204 22:41:52.000 1 a.go:1] Post "https://play.googleapis.com/log": unexpected EOF',
            'E1204 22:41:54.000 1 a.go:1] Failed to poll ListExperiments: Post "https://daily-cloudcode-pa.googleapis.com/v1internal:listExperiments": EOF',
            'E1204 22:41:55.000 1 a.go:1] /exa.language_server_pb.LanguageServerService/GetCascadeNuxes (unknown): Get "https://daily-cloudcode-pa.googleapis.com/v1internal/cascadeNuxes?page_size=1000": EOF',
            "I1204 22:43:41.000 1 a.go:1] POST https://daily-cloudcode-pa.googleapis.com/v1internal:streamGenerateContent",
        ]
        sliced = diagnostics._slice_last_ls_session(ls_lines)
        self.assertEqual(len(sliced), 8)  # old PID 1000 lines sliced away
        stages, errs, _ = diagnostics._parse_ag2_stages([], sliced)
        by_id = {s["id"]: s for s in stages}
        self.assertEqual(by_id["ag2_cloudcode"]["status"], "ok")
        self.assertEqual(by_id["ag2_chat_ready"]["status"], "ok")
        self.assertEqual(errs, [])

        # 2. Honest IDE/auth labels & suppressed redundant `success`
        self.assertIsNone(
            diagnostics.classify_live_log_line("IDE/auth", "2026-12-04 22:46:24.674 [info] [Auth] Auth state changed to: success")
        )
        ev_signed = diagnostics.classify_live_log_line(
            "IDE/auth", "2026-12-04 22:46:24.674 [info] [Auth] Auth state changed to: signedIn"
        )
        self.assertIsNotNone(ev_signed)
        self.assertIn("оболочки IDE", ev_signed["title"])

        # 3. IDE/SSH patched marker turns ide_ssh_remote stage green (no IDE_SSH_REMOTE_SESSION warn!)
        ev_ssh_ok = diagnostics.classify_live_log_line(
            "IDE/SSH", "2026-12-04 22:55:00.000 [info] [Trace] [DePatch] Remote server patched: extensions/agy + ~/.gemini/bin/agy"
        )
        self.assertEqual(ev_ssh_ok["kind"], "stage")
        self.assertIn("SSH", ev_ssh_ok["title"])

        # Benign noise on IDE/agent and IDE/SSH must be ignored
        self.assertIsNone(
            diagnostics.classify_live_log_line("IDE/agent", "2026-12-04 22:46:24.583 [error] [vscode.git]: property `title` is mandatory")
        )
        self.assertIsNone(
            diagnostics.classify_live_log_line("IDE/SSH", "2026-12-04 22:46:21.743 [info] [stderr] OpenSSH_for_Windows_9.5p2, LibreSSL 3.8.2")
        )

        ide_stages, _ = diagnostics._parse_ide_stages(
            [],
            [
                "2026-12-04 23:16:22 [error] Failed to make POST request: https://daily-cloudcode-pa.googleapis.com/v1internal:loadCodeAssist failed, reason: Client network socket disconnected",
                "2026-12-04 23:16:24 [error] Failed to fetch NUXes: https://daily-cloudcode-pa.googleapis.com/v1internal/cascadeNuxes failed, reason: Client network socket disconnected",
                "2026-12-04 23:21:19 [info] [CloudCode] POST v1internal:loadCodeAssist traceId: aaa",
                "2026-12-04 23:21:20 [info] [CloudCode] POST v1internal:fetchAvailableModels traceId: bbb",
            ],
            [],
            [],
            exthost_lines=["2026-12-04 22:55:00 [info] [resolveAuthority(ssh-remote,1)] activating"],
            ssh_lines=["2026-12-04 22:55:01 [info] [DePatch] Remote server already patched."],
        )
        cc_stage = next(s for s in ide_stages if s["id"] == "ide_cloudcode")
        self.assertEqual(cc_stage["status"], "ok")
        ssh_stage = next(s for s in ide_stages if s["id"] == "ide_ssh_remote")
        self.assertEqual(ssh_stage["status"], "ok")
        probs = diagnostics.classify_problems([], {"ok": True}, [], ide_stages, [])
        self.assertNotIn("IDE_SSH_REMOTE_SESSION", [p["code"] for p in probs])
        self.assertNotIn("STAGE_FAILED_IDE_CLOUDCODE", [p["code"] for p in probs])

        # 4. Forwarded [HUB STDERR] error from remote agy --hub is captured by both live monitor and diagnostic report
        ev_hub_geo = diagnostics.classify_live_log_line(
            "IDE/agent",
            "2026-12-04 23:51:10.000 [error] [Extension Host] [HUB STDERR] E1204 23:51:10.000 1 a.go:1] HTTP 403 PERMISSION_DENIED: User location is not supported",
        )
        self.assertIsNotNone(ev_hub_geo)
        self.assertEqual(ev_hub_geo["kind"], "error")
        self.assertIn("IP/регион", ev_hub_geo["title"])

        ide_stages_err, ide_errs = diagnostics._parse_ide_stages(
            [],
            [],
            [],
            [],
            renderer_lines=[
                "2026-12-04 23:51:10.000 [error] [Extension Host] [HUB STDERR] E1204 23:51:10.000 1 a.go:1] HTTP 403 PERMISSION_DENIED: User location is not supported"
            ],
            exthost_lines=["2026-12-04 23:50:13 [info] [resolveAuthority(ssh-remote,1)] activating"],
            ssh_lines=["2026-12-04 23:50:20 [info] [DePatch] Remote server patched: extensions/agy + ~/.gemini/bin/agy"],
        )
        self.assertTrue(any("[IDE agy --hub]" in e for e in ide_errs))
        probs_err = diagnostics.classify_problems([], {"ok": True}, [], ide_stages_err, ide_errs)
        self.assertIn("SSH_REMOTE_AGENT_API_ERROR", [p["code"] for p in probs_err])

        # 5. V3 + V3_LOG hook and stale V2+V3 collision detection
        sample_with_log = (
            'async function td(a){let m=a.outputChannel;'
            'm.appendLine(`[INSTALL] Initializing update check.`);return a;}'
            'class Srv{attach(a){console.log(`[HUB STDERR] ${c}`)}async spawnAndWaitForPort(a){return a.binaryPath;}}'
        )
        out_v3, s1_v3 = vs_patcher._apply_part1(sample_with_log)
        self.assertEqual(s1_v3, "applied")
        self.assertIn(vs_patcher.V3_LOG_MARKER, out_v3)
        self.assertTrue(vs_patcher.is_already_patched(out_v3))
        # Collision with legacy V2 marker forces clean re-patch
        self.assertFalse(vs_patcher.is_already_patched(out_v3 + vs_patcher.LEGACY_V2_MARKER))

        # 6. Same-version rebuild forces Update Guard upgrade via guard_exe_sig mismatch
        with (
            mock.patch.object(guard.sys, "frozen", True, create=True),
            mock.patch.object(guard, "load_config", return_value={"guard_version": guard.VERSION, "guard_exe_sig": "111:222"}),
            mock.patch.object(guard, "_current_exe_signature", return_value="111:333"),
            mock.patch.object(guard, "_windows_startup_vbs", return_value=""),
            mock.patch.object(guard, "_get_windows_task_command", return_value=""),
            mock.patch.object(guard, "_get_windows_run_entry", return_value=""),
        ):
            self.assertTrue(guard._needs_autostart_upgrade({"enabled": True}))

        # 7. File-IPC stop signal stops run_guard_loop cleanly without powershell/taskkill
        with tempfile.TemporaryDirectory() as tmp:
            stop_file = Path(tmp) / "guard.stop"
            with (
                mock.patch.object(guard, "get_state_dir", return_value=tmp),
                mock.patch.object(guard, "get_protected_targets", return_value=["manager"]),
                mock.patch.object(guard, "resolve_watch_paths", return_value=[]),
                mock.patch.object(guard, "run_guard_once", return_value={"ok": True}),
                mock.patch.object(guard, "append_guard_log"),
                mock.patch.object(guard, "_write_guard_pid"),
                mock.patch.object(guard, "_clear_guard_pid"),
                mock.patch.object(guard.time, "sleep", side_effect=lambda _s: guard._write_guard_stop_signal()),
            ):
                guard.run_guard_loop(interval=10, max_iterations=5)
                self.assertTrue(stop_file.is_file())
                self.assertTrue(guard._is_stop_requested(0.0))

        # 8. Windows single-install directory never includes Desktop or Downloads
        if os.name == "nt":
            with tempfile.TemporaryDirectory() as tmp:
                local_depatch = Path(tmp) / "DePatch"
                local_depatch.mkdir()
                with mock.patch.dict(os.environ, {"LOCALAPPDATA": tmp}):
                    dirs = update_utils._known_windows_install_dirs()
                    self.assertEqual(
                        [os.path.normcase(os.path.realpath(d)) for d in dirs],
                        [os.path.normcase(str(local_depatch.resolve()))],
                    )

    def test_ssh_relay_injection_v3_rev4_hub_logs_and_geo_check(self):
        import json
        import shutil
        import subprocess

        # 1. openssh bootstrap injection adds # DEPATCH_REMOTE_V3 + SSH_RELAY + SSH_STDIN and strips cleanly byte-for-byte
        sample_openssh = (
            'async function connect(){'
            'const M=`\\nelse\\n\\techo "Server script already installed in $SERVER_SCRIPT"\\nfi\\n\\n'
            '# Try to find if server is already running\\n`;'
            'const $=["-v","-T"];'
            'this.opensshProcess.stdin.write(M);'
            '}'
        )
        patched_ssh, st = vs_patcher.patch_remote_bootstrap_js(sample_openssh)
        self.assertEqual(st, "applied")
        self.assertIn(vs_patcher.REMOTE_V3_MARKER, patched_ssh)
        self.assertIn(vs_patcher.SSH_RELAY_MARKER, patched_ssh)
        self.assertIn(vs_patcher.SSH_STDIN_MARKER, patched_ssh)
        self.assertTrue(vs_patcher.is_remote_bootstrap_patched(patched_ssh))
        self.assertEqual(vs_patcher.patch_remote_bootstrap_js(patched_ssh)[1], "already")
        self.assertEqual(vs_patcher.strip_remote_bootstrap_markers(patched_ssh), sample_openssh)
        self.assertLess(len(vs_patcher._current_remote_bootstrap_b64()), 16000)

        # 2. V3_LOG hook executed in real Node.js catches ERROR: logging before google.Init: E1205 & streamGenerateContent
        node_bin = shutil.which("node")
        if node_bin:
            with tempfile.NamedTemporaryFile("w", suffix=".js", delete=False, encoding="utf-8") as tf:
                tf.write(patched_ssh)
                tf_path = tf.name
            try:
                chk = subprocess.run([node_bin, "--check", tf_path], capture_output=True, text=True, timeout=10)
                self.assertEqual(chk.returncode, 0, f"openssh JS syntax error: {chk.stderr}")
            finally:
                os.unlink(tf_path)

            log_js = (
                "const errs=[]; console.log=()=>{}; console.error=s=>errs.push(String(s));\n"
                "function testLine(c){console.log(`[HUB STDERR] ${c}`)"
                + vs_patcher._build_v3_log_inject("c")
                + "}\n"
                'testLine("ERROR: logging before google.Init: E1205 00:35:00.123 1 a.go:10] failed to generate content: 403 Forbidden, body: User location is not supported");\n'
                'testLine("ERROR: logging before google.Init: E1205 00:35:01.000 1 t.go:1] play.googleapis.com/log EOF");\n'
                'testLine("ERROR: logging before google.Init: I1205 00:35:02.000 1 h.go:816] URL: https://daily-cloudcode-pa.googleapis.com/v1internal:streamGenerateContent?alt=sse");\n'
                'process.stdout.write(JSON.stringify(errs));\n'
            )
            r_node = subprocess.run([node_bin, "-e", log_js], capture_output=True, text=True, timeout=10)
            self.assertEqual(r_node.returncode, 0, r_node.stderr)
            emitted = json.loads(r_node.stdout)
            self.assertTrue(any("[HUB STDERR]" in x and "failed to generate content" in x for x in emitted), emitted)
            self.assertFalse(any("play.googleapis.com/log" in x for x in emitted), emitted)
            self.assertTrue(any("[DEPATCH_HUB_STAGE]" in x and "streamGenerateContent" in x for x in emitted), emitted)

        # 3. Diagnostics parse ERROR: logging before google.Init, [DEPATCH_HUB_STAGE], multi-window window2, and geo_blocked
        sev, ts, src, body = diagnostics.parse_glog_line(
            "ERROR: logging before google.Init: E1205 00:35:00.123 1 a.go:10] failed to generate content: 403 Forbidden"
        )
        self.assertEqual(sev, "E")
        self.assertEqual(ts, "00:35:00")
        self.assertIn("failed to generate content", body)

        ev_stage = diagnostics.classify_live_log_line(
            "IDE/agent",
            "2026-12-05 01:05:00.000 [error] [Extension Host] [DEPATCH_HUB_STAGE] [DePatch] SSH API tunnel active for remote agy --hub (http://127.0.0.1:44444)",
        )
        self.assertIsNotNone(ev_stage)
        self.assertEqual(ev_stage["kind"], "stage")
        self.assertIn("SSH VPN-туннель", ev_stage["title"])

        ev_err = diagnostics.classify_live_log_line(
            "IDE/agent",
            "2026-12-05 01:05:01.000 [error] [Extension Host] [HUB STDERR] ERROR: logging before google.Init: E1205 01:05:01.000 1 a.go:1] failed to generate content: 403 Forbidden",
        )
        self.assertIsNotNone(ev_err)
        self.assertEqual(ev_err["kind"], "error")

        stages_ok, errs_ok = diagnostics._parse_ide_stages(
            [],
            [],
            [],
            [],
            renderer_lines=[
                "2026-12-05 01:05:00.000 [error] [Extension Host] [DEPATCH_HUB_STAGE] [DePatch] SSH API tunnel active for remote agy --hub (http://127.0.0.1:44444)",
                "2026-12-05 01:05:05.000 [error] [Extension Host] [DEPATCH_HUB_STAGE] URL: https://daily-cloudcode-pa.googleapis.com/v1internal:streamGenerateContent?alt=sse",
            ],
            ssh_lines=[
                "2026-12-05 01:04:58 [info] [DePatch] SSH API relay ready: local 127.0.0.1:50001 <- remote 127.0.0.1:43210",
                "2026-12-05 01:04:59 [info] [DePatch] Remote server patched: extensions/agy",
            ],
        )
        self.assertEqual(errs_ok, [])
        ssh_st = next(s for s in stages_ok if s["id"] == "ide_ssh_remote")
        self.assertEqual(ssh_st["status"], "ok")
        self.assertIn("VPN-туннель", ssh_st["detail"])
        hub_st = next(s for s in stages_ok if s["id"] == "ide_agent_hub")
        self.assertEqual(hub_st["status"], "ok")

        # Multi-window discovery picks window2/renderer.log when window1 is empty/older
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            sess = root / "ide" / "logs" / "20261205T010500"
            (sess / "window1").mkdir(parents=True)
            (sess / "window2").mkdir(parents=True)
            (sess / "window1" / "renderer.log").write_text("", encoding="utf-8")
            w2_ren = sess / "window2" / "renderer.log"
            w2_ren.write_text("2026-12-05 01:05:01 [info] active window2\n", encoding="utf-8")
            srcs = diagnostics.discover_antigravity_log_sources(
                roots={"ag2": str(root / "ag2"), "ide": str(root / "ide"), "gemini": str(root / ".gemini" / "antigravity")}
            )
            self.assertEqual(Path(srcs["ide_renderer"]).resolve(), w2_ren.resolve())

        # Direct test of _probe_google_api_geo (aistudio.google.com 302 Location) without mocking it away
        import urllib.error
        import urllib.request
        from email.message import Message

        def _make_hdrs(loc):
            m = Message()
            if loc:
                m["Location"] = loc
            return m

        def _fake_opener(loc, code=302, body=b""):
            class _Op:
                def open(self, _req, timeout=2.5):
                    if code in (301, 302, 303, 307, 308):
                        err = urllib.error.HTTPError(
                            "https://aistudio.google.com/",
                            code,
                            "Found",
                            _make_hdrs(loc),
                            None,
                        )
                        err.read = lambda _n=-1: body
                        raise err

                    class _Resp:
                        headers = _make_hdrs(loc)

                        def read(self, _n=-1):
                            return body

                        def __enter__(self):
                            return self

                        def __exit__(self, *a):
                            return False

                    return _Resp()

            return _Op()

        with mock.patch.object(
            urllib.request,
            "build_opener",
            return_value=_fake_opener("https://notebooklm.google/?location=unsupported"),
        ):
            self.assertEqual(engine._probe_google_api_geo(timeout=1.0), "blocked")
        with mock.patch.object(
            urllib.request,
            "build_opener",
            return_value=_fake_opener("https://notebook.google.com/", code=301),
        ):
            self.assertEqual(engine._probe_google_api_geo(timeout=1.0), "ok")
        with mock.patch.object(
            urllib.request,
            "build_opener",
            return_value=_fake_opener("", code=200, body=b"<html>ambiguous</html>"),
        ):
            self.assertEqual(engine._probe_google_api_geo(timeout=1.0), "unknown")

        # Geo-blocked network check produces LOCAL_IP_GEO_BLOCKED problem
        class _OkSock:
            def __enter__(self):
                return self
            def __exit__(self, *a):
                return False

        with (
            mock.patch.object(engine.socket, "getaddrinfo", return_value=[(0, 0, 0, "", ("172.217.116.4", 443))]),
            mock.patch.object(engine.socket, "create_connection", return_value=_OkSock()),
            mock.patch.object(engine, "_inspect_hosts_file_overrides", return_value=[]),
            mock.patch.object(engine, "_get_system_dns_servers", return_value=["1.1.1.1"]),
            mock.patch.object(engine, "_probe_google_api_geo", return_value="blocked"),
        ):
            net_geo = engine.check_network_diagnostics(timeout=1.0)
        self.assertFalse(net_geo["ok"])
        self.assertTrue(net_geo.get("geo_blocked"))
        probs_geo = diagnostics.classify_problems([], net_geo, [], [], [])
        self.assertIn("LOCAL_IP_GEO_BLOCKED", [p["code"] for p in probs_geo])

    def test_v3_rev5_smart_ssh_bridge_and_ctx_error_e2e(self):
        import json
        import shutil
        import subprocess
        import zlib
        import base64

        sample_ext = (
            'async function td(a){let m=a.outputChannel;'
            'm.appendLine(`[INSTALL] Initializing update check.`);return a;}'
            'class Srv{'
            'attach(c){console.log(`[HUB STDERR] ${c}`)}'
            'async spawnAndWaitForPort(a){return a;}'
            'updateAgentStatusContext(a){return a.conversations;}'
            '}'
        )
        patched_ext, st = vs_patcher._apply_part1(sample_ext)
        self.assertEqual(st, "applied")
        self.assertIn(vs_patcher.EXT_REV_MARKER, patched_ext)
        self.assertIn(vs_patcher.V3_CTX_MARKER, patched_ext)
        self.assertTrue(vs_patcher.is_already_patched(patched_ext))
        self.assertEqual(vs_patcher.strip_legacy_depatch_markers(patched_ext), sample_ext)

        # Simulated REV4 file must be detected as outdated and upgraded cleanly without overwriting clean .vscodebak
        rev4_stale = patched_ext.replace(vs_patcher.EXT_REV_MARKER, "/*DEPATCH_EXT_REV4*/")
        self.assertFalse(vs_patcher.is_already_patched(rev4_stale))
        with tempfile.TemporaryDirectory() as tmp:
            ep = Path(tmp) / "extension.js"
            bp = Path(tmp) / "extension.js.vscodebak"
            bp.write_text(sample_ext, encoding="utf-8")
            ep.write_text(rev4_stale, encoding="utf-8")
            res_up = engine._patch_extension_js_file(str(ep))
            self.assertTrue(res_up["ok"] and res_up["changed"])
            self.assertIn(vs_patcher.EXT_REV_MARKER, ep.read_text(encoding="utf-8"))
            self.assertEqual(bp.read_text(encoding="utf-8"), sample_ext)

        node_bin = shutil.which("node")
        if not node_bin:
            self.skipTest("node not installed")

        # Syntax-check patched extension.js and inflated remote bootstrap payload
        sample_openssh = (
            'async function connect(){'
            'const M=`\\nelse\\n\\techo "Server script already installed in $SERVER_SCRIPT"\\nfi\\n\\n'
            '# Try to find if server is already running\\n`;'
            'const r=["-v","-T"];'
            'this.opensshProcess.stdin.write(M);'
            '}'
        )
        patched_ssh, st_ssh = vs_patcher.patch_remote_bootstrap_js(sample_openssh)
        self.assertEqual(st_ssh, "applied")
        inflated_payload = zlib.decompress(base64.b64decode(vs_patcher._current_remote_bootstrap_b64())).decode("utf-8")

        with tempfile.TemporaryDirectory() as tmp:
            for nm, txt in (("ext.js", patched_ext), ("ssh.js", patched_ssh), ("payload.js", inflated_payload)):
                fp = Path(tmp) / nm
                fp.write_text(txt, encoding="utf-8")
                chk = subprocess.run([node_bin, "--check", str(fp)], capture_output=True, text=True, timeout=10)
                self.assertEqual(chk.returncode, 0, f"{nm} syntax error: {chk.stderr}")

            # Real end-to-end Node.js test:
            # 1) Smart bridge sets HTTPS_PROXY + GLOG_logtostderr=1 without geo-probe;
            # 2) Google CONNECT tunnels through simulated ssh -R -> local relay (and hits relay's 200/403 logic);
            # 3) Non-Google CONNECT routes directly to local mock echo server without touching relay;
            # 4) Closing simulated ssh -R causes direct fallback cleanly;
            # 5) updateAgentStatusContext + cli.log poller emit [HUB STDERR] & [DEPATCH_HUB_STAGE].
            home = Path(tmp) / "fake_home"
            (home / ".depatch").mkdir(parents=True)
            (home / ".gemini" / "antigravity").mkdir(parents=True)
            cli_log = home / ".gemini" / "antigravity" / "cli.log"
            cli_log.write_text("I1205 00:00:00.000 1 old.go:1] old historical line\n", encoding="utf-8")

            e2e_script = (
                'const net=require("net"),http=require("http"),fs=require("fs"),path=require("path"),os=require("os");\n'
                'const errs=[]; const origErr=console.error; console.error=s=>errs.push(String(s));\n'
                + vs_patcher._build_node_agy_patcher_js() + "\n"
                + vs_patcher._build_hub_diag_helper_js() + "\n"
                + vs_patcher._build_prepare_spawn_js() + "\n"
                + 'async function initRelay(){ const args=[]; ' + vs_patcher._build_local_ssh_relay_inject("args") + ' return {localPort: globalThis.__depatchLocalRelayPort, args}; }\n'
                + 'function runCtx(a){' + vs_patcher._build_v3_ctx_inject("a") + '}\n'
                + r"""
(async () => {
  // 1. Start local echo target (non-Google)
  const echoSrv = net.createServer(sock => {
    sock.on("data", d => sock.write(Buffer.concat([Buffer.from("DIRECT:"), d])));
  });
  await new Promise(r => echoSrv.listen(0, "127.0.0.1", r));
  const echoPort = echoSrv.address().port;

  // 2. Start mock SSH -R receiver that captures Google CONNECT requests & echoes via a mock tunnel handler
  let relayHits = 0;
  const mockSocks = new Set();
  const mockSshR = http.createServer((q, s) => { s.writeHead(405); s.end(); });
  mockSshR.on("connection", s => { mockSocks.add(s); s.on("close", () => mockSocks.delete(s)); });
  mockSshR.on("connect", (req, cSock, head) => {
    relayHits++;
    mockSocks.add(cSock);
    cSock.on("close", () => mockSocks.delete(cSock));
    cSock.write("HTTP/1.1 200 Connection Established\r\n\r\n");
    cSock.on("data", d => cSock.write(Buffer.concat([Buffer.from("TUNNELED:" + req.url + ":"), d])));
  });
  await new Promise(r => mockSshR.listen(0, "127.0.0.1", r));
  const sshRPort = mockSshR.address().port;
  fs.writeFileSync(path.join(os.homedir(), ".depatch", "ssh_relay_port"), String(sshRPort), "utf8");

  // Also verify real local relay boots and enforces Google-domain whitelist (403 on non-Google)
  const rel = await initRelay();
  const nonGoogle403 = await new Promise(res => {
    const rq = http.request({ host: "127.0.0.1", port: rel.localPort, method: "CONNECT", path: "evil.example.com:443" });
    rq.on("connect", (r, s) => { s.destroy(); res(r.statusCode); });
    rq.on("error", () => res(0));
    rq.end();
  });

  // 3. Run __depatchPrepareSpawn with platform="linux"
  Object.defineProperty(process, "platform", { value: "linux" });
  const spawnArg = { binaryPath: "", serverEnv: {} };
  await globalThis.__depatchPrepareSpawn(spawnArg, null);
  const bridgePort = globalThis.__depatchBridgePort;

  function sendConnect(target, payload) {
    return new Promise((resolve, reject) => {
      const rq = http.request({ host: "127.0.0.1", port: bridgePort, method: "CONNECT", path: target });
      rq.on("connect", (res, sock) => {
        if (res.statusCode !== 200) { sock.destroy(); return resolve({ status: res.statusCode, data: "" }); }
        sock.once("data", d => { sock.destroy(); resolve({ status: res.statusCode, data: d.toString("utf8") }); });
        sock.write(payload);
      });
      rq.on("error", reject);
      rq.end();
    });
  }

  // Google API host -> goes through mockSshR tunnel
  const gRes = await sendConnect("daily-cloudcode-pa.googleapis.com:443", "PING1");
  // Non-Google host -> goes directly to echoSrv (not 403!)
  const dRes = await sendConnect("127.0.0.1:" + echoPort, "PING2");

  // Close mockSshR to test fallback error handling (should not crash bridge)
  for (const s of mockSocks) { try { s.destroy(); } catch {} }
  await new Promise(r => mockSshR.close(r));
  // Non-Google still works directly after tunnel closed
  const dRes2 = await sendConnect("127.0.0.1:" + echoPort, "PING3");

  // 4. Test cli.log polling + updateAgentStatusContext error/stage capture + benign marketplace warning filter
  // Also confirm SEND_USER_CASCADE_MESSAGE does NOT throttle streamGenerateContent right after it!
  fs.appendFileSync(path.join(os.homedir(), ".gemini", "antigravity", "cli.log"),
    'W1205 02:36:46.829 269 httpjson.go:129] Failed to refresh marketplace "https://www.gstatic.com/antigravity/plugins/marketplace.json", serving the cached copy: context deadline exceeded\n' +
    "I1205 03:04:15.129 2060 latency_breakdown.go:168] SEND_USER_CASCADE_MESSAGE_LATENCY status:OK\n" +
    "I1205 03:04:16.794 2061 http_helpers.go:816] URL: https://daily-cloudcode-pa.googleapis.com/v1internal:streamGenerateContent?alt=sse\n" +
    "E1205 02:10:00.000 1 llm.go:99] failed to generate content: HTTP 403 User location is not supported\n", "utf8");
  globalThis.__depatchPollCliLogs(false);

  // First call seeds initial history (no alarm for old error)
  runCtx({ conversations: [{ cascadeId: "old-1111", summary: { latestExecutorTerminationReason: 1, stepCount: 5, notFullyIdle: false } }] });
  // Second call starts chat -> completes -> then another fails with ERROR (1)
  runCtx({ conversations: [{ cascadeId: "8dd34818-401d", summary: { latestExecutorTerminationReason: 0, stepCount: 1, notFullyIdle: true } }] });
  runCtx({ conversations: [{ cascadeId: "8dd34818-401d", summary: { latestExecutorTerminationReason: 1, stepCount: 2, notFullyIdle: false } }] });

  try { echoSrv.close(); } catch {}
  try { if (globalThis.__depatchLocalRelaySrv) globalThis.__depatchLocalRelaySrv.close(); } catch {}
  if (globalThis.__depatchCliTimer) clearInterval(globalThis.__depatchCliTimer);

  process.stdout.write(JSON.stringify({
    httpsProxy: spawnArg.serverEnv.HTTPS_PROXY || "",
    glogStd: spawnArg.serverEnv.GLOG_logtostderr || "",
    nonGoogle403,
    relayHits,
    gRes,
    dRes,
    dRes2,
    errs,
  }));
  process.exit(0);
})().catch(e => { origErr(e); process.exit(1); });
"""
            )
            e2e_file = Path(tmp) / "e2e.js"
            e2e_file.write_text(e2e_script, encoding="utf-8")
            env_run = dict(os.environ)
            env_run["HOME"] = str(home)
            env_run["USERPROFILE"] = str(home)
            run_p = subprocess.run([node_bin, str(e2e_file)], capture_output=True, text=True, env=env_run, timeout=15)
            self.assertEqual(run_p.returncode, 0, msg=run_p.stderr)
            out = json.loads(run_p.stdout)

            self.assertTrue(out["httpsProxy"].startswith("http://127.0.0.1:"), out)
            self.assertEqual(out["nonGoogle403"], 403)
            self.assertEqual(out["relayHits"], 1)
            self.assertEqual(out["gRes"], {"status": 200, "data": "TUNNELED:daily-cloudcode-pa.googleapis.com:443:PING1"})
            self.assertEqual(out["dRes"], {"status": 200, "data": "DIRECT:PING2"})
            self.assertEqual(out["dRes2"], {"status": 200, "data": "DIRECT:PING3"})

            errs = out["errs"]
            self.assertTrue(any("[DEPATCH_HUB_STAGE]" in x and "SSH API tunnel active" in x for x in errs), errs)
            self.assertTrue(any("[DEPATCH_HUB_STAGE]" in x and "SEND_USER_CASCADE_MESSAGE" in x for x in errs), errs)
            self.assertTrue(any("[DEPATCH_HUB_STAGE]" in x and "v1internal:streamGenerateContent" in x for x in errs), errs)
            self.assertTrue(any("[HUB STDERR]" in x and "failed to generate content" in x for x in errs), errs)
            self.assertFalse(any("Failed to refresh marketplace" in x for x in errs), errs)
            self.assertTrue(any("[HUB STDERR]" in x and "Agent execution terminated due to error" in x and "8dd34818" in x for x in errs), errs)
            self.assertFalse(any("old-1111" in x for x in errs), errs)

            # Verify benign marketplace/triggers noise is filtered in diagnostics too
            self.assertIsNone(
                diagnostics.classify_live_log_line(
                    "IDE/agent",
                    '2026-12-05 02:36:41 [error] [Extension Host] [HUB STDERR] W1205 02:36:46.829 269 httpjson.go:129] Failed to refresh marketplace "https://www.gstatic.com/antigravity/plugins/marketplace.json", serving the cached copy: context deadline exceeded',
                )
            )
            self.assertIsNone(
                diagnostics.classify_live_log_line(
                    "LS",
                    'E1205 02:34:20.000 1 a.go:1] /exa.language_server_pb.LanguageServerService/ListTriggers (unknown): cloudproxy: list triggers: Get "https://aicode.googleapis.com/v1alpha/remote:listTriggers?pageSize=50": net/http: TLS handshake timeout',
                )
            )

            # Verify diagnostics classifies all emitted lines accurately
            for ln in errs:
                if "[HUB STDERR]" in ln:
                    ev = diagnostics.classify_live_log_line("IDE/agent", f"2026-12-05 02:10:01.000 [error] [Extension Host] {ln}")
                    self.assertIsNotNone(ev, ln)
                    self.assertEqual(ev["kind"], "error", ev)

            # Verify newer streamGenerateContent clears stale earlier error in _parse_ide_stages
            st_rec, _ = diagnostics._parse_ide_stages(
                [], [], [], [],
                renderer_lines=[
                    "2026-12-05 02:10:01.000 [error] [Extension Host] [HUB STDERR] Agent execution terminated due to error (cascade=8dd34818, steps=2)",
                    "2026-12-05 02:11:00.000 [error] [Extension Host] [DEPATCH_HUB_STAGE] v1internal:streamGenerateContent (turn completed)",
                ],
            )
            hub_rec = next(s for s in st_rec if s["id"] == "ide_agent_hub")
            self.assertEqual(hub_rec["status"], "ok")


class TestIdeAutoRestartAndIsolation(unittest.TestCase):
    """Hermetic tests verifying Antigravity IDE close/cache-clear/relaunch and strict Antigravity 2.0 isolation."""

    def test_close_target_app_windows_graceful_and_force_tree_never_touches_antigravity_2(self):
        # 1. IDE not running -> no subprocess calls at all
        with (
            mock.patch.object(engine.os, "name", "nt"),
            mock.patch.object(engine, "is_target_app_running", return_value=False),
            mock.patch.object(engine.subprocess, "run") as mock_run0,
        ):
            r0 = engine.close_target_app("ide")
            self.assertTrue(r0["ok"])
            self.assertFalse(r0["closed"])
            self.assertFalse(r0["was_running"])
            mock_run0.assert_not_called()

        # 2. Unsupported target (e.g. manager / Antigravity 2.0) -> rejected without subprocess calls
        with mock.patch.object(engine.subprocess, "run") as mock_run_mgr:
            r_mgr = engine.close_target_app("manager")
            self.assertFalse(r_mgr["ok"])
            self.assertFalse(r_mgr["closed"])
            mock_run_mgr.assert_not_called()

        # 3. Graceful close succeeds on 2nd poll -> never calls /F /T and never touches Antigravity.exe
        with (
            mock.patch.object(engine.os, "name", "nt"),
            mock.patch.object(engine, "is_target_app_running", side_effect=[True, True, False]),
            mock.patch.object(engine.subprocess, "run") as mock_run_grace,
            mock.patch.object(engine.time, "sleep"),
        ):
            r_grace = engine.close_target_app("ide")
            self.assertTrue(r_grace["ok"])
            self.assertTrue(r_grace["closed"])
            self.assertTrue(r_grace["was_running"])
            self.assertFalse(r_grace["forced"])
            cmds = [c.args[0] for c in mock_run_grace.call_args_list]
            self.assertEqual(cmds, [["taskkill", "/IM", "Antigravity IDE.exe"]])

        # 4. Graceful close times out -> falls back to taskkill /F /T /IM "Antigravity IDE.exe"
        # Even if find_target_app_executable returns "Antigravity.exe", it MUST NEVER kill Antigravity.exe!
        running_seq = [True] + ([True] * 12) + [True, False]
        with (
            mock.patch.object(engine.os, "name", "nt"),
            mock.patch.object(engine, "find_target_app_executable", return_value=r"C:\Fake\Antigravity.exe"),
            mock.patch.object(engine, "is_target_app_running", side_effect=running_seq),
            mock.patch.object(engine.subprocess, "run") as mock_run_force,
            mock.patch.object(engine.time, "sleep"),
        ):
            r_force = engine.close_target_app("ide", target_path=r"C:\Fake\resources\app\out\main.js", timeout=4.0)
            self.assertTrue(r_force["ok"])
            self.assertTrue(r_force["closed"])
            self.assertTrue(r_force["forced"])
            cmds_force = [c.args[0] for c in mock_run_force.call_args_list]
            self.assertEqual(
                cmds_force,
                [
                    ["taskkill", "/IM", "Antigravity IDE.exe"],
                    ["taskkill", "/F", "/T", "/IM", "Antigravity IDE.exe"],
                ],
            )
            for cmd in cmds_force:
                self.assertNotIn("Antigravity.exe", cmd)
                self.assertNotIn("antigravity.exe", [x.lower() for x in cmd])

    def test_close_target_app_macos_and_linux_exact_isolation(self):
        # macOS: osascript quit -> pkill -x fallback, never touching "Antigravity" / "antigravity"
        mac_seq = [True] + ([True] * 12) + [False]
        with (
            mock.patch.object(engine.os, "name", "posix"),
            mock.patch.object(engine.sys, "platform", "darwin"),
            mock.patch.object(engine, "is_target_app_running", side_effect=mac_seq),
            mock.patch.object(engine.subprocess, "run") as mock_mac_run,
            mock.patch.object(engine.time, "sleep"),
        ):
            r_mac = engine.close_target_app("ide", timeout=3.0)
            self.assertTrue(r_mac["ok"] and r_mac["closed"] and r_mac["forced"])
            mac_cmds = [c.args[0] for c in mock_mac_run.call_args_list]
            self.assertEqual(mac_cmds[0], ["osascript", "-e", 'tell application "Antigravity IDE" to quit'])
            self.assertIn(["pkill", "-x", "Antigravity IDE"], mac_cmds)
            for cmd in mac_cmds:
                self.assertNotIn("Antigravity", cmd)
                self.assertNotIn("antigravity", cmd)

        # Linux: pkill -x "antigravity-ide" / "Antigravity IDE" -> pkill -9 -x, never "antigravity"
        lin_seq = [True] + ([True] * 12) + [False]
        with (
            mock.patch.object(engine.os, "name", "posix"),
            mock.patch.object(engine.sys, "platform", "linux"),
            mock.patch.object(engine, "is_target_app_running", side_effect=lin_seq),
            mock.patch.object(engine.subprocess, "run") as mock_lin_run,
            mock.patch.object(engine.time, "sleep"),
        ):
            r_lin = engine.close_target_app("ide", timeout=3.0)
            self.assertTrue(r_lin["ok"] and r_lin["closed"] and r_lin["forced"])
            lin_cmds = [c.args[0] for c in mock_lin_run.call_args_list]
            self.assertIn(["pkill", "-x", "antigravity-ide"], lin_cmds)
            self.assertIn(["pkill", "-9", "-x", "antigravity-ide"], lin_cmds)
            for cmd in lin_cmds:
                self.assertNotIn("antigravity", cmd)
                self.assertNotIn("Antigravity", cmd)

    def test_patch_ide_closes_before_clearing_v8_cache_and_sets_closed_for_restart(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            state_dir = root / "state"
            state_dir.mkdir()
            ide_out = root / "Antigravity IDE" / "resources" / "app" / "out"
            ide_out.mkdir(parents=True)
            main_js = ide_out / "main.js"
            main_js.write_text("function a(){return resetIsTierGCPTos(),this.authSvc.isGoogleInternal}", encoding="utf-8")

            cache_dir = root / "CachedData"
            cache_dir.mkdir()
            (cache_dir / "v8_bytecode.bin").write_bytes(b"STALE_V8_CACHE")

            call_order = []
            ide_still_open = {"open": True}

            def _fake_close(tid, target_path="", timeout=4.0):
                self.assertEqual(tid, "ide")
                # CachedData MUST still exist at the moment close_target_app is called!
                self.assertTrue(cache_dir.is_dir(), "V8 cache cleared before IDE was closed!")
                call_order.append("close_ide")
                ide_still_open["open"] = False
                return {"ok": True, "closed": True, "was_running": True}

            orig_clear = engine._clear_ide_v8_caches

            def _tracked_clear():
                self.assertFalse(ide_still_open["open"], "IDE must already be closed when clearing V8 caches!")
                call_order.append("clear_cache")
                return orig_clear()

            with (
                mock.patch.object(engine, "get_state_dir", return_value=str(state_dir)),
                mock.patch.object(engine, "_ide_cache_dirs", return_value=[str(cache_dir)]),
                mock.patch.object(engine, "find_gemini_antigravity_binary", return_value=""),
                mock.patch.object(engine, "is_target_app_running", side_effect=lambda tid: ide_still_open["open"] if tid == "ide" else False),
                mock.patch.object(engine, "close_target_app", side_effect=_fake_close) as mock_close,
                mock.patch.object(engine, "_clear_ide_v8_caches", side_effect=_tracked_clear),
            ):
                res = engine.patch_target("ide", path=str(main_js), auto_close=True)

            self.assertTrue(res["ok"])
            self.assertTrue(res["changed"])
            self.assertTrue(res.get("closed_for_restart"))
            self.assertEqual(call_order, ["close_ide", "clear_cache"])
            self.assertFalse(cache_dir.exists())
            mock_close.assert_called_once()

            # Also verify PermissionError retry in _patch_ide_single_main_js never terminates Antigravity (2.0)
            unpatched_js = ide_out / "main2.js"
            unpatched_js.write_text("function b(){return resetIsTierGCPTos(),this.authSvc.isGoogleInternal}", encoding="utf-8")
            write_calls = {"n": 0}
            orig_write = engine._write_text_atomic

            def _flaky_write(p, txt):
                write_calls["n"] += 1
                if write_calls["n"] == 1:
                    raise PermissionError("simulated AV lock")
                return orig_write(p, txt)

            with (
                mock.patch.object(engine.sys, "platform", "win32"),
                mock.patch.object(engine, "_write_text_atomic", side_effect=_flaky_write),
                mock.patch.object(engine, "terminate_processes") as mock_term,
                mock.patch.object(engine.time, "sleep"),
            ):
                r_retry = engine._patch_ide_single_main_js(str(unpatched_js), auto_close=True)
            self.assertTrue(r_retry["ok"] and r_retry["changed"] and r_retry.get("closed_on_retry"))
            mock_term.assert_called_once_with(["Antigravity IDE", "antigravity-ide"])

    def test_guard_once_auto_close_false_patches_ide_without_closing_running_ide(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            state_dir = root / "state"
            state_dir.mkdir()
            main_js = root / "main.js"
            main_js.write_text("function a(){return resetIsTierGCPTos(),this.authSvc.isGoogleInternal}", encoding="utf-8")

            fake_paths = {"manager": "", "ide": str(main_js), "agy": "", "vscode": "", "vscode_agy": ""}
            with (
                mock.patch.object(engine, "get_state_dir", return_value=str(state_dir)),
                mock.patch.object(engine, "_resolve_target_paths", return_value=fake_paths),
                mock.patch.object(engine, "_ide_cache_dirs", return_value=[]),
                mock.patch.object(engine, "find_gemini_antigravity_binary", return_value=""),
                mock.patch.object(engine, "is_target_app_running", return_value=True),
                mock.patch.object(engine, "close_target_app") as mock_close,
                mock.patch.object(guard, "get_protected_targets", return_value=["ide"]),
                mock.patch.object(guard, "append_guard_log"),
                mock.patch.object(guard, "_record_update_trace"),
            ):
                res = guard.run_guard_once(auto_close=False)

            self.assertTrue(res["ok"])
            self.assertEqual(len(res["repatched"]), 1)
            self.assertEqual(res["repatched"][0]["id"], "ide")
            self.assertTrue(ide_patcher.is_already_patched(main_js.read_text(encoding="utf-8")))
            mock_close.assert_not_called()

    def test_launch_target_app_windows_admin_explorer_poll_and_direct_popen_fallback(self):
        with tempfile.TemporaryDirectory() as tmp:
            ide_dir = Path(tmp) / "Antigravity IDE"
            out_dir = ide_dir / "resources" / "app" / "out"
            out_dir.mkdir(parents=True)
            ide_exe = ide_dir / "Antigravity IDE.exe"
            ide_exe.write_bytes(b"MZ_STUB")
            main_js = out_dir / "main.js"
            main_js.write_text("// stub", encoding="utf-8")

            # 1. Elevated: explorer.exe spawns process successfully on 2nd poll -> no fallback Popen
            with (
                mock.patch.object(engine.os, "name", "nt"),
                mock.patch.object(engine, "is_admin", return_value=True),
                mock.patch.object(engine, "find_target_app_executable", return_value=str(ide_exe)),
                mock.patch.object(engine, "is_target_app_running", side_effect=[False, True]),
                mock.patch.object(engine.subprocess, "Popen") as mock_popen_ok,
                mock.patch.object(engine.time, "sleep"),
            ):
                r1 = engine.launch_target_app("ide", target_path=str(main_js), skip_if_running=False)
                self.assertTrue(r1["ok"] and r1["launched"])
                mock_popen_ok.assert_called_once()
                self.assertEqual(mock_popen_ok.call_args.args[0], ["explorer.exe", str(ide_exe)])

            # 2. Elevated: explorer.exe silently drops launch (process stays False for 2.0s) -> falls back to direct Popen([app_path])
            with (
                mock.patch.object(engine.os, "name", "nt"),
                mock.patch.object(engine, "is_admin", return_value=True),
                mock.patch.object(engine, "find_target_app_executable", return_value=str(ide_exe)),
                mock.patch.object(engine, "is_target_app_running", return_value=False),
                mock.patch.object(engine.subprocess, "Popen") as mock_popen_fb,
                mock.patch.object(engine.time, "sleep"),
            ):
                r2 = engine.launch_target_app("ide", target_path=str(main_js), skip_if_running=False)
                self.assertTrue(r2["ok"] and r2["launched"])
                self.assertEqual(mock_popen_fb.call_count, 2)
                self.assertEqual(mock_popen_fb.call_args_list[0].args[0], ["explorer.exe", str(ide_exe)])
                self.assertEqual(mock_popen_fb.call_args_list[1].args[0], [str(ide_exe)])
                self.assertEqual(mock_popen_fb.call_args_list[1].kwargs.get("cwd"), str(ide_dir))

    def test_gui_cli_and_main_relaunch_ide_end_to_end_hermetic(self):
        from patcher import __main__ as pkg_main
        from patcher import cli

        # 1. GUI _post_patch_one_launch: closed_for_restart=True -> relaunches IDE with skip_if_running=False
        with (
            mock.patch.object(
                gui_app,
                "launch_target_app",
                return_value={"ok": True, "launched": True, "path": r"C:\App\Antigravity IDE.exe"},
            ) as mock_gui_launch,
            mock.patch.object(gui_app, "append_guard_log") as mock_gui_log,
        ):
            note = gui_app._post_patch_one_launch(
                "ide",
                "Antigravity IDE",
                r"C:\App\resources\app\out\main.js",
                {"ok": True, "changed": True, "closed_for_restart": True},
                auto_close=True,
                auto_launch=True,
            )
            self.assertEqual(note, " Antigravity IDE перезапущен.")
            mock_gui_launch.assert_called_once_with(
                "ide", target_path=r"C:\App\resources\app\out\main.js", skip_if_running=False
            )
            self.assertTrue(any("Перезапущен Antigravity IDE" in c.args[0] for c in mock_gui_log.call_args_list))

        # 2. GUI _post_patch_one_launch edge case: IDE still running when changed=False (e.g. Guard patched on disk earlier)
        # while user explicitly clicked patch on IDE with auto_close=True & auto_launch=True -> closes, clears cache, relaunches!
        order = []
        with (
            mock.patch.object(gui_app, "is_target_app_running", return_value=True),
            mock.patch.object(
                gui_app,
                "close_target_app",
                side_effect=lambda *a, **kw: (order.append("close"), {"ok": True, "closed": True})[1],
            ),
            mock.patch.object(gui_app, "_clear_ide_v8_caches", side_effect=lambda: order.append("clear") or 1),
            mock.patch.object(
                gui_app,
                "launch_target_app",
                side_effect=lambda *a, **kw: (order.append("launch"), {"ok": True, "launched": True, "path": "Antigravity IDE.exe"})[1],
            ),
            mock.patch.object(gui_app, "append_guard_log"),
        ):
            note2 = gui_app._post_patch_one_launch(
                "ide",
                "Antigravity IDE",
                r"C:\App\main.js",
                {"ok": True, "changed": False, "closed_for_restart": False},
                auto_close=True,
                auto_launch=True,
            )
            self.assertEqual(note2, " Antigravity IDE перезапущен.")
            self.assertEqual(order, ["close", "clear", "launch"])

        # 3. GUI _post_patch_all_launches: restarts IDE when closed_for_restart=True, skips unchanged already-patched IDE
        batch_res = {
            "ok": True,
            "results": [
                {"id": "manager", "name": "Antigravity 2.0", "path": "ls.exe", "ok": True, "changed": True, "hot_swapped": True},
                {"id": "ide", "name": "Antigravity IDE", "path": "main.js", "ok": True, "changed": True, "closed_for_restart": True},
            ],
        }
        with (
            mock.patch.object(gui_app, "is_target_app_running", side_effect=lambda tid: tid == "manager"),
            mock.patch.object(
                gui_app,
                "launch_target_app",
                return_value={"ok": True, "launched": True, "path": "Antigravity IDE.exe"},
            ) as mock_batch_launch,
            mock.patch.object(gui_app, "append_guard_log"),
        ):
            launched, restarted = gui_app._post_patch_all_launches(batch_res, auto_launch=True)
            self.assertEqual(launched, [])
            self.assertEqual(restarted, ["Antigravity IDE"])
            mock_batch_launch.assert_called_once_with("ide", target_path="main.js", skip_if_running=False)

        unchanged_batch = {
            "ok": True,
            "results": [
                {"id": "ide", "name": "Antigravity IDE", "path": "main.js", "ok": True, "changed": False, "closed_for_restart": False},
            ],
        }
        with mock.patch.object(gui_app, "launch_target_app") as mock_noop_launch:
            self.assertEqual(gui_app._post_patch_all_launches(unchanged_batch, auto_launch=True), ([], []))
            mock_noop_launch.assert_not_called()

        # 4. __main__.py --patch-all relaunches IDE when closed_for_restart=True and get_auto_launch_enabled() is True
        import io
        buf = io.StringIO()
        with (
            mock.patch.object(sys, "stdout", buf),
            mock.patch.object(pkg_main, "_attach_windows_console"),
            mock.patch.object(pkg_main, "setup_console"),
            mock.patch.object(guard, "ensure_guard_enabled_by_default"),
            mock.patch.object(
                engine,
                "patch_all",
                return_value={
                    "ok": True,
                    "results": [
                        {
                            "id": "ide",
                            "name": "Antigravity IDE",
                            "path": r"C:\IDE\main.js",
                            "ok": True,
                            "changed": True,
                            "closed_for_restart": True,
                            "message": "ok",
                        }
                    ],
                    "message": "done",
                },
            ),
            mock.patch.object(engine, "get_auto_launch_enabled", return_value=True),
            mock.patch.object(
                engine,
                "launch_target_app",
                return_value={"ok": True, "launched": True, "path": r"C:\IDE\Antigravity IDE.exe"},
            ) as mock_cli_relaunch,
        ):
            rc = pkg_main.main(["--patch-all"])
            self.assertEqual(rc, 0)
            mock_cli_relaunch.assert_called_once_with("ide", target_path=r"C:\IDE\main.js", skip_if_running=False)

        # 5. cli._run_cli_ide_patch closes running IDE, clears cache, and relaunches when main.js changed
        with tempfile.TemporaryDirectory() as tmp:
            js_p = Path(tmp) / "main.js"
            js_p.write_text("before", encoding="utf-8")
            cli_events = []
            with (
                mock.patch.object(sys, "stdout", io.StringIO()),
                mock.patch.object(cli, "do_patch", side_effect=lambda p, **_kw: Path(p).write_text("after", encoding="utf-8")),
                mock.patch.object(cli, "mark_target_protected"),
                mock.patch.object(engine, "invalidate_scan_cache"),
                mock.patch.object(engine, "is_target_app_running", return_value=True),
                mock.patch.object(
                    engine,
                    "close_target_app",
                    side_effect=lambda *a, **kw: (cli_events.append("close"), {"ok": True, "closed": True})[1],
                ),
                mock.patch.object(engine, "_clear_ide_v8_caches", side_effect=lambda: cli_events.append("clear") or 1),
                mock.patch.object(engine, "get_auto_launch_enabled", return_value=True),
                mock.patch.object(
                    engine,
                    "launch_target_app",
                    side_effect=lambda *a, **kw: (cli_events.append("launch"), {"ok": True, "launched": True})[1],
                ),
            ):
                cli._run_cli_ide_patch(str(js_p), show_search_line=False)
            self.assertEqual(cli_events, ["close", "clear", "launch"])

    def test_ide_patcher_isolation_executable_lookup_guard_relaunch_and_cli_reapply(self):
        import io
        from patcher import cli
        from patcher.utils import captcha

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)

            # 1. find_target_app_executable("ide") on Windows NEVER resolves to Antigravity.exe (Antigravity 2.0)
            shared_dir = root / "MixedDir"
            out_dir = shared_dir / "resources" / "app" / "out"
            out_dir.mkdir(parents=True)
            (shared_dir / "Antigravity.exe").write_bytes(b"AG2_EXE")
            fake_main = out_dir / "main.js"
            fake_main.write_text("function a(){return resetIsTierGCPTos(),this.authSvc.isGoogleInternal}", encoding="utf-8")

            with (
                mock.patch.object(engine.os, "name", "nt"),
                mock.patch.object(engine.sys, "platform", "win32"),
                mock.patch.dict(os.environ, {"LOCALAPPDATA": str(root / "empty_localapp")}, clear=False),
            ):
                self.assertEqual(engine.find_target_app_executable("ide", target_path=str(fake_main)), "")
                ide_exe = shared_dir / "Antigravity IDE.exe"
                ide_exe.write_bytes(b"IDE_EXE")
                self.assertEqual(
                    os.path.normcase(engine.find_target_app_executable("ide", target_path=str(fake_main))),
                    os.path.normcase(str(ide_exe)),
                )

            # 2. ide/patcher.py do_patch PermissionError retry terminates ONLY ["Antigravity IDE", "antigravity-ide"]
            orig_open = open
            write_attempts = {"n": 0}

            def _flaky_open(file, mode="r", *a, **kw):
                if str(file) == str(fake_main) and "w" in mode:
                    write_attempts["n"] += 1
                    if write_attempts["n"] == 1:
                        raise PermissionError("locked main.js")
                return orig_open(file, mode, *a, **kw)

            with (
                mock.patch.object(sys, "stdout", io.StringIO()),
                mock.patch.object(ide_patcher.os, "name", "nt"),
                mock.patch.object(ide_patcher.sys, "platform", "win32"),
                mock.patch.object(ide_patcher, "check_ag_version", return_value=(ide_discovery.VersionStatus.OK, "2.9.0")),
                mock.patch.object(ide_patcher, "_ide_cache_dirs", return_value=[]),
                mock.patch.object(engine, "_patch_ide_companions", return_value={"ok": True, "changed": False, "details": []}),
                mock.patch.object(cli, "confirmed", return_value=True),
                mock.patch.object(ide_patcher, "terminate_processes") as mock_ide_term,
                mock.patch.object(ide_patcher.time, "sleep"),
                mock.patch("builtins.open", side_effect=_flaky_open),
            ):
                ok_first = ide_patcher.do_patch(str(fake_main))
            self.assertTrue(ok_first)
            mock_ide_term.assert_called_once_with(["Antigravity IDE", "antigravity-ide"])
            self.assertTrue(ide_patcher.is_already_patched(fake_main.read_text(encoding="utf-8")))

            # 3. CLI re-apply when main.js is ALREADY patched on disk (after_hash == before_hash):
            # cancelling captcha returns False and does NOT close running IDE;
            # confirming captcha runs _patch_ide_companions(force=True), returns True, and _run_cli_ide_patch restarts IDE!
            with (
                mock.patch.object(sys, "stdout", io.StringIO()),
                mock.patch.object(ide_patcher, "check_ag_version", return_value=(ide_discovery.VersionStatus.OK, "2.9.0")),
                mock.patch.object(captcha, "confirm_with_captcha", return_value=False),
                mock.patch.object(cli, "mark_target_protected") as mock_prot_cancel,
                mock.patch.object(engine, "is_target_app_running", return_value=True),
                mock.patch.object(engine, "close_target_app") as mock_close_cancel,
            ):
                self.assertFalse(cli._run_cli_ide_patch(str(fake_main)))
                mock_prot_cancel.assert_not_called()
                mock_close_cancel.assert_not_called()

            reapply_events = []
            with (
                mock.patch.object(sys, "stdout", io.StringIO()),
                mock.patch.object(ide_patcher, "check_ag_version", return_value=(ide_discovery.VersionStatus.OK, "2.9.0")),
                mock.patch.object(ide_patcher, "_ide_cache_dirs", return_value=[]),
                mock.patch.object(captcha, "confirm_with_captcha", return_value=True),
                mock.patch.object(
                    engine,
                    "_patch_ide_companions",
                    side_effect=lambda p, force=False, auto_close=False: (
                        reapply_events.append(("companions", force)),
                        {"ok": True, "changed": False, "details": []},
                    )[1],
                ),
                mock.patch.object(cli, "mark_target_protected"),
                mock.patch.object(engine, "invalidate_scan_cache"),
                mock.patch.object(engine, "is_target_app_running", return_value=True),
                mock.patch.object(
                    engine,
                    "close_target_app",
                    side_effect=lambda *a, **kw: (reapply_events.append("close"), {"ok": True, "closed": True})[1],
                ),
                mock.patch.object(engine, "_clear_ide_v8_caches", side_effect=lambda: reapply_events.append("clear") or 1),
                mock.patch.object(engine, "get_auto_launch_enabled", return_value=True),
                mock.patch.object(
                    engine,
                    "launch_target_app",
                    side_effect=lambda *a, **kw: (reapply_events.append("launch"), {"ok": True, "launched": True})[1],
                ),
            ):
                self.assertTrue(cli._run_cli_ide_patch(str(fake_main)))
            self.assertEqual(reapply_events, [("companions", True), "close", "clear", "launch"])

            # 4. guard.run_guard_once(auto_close=True) preserves path + closed_for_restart in repatched,
            # and gui_app._post_guard_once_launches relaunches closed IDE when auto_launch=True
            state_dir = root / "state_guard"
            state_dir.mkdir()
            guard_js = root / "guard_main.js"
            guard_js.write_text("function g(){return resetIsTierGCPTos(),this.authSvc.isGoogleInternal}", encoding="utf-8")
            fake_paths = {"manager": "", "ide": str(guard_js), "agy": "", "vscode": "", "vscode_agy": ""}
            with (
                mock.patch.object(engine, "get_state_dir", return_value=str(state_dir)),
                mock.patch.object(engine, "_resolve_target_paths", return_value=fake_paths),
                mock.patch.object(engine, "_ide_cache_dirs", return_value=[]),
                mock.patch.object(engine, "find_gemini_antigravity_binary", return_value=""),
                mock.patch.object(engine, "is_target_app_running", return_value=True),
                mock.patch.object(engine, "close_target_app", return_value={"ok": True, "closed": True, "was_running": True}),
                mock.patch.object(guard, "get_protected_targets", return_value=["ide"]),
                mock.patch.object(guard, "append_guard_log"),
                mock.patch.object(guard, "_record_update_trace"),
            ):
                g_res = guard.run_guard_once(auto_close=True)
            self.assertTrue(g_res["ok"])
            self.assertEqual(len(g_res["repatched"]), 1)
            self.assertTrue(g_res["repatched"][0]["closed_for_restart"])
            self.assertEqual(g_res["repatched"][0]["path"], str(guard_js))

            with (
                mock.patch.object(
                    gui_app,
                    "launch_target_app",
                    return_value={"ok": True, "launched": True, "path": str(ide_exe)},
                ) as mock_guard_relaunch,
                mock.patch.object(gui_app, "append_guard_log"),
            ):
                restarted = gui_app._post_guard_once_launches(g_res, auto_launch=True)
                self.assertEqual(restarted, ["Antigravity IDE"])
                mock_guard_relaunch.assert_called_once_with("ide", target_path=str(guard_js), skip_if_running=False)


class TestAuditAndMacOSFixes(unittest.TestCase):
    def test_tls_handshake_timeout_detected_and_classified(self):
        class _FakeSock:
            def __enter__(self):
                return self

            def __exit__(self, *a):
                return False

        with (
            mock.patch.object(engine.socket, "getaddrinfo", return_value=[(0, 0, 0, "", ("172.217.119.4", 443))]),
            mock.patch.object(engine.socket, "create_connection", return_value=_FakeSock()),
            mock.patch.object(engine, "_probe_tls_handshake", side_effect=TimeoutError("timed out")),
            mock.patch.object(engine, "_inspect_hosts_file_overrides", return_value=[]),
            mock.patch.object(engine, "_get_system_dns_servers", return_value=["1.1.1.1"]),
        ):
            net = engine.check_network_diagnostics(timeout=1.0)
        self.assertFalse(net["ok"])
        self.assertEqual(
            net["tls_failed"],
            ["cloudcode-pa.googleapis.com", "daily-cloudcode-pa.googleapis.com", "generativelanguage.googleapis.com"],
        )
        self.assertIn("TLS handshake", net["message"])

        probs = diagnostics.classify_problems(
            targets=[], network_res=net, ag2_stages=[], ide_stages=[], recent_errors=[]
        )
        self.assertIn("TLS_HANDSHAKE_FAILED", {p["code"] for p in probs})

    def test_macos_library_logs_antigravity_discovery_and_loadcodeassist_error(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            mac_logs = root / "Library" / "Logs" / "Antigravity"
            mac_logs.mkdir(parents=True)
            (mac_logs / "main.log").write_text("2026-12-07 09:36:44 [info] starting app\n", encoding="utf-8")
            (mac_logs / "language_server.log").write_text(
                'E1207 09:37:01.000000 123 auth.go:99] failed to get load code assist response: '
                'Post "https://daily-cloudcode-pa.googleapis.com/v1internal:loadCodeAssist": net/http: TLS handshake timeout\n',
                encoding="utf-8",
            )
            roots = {
                "ag2": str(root / "Library" / "Application Support" / "Antigravity"),
                "ag2_logs": str(mac_logs),
                "ide": str(root / "Library" / "Application Support" / "Antigravity IDE"),
                "ide_logs": str(root / "Library" / "Logs" / "Antigravity IDE"),
                "gemini": str(root / ".gemini" / "antigravity"),
            }
            sources = diagnostics.discover_antigravity_log_sources(roots=roots)
            self.assertEqual(Path(sources["ag2_main"]).resolve(), (mac_logs / "main.log").resolve())
            self.assertEqual(Path(sources["ag2_ls"]).resolve(), (mac_logs / "language_server.log").resolve())

            probs = diagnostics.classify_problems(
                targets=[],
                network_res={"ok": True},
                ag2_stages=[],
                ide_stages=[],
                recent_errors=[
                    'Post "https://daily-cloudcode-pa.googleapis.com/v1internal:loadCodeAssist": net/http: TLS handshake timeout'
                ],
            )
            self.assertIn("LOG_NETWORK_ERROR", {p["code"] for p in probs})

    def test_elf64_prefers_real_text_section_over_init(self):
        import struct
        from patcher.utils.binary import inspect_binary_layout

        shstr = b"\x00.init\x00.text\x00.shstrtab\x00"
        init_off, init_va, init_sz = 0x200, 0x1000, 0x20
        text_off, text_va, text_sz = 0x300, 0x2000, 0x40
        str_off = 0x340
        shoff = 0x400

        buf = bytearray(shoff + 4 * 64)
        buf[0:16] = b"\x7fELF\x02\x01\x01" + b"\x00" * 9
        struct.pack_into("<HHIQQQIHHHHHH", buf, 16, 2, 62, 1, text_va, 0, shoff, 0, 64, 56, 0, 64, 4, 3)
        buf[str_off : str_off + len(shstr)] = shstr

        struct.pack_into("<IIQQQQIIQQ", buf, shoff + 1 * 64, 1, 1, 0x6, init_va, init_off, init_sz, 0, 0, 16, 0)
        struct.pack_into("<IIQQQQIIQQ", buf, shoff + 2 * 64, 7, 1, 0x6, text_va, text_off, text_sz, 0, 0, 16, 0)
        struct.pack_into("<IIQQQQIIQQ", buf, shoff + 3 * 64, 13, 3, 0, 0, str_off, len(shstr), 0, 0, 1, 0)

        layout = inspect_binary_layout(bytes(buf))
        self.assertEqual(layout["format"], "elf")
        self.assertEqual(layout["text_raw_offset"], text_off)
        self.assertEqual(layout["text_va"], text_va)
        self.assertEqual(layout["text_vsize"], text_sz)

    def test_win_mutex_access_denied_blocks_duplicate_instance(self):
        if os.name != "nt":
            self.skipTest("Windows mutex test runs on Windows")
        from patcher.utils import admin

        fake_k32 = mock.MagicMock()
        fake_k32.CreateMutexW.return_value = 0
        fake_k32.GetLastError.return_value = 5
        with mock.patch.object(admin.ctypes.windll, "kernel32", fake_k32):
            self.assertFalse(admin.acquire_single_instance_lock("DePatch_Test_AccessDenied", wait_sec=0.0))

    def test_updater_blocks_redirect_without_sha256_and_compares_versions(self):
        import hashlib

        self.assertFalse(update_utils._is_newer_version("v1.2.0", "1.2"))
        self.assertTrue(update_utils._is_newer_version("v1.2.1", "1.2"))

        with tempfile.TemporaryDirectory() as tmp:
            fake_exe = Path(tmp) / "DePatch_Windows_x64.exe"
            fake_exe.write_bytes(b"OLD_EXE")
            payload = b"X" * (600 * 1024)
            sha = hashlib.sha256(payload).hexdigest()
            rel = {
                "tag": "v99.0.0",
                "from_redirect": True,
                "assets": [
                    {"name": "DePatch_Windows_x64.exe", "url": "https://example.com/bin.exe", "size": len(payload)},
                    {"name": "SHA256SUMS.txt", "url": "https://example.com/SHA256SUMS.txt", "size": 128},
                ],
            }

            def _fake_dl(_u, d, **_kw):
                Path(d).write_bytes(payload)
                return len(payload), sha

            with (
                mock.patch.object(update_utils.sys, "frozen", True, create=True),
                mock.patch.object(update_utils.sys, "executable", str(fake_exe)),
                mock.patch.object(update_utils.sys, "platform", "win32"),
                mock.patch.object(update_utils.platform, "machine", return_value="AMD64"),
                mock.patch.object(update_utils, "get_expected_asset_name", return_value="DePatch_Windows_x64.exe"),
                mock.patch.object(update_utils, "cleanup_stale_update_files"),
                mock.patch.object(update_utils, "_download_file", side_effect=_fake_dl),
                mock.patch.object(update_utils, "_fetch_expected_sha256", return_value=None),
            ):
                res = update_utils.perform_self_update(release_info=rel)
            self.assertFalse(res["ok"])
            self.assertFalse(res["updated"])
            self.assertIn("SHA-256", res["message"])

    def test_atomic_copy_rejects_symlink_source(self):
        import stat
        from patcher.utils import atomic

        st_lnk = os.stat_result((stat.S_IFLNK | 0o777, 0, 0, 1, 0, 0, 10, 0, 0, 0))
        st_reg = os.stat_result((stat.S_IFREG | 0o644, 0, 0, 1, 0, 0, 10, 0, 0, 0))

        def _fake_lstat(p):
            return st_lnk if "bak" in p else st_reg

        with mock.patch.object(atomic.os, "lstat", side_effect=_fake_lstat):
            with self.assertRaises(ValueError):
                atomic.atomic_copy_file_posix("/tmp/fake.agybak", "/tmp/target.bin")

    def test_onboard_gate_arm64_and_macho_lrodata_gopcln(self):
        import struct
        from patcher.agy import patcher as agy_patcher
        from patcher.manager import patcher as mgr_patcher
        from patcher.utils.binary import inspect_binary_layout

        text_off, text_sz = 0x200, 0x200
        pcln_off, pcln_sz = 0x400, 0x100
        buf = bytearray(0x600)
        struct.pack_into("<IIIIIII", buf, 0, 0xFEEDFACF, 0x0100000C, 0, 2, 1, 232, 0)
        pos = 32
        struct.pack_into("<II16sQQQQIIII", buf, pos, 0x19, 232, b"__TEXT", 0x100000000, 0x600, 0, 0x600, 5, 5, 2, 0)
        spos = pos + 72
        struct.pack_into("<16s16sQQIIIIIIII", buf, spos, b"__text", b"__TEXT", 0x100000200, text_sz, text_off, 2, 0, 0, 0x80000400, 0, 0, 0)
        struct.pack_into("<16s16sQQIIIIIIII", buf, spos + 80, b"__lrodata_gopcln", b"__TEXT", 0x100000400, pcln_sz, pcln_off, 2, 0, 0, 0, 0, 0, 0)

        mgr_stub = b"\x03\x20\x40\x39\x83\x01\x00\x36\x00\x00\x00\x00\x03\x10\x06\xa9"
        onb_stub = b"\x24\x01\x80\xd2\xe5\x03\x1f\xaa\xe6\x03\x1f\xaa\xca\xd2\xf0\x97\xe1\x00\x00\xb5\xe0\x77\x40\xf9"
        buf[0x220 : 0x220 + len(mgr_stub)] = mgr_stub
        buf[0x260 : 0x260 + len(onb_stub)] = onb_stub

        layout = inspect_binary_layout(bytes(buf))
        self.assertEqual(layout["format"], "macho")
        self.assertEqual(layout["arch"], "arm64")
        self.assertIn((pcln_off, pcln_off + pcln_sz), layout["rodata_ranges"])

        overall, p_kind, matches = mgr_patcher.resolve_manager_gates(bytes(buf))
        self.assertEqual(overall, "unpatched")
        self.assertEqual(p_kind, "unpatched")
        descs = [g.desc for _k, _o, g in matches]
        self.assertEqual(descs, ["hasValidAuth=true (arm64)", "onboardUser bypass (arm64)"])
        self.assertIn("onboardUser bypass (arm64)", agy_patcher._ALL_AGY_CONCRETE_GATES)

        for _k, off, g in matches:
            buf[off : off + len(g.fix)] = g.fix
        overall2, p_kind2, matches2 = mgr_patcher.resolve_manager_gates(bytes(buf))
        self.assertEqual(overall2, "patched")
        self.assertEqual(p_kind2, "patched")
        self.assertEqual(len(matches2), 2)

    def test_resign_macos_bundle_and_binary_invoke_and_verify_codesign(self):
        import subprocess
        from patcher.utils import file as file_utils

        calls = []

        def _fake_run(cmd, **kw):
            calls.append(list(cmd))
            return mock.MagicMock(returncode=0, stderr="")

        with (
            mock.patch.object(file_utils.sys, "platform", "darwin"),
            mock.patch.object(file_utils.subprocess, "run", side_effect=_fake_run),
            mock.patch.object(file_utils, "remove_macos_quarantine"),
            mock.patch("patcher.utils.console.info"),
            mock.patch("patcher.utils.console.ok"),
            mock.patch("patcher.utils.console.warn"),
        ):
            self.assertTrue(file_utils.resign_macos_bundle("/Applications/Antigravity.app/Contents/Resources/bin/ls"))
            self.assertTrue(file_utils.resign_macos_binary("/Applications/Antigravity.app/Contents/Resources/bin/ls"))

        self.assertTrue(any("--sign" in c and "--deep" in c for c in calls))
        self.assertTrue(any("--verify" in c and "--deep" in c for c in calls))
        self.assertTrue(any("--verify" in c and "--deep" not in c for c in calls))

        with (
            mock.patch.object(file_utils.sys, "platform", "darwin"),
            mock.patch.object(file_utils.subprocess, "run", side_effect=subprocess.TimeoutExpired("codesign", 30)),
        ):
            self.assertFalse(file_utils.verify_macos_codesign("/Applications/Antigravity.app", deep=True))

    def test_interprocess_config_lock_is_reentrant_without_self_deadlock(self):
        with tempfile.TemporaryDirectory() as tmp:
            open_calls = []
            orig_open = open

            def _counting_open(path, *a, **kw):
                if str(path).endswith("config.lock"):
                    open_calls.append(path)
                return orig_open(path, *a, **kw)

            with (
                mock.patch.object(engine, "get_state_dir", return_value=tmp),
                mock.patch("builtins.open", side_effect=_counting_open),
            ):
                engine.set_auto_launch_enabled(False)
                self.assertEqual(len(open_calls), 1, "Nested lock must be re-entrant within same thread")
                open_calls.clear()
                engine.mark_target_protected("manager")
                self.assertEqual(len(open_calls), 1, "mark_target_protected -> set_protected_targets must reuse lock")
                self.assertFalse(engine.get_auto_launch_enabled())
                self.assertEqual(engine.get_protected_targets(), ["manager"])

    def test_macos_and_legacy_self_update_compat(self):
        import hashlib

        rel_v120 = {
            "tag": "v1.2.0",
            "from_redirect": False,
            "assets": [
                {"name": "DePatch_v1.2.0_macOS", "url": "https://example.com/v1.2.0/DePatch_v1.2.0_macOS", "size": 700000},
                {"name": "DePatch_macOS", "url": "https://example.com/v1.2.0/DePatch_macOS", "size": 700000},
                {"name": "DePatch_v1.2.0_Linux_x64", "url": "https://example.com/v1.2.0/DePatch_v1.2.0_Linux_x64", "size": 700000},
                {"name": "DePatch_Linux_x64", "url": "https://example.com/v1.2.0/DePatch_Linux_x64", "size": 700000},
                {"name": "DePatch_v1.2.0_Windows_x64.exe", "url": "https://example.com/v1.2.0/DePatch_v1.2.0_Windows_x64.exe", "size": 700000},
                {"name": "DePatch_Windows_x64.exe", "url": "https://example.com/v1.2.0/DePatch_Windows_x64.exe", "size": 700000},
                {"name": "SHA256SUMS.txt", "url": "https://example.com/v1.2.0/SHA256SUMS.txt", "size": 256},
            ],
        }
        mac_a, mac_sums = update_utils.select_release_asset(rel_v120, sys_platform="darwin", machine="arm64")
        self.assertEqual(mac_a["name"], "DePatch_v1.2.0_macOS")
        self.assertEqual(mac_sums, "https://example.com/v1.2.0/SHA256SUMS.txt")

        leg_mac, leg_sums = update_utils.select_release_asset(
            {"tag": "v1.2.0", "from_redirect": False, "assets": [a for a in rel_v120["assets"] if "_v1.2.0_" not in a["name"]]},
            expected_name="DePatch_macOS",
        )
        self.assertEqual(leg_mac["name"], "DePatch_macOS")
        self.assertEqual(leg_sums, "https://example.com/v1.2.0/SHA256SUMS.txt")

        with tempfile.TemporaryDirectory() as tmp:
            bin_dir = Path(tmp) / "Downloads"
            bin_dir.mkdir()
            mac_bin = bin_dir / "DePatch_macOS"
            mac_bin.write_bytes(b"OLD_MACHO")
            new_payload = b"NEW_MACHO_UNIVERSAL2" + b"\x00" * (600 * 1024)
            new_sha = hashlib.sha256(new_payload).hexdigest()

            def _fake_dl(_u, dest, **_kw):
                Path(dest).write_bytes(new_payload)
                return len(new_payload), new_sha

            calls = []
            popen_calls = []

            def _fake_run(cmd, **kw):
                calls.append(list(cmd))
                return mock.MagicMock(returncode=0)

            def _fake_popen(cmd, **kw):
                popen_calls.append((list(cmd), dict(kw)))
                return mock.MagicMock(pid=12345)

            rel_v99 = {
                "tag": "v99.0.0",
                "from_redirect": False,
                "assets": [
                    {"name": "DePatch_v99.0.0_macOS", "url": "https://example.com/v99.0.0/DePatch_v99.0.0_macOS", "size": len(new_payload)},
                    {"name": "DePatch_macOS", "url": "https://example.com/v99.0.0/DePatch_macOS", "size": len(new_payload)},
                    {"name": "SHA256SUMS.txt", "url": "https://example.com/v99.0.0/SHA256SUMS.txt", "size": 256},
                ],
            }
            with (
                mock.patch.object(update_utils.sys, "frozen", True, create=True),
                mock.patch.object(update_utils.sys, "executable", str(mac_bin)),
                mock.patch.object(update_utils.sys, "platform", "darwin"),
                mock.patch.object(update_utils.os, "name", "posix"),
                mock.patch.object(update_utils.platform, "machine", return_value="arm64"),
                mock.patch.object(update_utils, "cleanup_stale_update_files"),
                mock.patch.object(update_utils, "_download_file", side_effect=_fake_dl),
                mock.patch.object(update_utils, "_fetch_expected_sha256", return_value=new_sha),
                mock.patch.object(update_utils, "_write_installed_release_tag"),
                mock.patch.object(update_utils, "sync_desktop_shortcuts") as mock_sync,
                mock.patch("patcher.utils.file.fix_posix_permissions"),
                mock.patch("patcher.core.guard.append_guard_log"),
                mock.patch("patcher.core.guard._stop_running_guard"),
                mock.patch.object(update_utils.os, "chmod"),
                mock.patch.object(update_utils.subprocess, "run", side_effect=_fake_run),
                mock.patch.object(update_utils.subprocess, "Popen", side_effect=_fake_popen),
            ):
                upd_res = update_utils.perform_self_update(release_info=rel_v99)

            self.assertTrue(upd_res["ok"], upd_res)
            self.assertTrue(upd_res["updated"])
            self.assertTrue(upd_res["restart_required"])
            self.assertEqual(mac_bin.read_bytes(), new_payload)
            self.assertTrue(any("com.apple.quarantine" in c for c in calls))
            mock_sync.assert_called_once()
            self.assertEqual(len(popen_calls), 1)
            self.assertEqual(popen_calls[0][0], [str(mac_bin)])
            self.assertEqual(popen_calls[0][1]["env"].get("DEPATCH_RELAUNCH"), "1")
            self.assertEqual(popen_calls[0][1]["env"].get("PYINSTALLER_RESET_ENVIRONMENT"), "1")

    def test_v240_x64_manager_gates_resolve_patch_and_verify(self):
        import io
        from patcher.agy import patcher as agy_patcher
        from patcher.core import engine
        from patcher.manager import patcher as mgr_patcher

        self.assertGreaterEqual(engine._DISK_CACHE_SCHEMA, 3)

        # Synthetic x64 .text buffer containing all 5 v2.40.0 manager gates
        buf = bytearray(0x600)
        # 1) MANAGER_GATE_X64_DISP32
        g1 = b"\x80\x78\x08\x00\x74\x47\x48\x8b\x94\x24\x90\x00\x00\x00\x48\x89\x50\x60"
        # 2) ONBOARD_GATE_X64_JE (4-byte nop + call + test rbx,rbx + je rel8)
        g2 = b"\xbe\x09\x00\x00\x00\x45\x31\xc0\x45\x31\xc9\x0f\x1f\x40\x00\xe8\x9b\x51\xfa\xff\x48\x85\xdb\x74\x7d"
        # 3) UNIFIED_LOGIN_GATE_X64
        g3 = b"\x81\x38true\x75\x07\xb8\x01\x00\x00\x00\xc9\xc3\x31\xc0\xc9\xc3\x0f\xb6\x44\x24\x20\xc9\xc3"
        # 4) FREE_TIER_GATE_X64
        g4 = (
            b"\x48\x85\xc0\x74\x0a\x48\x8b\x50\x10\x48\x8b\x70\x18\xeb\x04\x31\xf6\x31\xd2\x31\xff"
            b"\xeb\x03\x48\xff\xc7\x48\x39\xfe\x7e\x47\x4c\x8b\x04\xfa\x4d\x85\xc0"
        )
        # 5) CONSUMER_ONBOARD_GATE_X64
        g5 = b"\xbe\x09\x00\x00\x00\x45\x31\xc0\x45\x31\xc9\xe8\xe1\xe6\xfa\xff\x90\x48\x85\xdb\x75\x60\x48\x85\xc0"

        for off, blob in ((0x40, g1), (0x100, g2), (0x180, g3), (0x200, g4), (0x280, g5)):
            buf[off : off + len(blob)] = blob

        overall, p_kind, matches = mgr_patcher.resolve_manager_gates(bytes(buf))
        self.assertEqual(overall, "unpatched")
        self.assertEqual(p_kind, "unpatched")
        descs = [g.desc for _k, _o, g in matches]
        self.assertEqual(
            descs,
            [
                "hasValidAuth=true (x64, disp32)",
                "onboardUser bypass (x64, je->jmp)",
                "unifiedLogin=false (x64)",
                "freeTierEligibility=ok (x64)",
                "onboardConsumer bypass (x64)",
            ],
        )
        for d in descs:
            self.assertIn(d, agy_patcher._ALL_AGY_CONCRETE_GATES)

        # Verify hints before patching
        bio = io.BytesIO(buf)
        for kind, off, g in matches:
            self.assertEqual(kind, "unpatched")
            self.assertEqual(g.verify_at_offset(bio, off), "unpatched")
            buf[off : off + len(g.fix)] = g.fix

        overall2, p_kind2, matches2 = mgr_patcher.resolve_manager_gates(bytes(buf))
        self.assertEqual(overall2, "patched")
        self.assertEqual(p_kind2, "patched")
        self.assertEqual(len(matches2), 5)
        bio2 = io.BytesIO(buf)
        for kind, off, g in matches2:
            self.assertEqual(kind, "patched")
            self.assertEqual(g.verify_at_offset(bio2, off), "patched")

    def test_v240_linux_nonop_gates_and_remote_elf_patcher_and_self_update_150_to_160(self):
        import hashlib
        import struct
        import subprocess
        from patcher.manager import patcher as mgr_patcher
        from patcher.manager import remote_patcher
        from patcher.utils import update as update_utils

        # 1) Verify Linux/macOS x64 no-nop variants & remote ELF64 patcher script on synthetic ELF64 x64
        text_off, text_sz = 0x100, 0x400
        elf = bytearray(text_off + text_sz)
        elf[0:4] = b"\x7fELF"
        elf[4] = 2  # ELFCLASS64
        elf[5] = 1  # ELFDATA2LSB
        struct.pack_into("<H", elf, 18, 62)  # EM_X86_64
        struct.pack_into("<Q", elf, 32, 64)  # e_phoff
        struct.pack_into("<H", elf, 54, 56)  # e_phentsize
        struct.pack_into("<H", elf, 56, 1)  # e_phnum
        # PT_LOAD (1), PF_X|PF_R (5), p_offset=text_off, p_filesz=text_sz
        struct.pack_into("<II", elf, 64, 1, 5)
        struct.pack_into("<Q", elf, 64 + 8, text_off)
        struct.pack_into("<Q", elf, 64 + 32, text_sz)

        g1 = b"\x80\x78\x08\x00\x74\x47\x48\x8b\x94\x24\x90\x00\x00\x00\x48\x89\x50\x60"
        g2_nonop = b"\xbe\x09\x00\x00\x00\x45\x31\xc0\x45\x31\xc9\xe8\x11\x22\x33\x44\x48\x85\xdb\x74\x7d"
        g3 = b"\x81\x38true\x75\x07\xb8\x01\x00\x00\x00\xc9\xc3\x31\xc0\xc9\xc3\x0f\xb6\x44\x24\x28\xc9\xc3"
        g4_flex = (
            b"\x48\x85\xc0\x74\x0a\x48\x8b\x50\x10\x48\x8b\x70\x18\xeb\x04\x31\xf6\x31\xd2\x31\xff"
            b"\xeb\x03\x48\xff\xc7\x48\x39\xfe\x7e\x49\x4c\x8b\x04\xfa\x4d\x85\xc0"
        )
        g5_nonop = b"\xbe\x09\x00\x00\x00\x45\x31\xc0\x45\x31\xc9\xe8\xaa\xbb\xcc\xdd\x48\x85\xdb\x75\x60\x48\x85\xc0"

        for rel_off, blob in ((0x20, g1), (0x80, g2_nonop), (0x100, g3), (0x180, g4_flex), (0x220, g5_nonop)):
            elf[text_off + rel_off : text_off + rel_off + len(blob)] = blob

        overall, _pk, matches = mgr_patcher.resolve_manager_gates(bytes(elf))
        self.assertEqual(overall, "unpatched")
        self.assertEqual(len(matches), 5)

        with tempfile.TemporaryDirectory() as tmp:
            elf_path = Path(tmp) / "language_server"
            elf_path.write_bytes(elf)
            script_path = Path(tmp) / "remote_patch.py"
            script_path.write_text(remote_patcher._REMOTE_ELF_PATCHER_SOURCE, encoding="utf-8")
            r1 = subprocess.run([sys.executable, str(script_path), str(elf_path)], capture_output=True, text=True)
            self.assertEqual(r1.returncode, 10, r1.stdout + r1.stderr)
            self.assertIn("5 gate(s)", r1.stdout)
            ov_after, _, m_after = mgr_patcher.resolve_manager_gates(elf_path.read_bytes())
            self.assertEqual(ov_after, "patched")
            self.assertEqual(len(m_after), 5)
            # Re-running remote patcher is idempotent (exit 0)
            r2 = subprocess.run([sys.executable, str(script_path), str(elf_path)], capture_output=True, text=True)
            self.assertEqual(r2.returncode, 0, r2.stdout + r2.stderr)

        # 2) Verify cross-OS self-updater selection & version comparison from v1.5.0 -> v1.6.0
        self.assertTrue(update_utils._is_newer_version("v1.6.0", "1.5.0"))
        self.assertFalse(update_utils._is_newer_version("v1.6.0", "1.6.0"))
        rel_160 = {
            "tag": "v1.6.0",
            "from_redirect": False,
            "assets": [
                {"name": "DePatch_v1.6.0_Windows_x64.exe", "url": "https://example.com/v1.6.0/DePatch_v1.6.0_Windows_x64.exe", "size": 15000000},
                {"name": "DePatch_v1.6.0_Windows_arm64.exe", "url": "https://example.com/v1.6.0/DePatch_v1.6.0_Windows_arm64.exe", "size": 15000000},
                {"name": "DePatch_v1.6.0_Linux_x64", "url": "https://example.com/v1.6.0/DePatch_v1.6.0_Linux_x64", "size": 15000000},
                {"name": "DePatch_v1.6.0_Linux_arm64", "url": "https://example.com/v1.6.0/DePatch_v1.6.0_Linux_arm64", "size": 15000000},
                {"name": "DePatch_v1.6.0_macOS", "url": "https://example.com/v1.6.0/DePatch_v1.6.0_macOS", "size": 25000000},
                {"name": "SHA256SUMS.txt", "url": "https://example.com/v1.6.0/SHA256SUMS.txt", "size": 512},
            ],
        }
        for plat, mach, want in (
            ("win32", "AMD64", "DePatch_v1.6.0_Windows_x64.exe"),
            ("win32", "ARM64", "DePatch_v1.6.0_Windows_arm64.exe"),
            ("linux", "x86_64", "DePatch_v1.6.0_Linux_x64"),
            ("linux", "aarch64", "DePatch_v1.6.0_Linux_arm64"),
            ("darwin", "arm64", "DePatch_v1.6.0_macOS"),
            ("darwin", "x86_64", "DePatch_v1.6.0_macOS"),
        ):
            asset, sums_url = update_utils.select_release_asset(rel_160, sys_platform=plat, machine=mach)
            self.assertIsNotNone(asset, (plat, mach))
            self.assertEqual(asset["name"], want)
            self.assertTrue(sums_url and sums_url.endswith("SHA256SUMS.txt"))

        # Verify Linux frozen self-update succeeds cleanly with SHA-256 verification and relaunch
        with tempfile.TemporaryDirectory() as tmp:
            lin_bin = Path(tmp) / "DePatch_Linux_x64"
            lin_bin.write_bytes(b"OLD_LINUX_BIN")
            new_payload = b"NEW_LINUX_160" * 60000
            new_sha = hashlib.sha256(new_payload).hexdigest()
            popen_calls = []

            def _fake_dl(_url, dst, **_kw):
                Path(dst).write_bytes(new_payload)
                return len(new_payload), new_sha

            with (
                mock.patch.object(update_utils, "VERSION", "1.5.0"),
                mock.patch.object(update_utils.sys, "frozen", True, create=True),
                mock.patch.object(update_utils.sys, "executable", str(lin_bin)),
                mock.patch.object(update_utils.sys, "platform", "linux"),
                mock.patch.object(update_utils.os, "name", "posix"),
                mock.patch.object(update_utils.platform, "machine", return_value="x86_64"),
                mock.patch.object(update_utils, "cleanup_stale_update_files"),
                mock.patch.object(update_utils, "_download_file", side_effect=_fake_dl),
                mock.patch.object(update_utils, "_fetch_expected_sha256", return_value=new_sha),
                mock.patch.object(update_utils, "_write_installed_release_tag"),
                mock.patch.object(update_utils, "sync_desktop_shortcuts"),
                mock.patch("patcher.utils.file.fix_posix_permissions"),
                mock.patch("patcher.core.guard.append_guard_log"),
                mock.patch("patcher.core.guard._stop_running_guard"),
                mock.patch.object(update_utils.os, "chmod"),
                mock.patch.object(update_utils.subprocess, "Popen", side_effect=lambda cmd, **kw: popen_calls.append((cmd, kw)) or mock.MagicMock()),
            ):
                upd_res = update_utils.perform_self_update(release_info=rel_160)

            self.assertTrue(upd_res["ok"], upd_res)
            self.assertTrue(upd_res["updated"])
            self.assertTrue(upd_res["restart_required"])
            self.assertEqual(lin_bin.read_bytes(), new_payload)
            self.assertEqual(popen_calls[0][0], [str(lin_bin)])
            self.assertEqual(popen_calls[0][1]["env"].get("DEPATCH_RELAUNCH"), "1")


if __name__ == "__main__":
    unittest.main()
