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
        self.assertEqual(constants.VERSION, "1.0.2")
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
        self.assertIn("Downloads", ps1_text)
        self.assertIn("installed_release.txt", ps1_text)
        self.assertIn("Ensure-DesktopEntry", ps1_text)
        self.assertIn("DePatch.lnk", ps1_text)
        self.assertIn("DePatch.exe", ps1_text)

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
            res = guard.ensure_guard_enabled_by_default()
            self.assertTrue(res["auto_installed"])
            mock_install.assert_called_once()

        with (
            mock.patch.object(guard, "load_config", return_value={"guard_opt_out": True}),
            mock.patch.object(guard, "get_autostart_status", return_value={"enabled": False}),
            mock.patch.object(guard, "install_autostart") as mock_install2,
        ):
            res2 = guard.ensure_guard_enabled_by_default()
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
            win.root.update_idletasks()
            checked["net_btn_text"] = win._net_fix_btn._label.cget("text")
            checked["net_banner_shown"] = bool(win._net_wrap.winfo_manager())
            checked["restore_dns_shown"] = bool(win._link_restore_dns.winfo_manager())
            win._set_busy(False)
            win.root.update_idletasks()

        gui_app.run_gui(skip_update_check=True, _test_hook=_verify)
        self.assertEqual(checked["targets_rendered"], ["ide", "manager"])
        self.assertEqual(checked["active_targets"], {"manager"})
        self.assertEqual(checked["upd_btn_text"], "Обновить")
        self.assertEqual(checked["net_btn_text"], "Починить DNS")
        self.assertTrue(checked["net_banner_shown"])
        self.assertTrue(checked["restore_dns_shown"])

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
            self.assertEqual(captured["flags"] & 0x00000008, 0)
            self.assertNotEqual(captured["flags"] & 0x08000000, 0)
            self.assertIn(str(fake_bin), captured["env"]["DEPATCH_UNINST_FILES"])
            self.assertIn(str(state_dir), captured["env"]["DEPATCH_UNINST_DIRS"])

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
        import base64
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
            ps_decoded = base64.b64decode(captured["cmd"][-1]).decode("utf-16-le")
            self.assertNotIn("Add-Type", ps_decoded)
            self.assertIn("DEPATCH_RELAUNCH", ps_decoded)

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


if __name__ == "__main__":
    unittest.main()
