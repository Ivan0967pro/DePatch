import ctypes
import os
import plistlib
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path
from unittest import mock

REPO_ROOT = Path(__file__).resolve().parent.parent
SRC_DIR = REPO_ROOT / "source"
if str(SRC_DIR) not in sys.path:
    sys.path.insert(0, str(SRC_DIR))

from patcher.core import cleanup, diagnostics, engine, guard, uninstall


class TestGuardHermetic(unittest.TestCase):
    def test_pid_file_lifecycle_and_expected_pid_safety(self):
        with tempfile.TemporaryDirectory() as tmp:
            with mock.patch.object(guard, "get_state_dir", return_value=tmp):
                self.assertIsNone(guard._read_guard_pid())
                guard._write_guard_pid(12345)
                self.assertEqual(guard._read_guard_pid(), 12345)

                # _clear_guard_pid must NOT remove guard.pid if owned by a newer PID
                guard._clear_guard_pid(expected_pid=99999)
                self.assertEqual(guard._read_guard_pid(), 12345)

                guard._clear_guard_pid(expected_pid=12345)
                self.assertIsNone(guard._read_guard_pid())

                # Malformed guard.pid returns None cleanly
                (Path(tmp) / "guard.pid").write_text("not-a-pid", encoding="utf-8")
                self.assertIsNone(guard._read_guard_pid())

    def test_is_guard_process_rejects_unrelated_recycled_pids(self):
        # Current PID and <= 1 must never match
        self.assertFalse(guard._is_guard_process(0))
        self.assertFalse(guard._is_guard_process(1))
        self.assertFalse(guard._is_guard_process(os.getpid()))

        if os.name == "nt":
            fake_unrelated = mock.MagicMock(returncode=0, stdout='"explorer.exe","4444","Console","1","80,000 K"\n')
            with mock.patch.object(guard.subprocess, "run", return_value=fake_unrelated):
                self.assertFalse(guard._is_guard_process(4444))

            fake_depatch = mock.MagicMock(returncode=0, stdout='"DePatch_Windows_x64.exe","5555","Console","1","25,000 K"\n')
            with mock.patch.object(guard.subprocess, "run", return_value=fake_depatch):
                self.assertTrue(guard._is_guard_process(5555))

        # Windows _stop_running_guard MUST NOT kill a live PID if _is_guard_process is False!
        with tempfile.TemporaryDirectory() as tmp:
            with (
                mock.patch.object(guard, "get_state_dir", return_value=tmp),
                mock.patch.object(engine, "get_state_dir", return_value=tmp),
                mock.patch.object(guard.os, "name", "nt"),
                mock.patch.object(guard, "_read_guard_pid", return_value=8888),
                mock.patch.object(guard, "_windows_pid_alive", return_value=True),
                mock.patch.object(guard, "_is_guard_process", return_value=False),
                mock.patch.object(guard, "_terminate_windows_pid_native") as mock_term_win,
                mock.patch.object(guard.time, "sleep"),
            ):
                guard._stop_running_guard()
                mock_term_win.assert_not_called()

    def test_atomic_config_bak_recovery_and_backoff_on_repeated_failure(self):
        with tempfile.TemporaryDirectory() as tmp:
            with (
                mock.patch.object(guard, "get_state_dir", return_value=tmp),
                mock.patch.object(engine, "get_state_dir", return_value=tmp),
            ):
                self.assertTrue(guard.save_config({"guard_interval_sec": 9, "paths": {"ide": "/x/main.js"}}))
                cfg_p = Path(tmp) / "config.json"
                bak_p = Path(tmp) / "config.json.bak"
                self.assertTrue(cfg_p.is_file() and bak_p.is_file())

                # Simulate crash/truncation leaving 0-byte config.json -> recovers from config.json.bak!
                cfg_p.write_text("", encoding="utf-8")
                recovered = guard.load_config()
                self.assertEqual(recovered["guard_interval_sec"], 9)
                self.assertEqual(recovered["paths"]["ide"], "/x/main.js")
                self.assertGreater(cfg_p.stat().st_size, 10)

            # Verify stale guard.stop from before startup is cleared and exponential backoff prevents tight 3s loops
            target = Path(tmp) / "locked.bin"
            target.write_bytes(b"locked")
            (Path(tmp) / "guard.stop").write_text("1.0", encoding="utf-8")
            with (
                mock.patch.object(guard, "get_state_dir", return_value=tmp),
                mock.patch.object(engine, "get_state_dir", return_value=tmp),
                mock.patch.object(guard, "get_protected_targets", return_value=["manager"]),
                mock.patch.object(guard, "resolve_watch_paths", return_value=[str(target)]),
                mock.patch.object(guard, "run_guard_once", return_value={"ok": False, "repatched": []}) as mock_fail_once,
                mock.patch.object(guard, "append_guard_log"),
                mock.patch.object(guard.time, "sleep"),
            ):
                guard.run_guard_loop(interval=1, max_iterations=4, enable_bg_monitor=False)
                # Initial run fails -> 15s backoff suppresses all 4 immediate loop ticks when file is unchanged!
                self.assertEqual(mock_fail_once.call_count, 1)

    def test_stop_running_guard_posix_checks_process_identity(self):
        with tempfile.TemporaryDirectory() as tmp:
            with (
                mock.patch.object(guard, "get_state_dir", return_value=tmp),
                mock.patch.object(engine, "get_state_dir", return_value=tmp),
                mock.patch.object(guard.os, "name", "posix"),
                mock.patch.object(os, "getuid", return_value=1000, create=True),
                mock.patch.object(guard, "_read_guard_pid", return_value=4242),
                mock.patch.object(guard, "_is_guard_process", return_value=False),
                mock.patch.object(guard, "_stop_legacy_guard_processes", return_value=False),
                mock.patch.object(guard.os, "kill") as mock_kill,
            ):
                guard._stop_running_guard()
                mock_kill.assert_not_called()

    def test_windows_task_xml_escapes_special_chars_and_spaces(self):
        import xml.etree.ElementTree as ET

        tricky_exe = r"C:\Users\Иван & Co\Local Programs\DePatch\DePatch_Windows_x64.exe"
        tricky_arg = r"C:\Path <With> Spaces\main.py"
        xml = guard._build_windows_task_xml([tricky_exe, tricky_arg, "--guard"])
        self.assertIn("Иван &amp; Co", xml)
        self.assertIn('"C:\\Path &lt;With&gt; Spaces\\main.py" --guard', xml)
        # Prove XML is well-formed
        ET.fromstring(xml.replace('encoding="UTF-16"', 'encoding="UTF-8"'))

        with tempfile.TemporaryDirectory() as tmp:
            task_f = Path(tmp) / "DePatchUpdateGuard"
            task_f.write_bytes(xml.encode("utf-16"))
            with (
                mock.patch.object(guard.os, "name", "nt"),
                mock.patch.object(guard, "_windows_task_file_path", return_value=str(task_f)),
            ):
                parsed_cmd = guard._get_windows_task_command()
                self.assertEqual(parsed_cmd, tricky_exe)

    def test_macos_launch_agent_plist_is_valid_xml(self):
        with tempfile.TemporaryDirectory() as tmp:
            tricky_bin = os.path.join(tmp, "My & App", "DePatch_macOS")
            with (
                mock.patch.object(guard.os, "name", "posix"),
                mock.patch.object(os, "getuid", return_value=1000, create=True),
                mock.patch.object(guard.sys, "platform", "darwin"),
                mock.patch.object(guard, "get_state_dir", return_value=tmp),
                mock.patch.object(engine, "get_state_dir", return_value=tmp),
                mock.patch.object(guard, "_real_home", return_value=tmp),
                mock.patch.object(guard, "_guard_launch_command", return_value=[tricky_bin, "--guard"]),
                mock.patch.object(guard, "fix_posix_permissions"),
                mock.patch.object(guard.subprocess, "run", return_value=mock.MagicMock(returncode=0)),
            ):
                res = guard.install_autostart()
                self.assertTrue(res["ok"])
                plist_path = os.path.join(tmp, "Library", "LaunchAgents", f"{guard.MACOS_LABEL}.plist")
                self.assertTrue(os.path.isfile(plist_path))
                with open(plist_path, "rb") as f:
                    parsed = plistlib.load(f)
                self.assertEqual(parsed["Label"], guard.MACOS_LABEL)
                self.assertEqual(parsed["ProgramArguments"], [tricky_bin, "--guard"])
                self.assertTrue(parsed["RunAtLoad"])
                self.assertTrue(parsed["KeepAlive"])

                st = guard.get_autostart_status()
                self.assertTrue(st["enabled"])
                self.assertEqual(st["platform"], "macos")

                with mock.patch.object(guard, "_stop_running_guard", return_value=True):
                    un = guard.uninstall_autostart()
                self.assertTrue(un["ok"])
                self.assertFalse(os.path.exists(plist_path))

    def test_linux_systemd_and_xdg_fallback_autostart(self):
        with tempfile.TemporaryDirectory() as tmp:
            bin_path = os.path.join(tmp, "dir with spaces", "DePatch_Linux_x64")
            with (
                mock.patch.object(guard.os, "name", "posix"),
                mock.patch.object(os, "getuid", return_value=1000, create=True),
                mock.patch.object(guard.sys, "platform", "linux"),
                mock.patch.object(guard, "get_state_dir", return_value=tmp),
                mock.patch.object(engine, "get_state_dir", return_value=tmp),
                mock.patch.object(guard, "_real_home", return_value=tmp),
                mock.patch.object(guard, "_guard_launch_command", return_value=[bin_path, "--guard"]),
                mock.patch.object(guard, "_stop_running_guard", return_value=True),
                mock.patch.object(guard, "fix_posix_permissions"),
                # Simulate systemctl failing (e.g. container/WSL without systemd user bus) -> XDG fallback
                mock.patch.object(guard.subprocess, "run", return_value=mock.MagicMock(returncode=1)),
                mock.patch.object(guard.subprocess, "Popen") as mock_popen,
            ):
                res = guard.install_autostart()
                self.assertTrue(res["ok"])
                unit_p = os.path.join(tmp, ".config", "systemd", "user", guard.LINUX_SERVICE_NAME)
                desk_p = os.path.join(tmp, ".config", "autostart", "depatch-guard.desktop")
                self.assertTrue(os.path.isfile(unit_p))
                self.assertTrue(os.path.isfile(desk_p))
                esc_bin = bin_path.replace("\\", "\\\\")
                with open(unit_p, "r", encoding="utf-8") as f:
                    unit_txt = f.read()
                    self.assertTrue(f'"{bin_path}"' in unit_txt or f'"{esc_bin}"' in unit_txt)
                    self.assertIn("--guard", unit_txt)
                with open(desk_p, "r", encoding="utf-8") as f:
                    desk_txt = f.read()
                    self.assertTrue(f'"{bin_path}"' in desk_txt or f'"{esc_bin}"' in desk_txt)
                mock_popen.assert_called_once()

                un = guard.uninstall_autostart()
                self.assertTrue(un["ok"])
                self.assertFalse(os.path.exists(unit_p))
                self.assertFalse(os.path.exists(desk_p))

    def test_guard_log_rotation_and_config_corruption_recovery(self):
        with tempfile.TemporaryDirectory() as tmp:
            with mock.patch.object(engine, "get_state_dir", return_value=tmp), mock.patch.object(
                guard, "get_state_dir", return_value=tmp
            ):
                # Corrupt config.json falls back cleanly to defaults
                cfg_p = Path(tmp) / "config.json"
                cfg_p.write_text("{corrupt json!!!", encoding="utf-8")
                cfg = engine.load_config()
                self.assertEqual(cfg["guard_interval_sec"], 3)
                self.assertFalse(cfg["guard_opt_out"])

                # Non-dict JSON also falls back cleanly
                cfg_p.write_text("[1, 2, 3]", encoding="utf-8")
                cfg2 = engine.load_config()
                self.assertIsInstance(cfg2, dict)
                self.assertEqual(cfg2["paths"], {})

                # Large guard.log (>256 KB) rotates to tail lines automatically
                glog = Path(tmp) / "guard.log"
                big_lines = [f"[2026-12-05 00:00:00] line-{i:05d}-" + ("x" * 100) + "\n" for i in range(2500)]
                glog.write_text("".join(big_lines), encoding="utf-8")
                self.assertGreater(glog.stat().st_size, 256 * 1024)
                guard.append_guard_log("rotated-fresh-entry")
                self.assertLess(glog.stat().st_size, 64 * 1024)
                tail = guard.read_guard_logs(limit=5)
                self.assertTrue(tail[-1].endswith("rotated-fresh-entry"))

    def test_guard_loop_repatches_when_target_file_changes(self):
        with tempfile.TemporaryDirectory() as tmp:
            target = Path(tmp) / "target.js"
            target.write_text("v1", encoding="utf-8")
            step = {"i": 0}

            def _sleep_and_mutate(_sec):
                step["i"] += 1
                if step["i"] == 1:
                    target.write_text("v2-updated-size", encoding="utf-8")

            with (
                mock.patch.object(guard, "get_state_dir", return_value=tmp),
                mock.patch.object(guard, "get_protected_targets", return_value=["ide"]),
                mock.patch.object(guard, "resolve_watch_paths", return_value=[str(target)]),
                mock.patch.object(guard, "_wait_files_stable"),
                mock.patch.object(guard, "run_guard_once", return_value={"ok": True, "repatched": [{"id": "ide"}]}) as mock_once,
                mock.patch.object(guard, "append_guard_log"),
                mock.patch.object(guard.time, "sleep", side_effect=_sleep_and_mutate),
            ):
                guard.run_guard_loop(interval=1, max_iterations=2, enable_bg_monitor=False)
                # Initial check + 1 check triggered by target mutation (2nd iteration unchanged -> skipped)
                self.assertEqual(mock_once.call_count, 2)


class TestCleanupAndUninstallHermetic(unittest.TestCase):
    def test_cleanup_never_deletes_symlinked_legacy_dir_target(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            home = root / "home"
            state_dir = home / ".depatch"
            real_precious = root / "precious_data"
            state_dir.mkdir(parents=True)
            real_precious.mkdir(parents=True)
            precious_file = real_precious / "keep.txt"
            precious_file.write_text("important", encoding="utf-8")

            sym_legacy = home / ".openagpatcher"
            try:
                os.symlink(str(real_precious), str(sym_legacy), target_is_directory=True)
            except (OSError, NotImplementedError):
                self.skipTest("Symlinks require Developer Mode / privileges on this Windows host")

            with (
                mock.patch.object(cleanup, "_real_home", return_value=str(home)),
                mock.patch.object(cleanup, "get_state_dir", return_value=str(state_dir)),
                mock.patch.dict(os.environ, {"LOCALAPPDATA": str(root / "la"), "APPDATA": str(root / "ap")}),
            ):
                scanned = cleanup.scan_legacy_traces(target_paths=[], check_tasks=False, hosts_path="")
                self.assertNotIn(str(sym_legacy), scanned["dirs"])
                cleanup.cleanup_legacy_traces(
                    target_paths=[],
                    remove_legacy_dirs=True,
                    kill_legacy_processes=False,
                    remove_legacy_autostart=False,
                    clean_loopback_hosts=False,
                )
            self.assertTrue(precious_file.is_file())

    def test_collect_uninstall_paths_across_platforms(self):
        with tempfile.TemporaryDirectory() as tmp:
            home = Path(tmp) / "user"
            state = home / ".depatch"
            dl = home / "Downloads"
            state.mkdir(parents=True)
            dl.mkdir(parents=True)
            (dl / "DePatch_Linux_x64").write_bytes(b"bin")
            (dl / "DePatch_macOS").write_bytes(b"bin")

            with (
                mock.patch.object(uninstall, "_real_home", return_value=str(home)),
                mock.patch.object(uninstall, "get_state_dir", return_value=str(state)),
                mock.patch.object(uninstall.os, "name", "posix"),
                mock.patch.object(uninstall.sys, "platform", "linux"),
            ):
                plan_lin = uninstall.collect_uninstall_paths()
                self.assertTrue(any(p.endswith("DePatch_Linux_x64") for p in plan_lin["binaries"]))
                self.assertTrue(any(p.endswith("depatch.desktop") for p in plan_lin["shortcuts"]))

            with (
                mock.patch.object(uninstall, "_real_home", return_value=str(home)),
                mock.patch.object(uninstall, "get_state_dir", return_value=str(state)),
                mock.patch.object(uninstall.os, "name", "posix"),
                mock.patch.object(uninstall.sys, "platform", "darwin"),
            ):
                plan_mac = uninstall.collect_uninstall_paths()
                self.assertTrue(any(p.endswith("DePatch_macOS") for p in plan_mac["binaries"]))
                self.assertTrue(any(p.endswith("DePatch.command") for p in plan_mac["shortcuts"]))

            # Verify perform_full_uninstall stops Update Guard BEFORE restoring targets/DNS (race prevention!)
            call_order = []
            non_frozen_plan = {"frozen": False, "current_exe": "", "shortcuts": [], "binaries": [], "dirs": []}
            with (
                mock.patch.object(uninstall, "uninstall_autostart", side_effect=lambda: (call_order.append("guard_off") or {"ok": True, "message": "off"})),
                mock.patch.object(uninstall, "discover_all", return_value=[{"id": "manager", "name": "Antigravity 2.0", "found": True, "has_backup": True}]),
                mock.patch.object(uninstall, "restore_target", side_effect=lambda tid: (call_order.append(f"restore_{tid}") or {"ok": True, "message": "ok"})),
                mock.patch.object(uninstall, "has_dns_fix_backup", return_value=True),
                mock.patch.object(uninstall, "restore_network_dns", side_effect=lambda: (call_order.append("restore_dns") or {"ok": True, "message": "ok"})),
                mock.patch.object(uninstall, "collect_uninstall_paths", return_value=non_frozen_plan),
            ):
                res_ord = uninstall.perform_full_uninstall(restore_targets=True, restore_dns=True)
            self.assertTrue(res_ord["ok"])
            self.assertEqual(call_order, ["guard_off", "restore_manager", "restore_dns"])


class TestDiagnosticsPrivacyAndEdgeCases(unittest.TestCase):
    def test_exhaustive_privacy_sanitizer_redacts_all_secret_types(self):
        jwt_tok = "eyJhbGciOiJSUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIiwibmFtZSI6IkpvaG4ifQ.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c"
        samples = [
            f"Bearer {jwt_tok}",
            "api_key='AIzaSyDaGmWKa4JsXZ-fakeKey1234567890'",
            "x-goog-api-key: AIzaSyB999888777666555444",
            "refresh_token=1//04abcdefGHIJKLMN_secretRefresh999",
            "https://127.0.0.1:8080/cb?code=4/0AVGzR123456789abcdef&access_token=ya29.secret_tok_999",
            "cascade_id:11223344-5566-7788-99aa-bbccddeeff00",
            r"Path D:\Users\Иван_Петров\AppData\Roaming\Antigravity\logs\main.log",
            "/Users/mac_developer/Library/Application Support/Antigravity",
            "/home/ubuntu_admin/.config/Antigravity IDE/logs",
            "Contact: corp.user+tag@sub.domain.co.uk",
        ]
        combined = "\n".join(samples)
        sanitized = diagnostics.sanitize_text(combined)

        forbidden = [
            "eyJhbGciOiJSUzI1NiIsInR5cCI6IkpXVCJ9",
            "AIzaSyDaGmWKa4JsXZ",
            "AIzaSyB999888777666555444",
            "1//04abcdefGHIJKLMN_secretRefresh999",
            "4/0AVGzR123456789abcdef",
            "ya29.secret_tok_999",
            "11223344-5566-7788-99aa-bbccddeeff00",
            "Иван_Петров",
            "mac_developer",
            "ubuntu_admin",
            "corp.user+tag@sub.domain.co.uk",
        ]
        for secret in forbidden:
            self.assertNotIn(secret, sanitized, f"Secret leaked through sanitize_text: {secret}")

        # Generic documentation placeholders and non-secret booleans MUST remain intact
        keep = diagnostics.sanitize_text(r"Example C:\Users\User\AppData and [auth-status] has_token=true")
        self.assertIn(r"C:\Users\User\AppData", keep)
        self.assertIn("has_token=true", keep)

        # Expanded vectors: spaced usernames, WSL/UNC/file-URI, standalone PAT/OAuth secrets, IPv4/IPv6 vs versions
        extra = (
            '{"accessToken":"secretAccess123456","apiKey":"secretApiKey987654"} '
            "GOCSPX-1234567890abcdefghij ghp_1234567890abcdefghijklmnopqrstuv "
            "github_pat_11ABCDEF0123456789_abcdefghijklmnop sk-proj-1234567890abcdefghijklmnop "
            r"C:\Users\Иван Петров\AppData\Local\Programs "
            "/Users/John Appleseed/Library/Logs "
            "/mnt/c/Users/wsl_secret/AppData "
            "file:///C:/Users/uri_secret/Desktop "
            "ssh://git_secret@github.com/repo "
            "UUID a1b2c3d4-e5f6-4789-abcd-0123456789ab "
            "Client IP 192.168.10.55 and IPv6 2001:0db8:85a3:0000:0000:8a2e:0370:7334 "
            "Keep loopback 127.0.0.1 DNS 1.1.1.1 8.8.8.8 ::1 and Starting app (v2.37.0.1) Build 22631.4317"
        )
        cleaned_extra = diagnostics.sanitize_text(extra)
        for leak in (
            "secretAccess123456",
            "secretApiKey987654",
            "GOCSPX-1234567890abcdefghij",
            "ghp_1234567890abcdefghijklmnopqrstuv",
            "github_pat_11ABCDEF0123456789",
            "sk-proj-1234567890abcdefghijklmnop",
            "Иван Петров",
            "John Appleseed",
            "wsl_secret",
            "uri_secret",
            "git_secret",
            "a1b2c3d4-e5f6-4789-abcd-0123456789ab",
            "192.168.10.55",
            "2001:0db8:85a3",
        ):
            self.assertNotIn(leak, cleaned_extra, f"Sanitizer leaked: {leak}")
        for preserved in ("127.0.0.1", "1.1.1.1", "8.8.8.8", "::1", "2.37.0.1", "22631.4317"):
            self.assertIn(preserved, cleaned_extra, f"Sanitizer over-redacted: {preserved}")

    def test_windows_clipboard_64bit_pointer_safety(self):
        if os.name != "nt":
            self.skipTest("Win32 ctypes clipboard test runs on Windows")

        # Simulate a 64-bit heap pointer above 4 GB (0x000001AB80001000) to verify no 32-bit c_int truncation
        high_hmem = 0x000001AB80001000
        real_buf = ctypes.create_string_buffer(256)
        real_addr = ctypes.addressof(real_buf)
        seen_args = {}

        fake_k32 = mock.MagicMock()
        fake_u32 = mock.MagicMock()
        fake_k32.GlobalAlloc.return_value = high_hmem
        fake_k32.GlobalLock.side_effect = lambda h: real_addr if h == high_hmem else 0
        fake_u32.OpenClipboard.return_value = True
        fake_u32.SetClipboardData.side_effect = lambda fmt, h: (seen_args.update(fmt=fmt, h=h) or h)

        with (
            mock.patch.object(diagnostics.ctypes.windll, "kernel32", fake_k32),
            mock.patch.object(diagnostics.ctypes.windll, "user32", fake_u32),
        ):
            ok = diagnostics._copy_windows_clipboard("Привет DePatch")
        self.assertTrue(ok)
        self.assertEqual(seen_args["fmt"], 13)
        self.assertEqual(seen_args["h"], high_hmem)
        self.assertEqual(real_buf.raw[: len("Привет DePatch") * 2].decode("utf-16-le"), "Привет DePatch")

    def test_clipboard_posix_and_tk_fallbacks(self):
        fake_tk = mock.MagicMock()
        with mock.patch.object(diagnostics.os, "name", "posix"), mock.patch.object(
            diagnostics.sys, "platform", "linux"
        ):
            self.assertTrue(diagnostics.copy_to_clipboard("hello", tk_root=fake_tk))
            fake_tk.clipboard_clear.assert_called_once()
            fake_tk.clipboard_append.assert_called_once_with("hello")

            # Fallback to wl-copy / xclip when tk_root is None
            with (
                mock.patch.dict(os.environ, {"WAYLAND_DISPLAY": "wayland-0"}),
                mock.patch.object(diagnostics.subprocess, "run", return_value=mock.MagicMock(returncode=0)) as mock_run,
            ):
                self.assertTrue(diagnostics.copy_to_clipboard("wayland-text", tk_root=None))
                self.assertEqual(mock_run.call_args[0][0], ["wl-copy"])

    def test_watch_session_handles_log_truncation_mid_run(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            ag2_logs = root / "ag2" / "logs"
            ag2_logs.mkdir(parents=True)
            main_log = ag2_logs / "main.log"
            # Start with a large file so initial offset is > 500 bytes
            main_log.write_text("X" * 800 + "\n", encoding="utf-8")
            roots = {"ag2": str(root / "ag2"), "ide": str(root / "ide"), "gemini": str(root / "gemini")}

            seen = []
            stop_ev = threading.Event()

            def _truncate_and_write():
                time.sleep(0.10)
                # Simulate Antigravity restarting and truncating main.log to a smaller size
                main_log.write_text("[2026-12-05 05:00:00] [info] Starting app (v2.40.0)\n", encoding="utf-8")
                time.sleep(0.18)
                stop_ev.set()

            t = threading.Thread(target=_truncate_and_write, daemon=True)
            t.start()
            with (
                mock.patch.object(diagnostics, "append_guard_log"),
                mock.patch.object(diagnostics, "append_session_trace"),
            ):
                diagnostics.watch_antigravity_session(
                    on_event=seen.append,
                    stop_event=stop_ev,
                    poll_interval=0.04,
                    roots=roots,
                    use_lock=False,
                    quiet_lifecycle=True,
                )
            t.join(timeout=2)
            self.assertTrue(any(ev["title"] == "Старт Antigravity 2.0" for ev in seen))

    def test_report_rotation_keeps_at_most_15_files(self):
        with tempfile.TemporaryDirectory() as tmp:
            for i in range(20):
                (Path(tmp) / f"depatch_report_20261205_0000{i:02d}.txt").write_text("r", encoding="utf-8")
            diagnostics._rotate_old_reports(tmp, keep=15)
            remaining = sorted(Path(tmp).glob("depatch_report_*.txt"))
            self.assertEqual(len(remaining), 15)
            self.assertEqual(remaining[0].name, "depatch_report_20261205_000005.txt")

    def test_sanitize_masks_hex_remote_authorities(self):
        ssh_hex = "7b22686f73744e616d65223a223138352e36332e3139312e3630227d"
        wsl_hex = "7b2264697374726f223a225562756e7475227d"
        raw = (
            f"activating remote resolvers ssh-remote+{ssh_hex}\n"
            f"opening wsl+{wsl_hex} and dev-container+abcdef0123456789\n"
            "attached-container+0123456789abcdef tunnel+deadbeef00112233\n"
            f"SSH-REMOTE+{ssh_hex.upper()} vscode-remote://ssh-remote%2B{ssh_hex}/home/alice/proj"
        )
        cleaned = diagnostics.sanitize_text(raw)
        self.assertIn("activating remote resolvers ssh-remote+<REDACTED>", cleaned)
        self.assertIn("wsl+<REDACTED>", cleaned)
        self.assertIn("dev-container+<REDACTED>", cleaned)
        self.assertIn("attached-container+<REDACTED>", cleaned)
        self.assertIn("tunnel+<REDACTED>", cleaned)
        self.assertIn("SSH-REMOTE+<REDACTED>", cleaned)
        self.assertIn("vscode-remote://ssh-remote%2B<REDACTED>/home/<USER>/proj", cleaned)
        self.assertNotIn(ssh_hex, cleaned)
        self.assertNotIn(ssh_hex.upper(), cleaned)
        self.assertNotIn(wsl_hex, cleaned)
        self.assertNotIn("abcdef0123456789", cleaned)
        self.assertNotIn("deadbeef00112233", cleaned)

    def test_sanitize_preserves_google_and_public_dns_ips_while_masking_private_and_vps(self):
        raw = (
            "cloudcode-pa.googleapis.com (142.250.74.78): OK\n"
            "daily-cloudcode-pa.googleapis.com (172.217.16.14): OK\n"
            "ipv6-google (2a00:1450:4001:829::200a) and (2607:f8b0:4005:80b::200e)\n"
            "DNS: 1.1.1.1 1.0.0.1 8.8.8.8 8.8.4.4 9.9.9.9 149.112.112.112 77.88.8.8 77.88.8.1\n"
            "VPS: 185.63.191.60 LAN: 192.168.1.1 Other6: 2001:0db8:85a3::1"
        )
        cleaned = diagnostics.sanitize_text(raw)
        for kept in (
            "142.250.74.78",
            "172.217.16.14",
            "2a00:1450:4001:829::200a",
            "2607:f8b0:4005:80b::200e",
            "1.1.1.1",
            "1.0.0.1",
            "8.8.8.8",
            "8.8.4.4",
            "9.9.9.9",
            "149.112.112.112",
            "77.88.8.8",
            "77.88.8.1",
        ):
            self.assertIn(kept, cleaned, f"Expected public/Google IP preserved: {kept}")
        for masked in ("185.63.191.60", "192.168.1.1", "2001:0db8:85a3::1"):
            self.assertNotIn(masked, cleaned, f"Expected private/user IP masked: {masked}")
        self.assertIn("VPS: <IP> LAN: <IP> Other6: <IPv6>", cleaned)

    def test_ide_cloudcode_and_hub_ignore_millisecond_and_traceid_status_numbers(self):
        # Healthy [info] lines whose milliseconds (.400/.401/.403/.500) or traceIds look like HTTP codes
        healthy_cc = [
            "2026-12-05 06:47:34.400 [info] [CloudCode] POST v1internal:loadCodeAssist traceId: 7ae86ad8f07bb72e",
            "2026-12-05 06:47:34.401 [info] [CloudCode] POST v1internal:fetchAvailableModels traceId: 403500451abcdef",
            "2026-12-05 06:47:34.403 [info] [CloudCode] POST v1internal:onboardUser traceId: 500deadbeef",
        ]
        healthy_hub = [
            "2026-12-05 06:47:34.403 [info] [Extension Host] [HUB STDERR] I1205 06:47:34.403 451 server.go:10] traceId=403beef listening 127.0.0.1:50001",
        ]
        stages_ok, errs_ok = diagnostics._parse_ide_stages([], healthy_cc, [], [], renderer_lines=healthy_hub)
        cc_stage = next(s for s in stages_ok if s["id"] == "ide_cloudcode")
        self.assertEqual(cc_stage["status"], "ok")
        self.assertEqual(errs_ok, [])
        self.assertIsNone(diagnostics.classify_live_log_line("IDE/agent", healthy_hub[0]))

        # Real HTTP status errors MUST still be caught in both cloudcode.log and [HUB STDERR]
        bad_cc = [
            "2026-12-05 06:47:35.123 [error] HTTP 400 User location is not supported",
            "2026-12-05 06:47:36.000 [info] [CloudCode] response status=403",
        ]
        stages_err, errs_err = diagnostics._parse_ide_stages([], bad_cc, [], [])
        cc_err_stage = next(s for s in stages_err if s["id"] == "ide_cloudcode")
        self.assertEqual(cc_err_stage["status"], "error")
        self.assertEqual(len(errs_err), 2)
        self.assertTrue(any("HTTP 400 User location is not supported" in e for e in errs_err))
        self.assertTrue(any("status=403" in e for e in errs_err))

        ev_hub_451 = diagnostics.classify_live_log_line(
            "IDE/agent",
            "2026-12-05 06:47:37.000 [error] [Extension Host] [HUB STDERR] W1205 06:47:37.000 1 a.go:1] HTTP 451 Unavailable For Legal Reasons",
        )
        self.assertIsNotNone(ev_hub_451)
        self.assertEqual(ev_hub_451["kind"], "error")
        self.assertIn("IP/регион", ev_hub_451["title"])

    def test_sanitize_redacts_proxy_url_credentials_and_auth_headers(self):
        jwt_tok = "eyJhbGciOiJSUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.sigValue123456"
        raw = (
            "proxyconnect tcp: http://alice:MySecretPass@proxy.corp.local:8080\n"
            "socks5h://bob:topsecret@10.20.30.40:1080\n"
            "Authorization: Bearer secretAccessTok123\n"
            "Proxy-Authorization: Basic dXNlcjpwYXNz\n"
            f"Authorization: Bearer {jwt_tok}\n"
            "https://example.com?email=alice@corp.com\n"
            "https://unpkg.com/@scope/pkg\n"
            "basic settings enabled and default config ok\n"
        )
        cleaned = diagnostics.sanitize_text(raw)
        for leak in ("alice", "MySecretPass", "bob", "topsecret", "10.20.30.40", "secretAccessTok123", "dXNlcjpwYXNz", jwt_tok):
            self.assertNotIn(leak, cleaned, f"Sanitizer leaked: {leak}")
        self.assertIn("http://<CREDENTIALS>@proxy.corp.local:8080", cleaned)
        self.assertIn("socks5h://<CREDENTIALS>@<IP>:1080", cleaned)
        self.assertIn("Authorization: Bearer <REDACTED>", cleaned)
        self.assertIn("Proxy-Authorization: Basic <REDACTED>", cleaned)
        self.assertIn("Authorization: Bearer <JWT_REDACTED>", cleaned)
        self.assertIn("https://example.com?email=<EMAIL>", cleaned)
        self.assertIn("https://unpkg.com/@scope/pkg", cleaned)
        self.assertIn("basic settings enabled and default config ok", cleaned)

    def test_plugin_sidecar_noise_ignored_and_does_not_suppress_proxy_autoreport(self):
        sidecar_1 = "E1206 22:49:13.100 1 sidecar.go:42] Sidecar android-cli-plugin/compose-preview exited with error: sidecar process failed: exit status 1"
        sidecar_2 = "E1206 22:49:14.100 1 sidecar.go:42] Sidecar android-cli-plugin/device-hub exited with error: sidecar process failed: exit status 1"
        webchannel_noise = (
            "E1206 22:11:43.100 1 webchannel.go:88] "
            "[remote-control-11223344-5566-7788-99aa-bbccddeeff00-v2] WebChannel error callback triggered: 1"
        )
        self.assertIsNone(diagnostics.classify_live_log_line("LS", sidecar_1))
        self.assertIsNone(diagnostics.classify_live_log_line("LS", sidecar_2))
        self.assertIsNone(diagnostics.classify_live_log_line("LS", webchannel_noise))

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            ag2_logs = root / "ag2" / "logs"
            ag2_logs.mkdir(parents=True)
            ls_log = ag2_logs / "language_server.log"
            ls_log.write_text("", encoding="utf-8")
            roots = {"ag2": str(root / "ag2"), "ide": str(root / "ide"), "gemini": str(root / "gemini")}

            seen = []
            reports = []
            stop_ev = threading.Event()
            proxy_line = (
                'E1206 22:49:25.100 1 auth.go:99] Error: Post "https://oauth2.googleapis.com/token": '
                "proxyconnect tcp: dial tcp 127.0.0.1:53129: connectex: No connection could be made because the target machine actively refused it.\n"
            )

            def _writer():
                time.sleep(0.08)
                with open(ls_log, "a", encoding="utf-8") as f:
                    f.write(sidecar_1 + "\n")
                    f.write(sidecar_2 + "\n")
                time.sleep(0.10)
                with open(ls_log, "a", encoding="utf-8") as f:
                    f.write(proxy_line)
                time.sleep(0.16)
                stop_ev.set()

            t = threading.Thread(target=_writer, daemon=True)
            t.start()
            with (
                mock.patch.object(diagnostics, "append_guard_log"),
                mock.patch.object(diagnostics, "append_session_trace"),
                mock.patch.object(
                    diagnostics,
                    "export_diagnostic_report",
                    return_value={"ok": True, "report_text": "rep", "report_path": "r.txt", "saved": True, "copied": True},
                ) as mock_exp,
            ):
                res = diagnostics.watch_antigravity_session(
                    on_event=seen.append,
                    on_error_report=lambda rep, ev: reports.append(ev),
                    stop_event=stop_ev,
                    poll_interval=0.04,
                    roots=roots,
                    use_lock=False,
                    quiet_lifecycle=True,
                )
            t.join(timeout=2)
            self.assertTrue(res["auto_reported"])
            self.assertEqual(mock_exp.call_count, 1)
            self.assertEqual(len(seen), 1)
            self.assertIn("127.0.0.1:53129", reports[0]["title"])
            self.assertIn("прокси", reports[0]["title"].lower())

    def test_proxy_and_dns_live_classification_and_stage_errors(self):
        ev_v4 = diagnostics.classify_live_log_line(
            "LS",
            'E1206 22:49:25.100 1 auth.go:99] Error: Post "https://oauth2.googleapis.com/token": '
            "proxyconnect tcp: dial tcp 127.0.0.1:53129: connectex: No connection could be made because the target machine actively refused it.",
        )
        self.assertEqual(ev_v4["kind"], "error")
        self.assertIn("127.0.0.1:53129", ev_v4["title"])

        ev_v6 = diagnostics.classify_live_log_line(
            "LS",
            'E1206 22:49:25.100 1 auth.go:99] Post "https://oauth2.googleapis.com/token": '
            "proxyconnect tcp: dial tcp [::1]:10808: connect: connection refused",
        )
        self.assertEqual(ev_v6["kind"], "error")
        self.assertIn("[::1]:10808", ev_v6["title"])

        # Info-level CloudCode loadCodeAssist with DNS `no such host` MUST be an error with "DNS" in title, never a green stage
        ev_dns_cc = diagnostics.classify_live_log_line(
            "LS",
            'I1206 22:49:26.100 1 cc.go:50] Post "https://cloudcode-pa.googleapis.com/v1internal:loadCodeAssist": '
            "dial tcp: lookup cloudcode-pa.googleapis.com: no such host",
        )
        self.assertEqual(ev_dns_cc["kind"], "error")
        self.assertIn("DNS", ev_dns_cc["title"])

        ev_hub_proxy = diagnostics.classify_live_log_line(
            "IDE/agent",
            '2026-12-06 22:49:25.000 [error] [Extension Host] [HUB STDERR] E1206 22:49:25.000 1 a.go:1] '
            'Post "https://oauth2.googleapis.com/token": proxyconnect tcp: dial tcp 127.0.0.1:53129: connect: connection refused',
        )
        self.assertEqual(ev_hub_proxy["kind"], "error")
        self.assertIn("127.0.0.1:53129", ev_hub_proxy["title"])

        ls_lines = [
            "I1206 22:49:13.000 1 server.go:1] Starting language server process",
            "I1206 22:49:13.100 1 server.go:2] Auth succeeded, refreshing features",
            "E1206 22:49:13.200 1 sidecar.go:9] Sidecar android-cli-plugin/compose-preview exited with error: sidecar process failed: exit status 1",
            'I1206 22:49:20.000 1 cc.go:50] Post "https://cloudcode-pa.googleapis.com/v1internal:loadCodeAssist": dial tcp: lookup cloudcode-pa.googleapis.com: no such host',
            'E1206 22:49:25.000 1 auth.go:99] Post "https://oauth2.googleapis.com/token": proxyconnect tcp: dial tcp 127.0.0.1:53129: connectex: No connection could be made because the target machine actively refused it.',
        ]
        stages, errs, _ = diagnostics._parse_ag2_stages([], ls_lines)
        by_id = {s["id"]: s for s in stages}
        self.assertEqual(by_id["ag2_auth_result"]["status"], "error")
        self.assertIn("127.0.0.1:53129", by_id["ag2_auth_result"]["detail"])
        self.assertEqual(by_id["ag2_cloudcode"]["status"], "error")
        self.assertFalse(any("android-cli-plugin" in e for e in errs))
        self.assertTrue(any("127.0.0.1:53129" in e for e in errs))

    def test_inspect_proxy_configuration_privacy_and_problem_classification(self):
        import socket as _sock

        with _sock.socket(_sock.AF_INET, _sock.SOCK_STREAM) as srv:
            srv.bind(("127.0.0.1", 0))
            srv.listen(1)
            alive_port = srv.getsockname()[1]

            # Find a guaranteed-unused ephemeral port by binding and closing
            tmp_s = _sock.socket(_sock.AF_INET, _sock.SOCK_STREAM)
            tmp_s.bind(("127.0.0.1", 0))
            dead_port = tmp_s.getsockname()[1]
            tmp_s.close()

            fake_win = {
                "enabled": True,
                "server": f"http=127.0.0.1:{alive_port};https=127.0.0.1:{dead_port}",
                "pac": True,
            }
            clean_env = {
                "HTTPS_PROXY": "http://secretuser:secretpass@corp.example.com:8080",
            }
            with (
                mock.patch.dict(os.environ, clean_env, clear=True),
                mock.patch.object(diagnostics, "_read_windows_system_proxy", return_value=fake_win),
            ):
                pinfo = diagnostics.inspect_proxy_configuration(probe=True, probe_timeout=0.35)

        serialized = str(pinfo)
        for secret in ("secretuser", "secretpass", "corp.example.com"):
            self.assertNotIn(secret, serialized)
        self.assertTrue(pinfo["win_proxy_enabled"])
        self.assertTrue(pinfo["pac_configured"])
        self.assertTrue(pinfo["remote_configured"])
        self.assertEqual([x["endpoint"] for x in pinfo["loopback_alive"]], [f"127.0.0.1:{alive_port}"])
        self.assertEqual([x["endpoint"] for x in pinfo["loopback_dead"]], [f"127.0.0.1:{dead_port}"])

        # 1. Dead configured proxy surfaces PROXY_CONNECTION_FAILED naming endpoint & source
        probs_dead = diagnostics.classify_problems([], {"ok": True}, [], [], [], proxy_info=pinfo)
        p_dead = next(p for p in probs_dead if p["code"] == "PROXY_CONNECTION_FAILED")
        self.assertIn(f"127.0.0.1:{dead_port}", p_dead["title"])
        self.assertIn("Windows", p_dead["title"])

        # 2. Proxy error in logs whose port is NO LONGER configured -> points to stale language_server, no duplicate LOG_NETWORK_ERROR
        empty_proxy = {
            "env_vars": [],
            "win_proxy_enabled": False,
            "pac_configured": False,
            "loopback": [],
            "loopback_alive": [],
            "loopback_dead": [],
            "remote_configured": False,
            "remote_sources": [],
        }
        proxy_err = [
            '[AG2 language_server.log] [E] Post "https://oauth2.googleapis.com/token": proxyconnect tcp: dial tcp 127.0.0.1:53129: connectex: No connection could be made because the target machine actively refused it.'
        ]
        probs_stale = diagnostics.classify_problems([], {"ok": True}, [], [], proxy_err, proxy_info=empty_proxy)
        codes_stale = {p["code"] for p in probs_stale}
        self.assertIn("PROXY_CONNECTION_FAILED", codes_stale)
        self.assertNotIn("LOG_NETWORK_ERROR", codes_stale)
        stale_prob = next(p for p in probs_stale if p["code"] == "PROXY_CONNECTION_FAILED")
        self.assertIn("language_server", stale_prob["hint"])

        # 3. Both proxyconnect AND no such host -> both codes reported
        both_errs = proxy_err + [
            '[AG2 language_server.log] [E] Post "https://cloudcode-pa.googleapis.com/v1internal:loadCodeAssist": dial tcp: lookup cloudcode-pa.googleapis.com: no such host'
        ]
        probs_both = diagnostics.classify_problems([], {"ok": True}, [], [], both_errs, proxy_info=empty_proxy)
        codes_both = {p["code"] for p in probs_both}
        self.assertIn("PROXY_CONNECTION_FAILED", codes_both)
        self.assertIn("LOG_NETWORK_ERROR", codes_both)

        # 4. Report renders proxy summary without leaking remote host
        fake_analysis = {
            "summary": "ok",
            "device": {
                "os": "Windows",
                "form_factor": "ПК",
                "device_model": "Test",
                "cpu": "x64",
                "ram_gb": "16 ГБ",
                "run_mode": "source",
                "admin": False,
                "locale": "ru_RU",
                "proxy_env": True,
                "proxy_info": pinfo,
                "ag2_bundle_type": "—",
            },
            "problems": probs_dead,
            "targets": [],
            "protected": [],
            "guard": {"enabled": False, "method": "—"},
        }
        rep_txt = diagnostics.build_diagnostic_report(analysis=fake_analysis)
        self.assertIn("Прокси (система): вкл", rep_txt)
        self.assertIn("PAC: да", rep_txt)
        self.assertIn(f"127.0.0.1:{dead_port} (системный прокси Windows: НЕ ОТВЕЧАЕТ)", rep_txt)
        self.assertIn("<remote-proxy>", rep_txt)
        self.assertNotIn("corp.example.com", rep_txt)

        # 5. Case-variant env vars with identical value deduplicate on Windows and POSIX
        dup_env = {
            "ALL_PROXY": "socks5://127.0.0.1:10808",
            "all_proxy": "socks5://127.0.0.1:10808",
        }
        with (
            mock.patch.dict(os.environ, dup_env, clear=True),
            mock.patch.object(diagnostics, "_read_windows_system_proxy", return_value={"enabled": False, "server": "", "pac": False}),
        ):
            p_dup = diagnostics.inspect_proxy_configuration(probe=False)
        self.assertEqual(p_dup["env_vars"], ["ALL_PROXY"])
        self.assertEqual(p_dup["loopback"], [{"endpoint": "127.0.0.1:10808", "source": "env ALL_PROXY"}])

        # Distinct values for upper vs lower case env vars are both preserved when os.environ is case-sensitive
        fake_posix_env = {
            "HTTP_PROXY": "http://127.0.0.1:7890",
            "http_proxy": "http://127.0.0.1:8080",
        }
        with (
            mock.patch.object(diagnostics.os, "environ", fake_posix_env),
            mock.patch.object(diagnostics, "_read_windows_system_proxy", return_value={"enabled": False, "server": "", "pac": False}),
        ):
            p_diff = diagnostics.inspect_proxy_configuration(probe=False)
        self.assertEqual(p_diff["env_vars"], ["HTTP_PROXY", "http_proxy"])
        self.assertEqual([x["endpoint"] for x in p_diff["loopback"]], ["127.0.0.1:7890", "127.0.0.1:8080"])

    def test_watch_session_skips_stale_preexisting_log_file_added_mid_run(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            ag2_logs = root / "ag2" / "logs"
            ag2_logs.mkdir(parents=True)
            stale_log = ag2_logs / "main.log"
            stale_log.write_text("[2026-12-01 01:00:00] [info] Starting app (v2.30.0)\n", encoding="utf-8")
            old_ts = time.time() - 120.0
            os.utime(stale_log, (old_ts, old_ts))

            state = {"visible": False}
            real_discover = diagnostics.discover_antigravity_log_sources

            def _discover(roots=None):
                res = real_discover(roots=roots)
                if not state["visible"]:
                    res["ag2_main"] = None
                return res

            seen = []
            stop_ev = threading.Event()
            roots = {"ag2": str(root / "ag2"), "ide": str(root / "ide"), "gemini": str(root / "gemini")}

            def _driver():
                time.sleep(0.06)
                state["visible"] = True
                time.sleep(0.10)
                with open(stale_log, "a", encoding="utf-8") as f:
                    f.write("[2026-12-06 22:50:00] [info] [AutoUpdater] Update available: 2.38.0\n")
                time.sleep(0.12)
                stop_ev.set()

            t = threading.Thread(target=_driver, daemon=True)
            t.start()
            with (
                mock.patch.object(diagnostics, "discover_antigravity_log_sources", side_effect=_discover),
                mock.patch.object(diagnostics, "append_guard_log"),
                mock.patch.object(diagnostics, "append_session_trace"),
            ):
                diagnostics.watch_antigravity_session(
                    on_event=seen.append,
                    stop_event=stop_ev,
                    poll_interval=0.03,
                    roots=roots,
                    use_lock=False,
                    quiet_lifecycle=True,
                )
            t.join(timeout=2)
            titles = [ev["title"] for ev in seen]
            self.assertNotIn("Старт Antigravity 2.0", titles)
            self.assertTrue(any("2.38.0" in title for title in titles))


if __name__ == "__main__":
    unittest.main()
