import hashlib
import io
import os
import re
import struct
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path
from unittest import mock

REPO_ROOT = Path(__file__).resolve().parent.parent
SRC_DIR = REPO_ROOT / "source"
if str(SRC_DIR) not in sys.path:
    sys.path.insert(0, str(SRC_DIR))

from patcher import __main__ as pkg_main
from patcher import cli, constants
from patcher.core import diagnostics, engine, guard
from patcher.manager import patcher as mgr_patcher
from patcher.utils import admin, binary as bin_utils, captcha, console, update as update_utils


class TestCliAndNoConsoleSafety(unittest.TestCase):
    def test_noconsole_stdout_stderr_none_safety_in_main(self):
        # Simulate PyInstaller --windowed/--noconsole build where sys.stdout/stderr/stdin are None
        with (
            mock.patch.object(sys, "stdout", None),
            mock.patch.object(sys, "stderr", None),
            mock.patch.object(sys, "stdin", None),
            mock.patch.object(pkg_main, "_attach_windows_console"),
            mock.patch.object(console.os, "system"),
        ):
            self.assertEqual(pkg_main.main(["--version"]), 0)
            self.assertEqual(pkg_main.main(["-v"]), 0)
            self.assertEqual(pkg_main.main(["--help"]), 0)
            self.assertEqual(pkg_main.main(["-h"]), 0)

    def test_console_narrow_cp866_ascii_fallback_without_crash(self):
        raw_buf = io.BytesIO()
        ascii_stream = io.TextIOWrapper(raw_buf, encoding="ascii", errors="strict")
        with mock.patch.object(sys, "stdout", ascii_stream), mock.patch.object(console, "USE_COLOR", False):
            # Box-drawing & checkmarks must fall back cleanly on ASCII/legacy codepage streams
            console.print_panel("TEST PANEL", [("Target", "app"), ("State", "ok")])
            console.step("Step A", True, "done")
            console.step("Step B", False, "failed")
            console.step("Step C", None, "skipped")
            ascii_stream.flush()
        output = raw_buf.getvalue().decode("ascii")
        self.assertIn("TEST PANEL", output)
        self.assertIn("+===", output)
        self.assertIn("+ Step A - done", output)
        self.assertIn("x Step B - failed", output)
        self.assertIn("* Step C - skipped", output)

        # Also verify clear_screen() and ensure_std_streams() when stdout/stderr are None
        with mock.patch.object(sys, "stdout", None), mock.patch.object(sys, "stderr", None):
            console.clear_screen()
            console.ensure_std_streams()
            self.assertIsNotNone(sys.stdout)
            self.assertIsNotNone(sys.stderr)
            console.print_banner()

    def test_cli_flags_dispatch_and_exit_codes(self):
        buf = io.StringIO()
        with (
            mock.patch.object(sys, "stdout", buf),
            mock.patch.object(pkg_main, "_attach_windows_console"),
            mock.patch.object(pkg_main, "setup_console"),
            mock.patch.object(guard, "append_guard_log"),
        ):
            with mock.patch.object(guard, "run_guard_once", return_value={"ok": True}):
                self.assertEqual(pkg_main.main(["--guard-once"]), 0)
            with mock.patch.object(guard, "run_guard_once", return_value={"ok": False}):
                self.assertEqual(pkg_main.main(["--guard-once"]), 1)

            with mock.patch.object(diagnostics, "clear_diagnostic_logs", return_value={"ok": True, "message": "cleared"}):
                self.assertEqual(pkg_main.main(["--clear-logs"]), 0)

            with mock.patch.object(engine, "repair_network_dns", return_value={"ok": True, "actions": ["flushed"], "message": "ok"}):
                self.assertEqual(pkg_main.main(["--fix-dns"]), 0)
            with mock.patch.object(engine, "restore_network_dns", return_value={"ok": False, "message": "no backup"}):
                self.assertEqual(pkg_main.main(["--restore-dns"]), 1)

            with (
                mock.patch.object(guard, "ensure_guard_enabled_by_default"),
                mock.patch.object(
                    engine,
                    "patch_all",
                    return_value={"ok": True, "results": [{"name": "Antigravity 2.0", "ok": True, "message": "ok"}], "message": "all ok"},
                ),
            ):
                self.assertEqual(pkg_main.main(["--patch-all"]), 0)

            # --uninstall cancelled by user returns 0 without calling perform_full_uninstall
            with mock.patch.object(cli, "confirmed", return_value=False):
                self.assertEqual(pkg_main.main(["--uninstall"]), 0)

            # Unknown CLI flag returns exit code 2
            self.assertEqual(pkg_main.main(["--unknown-invalid-flag"]), 2)

            # -r / --rollback restores backed-up targets and returns 0
            with (
                mock.patch.object(
                    engine,
                    "discover_all",
                    return_value=[{"id": "ide", "name": "Antigravity IDE", "found": True, "has_backup": True, "path": "main.js"}],
                ),
                mock.patch.object(engine, "restore_target", return_value={"ok": True, "message": "restored"}) as mock_rb,
            ):
                self.assertEqual(pkg_main.main(["--rollback"]), 0)
                mock_rb.assert_called_once_with("ide", path="main.js")

            # Headless --gui with non-interactive stdin fails gracefully with code 1 instead of crashing
            from patcher.gui import app as gui_mod
            with (
                mock.patch.object(gui_mod, "has_gui_support", return_value=False),
                mock.patch.object(pkg_main, "_has_interactive_stdin", return_value=False),
            ):
                self.assertEqual(pkg_main.main(["--gui"]), 1)

    def test_captcha_confirmation_flows(self):
        q, ans = captcha.generate_math_captcha()
        self.assertRegex(q, r"^\d{2} \+ \d{2} = \?$")
        nums = [int(x) for x in re.findall(r"\d+", q)]
        self.assertEqual(int(ans), sum(nums))

        out = io.StringIO()
        with mock.patch.object(sys, "stdout", out):
            # 1. Wrong answer then right answer -> True
            with (
                mock.patch.object(captcha, "generate_math_captcha", side_effect=[("10 + 20 = ?", "30"), ("15 + 25 = ?", "40")]),
                mock.patch.object(cli, "_read_console_line", side_effect=["999", "40"]),
            ):
                self.assertTrue(captcha.confirm_with_captcha("Re-apply?"))

            # 2. Empty input cancels -> False
            with mock.patch.object(cli, "_read_console_line", return_value="   "):
                self.assertFalse(captcha.confirm_with_captcha("Re-apply?"))

            # 3. EOFError cancels -> False
            with mock.patch.object(cli, "_read_console_line", side_effect=EOFError):
                self.assertFalse(captcha.confirm_with_captcha("Re-apply?"))


class TestAdminAndUpdaterSecurity(unittest.TestCase):
    def test_admin_terminate_processes_protects_self_and_ancestors_on_posix(self):
        my_pid = os.getpid()
        parent_pid = os.getppid()

        def _fake_run(cmd, **_kw):
            if cmd[0] == "ps":
                return mock.MagicMock(returncode=0, stdout="1\n")
            if cmd[0] == "pgrep":
                return mock.MagicMock(returncode=0, stdout=f"{my_pid}\n{parent_pid}\n77777\n")
            return mock.MagicMock(returncode=1, stdout="")

        with (
            mock.patch.object(admin.os, "name", "posix"),
            mock.patch.object(admin.subprocess, "run", side_effect=_fake_run),
            mock.patch.object(admin.os, "kill") as mock_kill,
        ):
            ok = admin.terminate_processes(["agy"])
            self.assertTrue(ok)
            # Only non-protected PID 77777 may be signaled!
            mock_kill.assert_called_once_with(77777, admin.signal.SIGTERM)

    def test_admin_64bit_shellexecute_and_posix_sudo_env_preservation(self):
        if os.name == "nt":
            fake_shell32 = mock.MagicMock()
            # High 64-bit HINSTANCE (>= 0x80000000) would truncate to negative in 32-bit c_int!
            fake_shell32.ShellExecuteW.return_value = 0x00007FF780001000
            with (
                mock.patch.object(admin, "is_admin", return_value=False),
                mock.patch.object(admin.ctypes.windll, "shell32", fake_shell32),
            ):
                self.assertTrue(admin.run_as_admin(gui_mode=False))
                fake_shell32.ShellExecuteW.return_value = 5  # SE_ERR_ACCESSDENIED
                self.assertFalse(admin.run_as_admin(gui_mode=False))

        _, args_str, _ = admin.build_windows_admin_command(gui_mode=False, argv=[r"C:\Dir With Spaces\target.exe", "--status"])
        self.assertIn('"C:\\Dir With Spaces\\target.exe"', args_str)

        import posixpath

        with (
            mock.patch.object(admin.os, "name", "posix"),
            mock.patch.object(admin.os, "path", posixpath),
            mock.patch.dict(os.environ, {"DEPATCH_USER_HOME": "/home/alice", "WAYLAND_DISPLAY": "wayland-1"}, clear=False),
        ):
            self.assertEqual(admin.get_real_user_home(), "/home/alice")
            elev = admin.build_posix_elevation_cmd(argv=["--cli"], gui_mode=False)
            self.assertEqual(elev[0], "sudo")
            self.assertTrue(any(x == "DEPATCH_USER_HOME=/home/alice" for x in elev))
            self.assertTrue(any(x == "WAYLAND_DISPLAY=wayland-1" for x in elev))

    def test_clean_pyinstaller_env_and_relaunch_sanitization(self):
        fake_mei = r"C:\Temp\_MEI000017f0" if os.name == "nt" else "/tmp/_MEI000017f0"
        dirty = {
            "PATH": "/usr/bin",
            "_PYI_PARENT_PROCESS_LEVEL": "1",
            "_PYI_APPLICATION_HOME_DIR": fake_mei,
            "_PYI_ARCHIVE_FILE": os.path.join(fake_mei, "DePatch.exe"),
            "_PYI_SPLASH_IPC": "1234",
            "_MEIPASS": fake_mei,
            "_MEIPASS2": fake_mei,
            "TCL_LIBRARY": os.path.join(fake_mei, "_tcl_data"),
            "TK_LIBRARY": r"C:\Users\alice\_meilin\custom_tk" if os.name == "nt" else "/home/alice/_meilin/custom_tk",
            "LD_LIBRARY_PATH": f"{fake_mei}{os.pathsep}/usr/lib",
            "LD_LIBRARY_PATH_ORIG": "/usr/local/lib",
            "DYLD_LIBRARY_PATH": f"{fake_mei}{os.pathsep}/opt/lib",
            "HTTPS_PROXY": "http://127.0.0.1:7890",
        }
        with mock.patch.object(admin.sys, "_MEIPASS", fake_mei, create=True):
            cleaned = admin.clean_pyinstaller_env(dirty)

        for forbidden in (
            "_PYI_PARENT_PROCESS_LEVEL",
            "_PYI_APPLICATION_HOME_DIR",
            "_PYI_ARCHIVE_FILE",
            "_PYI_SPLASH_IPC",
            "_MEIPASS",
            "_MEIPASS2",
            "TCL_LIBRARY",
            "LD_LIBRARY_PATH_ORIG",
        ):
            self.assertNotIn(forbidden, cleaned, f"Expected {forbidden} stripped")
        self.assertEqual(cleaned["TK_LIBRARY"], dirty["TK_LIBRARY"])
        self.assertEqual(cleaned["LD_LIBRARY_PATH"], "/usr/local/lib")
        self.assertEqual(cleaned["DYLD_LIBRARY_PATH"], "/opt/lib")
        self.assertEqual(cleaned["HTTPS_PROXY"], "http://127.0.0.1:7890")
        self.assertEqual(cleaned["PYINSTALLER_RESET_ENVIRONMENT"], "1")

        # Empty *_ORIG removes the loader variable instead of leaving empty string
        cleaned_empty = admin.clean_pyinstaller_env({"LD_LIBRARY_PATH": fake_mei, "LD_LIBRARY_PATH_ORIG": ""})
        self.assertNotIn("LD_LIBRARY_PATH", cleaned_empty)
        self.assertNotIn("LD_LIBRARY_PATH_ORIG", cleaned_empty)

        # _spawn_windows_self_replace strips _PYI_* both from Popen env and inside the PS script
        captured = {}

        def _fake_popen(cmd, **kw):
            captured["cmd"] = cmd
            captured["env"] = kw.get("env", {})
            return mock.MagicMock()

        with (
            mock.patch.dict(
                os.environ,
                {
                    "_PYI_PARENT_PROCESS_LEVEL": "1",
                    "_PYI_APPLICATION_HOME_DIR": fake_mei,
                    "_MEIPASS": fake_mei,
                },
                clear=False,
            ),
            mock.patch.object(update_utils, "_known_windows_install_copies", return_value=[]),
            mock.patch.object(update_utils.subprocess, "Popen", side_effect=_fake_popen),
        ):
            update_utils._spawn_windows_self_replace("a.new", "a.exe")

        for k in captured["env"]:
            self.assertFalse(k.upper().startswith("_PYI_"), f"Leaked {k} into self-replace Popen env")
            self.assertNotIn(k.upper(), ("_MEIPASS", "_MEIPASS2"))
        self.assertEqual(captured["env"].get("PYINSTALLER_RESET_ENVIRONMENT"), "1")
        self.assertNotIn("-EncodedCommand", captured["cmd"])
        self.assertNotIn("-WindowStyle", captured["cmd"])
        ps_file = Path(captured["cmd"][captured["cmd"].index("-File") + 1])
        try:
            ps_decoded = ps_file.read_text(encoding="utf-8")
            self.assertIn("_PYI_*", ps_decoded)
            self.assertIn("PYINSTALLER_RESET_ENVIRONMENT", ps_decoded)
            self.assertIn("Remove-Item", ps_decoded)
            if os.name == "nt":
                # Verify generated self-replace script parses cleanly in Windows PowerShell 5.1
                chk = (
                    f"$errs = $null; $null = [System.Management.Automation.Language.Parser]::ParseFile('{ps_file}', [ref]$null, [ref]$errs); "
                    "if ($errs.Count -gt 0) { $errs | ForEach-Object { Write-Error $_.ToString() }; exit 1 }"
                )
                r_ps = subprocess.run(["powershell", "-NoProfile", "-Command", chk], capture_output=True, text=True, timeout=15)
                self.assertEqual(r_ps.returncode, 0, r_ps.stderr)
        finally:
            try:
                ps_file.unlink()
            except OSError:
                pass

        # _windows_self_replace_inplace performs atomic rename-aside + Python relaunch with zero PowerShell!
        with tempfile.TemporaryDirectory() as tmp:
            dst_exe = Path(tmp) / "DePatch_Windows_x64.exe"
            src_exe = Path(tmp) / "DePatch_Windows_x64.exe.update_new"
            dst_exe.write_bytes(b"OLD_BIN_DATA")
            src_exe.write_bytes(b"NEW_BIN_DATA")
            popen_calls = []

            def _fake_inplace_popen(cmd, **kw):
                popen_calls.append((cmd, kw))
                return mock.MagicMock()

            with (
                mock.patch.dict(os.environ, {"_PYI_PARENT_PROCESS_LEVEL": "1", "_MEIPASS": fake_mei}, clear=False),
                mock.patch.object(update_utils, "_windows_update_log_path", return_value=str(Path(tmp) / "update_apply.log")),
                mock.patch.object(update_utils, "sync_desktop_shortcuts") as mock_sync,
                mock.patch.object(update_utils.subprocess, "Popen", side_effect=_fake_inplace_popen),
            ):
                ok_in = update_utils._windows_self_replace_inplace(str(src_exe), str(dst_exe))

            self.assertTrue(ok_in)
            self.assertEqual(dst_exe.read_bytes(), b"NEW_BIN_DATA")
            self.assertFalse(src_exe.exists())
            old_backups = list(Path(tmp).glob("DePatch_Windows_x64.exe.update_old.*"))
            self.assertEqual(len(old_backups), 1)
            self.assertEqual(old_backups[0].read_bytes(), b"OLD_BIN_DATA")
            mock_sync.assert_called_once()
            self.assertEqual(len(popen_calls), 1)
            self.assertEqual(popen_calls[0][0], [str(dst_exe)])
            in_env = popen_calls[0][1]["env"]
            self.assertEqual(in_env.get("DEPATCH_RELAUNCH"), "1")
            self.assertEqual(in_env.get("PYINSTALLER_RESET_ENVIRONMENT"), "1")
            self.assertFalse(any(k.upper().startswith("_PYI_") for k in in_env))

            # Verify binary .lnk quick check skips PowerShell when path already matches
            lnk_ok = Path(tmp) / "DePatch.lnk"
            lnk_ok.write_bytes(b"\x4c\x00\x00\x00" + str(dst_exe).encode("utf-16-le") + b"\x00\x00")
            self.assertFalse(update_utils._windows_shortcut_needs_update(str(lnk_ok), str(dst_exe)))
            self.assertTrue(update_utils._windows_shortcut_needs_update(str(lnk_ok), str(Path(tmp) / "Other.exe")))

        # run_as_admin hides _PYI_* during ShellExecuteW and restores them afterward
        if os.name == "nt":
            seen_inside = {}

            def _fake_shellexec(*_args):
                seen_inside["pyi"] = [k for k in os.environ if k.upper().startswith("_PYI_")]
                seen_inside["reset"] = os.environ.get("PYINSTALLER_RESET_ENVIRONMENT")
                return 0x00007FF780001000

            fake_shell32 = mock.MagicMock()
            fake_shell32.ShellExecuteW.side_effect = _fake_shellexec
            with (
                mock.patch.dict(os.environ, {"_PYI_PARENT_PROCESS_LEVEL": "1", "_PYI_APPLICATION_HOME_DIR": fake_mei}, clear=False),
                mock.patch.object(admin, "is_admin", return_value=False),
                mock.patch.object(admin.ctypes.windll, "shell32", fake_shell32),
            ):
                self.assertTrue(admin.run_as_admin(gui_mode=True))
                self.assertEqual(seen_inside["pyi"], [])
                self.assertEqual(seen_inside["reset"], "1")
                self.assertEqual(os.environ.get("_PYI_PARENT_PROCESS_LEVEL"), "1")

        # POSIX guard fallback Popen receives env without _PYI_*
        with tempfile.TemporaryDirectory() as tmp:
            with (
                mock.patch.dict(os.environ, {"_PYI_PARENT_PROCESS_LEVEL": "1", "_PYI_APPLICATION_HOME_DIR": fake_mei}, clear=False),
                mock.patch.object(guard.os, "name", "posix"),
                mock.patch.object(os, "getuid", return_value=1000, create=True),
                mock.patch.object(guard.sys, "platform", "linux"),
                mock.patch.object(guard, "get_state_dir", return_value=tmp),
                mock.patch.object(engine, "get_state_dir", return_value=tmp),
                mock.patch.object(guard, "_real_home", return_value=tmp),
                mock.patch.object(guard, "_guard_launch_command", return_value=["/opt/DePatch", "--guard"]),
                mock.patch.object(guard, "_stop_running_guard", return_value=True),
                mock.patch.object(guard, "fix_posix_permissions"),
                mock.patch.object(guard.subprocess, "run", return_value=mock.MagicMock(returncode=1)),
                mock.patch.object(guard.subprocess, "Popen") as mock_g_popen,
            ):
                guard.install_autostart()
            g_env = mock_g_popen.call_args.kwargs.get("env") or {}
            self.assertFalse(any(k.upper().startswith("_PYI_") for k in g_env))

    def test_updater_asset_matrix_and_sha256_mismatch_rejection(self):
        matrix = [
            (("win32", "AMD64"), "DePatch_Windows_x64.exe"),
            (("win32", "x86_64"), "DePatch_Windows_x64.exe"),
            (("win32", "ARM64"), "DePatch_Windows_arm64.exe"),
            (("win32", "aarch64"), "DePatch_Windows_arm64.exe"),
            (("linux", "x86_64"), "DePatch_Linux_x64"),
            (("linux", "aarch64"), "DePatch_Linux_arm64"),
            (("linux", "arm64"), "DePatch_Linux_arm64"),
            (("darwin", "x86_64"), "DePatch_macOS"),
            (("darwin", "arm64"), "DePatch_macOS"),
        ]
        for (plat, mach), expected in matrix:
            self.assertEqual(update_utils.get_expected_asset_name(plat, mach), expected)

        # select_release_asset prefers versioned release assets (DePatch_v1.1.0_*) and falls back cleanly to unversioned
        ver_rel = {
            "tag": "v1.1.0",
            "from_redirect": False,
            "assets": [
                {"name": "DePatch_Windows_x64.exe", "url": "https://example.com/unver.exe", "size": 1000},
                {"name": "DePatch_v1.1.0_Windows_x64.exe", "url": "https://example.com/ver.exe", "size": 1000},
                {"name": "DePatch_v1.1.0_Linux_arm64", "url": "https://example.com/ver_lin", "size": 1000},
                {"name": "DePatch_v1.1.0_macOS", "url": "https://example.com/ver_mac", "size": 1000},
                {"name": "SHA256SUMS.txt", "url": "https://example.com/SHA256SUMS.txt", "size": 64},
            ],
        }
        a_win, s_win = update_utils.select_release_asset(ver_rel, sys_platform="win32", machine="AMD64")
        self.assertEqual(a_win["name"], "DePatch_v1.1.0_Windows_x64.exe")
        self.assertEqual(s_win, "https://example.com/SHA256SUMS.txt")
        a_lin, _ = update_utils.select_release_asset(ver_rel, sys_platform="linux", machine="aarch64")
        self.assertEqual(a_lin["name"], "DePatch_v1.1.0_Linux_arm64")
        a_mac, _ = update_utils.select_release_asset(ver_rel, sys_platform="darwin", machine="arm64")
        self.assertEqual(a_mac["name"], "DePatch_v1.1.0_macOS")
        redir_a, _ = update_utils.select_release_asset({"tag": "v1.1.0", "from_redirect": True, "assets": []}, sys_platform="win32", machine="AMD64")
        self.assertEqual(redir_a["name"], "DePatch_Windows_x64.exe")

        # Frozen self-update MUST abort and delete downloaded file if SHA-256 mismatches!
        with tempfile.TemporaryDirectory() as tmp:
            fake_exe = Path(tmp) / "DePatch_Windows_x64.exe"
            fake_exe.write_bytes(b"OLD_EXE")
            tmp_new = Path(f"{fake_exe}.update_new")

            payload = b"Z" * (600 * 1024)  # > 512 KB
            actual_sha = hashlib.sha256(payload).hexdigest()
            wrong_sha = "0" * 64
            self.assertNotEqual(actual_sha, wrong_sha)

            def _fake_download(_url, dest, **_kw):
                Path(dest).write_bytes(payload)
                return len(payload), actual_sha

            rel = {
                "tag": "v99.0.0",
                "html_url": "https://example.com/v99.0.0",
                "assets": [
                    {"name": "DePatch_Windows_x64.exe", "url": "https://example.com/bin.exe", "size": len(payload)},
                    {"name": "SHA256SUMS.txt", "url": "https://example.com/SHA256SUMS.txt", "size": 128},
                ],
            }

            with (
                mock.patch.object(update_utils.sys, "frozen", True, create=True),
                mock.patch.object(update_utils.sys, "executable", str(fake_exe)),
                mock.patch.object(update_utils.sys, "platform", "win32"),
                mock.patch.object(update_utils.platform, "machine", return_value="AMD64"),
                mock.patch.object(update_utils, "get_expected_asset_name", return_value="DePatch_Windows_x64.exe"),
                mock.patch.object(update_utils, "cleanup_stale_update_files"),
                mock.patch.object(update_utils, "_download_file", side_effect=_fake_download),
                mock.patch.object(update_utils, "_fetch_expected_sha256", return_value=wrong_sha),
                mock.patch.object(update_utils, "_windows_self_replace_inplace") as mock_inplace,
                mock.patch.object(update_utils, "_spawn_windows_self_replace") as mock_replace,
            ):
                res = update_utils.perform_self_update(release_info=rel)

            self.assertFalse(res["ok"])
            self.assertFalse(res["updated"])
            self.assertIn("SHA-256", res["message"])
            self.assertFalse(tmp_new.exists(), "Tampered download must be deleted immediately")
            self.assertEqual(fake_exe.read_bytes(), b"OLD_EXE")
            mock_inplace.assert_not_called()
            mock_replace.assert_not_called()

    def test_updater_rejects_truncated_small_binary_and_content_length_short_read(self):
        with tempfile.TemporaryDirectory() as tmp:
            fake_exe = Path(tmp) / "DePatch_Windows_x64.exe"
            fake_exe.write_bytes(b"OLD")

            def _tiny_download(_url, dest, **_kw):
                Path(dest).write_bytes(b"TINY")
                return 4, hashlib.sha256(b"TINY").hexdigest()

            rel = {
                "tag": "v99.0.0",
                "assets": [{"name": "DePatch_Windows_x64.exe", "url": "https://example.com/bin.exe", "size": 4}],
            }
            with (
                mock.patch.object(update_utils.sys, "frozen", True, create=True),
                mock.patch.object(update_utils.sys, "executable", str(fake_exe)),
                mock.patch.object(update_utils.sys, "platform", "win32"),
                mock.patch.object(update_utils.platform, "machine", return_value="AMD64"),
                mock.patch.object(update_utils, "get_expected_asset_name", return_value="DePatch_Windows_x64.exe"),
                mock.patch.object(update_utils, "cleanup_stale_update_files"),
                mock.patch.object(update_utils, "_download_file", side_effect=_tiny_download),
            ):
                res = update_utils.perform_self_update(release_info=rel)
            self.assertFalse(res["ok"])
            self.assertIn("неполный", res["message"])
            self.assertFalse(Path(f"{fake_exe}.update_new").exists())

            # Content-Length short read raises IOError after retry
            class _ShortResp:
                headers = {"Content-Length": "1000"}

                def read(self, _n=-1):
                    if getattr(self, "_done", False):
                        return b""
                    self._done = True
                    return b"short"

                def __enter__(self):
                    return self

                def __exit__(self, *a):
                    return False

            with (
                mock.patch.object(update_utils.urllib.request, "urlopen", side_effect=lambda *a, **kw: _ShortResp()),
                mock.patch.object(update_utils.time, "sleep"),
            ):
                with self.assertRaises(IOError):
                    update_utils._download_file("https://example.com/f", str(Path(tmp) / "dl.bin"), retries=2)

    def test_updater_refuses_git_pull_on_dirty_worktree(self):
        with tempfile.TemporaryDirectory() as tmp:
            proj = Path(tmp)
            (proj / ".git").mkdir()
            (proj / "source" / "patcher").mkdir(parents=True)
            (proj / "source" / "patcher" / "constants.py").write_text('VERSION = "1.0.3"\n', encoding="utf-8")

            with (
                mock.patch.object(update_utils.sys, "frozen", False, create=True),
                mock.patch.object(update_utils, "_find_source_project_root", return_value=str(proj)),
                mock.patch.object(update_utils.shutil, "which", return_value="git"),
                mock.patch.object(
                    update_utils.subprocess,
                    "run",
                    return_value=mock.MagicMock(returncode=0, stdout=" M source/main.py\n"),
                ),
            ):
                res = update_utils.perform_self_update(release_info={"tag": "v99.0.0", "assets": []})
            self.assertFalse(res["ok"])
            self.assertIn("git pull", res["message"])

        # HTTPS-only URL enforcement & universal2 macOS candidate selection
        with self.assertRaises(ValueError):
            update_utils._download_file("http://insecure.example.com/DePatch.exe", "out.bin", retries=1)

        mac_rel = {
            "tag": "v1.1.0",
            "from_redirect": False,
            "assets": [
                {"name": "DePatch_macOS_universal2", "url": "https://example.com/mac_u2", "size": 1000},
                {"name": "SHA256SUMS.txt", "url": "https://example.com/sums", "size": 64},
            ],
        }
        mac_asset, _ = update_utils.select_release_asset(mac_rel, sys_platform="darwin", machine="arm64")
        self.assertEqual(mac_asset["name"], "DePatch_macOS_universal2")

        # API release missing platform asset returns None rather than fabricating a broken 404 URL
        win_only_rel = {
            "tag": "v1.1.0",
            "from_redirect": False,
            "assets": [{"name": "DePatch_Windows_x64.exe", "url": "https://example.com/win.exe", "size": 1000}],
        }
        missing_lin, _ = update_utils.select_release_asset(win_only_rel, sys_platform="linux", machine="aarch64")
        self.assertIsNone(missing_lin)


class TestScriptsAndPackagingIntegrity(unittest.TestCase):
    def test_gitattributes_enforces_lf_on_posix_scripts(self):
        gitattr = (REPO_ROOT / ".gitattributes").read_text(encoding="utf-8")
        self.assertIn("*.sh", gitattr)
        self.assertIn("*.command", gitattr)
        self.assertIn("eol=lf", gitattr)

    def test_powershell_51_ast_parser_validates_all_ps1_scripts(self):
        if os.name != "nt":
            self.skipTest("PowerShell AST validation runs on Windows")
        ps1_files = sorted((REPO_ROOT / "scripts").glob("*.ps1"))
        self.assertGreaterEqual(len(ps1_files), 2)
        for ps1 in ps1_files:
            # Parse BOTH as explicit UTF-8 (for irm|iex) AND via PowerShell's local file reader!
            chk_cmd = (
                "$errs = $null; "
                f"$null = [System.Management.Automation.Language.Parser]::ParseFile('{ps1}', [ref]$null, [ref]$errs); "
                "if ($errs.Count -gt 0) { $errs | ForEach-Object { Write-Error $_.ToString() }; exit 1 }"
            )
            r = subprocess.run(
                ["powershell", "-NoProfile", "-Command", chk_cmd],
                capture_output=True,
                text=True,
                timeout=15,
            )
            self.assertEqual(r.returncode, 0, f"PowerShell 5.1 parse error in {ps1.name}:\n{r.stderr}\n{r.stdout}")

    def test_changelog_mentions_current_version(self):
        import patcher as patcher_pkg

        changelog = (REPO_ROOT / "CHANGELOG.md").read_text(encoding="utf-8")
        self.assertIn(constants.VERSION, changelog)
        if hasattr(patcher_pkg, "__version__"):
            self.assertEqual(patcher_pkg.__version__, constants.VERSION)

    def test_ps1_pure_ascii_no_bom_and_quick_installer_sha256_rosetta_guards(self):
        # Verify .ps1 files are 7-bit ASCII safe (prevents PS 5.1 cp1251 smart-quote syntax corruption while keeping BOM=False for irm|iex)
        for name in ("quick_install_windows.ps1", "build_windows.ps1"):
            raw = (REPO_ROOT / "scripts" / name).read_bytes()
            self.assertFalse(raw.startswith(b"\xef\xbb\xbf"), f"Unexpected BOM in {name}")
            self.assertTrue(all(b < 128 for b in raw), f"Non-ASCII byte in {name} risks PS 5.1 ANSI parse errors")

        ps1_qi = (REPO_ROOT / "scripts" / "quick_install_windows.ps1").read_text(encoding="ascii")
        self.assertIn("SHA256SUMS.txt", ps1_qi)
        self.assertIn("PROCESSOR_ARCHITEW6432", ps1_qi)

        mac_qi = (REPO_ROOT / "scripts" / "quick_install_macos.sh").read_text(encoding="utf-8")
        self.assertIn("SHA256SUMS.txt", mac_qi)
        self.assertIn("sysctl.proc_translated", mac_qi)

        lin_qi = (REPO_ROOT / "scripts" / "quick_install_linux.sh").read_text(encoding="utf-8")
        self.assertIn("SHA256SUMS.txt", lin_qi)
        self.assertIn("SUDO_USER", lin_qi)


class TestPerformanceBenchmarks(unittest.TestCase):
    def test_multi_megabyte_scan_pclntab_and_cache_latency(self):
        """Benchmarks section layout, prefix-anchored scan, Go pclntab lookup, and verified disk cache on a 16 MB buffer."""
        size_mb = 16
        total_len = size_mb * 1024 * 1024
        text_off = 0x1000
        text_sz = 10 * 1024 * 1024  # 10 MB executable section
        ro_off = text_off + text_sz
        ro_sz = 4 * 1024 * 1024

        buf = bytearray(total_len)
        # Deterministic pseudo-instruction filler in .text so scan exercises real non-zero bytes
        pattern_block = bytes(((i * 73 + 19) & 0xFF) for i in range(4096))
        for pos in range(text_off, text_off + text_sz, 4096):
            buf[pos : pos + 4096] = pattern_block

        # Minimal valid PE64 header via struct (MZ -> COFF -> .text + .gopclntab)
        struct.pack_into("<2s", buf, 0, b"MZ")
        struct.pack_into("<I", buf, 0x3C, 0x80)
        struct.pack_into("<4sHHIIIHH", buf, 0x80, b"PE\x00\x00", 0x8664, 2, 0, 0, 0, 0, 0)
        sec = 0x80 + 24
        struct.pack_into("<8sIIIIIIHHI", buf, sec, b".text\x00\x00\x00", text_sz, 0x1000, text_sz, text_off, 0, 0, 0, 0, 0x60000020)
        struct.pack_into("<8sIIIIIIHHI", buf, sec + 40, b".gopclnt", ro_sz, 0xB00000, ro_sz, ro_off, 0, 0, 0, 0, 0x40000040)

        # Build a realistic Go 1.20+ pclntab with 2,000 functions inside .rdata/.gopclntab
        nfunc = 2000
        pcln_base = ro_off + 0x100
        fname_rel = 0x80
        names_blob = bytearray()
        target_fn_idx = 1450
        target_name = b"main.(*PersonalAuthValidator).Validate\x00"
        target_name_off = 0
        for idx in range(nfunc):
            if idx == target_fn_idx:
                target_name_off = len(names_blob)
                names_blob.extend(target_name)
            else:
                names_blob.extend(f"pkg.fn_{idx:04d}\x00".encode("ascii"))

        cu_rel = fname_rel + len(names_blob) + 16
        pcln_rel = (cu_rel + 64 + 7) & ~7
        ftab_abs = pcln_base + pcln_rel
        fdata_abs = ftab_abs + (nfunc + 1) * 8

        struct.pack_into("<8s8Q", buf, pcln_base, b"\xf1\xff\xff\xff\x00\x00\x01\x08", nfunc, 10, 0, fname_rel, cu_rel, cu_rel + 8, cu_rel + 16, pcln_rel)
        buf[pcln_base + fname_rel : pcln_base + fname_rel + len(names_blob)] = names_blob

        for idx in range(nfunc):
            entry_rel = idx * 0x200
            finfo_abs = fdata_abs + idx * 16
            finfo_rel = finfo_abs - ftab_abs
            struct.pack_into("<II", buf, ftab_abs + idx * 8, entry_rel, finfo_rel)
            noff = target_name_off if idx == target_fn_idx else 0
            struct.pack_into("<Ii", buf, finfo_abs, entry_rel, noff)
        struct.pack_into("<II", buf, ftab_abs + nfunc * 8, nfunc * 0x200, 0)

        # Place unpatched gate inside target function at ~88% of .text
        gate_target = mgr_patcher.MANAGER_GATE_X64
        # Synthesize a valid match from the gate's own prefix + expected tail structure
        sample_unpatched = gate_target.sig_anchor + b"\x20\x48\x8b\x44\x24\x28\x48\x89\x44\x60"
        gate_pos = text_off + target_fn_idx * 0x200 + 0x40
        buf[gate_pos : gate_pos + len(sample_unpatched)] = sample_unpatched

        t0 = time.perf_counter()
        layout = bin_utils.inspect_binary_layout(buf)
        layout_ms = (time.perf_counter() - t0) * 1000.0

        t1 = time.perf_counter()
        overall, _pk, matches = mgr_patcher.resolve_manager_gates(buf)
        scan_ms = (time.perf_counter() - t1) * 1000.0

        t2 = time.perf_counter()
        fn_ranges = bin_utils.find_go_function_ranges(
            buf, (b"(*PersonalAuthValidator).Validate",), layout=layout
        )
        pcln_ms = (time.perf_counter() - t2) * 1000.0

        self.assertEqual(overall, "unpatched")
        self.assertEqual(matches[0][1], gate_pos)
        self.assertEqual(
            fn_ranges.get(b"(*PersonalAuthValidator).Validate"),
            [(text_off + target_fn_idx * 0x200, text_off + (target_fn_idx + 1) * 0x200)],
        )

        # Generous CI-safe upper bounds while verifying crisp sub-second performance
        self.assertLess(layout_ms, 20.0, f"Header layout too slow: {layout_ms:.2f} ms")
        self.assertLess(scan_ms, 500.0, f"16 MB binary scan too slow: {scan_ms:.2f} ms")
        self.assertLess(pcln_ms, 250.0, f"pclntab lookup too slow: {pcln_ms:.2f} ms")

        with tempfile.TemporaryDirectory() as tmp:
            bin_file = Path(tmp) / "bench_ls.exe"
            state_dir = Path(tmp) / "state"
            state_dir.mkdir()
            bin_file.write_bytes(buf)

            with mock.patch.object(engine, "get_state_dir", return_value=str(state_dir)):
                engine.invalidate_scan_cache()
                st_cold, _ = engine._scan_manager_fast(str(bin_file))
                self.assertEqual(st_cold, "unpatched")

                t3 = time.perf_counter()
                st_warm, _ = engine._scan_manager_fast(str(bin_file))
                warm_ms = (time.perf_counter() - t3) * 1000.0

            self.assertEqual(st_warm, "unpatched")
            self.assertLess(warm_ms, 50.0, f"Warm disk-hint verification too slow: {warm_ms:.2f} ms")


if __name__ == "__main__":
    unittest.main()
