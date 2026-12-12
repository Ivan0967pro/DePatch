"""Unit tests for patcher.flow extension manager, Chrome log reader, and domain checks."""

import json
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

SOURCE_DIR = Path(__file__).resolve().parents[1] / "source"
if str(SOURCE_DIR) not in sys.path:
    sys.path.insert(0, str(SOURCE_DIR))

from patcher.flow import (  # noqa: E402
    check_flow_domains,
    get_browser_flow_status,
    get_bundled_extension_dir,
    get_flow_extension_status,
    install_flow_extension,
    read_chrome_flow_logs,
    uninstall_flow_extension,
)


class FlowExtensionTests(unittest.TestCase):
    def test_bundled_extension_present(self):
        bundled = get_bundled_extension_dir()
        self.assertTrue(bundled.is_dir())
        self.assertTrue((bundled / "manifest.json").is_file())
        self.assertTrue((bundled / "engine.js").is_file())
        self.assertTrue((bundled / "ota-spec.json").is_file())
        self.assertTrue((bundled / "panel.html").is_file())
        manifest = json.loads((bundled / "manifest.json").read_text(encoding="utf-8"))
        self.assertEqual(manifest.get("version"), "1.6.0")

    def test_install_status_and_uninstall(self):
        with tempfile.TemporaryDirectory() as tmp:
            target = Path(tmp) / "flowpass"
            st0 = get_flow_extension_status(target)
            self.assertFalse(st0["installed"])

            st1 = install_flow_extension(target)
            self.assertTrue(st1["installed"])
            self.assertEqual(st1["installed_version"], "1.6.0")
            self.assertFalse(st1["needs_update"])
            self.assertTrue((target / "engine.js").is_file())

            removed = uninstall_flow_extension(target)
            self.assertTrue(removed)
            self.assertFalse(target.exists())

    def test_browser_status_and_wal_log_reader(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            target = root / "DePatch" / "extensions" / "flowpass"
            target.mkdir(parents=True)

            prof = root / "Chrome" / "User Data" / "Default"
            prof.mkdir(parents=True)
            ext_id = "pfdcbcfmhkmceeoifhbadlpbkdeonham"
            prefs = {
                "extensions": {
                    "settings": {
                        ext_id: {
                            "path": str(target),
                            "disable_reasons": [],
                        }
                    }
                }
            }
            (prof / "Secure Preferences").write_text(json.dumps(prefs), encoding="utf-8")
            storage_dir = prof / "Local Extension Settings" / ext_id
            storage_dir.mkdir(parents=True)

            sample_logs = [
                {"ts": 1700000000000, "level": "info", "code": "ENGINE_ARMED", "msg": "Движок загружен [test]"},
                {"ts": 1700000001000, "level": "ok", "code": "PATCH_FETCH", "msg": "RPC cPZSdc пропатчен \"ok\""},
            ]
            wal_bytes = b"\x00\x01\xffdepatchFlowLogs\x01" + json.dumps(sample_logs, ensure_ascii=False).encode("utf-8") + b"\x00junk"
            (storage_dir / "000003.log").write_bytes(wal_bytes)

            with patch("patcher.flow.manager._chromium_user_data_roots", return_value=[("Chrome", root / "Chrome" / "User Data")]):
                bst = get_browser_flow_status(target)
                self.assertTrue(bst["connected"])
                self.assertTrue(bst["enabled"])
                self.assertEqual(bst["browser"], "Chrome")
                self.assertEqual(bst["extension_id"], ext_id)

                logs = read_chrome_flow_logs(limit=10, target_dir=target)
                self.assertEqual(len(logs), 2)
                self.assertEqual(logs[1]["code"], "PATCH_FETCH")

    def test_check_flow_domains_handles_errors(self):
        with patch("patcher.flow.manager.socket.getaddrinfo", side_effect=OSError("DNS fail")):
            res = check_flow_domains(("flow.google.com",), timeout=0.1)
            self.assertEqual(len(res), 1)
            self.assertFalse(res[0]["dns_ok"])
            self.assertFalse(res[0]["tcp_443_ok"])
            self.assertIn("DNS fail", res[0]["error"])

    def test_cross_os_paths_and_macos_browser_launch(self):
        from patcher.flow import manager as flow_mgr

        with (
            patch.object(flow_mgr.sys, "platform", "darwin"),
            patch.object(flow_mgr, "_user_home", return_value=Path("/Users/alice")),
        ):
            ext_dir = flow_mgr.get_installed_extension_dir()
            self.assertEqual(
                ext_dir.as_posix(),
                "/Users/alice/Library/Application Support/DePatch/extensions/flowpass",
            )
            roots = flow_mgr._chromium_user_data_roots()
            self.assertTrue(any(b == "Chrome" and "Library/Application Support/Google/Chrome" in p.as_posix() for b, p in roots))

            popen_calls = []

            def _fake_popen(cmd, **kw):
                popen_calls.append(cmd)
                return None

            with (
                patch.object(Path, "exists", autospec=True, side_effect=lambda self: "Google Chrome.app" in str(self)),
                patch.object(flow_mgr.subprocess, "Popen", side_effect=_fake_popen),
            ):
                ok_open, bname = flow_mgr.open_browser_extensions_page()
                self.assertTrue(ok_open)
                self.assertEqual(bname, "Chrome")
                self.assertEqual(popen_calls[0][0], "open")
                self.assertEqual(popen_calls[0][1], "-a")
                self.assertEqual(popen_calls[0][3], "chrome://extensions")

        with (
            patch.object(flow_mgr.sys, "platform", "linux"),
            patch.object(flow_mgr, "_user_home", return_value=Path("/home/bob")),
            patch.dict("os.environ", {"XDG_CONFIG_HOME": ""}, clear=False),
        ):
            ext_dir_lin = flow_mgr.get_installed_extension_dir()
            self.assertEqual(ext_dir_lin.as_posix(), "/home/bob/.config/depatch/extensions/flowpass")


if __name__ == "__main__":
    unittest.main()
