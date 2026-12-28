"""Offline CLI integration and repository hygiene checks (Python 3.10+)."""
import ast
import io
import json
import re
import struct
import sys
import tempfile
import unittest
import zipfile
import zlib
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch
from urllib.parse import unquote, urlsplit

from vpngate_usque import cli
from vpngate_usque.usque_clients import AdbDevice, AdbPushResult

ROOT = Path(__file__).resolve().parents[1]
IP = "203.0.113.18"
CONFIG = f"client\ndev tun\nproto udp\nremote {IP} 1194\nauth-user-pass\nscript-security 2\nup untrusted\n<ca>\nTEST\n</ca>\n"


class CliTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.node = cli.VpnGateNode("Japan", "JP", IP, "test.example", udp_port=1194, uptime_days=2)
        for name in ("fetch_vpngate_nodes", "download_node_ovpn", "detect_http_proxy",
                     "detect_probe_socks5_proxy", "probe_endpoint", "probe_nodes_batch",
                     "create_store_for_client", "push_bundle_via_adb", "list_adb_devices"):
            mock = patch.object(cli, name)
            setattr(self, name, mock.start())
            self.addCleanup(mock.stop)
        self.detect_http_proxy.return_value = self.detect_probe_socks5_proxy.return_value = None
        self.fetch_vpngate_nodes.return_value = [self.node]
        self.download_node_ovpn.return_value = CONFIG
        self.store = self.create_store_for_client.return_value
        self.store.import_openvpn.return_value = (SimpleNamespace(name="JP", host=IP, port=1194), "imported")
        self.push_bundle_via_adb.return_value = AdbPushResult(None, "/sdcard/Test", ["JP.ovpn"], {})

    def invoke(self, *args, status=0):
        output = io.StringIO()
        with redirect_stdout(output), redirect_stderr(output):
            code = cli.main(list(map(str, args)))
        self.assertEqual(code, status, output.getvalue())
        return output.getvalue()

    def test_client_and_device_tables_are_local(self):
        table = self.invoke("--list-clients")
        for label in ("Windows", "macOS", "Linux", "Android TV", "Batch / ADB", "Native encrypted", "XDG_DATA_HOME"):
            self.assertIn(label, table)
        self.list_adb_devices.return_value = [AdbDevice("tv-test", "device", "TestTV", "TV", "1")]
        self.assertIn("TestTV", self.invoke("--list-adb"))
        self.list_adb_devices.assert_called_once_with()
        self.fetch_vpngate_nodes.assert_not_called()
        self.create_store_for_client.assert_not_called()

    def test_preset_filters_and_overrides(self):
        self.fetch_vpngate_nodes.return_value.extend([
            cli.VpnGateNode("Japan", "JP", "203.0.113.20", "public-vpn-test", udp_port=1194, uptime_days=1),
            cli.VpnGateNode("Japan", "JP", "203.0.113.21", "old.example", udp_port=1194, uptime_days=8),
            cli.VpnGateNode("Canada", "CA", "203.0.113.22", "ca.example", udp_port=1194, uptime_days=1),
        ])
        output = self.invoke("--preset", "jp_fresh_udp")
        self.assertIn(IP, output)
        self.assertNotIn("203.0.113.2", output)
        self.assertIn("203.0.113.22", self.invoke("-c", "CA", "--preset", "jp_fresh_udp"))
        self.assertIn("203.0.113.21", self.invoke("--preset", "jp_fresh_udp", "--max-days", 10))
        parse = cli.build_parser().parse_args
        fast = parse(["--sort", "uptime", "--preset", "fast_asia_us", "--min-speed", "0"])
        self.assertEqual((fast.sort, fast.min_speed, fast.max_ping), ("uptime", 0, 100))
        self.assertEqual(parse(["--preset", "residential_udp"]).max_days, 14)
        self.assertFalse(parse(["--preset", "all_reset"]).exclude_public)

    def test_desktop_store_actions(self):
        def profile(key, active):
            return SimpleNamespace(id=key, name=key, source="openvpn_custom", protocol="openvpn_udp",
                                   host=IP, port=1194, is_active=active)

        self.store.list_profiles.return_value = [profile("active", True), profile("dead", False)]
        self.probe_endpoint.return_value = SimpleNamespace(ok=False, detail="timeout")
        for target in ("auto", "windows", "macos", "linux"):
            for action in ("--list-usque", "--prune-dead", "--import-usque"):
                with self.subTest(target=target, action=action):
                    self.create_store_for_client.reset_mock()
                    output = self.invoke("--target", target, "--usque-dir", "data", "--usque-config",
                                         "settings/config.json", action)
                    self.create_store_for_client.assert_called_once_with(
                        client_id=target, data_dir=Path("data"), config_path=Path("settings/config.json"))
                    if action == "--prune-dead":
                        self.store.remove_profile.assert_called_once_with("dead")
                    elif action == "--list-usque":
                        self.assertIn("active", output)
                    else:
                        self.store.import_openvpn.assert_called_once()

    def test_android_store_guidance(self):
        for action in ("--list-usque", "--prune-dead", "--import-usque"):
            output = self.invoke("--target", "android", action, status=2)
            self.assertIn("AndroidKeyStore", output)
            self.assertIn("--adb-push", output)
        self.create_store_for_client.assert_not_called()
        self.fetch_vpngate_nodes.assert_not_called()

    def test_combined_zip_import_and_probe(self):
        archive = self.root / "profiles.zip"
        self.probe_nodes_batch.side_effect = lambda nodes, **kw: setattr(nodes[0], "probe_ok", True)
        self.invoke("--preset", "jp_fresh_udp", "--probe", "--limit", 4, "--import-usque",
                    "--export-android-zip", archive)
        self.store.import_openvpn.assert_called_once()
        self.download_node_ovpn.assert_called_once()
        with zipfile.ZipFile(archive) as bundle:
            entry = json.loads(bundle.read("manifest.json"))["profiles"][0]
            self.assertIn("IMPORT_ANDROID.txt", bundle.namelist())
            config = bundle.read(entry["filename"])
            self.assertIn(IP.encode(), config)
            self.assertNotIn(b"up untrusted", config)

    def test_folder_and_push(self):
        folder = self.root / "bundle"
        self.invoke("--target", "android", "--export-android-dir", folder, "--adb-push",
                    "--adb-serial", "tv-test", "--adb-remote-dir", "/sdcard/Test")
        self.push_bundle_via_adb.assert_called_once_with(folder, serial="tv-test", remote_dir="/sdcard/Test")
        self.assertTrue((folder / "IMPORT_ANDROID.txt").is_file())
        self.assertEqual(json.loads((folder / "manifest.json").read_bytes())["count"], 1)
        self.assertNotIn("untrusted", next(folder.glob("*.ovpn")).read_text("utf8"))
        self.create_store_for_client.assert_not_called()

    def test_no_unrelated_profiles_pushed(self):
        (self.root / "other.ovpn").write_text(CONFIG, encoding="utf8")
        self.invoke("--export-android-dir", self.root, "--adb-push", status=1)
        self.push_bundle_via_adb.assert_not_called()
        self.assertFalse((self.root / "manifest.json").exists())

    def test_temporary_push_cleanup_and_failure(self):
        for status in (0, 1):
            if status:
                self.push_bundle_via_adb.return_value.failed["test.ovpn"] = "offline"
            self.invoke("--adb-push", status=status)
            call = self.push_bundle_via_adb.call_args
            self.assertEqual(call.kwargs["remote_dir"], "/sdcard/Download/Usque_VPNGate")
            self.assertFalse(call.args[0].exists())

    def test_plain_export_uses_portable_name(self):
        self.invoke("--export-dir", self.root, "--name-template", "../CON")
        path = self.root / (cli.safe_filename("../CON") + ".ovpn")
        self.assertEqual(path.read_text("utf8"), CONFIG)


class RepositoryAudit(unittest.TestCase):
    def test_encoding_and_personal_paths(self):
        personal = re.compile(
            r"(?i)(?:[a-z]:/+users/+|/(?:Users|home)/+)(?!user(?:/|$)|<)[^/\s]+"
            r"|d:/+vibing|/(?:stars" r"ofdeduce)(?:/|$)"
        )
        for path in ROOT.rglob("*"):
            if path.suffix.lower() not in {".py", ".pyw", ".bat", ".md"} or not path.is_file():
                continue
            with self.subTest(file=path.relative_to(ROOT)):
                data = path.read_bytes()
                self.assertFalse(data.startswith(b"\xef\xbb\xbf"), "UTF-8 BOM")
                for line, value in enumerate(data.decode("utf-8").splitlines(), 1):
                    if personal.search(value.replace("\\", "/")):
                        self.fail(f"Personal path at line {line}")

    def test_runtime_imports_and_shell(self):
        allowed = sys.stdlib_module_names | {"vpngate_usque"}
        for path in (ROOT / "vpngate_usque").rglob("*.py"):
            with self.subTest(file=path.name):
                tree = ast.parse(path.read_text("utf8"))
                for node in ast.walk(tree):
                    if isinstance(node, ast.keyword) and node.arg == "shell":
                        self.assertFalse(isinstance(node.value, ast.Constant) and node.value.value is True,
                                         f"Shell invocation on line {node.lineno}")
                    if isinstance(node, ast.Import):
                        for alias in node.names:
                            self.assertIn(alias.name.split(".")[0], allowed)
                    elif isinstance(node, ast.ImportFrom) and not node.level:
                        self.assertIn(node.module.split(".")[0], allowed)

    def test_gui_palettes(self):
        source = (ROOT / "vpngate_usque" / "gui.py").read_text("utf8")
        self.assertNotRegex(source, r"(?i)#(?:f08030|ff9549|39281e|503423)\b")
        tree = ast.parse(source)
        themes = next(node.value for node in tree.body if isinstance(node, ast.Assign)
                      and any(isinstance(target, ast.Name) and target.id == "THEMES" for target in node.targets))
        self.assertEqual({ast.literal_eval(key) for key in themes.keys}, {"dark", "light"})

    def test_png_chunks(self):
        docs = ROOT / "docs"
        for name in ("gui_main.png", "gui_usque.png", "gui_android.png", "gui_light.png", "cli_preview.png"):
            self.assertTrue((docs / name).is_file(), name)
        for path in sorted(docs.rglob("*.png")):
            with self.subTest(file=path.name):
                data = path.read_bytes()
                self.assertEqual(data[:8], b"\x89PNG\r\n\x1a\n")
                pos, chunks = 8, []
                while pos < len(data):
                    self.assertGreaterEqual(len(data) - pos, 12)
                    size, kind = struct.unpack_from(">I4s", data, pos)
                    end = pos + 8 + size
                    self.assertLessEqual(end + 4, len(data))
                    self.assertEqual(zlib.crc32(data[pos + 4:end]), struct.unpack_from(">I", data, end)[0])
                    self.assertIn(kind, (b"IHDR", b"IDAT", b"IEND"))
                    if kind == b"IHDR":
                        self.assertEqual(pos, 8)
                        self.assertEqual(size, 13)
                        width, height = struct.unpack_from(">II", data, pos + 8)
                        self.assertGreater(width, 0)
                        self.assertGreater(height, 0)
                    chunks.append(kind)
                    pos = end + 4
                    if kind == b"IEND":
                        self.assertEqual(size, 0)
                        break
                self.assertEqual(pos, len(data))
                self.assertEqual(chunks[:1], [b"IHDR"])
                self.assertIn(b"IDAT", chunks)
                self.assertEqual(chunks[-1:], [b"IEND"])

    def test_readme_links_and_anchors(self):
        links = re.compile(r'''(?:\b(?:src|href)\s*=\s*["']|\]\(\s*|^\[[^\]]+\]:\s*)<?([^"'\s)>]+)''', re.M | re.I)
        for name in ("README.md", "README.en.md", "README.ja.md", "README.fr.md"):
            content = (ROOT / name).read_text("utf8")
            for link in links.findall(content):
                url = urlsplit(link)
                if url.scheme or url.netloc:
                    continue
                with self.subTest(file=name, link=link):
                    target = ROOT / (unquote(url.path) or name)
                    self.assertTrue(target.is_file())
                    if url.fragment and target.suffix == ".md":
                        markdown = re.sub(r"```.*?```", "", target.read_text("utf8"), flags=re.S)
                        headings = re.findall(r"^#{1,6} (.+)$", markdown, re.M)
                        anchors = {re.sub(r"[^\w -]", "", h.lower()).replace(" ", "-") for h in headings}
                        anchors.update(re.findall(r'(?:id|name)="([^"]+)"', markdown))
                        self.assertIn(unquote(url.fragment), anchors)


if __name__ == "__main__":
    unittest.main()

