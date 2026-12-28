"""Interoperability tests. Never access the user's Usque store or keyring."""
import ctypes
import hashlib
import json
import os
import stat
import subprocess
import tempfile
import unittest
import uuid
import zipfile
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from unittest.mock import Mock, patch

from vpngate_usque import crypto_gcm as gcm, usque_clients as clients
from vpngate_usque.usque_store import (
    MAX_CONFIG_BYTES, MAX_RECORD_CIPHERTEXT_BYTES, MAX_RECORD_PLAINTEXT_BYTES,
    UsqueChainStore, UsqueStoreError, validate_and_parse_openvpn,
)

OVPN = """client
dev tun
proto tcp-client
remote test.example 443
auth-user-pass
verb 8
script-security 2
up untrusted
<ca>
TEST
</ca>
"""


class CryptoTests(unittest.TestCase):
    def test_nist_vectors(self):
        h = bytes.fromhex
        vectors = [
            (bytes(32), bytes(12), b"", b"", h("530f8afbc74536b9a963b4f1c4cb738b")),
            (bytes(32), bytes(12), bytes(16), b"",
             h("cea7403d4d606b6e074ec5d3baf39d18 d0d1c8a799996bf0265b98b5d48ab919")),
            (h("feffe9928665731c6d6a8f9467308308" * 2), h("cafebabefacedbaddecaf888"),
             h("d9313225f88406e5a55909c5aff5269a 86a7a9531534f7da2e4c303d8a318a72"
               "1c3c0c95956809532fcf0e2449a6b525 b16aedf5aa0de657ba637b39"),
             h("feedfacedeadbeeffeedfacedeadbeefabaddad2"),
             h("522dc1f099567d07f47f37a32a84427d 643a8cdcbfe5c0c97598a2bd2555d1aa"
               "8cb08e48590dbb3da7b08b1056828838 c5f61e6393ba7a0abcc9f662"
               "76fc6ece0f4e1768cddf8853bb2d551b")),
        ]
        for enc, dec in [(gcm._pure_aes_256_gcm_encrypt, gcm._pure_aes_256_gcm_decrypt),
                         (gcm.aes_256_gcm_encrypt, gcm.aes_256_gcm_decrypt)]:
            for key, nonce, data, aad, expected in vectors:
                with self.subTest(backend=enc.__name__, size=len(data)):
                    self.assertEqual(enc(key, nonce, data, aad), expected)
                    self.assertEqual(dec(key, nonce, expected, aad), data)
                    for pos in (0, len(expected)-1):
                        bad = bytearray(expected)
                        bad[pos] ^= 1
                        self.assertRaises(gcm.CryptoError, dec, key, nonce, bytes(bad), aad)
                    self.assertRaises(gcm.CryptoError, dec, key, nonce, expected, aad+b"!")
                    self.assertRaises(gcm.CryptoError, dec, key, nonce, expected[:15], aad)
                    self.assertRaises(gcm.CryptoError, enc, key[:-1], nonce, data, aad)

    @unittest.skipUnless(gcm.has_native_libcrypto(), "OpenSSL unavailable")
    def test_native_parity(self):
        for n in (0, 1, 15, 16, 17, 255, 1024):
            key, nonce, data, aad = map(os.urandom, (32, (8, 12, 16)[n % 3], n, 19))
            blob = gcm.aes_256_gcm_encrypt(key, nonce, data, aad)
            with patch.object(gcm, "_LIB", None):
                self.assertEqual(gcm.aes_256_gcm_encrypt(key, nonce, data, aad), blob)
                self.assertEqual(gcm.aes_256_gcm_decrypt(key, nonce, blob, aad), data)


class TempTest(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.pid = str(uuid.uuid4())


class ClientTests(TempTest):
    def test_paths(self):
        self.assertEqual([i.id for i in clients.list_supported_clients()], ["windows", "macos", "linux", "android"])
        with patch.dict(os.environ, XDG_DATA_HOME=str(self.root/"data"), XDG_CONFIG_HOME=str(self.root/"cfg"),
                        LOCALAPPDATA=str(self.root)):
            self.assertEqual(clients.default_client_paths("linux"),
                             (self.root/"data/usque", self.root/"cfg/usque/config.json"))
            self.assertEqual(clients.default_client_paths("windows")[1], self.root/"Usque/config.json")
            self.assertEqual(clients.default_client_paths("macos")[0], Path.home()/"Library/Application Support/Usque")
            self.assertEqual(clients.default_client_paths("android")[1], Path("exported_usque_android/manifest.json"))
            self.assertEqual(clients.create_store_for_client("linux", vault={}).config_path,
                             self.root/"cfg/usque/config.json")
        for name in ("android", "invalid", "linux" if os.name == "nt" else "windows"):
            self.assertRaises(UsqueStoreError, clients.create_store_for_client, name)

    def test_linux_binary_service(self):
        lib = Mock()
        key = bytes(range(32))
        buf = ctypes.create_string_buffer(key)
        items = clients._GList(5, None, None)
        lib.secret_service_search_sync.return_value = ctypes.pointer(items)
        lib.secret_item_get_locked.return_value = 0
        lib.secret_item_get_secret.return_value = 6

        def read(secret, size):
            ctypes.cast(size, ctypes.POINTER(ctypes.c_size_t))[0] = len(key)
            return ctypes.addressof(buf)

        lib.secret_value_get.side_effect = read
        with patch.object(clients.sys, "platform", "linux"), patch.object(ctypes, "CDLL", return_value=lib):
            vault = clients.LinuxSecretServiceVault()
            account = self.pid+"/chain-encryption-key"
            self.assertEqual(vault.get(account), key)
            attrs = {call.args[1]: call.args[2] for call in lib.g_hash_table_insert.call_args_list}
            self.assertEqual(attrs, {b"application": b"io.github.georgexie2333.usque.identity",
                                     b"profile": self.pid.encode(), b"record": b"chain-encryption-key"})
            vault.put(account, key)
            lib.secret_value_new.assert_called_once_with(key, 32, b"application/octet-stream")
            lib.secret_service_store_sync.assert_called_once()
            lib.secret_item_get_locked.return_value = 1
            self.assertRaisesRegex(UsqueStoreError, "gnome-keyring", vault.get, account)
            self.assertEqual(lib.g_list_free_full.call_count, 2)
        with patch.object(clients.sys, "platform", "linux"), patch.object(ctypes, "CDLL", side_effect=OSError()):
            self.assertRaisesRegex(UsqueStoreError, "libsecret", clients.LinuxSecretServiceVault)

    def test_mac_binary_keychain(self):
        lib = Mock()
        key = bytes(range(32))
        buf = ctypes.create_string_buffer(key)

        def find(*args):
            ctypes.cast(args[5], ctypes.POINTER(ctypes.c_uint32))[0] = len(key)
            ctypes.cast(args[6], ctypes.POINTER(ctypes.c_void_p))[0] = ctypes.addressof(buf)
            return 0

        lib.SecKeychainFindGenericPassword.side_effect = find
        lib.SecKeychainAddGenericPassword.return_value = 0
        with patch.object(clients.sys, "platform", "darwin"), patch.object(ctypes, "CDLL", return_value=lib):
            vault = clients.MacOsKeychainVault()
            self.assertEqual(vault.get("vault-key-v1"), key)
            lib.SecKeychainItemFreeContent.assert_called_once()
            vault.put("vault-key-v1", key)
            self.assertEqual(lib.SecKeychainAddGenericPassword.call_args.args[4:7], (b"vault-key-v1", 32, key))

    def test_directory_uuid(self):
        for legacy in (clients.MACOS_LEGACY_KEY_ID, clients.LINUX_LEGACY_KEY_ID):
            for i in range(8):
                path = self.root / str(i)
                expected = hashlib.sha256(b"usque/chain/v2\0" + legacy.bytes + os.fsencode(os.path.realpath(path))).digest()
                self.assertEqual(clients.directory_key_id(path, legacy).bytes, expected[:16])
                self.assertEqual(clients.directory_key_id(path/"x/..", legacy).bytes, expected[:16])

    def test_desktop_envelopes(self):
        for client in ("linux", "macos"):
            vault = {}
            cipher = clients.DesktopChainCipher(client, self.root, vault)
            magic = b"USQUE-" + client.upper().encode() + b"-CHAIN\0"
            v2 = cipher.seal(self.pid, b"profile")
            self.assertTrue(v2.startswith(magic+b"\2"))
            self.assertIn(f"{cipher.key_id}/chain-encryption-key", vault)
            key = os.urandom(32)
            vault[f"{cipher.legacy_key_id}/chain-encryption-key"] = key
            nonce = os.urandom(12)
            v1 = magic+b"\1"+nonce+gcm.aes_256_gcm_encrypt(key, nonce, b"profile", uuid.UUID(self.pid).bytes)
            for blob in (v1, v2):
                self.assertEqual(cipher.open(self.pid, blob), b"profile")
                self.assertRaises(UsqueStoreError, cipher.open, str(uuid.uuid4()), blob)
                for bad in (blob[:15], blob[:-1], blob+b"x"*MAX_RECORD_CIPHERTEXT_BYTES):
                    self.assertRaises(UsqueStoreError, cipher.open, self.pid, bad)
            self.assertRaises(UsqueStoreError, cipher.seal, self.pid, bytes(MAX_RECORD_PLAINTEXT_BYTES+1))
            moved = clients.DesktopChainCipher(client, self.root/"other", vault)
            self.assertRaises(UsqueStoreError, moved.open, self.pid, v2)
            self.assertEqual(len(vault), 2)

    def test_vault_tlv(self):
        encode, decode = clients.encode_sealed_vault, clients.decode_sealed_vault
        raw = bytes.fromhex("00000001 0001 61 00000002 0001 00000001 0001 62")
        self.assertEqual(encode({"a": b"\0\1"}, {"b"}), raw)
        self.assertEqual(decode(raw), ({"a": b"\0\1"}, {"b"}))
        for data in (raw[:-1], raw+b"!", raw[:-1]+b"a", raw[:-1]+b"\xff",
                     bytes(4)+b"\0\0\0\1\0\x0cvault-key-v1"):
            self.assertRaises(UsqueStoreError, decode, data)
        self.assertRaises(UsqueStoreError, encode, {"a": b""}, {"a"})
        self.assertRaises(UsqueStoreError, encode, {"vault-key-v1": b""}, set())

    def test_mac_sealed(self):
        backend = {"old": b"legacy"}
        vault = clients.MacOsSealedVault(self.root, backend)
        self.assertEqual(vault.get("old"), b"legacy")
        vault.put("a", bytes(range(32)))
        vault.put("另一个", b"\x00binary")
        self.assertEqual(vault.get("a"), bytes(range(32)))
        raw = vault.path.read_bytes()
        self.assertTrue(raw.startswith(b"UsqueSealedVault\x01"))
        self.assertNotIn(bytes(range(32)), raw)
        payload = gcm.aes_256_gcm_decrypt(backend["vault-key-v1"], raw[17:29], raw[29:], raw[:17])
        self.assertEqual(clients.decode_sealed_vault(payload)[0]["另一个"], b"\x00binary")
        backend["vault-key-v1"] = os.urandom(32)
        self.assertRaises(UsqueStoreError, vault.get, "old")
        self.assertRaises(UsqueStoreError, vault.put, "b", b"new")
        self.assertEqual(vault.path.read_bytes(), raw)

    @unittest.skipUnless(os.name == "nt", "Windows only")
    def test_live_dpapi(self):
        cipher = clients.WindowsDpapiCipher()
        raw = cipher.seal(self.pid, b"\0secret\0")
        self.assertEqual(cipher.open(self.pid, raw), b"\0secret\0")
        self.assertRaises(UsqueStoreError, cipher.open, str(uuid.uuid4()), raw)

    def stores(self):
        if os.name == "nt":
            yield UsqueChainStore(self.root/"windows")
        for name in ("macos", "linux"):
            yield clients.create_store_for_client(name, self.root/name, self.root/(name+".json"), {})

    def test_lifecycle(self):
        for store in self.stores():
            with self.subTest(client=store.client_id):
                info, status = store.import_openvpn("First", OVPN)
                self.assertEqual(status, "imported")
                path = store.profiles_dir / (info.id+".profile")
                record = json.loads(store.cipher.open(info.id, path.read_bytes()))
                self.assertEqual(record["version"], 3)
                self.assertEqual(record["summary"]["id"], info.id)
                self.assertNotIn("untrusted", record["secrets"]["configuration"])
                if os.name != "nt":
                    self.assertEqual(stat.S_IMODE(path.stat().st_mode), 0o600)
                    self.assertEqual(stat.S_IMODE(path.parent.stat().st_mode), 0o700)
                self.assertEqual(store.import_openvpn("Second", OVPN), (info, "skipped"))
                new, status = store.import_openvpn("Updated", OVPN, replace_existing=True)
                self.assertEqual((status, new.id), ("replaced", info.id))
                self.assertNotEqual(new.revision, info.revision)
                network = {"chain_exit": {"profile_id": info.id}}
                for cfg in ({"network": network}, {"scenarios": [{"network": network}]}):
                    store.config_path.write_text(json.dumps(cfg), encoding="utf-8")
                    self.assertTrue(store.list_profiles()[0].is_active)
                    self.assertRaises(UsqueStoreError, store.remove_profile, info.id)
                before = path.read_bytes()
                store.import_openvpn("Active", OVPN, replace_existing=True)
                self.assertEqual(path.read_bytes(), before)
                store.config_path.unlink()
                self.assertTrue(store.remove_profile(info.id))
                self.assertFalse(store.remove_profile(info.id))
                self.assertRaises(UsqueStoreError, store.remove_profile, "../outside")

    def test_concurrent_imports(self):
        store = clients.create_store_for_client("linux", self.root, self.root/"config.json", {})
        with ThreadPoolExecutor(max_workers=2) as pool:
            results = list(pool.map(lambda name: store.import_openvpn(name, OVPN), ["A", "B"]))
        self.assertCountEqual([status for _, status in results], ["skipped", "imported"])
        self.assertEqual(len(store.list_profiles()), 1)

    def test_capacity(self):
        for store in self.stores():
            store.list_profiles()
            for _ in range(127):
                pid = str(uuid.uuid4())
                data = json.dumps({"summary": {"id": pid}}).encode()
                (store.profiles_dir/(pid+".profile")).write_bytes(store.cipher.seal(pid, data))
            self.assertEqual(store.import_openvpn("Last", OVPN)[1], "imported")
            self.assertRaises(UsqueStoreError, store.import_openvpn, "Overflow", OVPN, dedupe=False)

    def test_links(self):
        for store in self.stores():
            store.data_dir.mkdir()
            target = store.data_dir/"outside"
            target.mkdir()
            try:
                store.profiles_dir.symlink_to(target, target_is_directory=True)
            except OSError:
                self.skipTest("Symlink privilege unavailable")
            self.assertRaises(UsqueStoreError, store.list_profiles)
            store.profiles_dir.unlink()
            store.profiles_dir.mkdir()
            path = store.profiles_dir/(self.pid+".profile")
            path.symlink_to(target/"missing")
            self.assertRaises(UsqueStoreError, store.list_profiles)
            self.assertRaises(UsqueStoreError, store.remove_profile, self.pid)
            self.assertRaises(UsqueStoreError, store.import_openvpn, "New", OVPN)


class AndroidTests(TempTest):
    def setUp(self):
        super().setUp()
        self.export = clients.AndroidBatchExporter().export_bundle
        self.folder = self.root/"bundle"
        self.archive = self.root/"android.zip"

    def test_bundle(self):
        result = self.export([("🇯🇵 东京?", OVPN), ("Test.ovpn", OVPN), ("test", OVPN), ("CON", OVPN)],
                             self.folder, self.archive)
        self.assertEqual(len(set(x.casefold() for x in result.files)), 4)
        self.assertIn("test (2).ovpn", result.files)
        self.assertIn("_CON.ovpn", result.files)
        with zipfile.ZipFile(self.archive) as zf:
            self.assertEqual(set(zf.namelist()), set(result.files + ["manifest.json", "IMPORT_ANDROID.txt"]))
            for name in zf.namelist():
                self.assertEqual(zf.read(name), (self.folder/name).read_bytes())
            guide = zf.read("IMPORT_ANDROID.txt").decode()
            self.assertIn("批量导入", guide)
            self.assertIn("Batch Import", guide)
            manifest = json.loads(zf.read("manifest.json"))
            self.assertTrue(manifest["generated_at"])
            for entry in manifest["profiles"]:
                text = zf.read(entry["filename"]).decode()
                self.assertNotIn("untrusted", text)
                self.assertNotIn("verb 8", text)
                validate_and_parse_openvpn(text, sanitize=False)
                self.assertTrue(entry["requires_auth"])
                self.assertEqual(entry["endpoint"], {"host": "test.example", "port": 443})
                self.assertEqual(entry["protocol"], "openvpn_tcp")
        self.assertIsNone(self.export([("a", OVPN)], zip_path=self.archive).bundle_dir)

    def test_validator_limits(self):
        good = OVPN.replace("verb 8", "verb 3\ntun-mtu 1500")
        text = validate_and_parse_openvpn(good).sanitized_config
        self.assertIn("verb 3\ntun-mtu 1500", text)
        for suffix in ("verb ３", "verb 4", "verify-x509-name " + "中"*86 + " name"):
            self.assertRaises(UsqueStoreError, validate_and_parse_openvpn, text.replace("verb 3", suffix), False)
        near_limit = text.replace("TEST", "A" * (MAX_CONFIG_BYTES - len(text.encode()) + 4))
        self.assertRaises(UsqueStoreError, validate_and_parse_openvpn, near_limit)

    def test_reject_before_writing(self):
        for name in ("../x", "..\\x", "C:escape", "x/y", "/etc/test", "..", "x\0", "..／x"):
            self.assertRaises(UsqueStoreError, self.export, [("ok", OVPN), (name, OVPN)], self.folder)
        for text in (b"\xff", "", OVPN+"#"*MAX_CONFIG_BYTES, OVPN+"\x7f", "client\n"):
            self.assertRaises(UsqueStoreError, self.export, [("test", text)], self.folder)
        self.assertFalse(self.folder.exists())

    @patch("vpngate_usque.usque_clients.subprocess.run")
    def test_adb_devices(self, run):
        run.return_value = subprocess.CompletedProcess([], 0, "List of devices attached\n"
            "abc device product:tv model:Smart_TV transport_id:2\nxyz unauthorized\n")
        self.assertEqual(clients.list_adb_devices(), [clients.AdbDevice("abc", "device", "Smart_TV", "tv", "2"),
                                                     clients.AdbDevice("xyz", "unauthorized", "", "", "")])
        self.assertEqual(run.call_args.args[0], ["adb", "devices", "-l"])
        run.side_effect = FileNotFoundError()
        self.assertRaisesRegex(UsqueStoreError, "adb", clients.list_adb_devices)

    @patch("vpngate_usque.usque_clients.subprocess.run")
    def test_adb_push(self, run):
        self.export([("a", OVPN), ("b", OVPN)], self.folder)
        for path in ("/data/x", "/sdcard/../x", "/storage/x;id", "/sdcard/x y", "/sdcard/x\n", "/sdcard/$(id)"):
            self.assertRaises(UsqueStoreError, clients.push_bundle_via_adb, self.folder, remote_dir=path)
        run.assert_not_called()
        run.side_effect = lambda argv, **kw: subprocess.CompletedProcess(argv, int(argv[-1].endswith("b.ovpn")), "", "failed")
        result = clients.push_bundle_via_adb(self.folder, "serial", "/storage/123/Download", "adb.exe")
        self.assertEqual(result.failed, {"b.ovpn": "failed"})
        self.assertCountEqual(result.pushed, ["a.ovpn", "IMPORT_ANDROID.txt"])
        self.assertEqual(run.call_count, 4)
        self.assertEqual(run.call_args_list[0].args[0][3:], ["shell", "mkdir", "-p", "/storage/123/Download"])
        for call in run.call_args_list:
            self.assertFalse(call.kwargs.get("shell"))
            self.assertEqual(call.args[0][:3], ["adb.exe", "-s", "serial"])


if __name__ == "__main__":
    unittest.main()
