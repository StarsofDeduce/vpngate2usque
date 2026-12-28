"""Platform adapters for Usque desktop stores and Android batch import."""
from __future__ import annotations

import ctypes as c
import hashlib
import io
import json
import os
import re
import subprocess
import sys
import unicodedata
import uuid
import zipfile
from contextlib import ExitStack
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterable, Literal, Optional, Protocol

from .crypto_gcm import CryptoError, aes_256_gcm_decrypt, aes_256_gcm_encrypt
from .usque_store import (
    MAX_RECORD_CIPHERTEXT_BYTES, MAX_RECORD_PLAINTEXT_BYTES, MAX_CONFIG_BYTES,
    UsqueChainStore, UsqueStoreError, VaultError, WindowsDpapiCipher,
    _atomic_write, _file_lock, _local, _private_dir, _read_local,
    default_usque_data_dir, validate_and_parse_openvpn,
)

ClientId = Literal["windows", "macos", "linux", "android"]


@dataclass(frozen=True)
class ClientInfo:
    id: ClientId
    label_zh: str
    label_en: str
    supports_direct_store: bool
    supports_adb: bool
    default_data_dir_hint: str
    summary_zh: str
    summary_en: str


_CLIENTS = (
    ClientInfo("windows", "Usque Windows 桌面版", "Usque Windows Desktop", True, False,
               r"%LOCALAPPDATA%\Usque", "使用当前用户的 DPAPI 加密。", "Uses the current user's DPAPI."),
    ClientInfo("macos", "Usque macOS 桌面版", "Usque macOS Desktop", True, False,
               "~/Library/Application Support/Usque", "使用钥匙串保护密钥。", "Uses macOS Keychain."),
    ClientInfo("linux", "Usque Linux 桌面版", "Usque Linux Desktop", True, False,
               "$XDG_DATA_HOME/usque (~/.local/share/usque)", "请解锁系统密钥环。", "Requires an unlocked Secret Service."),
    ClientInfo("android", "Usque 安卓 / 安卓电视", "Usque Android / Android TV", False, True,
               "exported_usque_android", "导出后在设备上批量导入。", "Export files for Batch Import on the device."),
)


def list_supported_clients() -> list[ClientInfo]:
    return list(_CLIENTS)


def detect_default_client() -> str:
    return "windows" if os.name == "nt" else "macos" if sys.platform == "darwin" else "linux"


def get_client_info(client_id: str) -> ClientInfo:
    if client_id == "auto":
        client_id = detect_default_client()
    for info in _CLIENTS:
        if info.id == client_id:
            return info
    raise UsqueStoreError(f"Unknown Usque client / 未知客户端: {client_id}")


def default_client_paths(client_id: str) -> tuple[Path, Path]:
    client_id = get_client_info(client_id).id
    if client_id == "android":
        root = Path("exported_usque_android")
        return root, root / "manifest.json"
    if client_id == "linux":
        def xdg(variable, fallback):
            base = Path(os.getenv(variable) or "")
            return (base if base.is_absolute() else Path.home() / fallback) / "usque"

        data = xdg("XDG_DATA_HOME", ".local/share")
        config = xdg("XDG_CONFIG_HOME", ".config") / "config.json"
        return data, config
    root = default_usque_data_dir() if client_id == "windows" else Path.home() / "Library/Application Support/Usque"
    return root, root / "config.json"


def create_store_for_client(client_id: str = "auto", data_dir: Optional[Path] = None,
                            config_path: Optional[Path] = None, vault: Optional[Any] = None) -> UsqueChainStore:
    client_id = get_client_info(client_id).id
    if client_id == "android":
        raise UsqueStoreError("Use Android Batch Import / 请导出 .ovpn 后在安卓设备上批量导入。")
    if client_id != detect_default_client() and vault is None:
        raise UsqueStoreError(f"Run on {client_id} to access system keys / 请在 {client_id} 上使用系统密钥。")
    root, config = default_client_paths(client_id)
    if data_dir is not None:
        root = Path(data_dir)
        if client_id != "linux":
            config = root / "config.json"
    if client_id == "windows":
        cipher = WindowsDpapiCipher() if vault is None else vault
        if not all(callable(getattr(cipher, op, None)) for op in ("seal", "open")):
            raise UsqueStoreError("Windows requires DPAPI or an injected ProfileCipher / 需要 Windows DPAPI 或测试加密器。")
    else:
        if vault is None:
            vault = MacOsSealedVault(root) if client_id == "macos" else LinuxSecretServiceVault()
        cipher = DesktopChainCipher(client_id, root, vault)
    return UsqueChainStore(root, cipher, config_path or config, client_id)


MACOS_MAGIC_V1 = b"USQUE-MACOS-CHAIN\0\x01"
MACOS_MAGIC_V2 = b"USQUE-MACOS-CHAIN\0\x02"
MACOS_LEGACY_KEY_ID = uuid.UUID("a7336343-6585-4fe1-a226-4eeb51b80539")
LINUX_MAGIC_V1 = b"USQUE-LINUX-CHAIN\0\x01"
LINUX_MAGIC_V2 = b"USQUE-LINUX-CHAIN\0\x02"
LINUX_LEGACY_KEY_ID = uuid.UUID("2a311793-1552-4851-9042-a02b3e1c6f8d")
_SERVICE = b"io.github.georgexie2333.usque.identity"
_RECORD = "chain-encryption-key"


def directory_key_id(profile_dir: Path, legacy_key_id: uuid.UUID) -> uuid.UUID:
    raw = b"usque/chain/v2\0" + legacy_key_id.bytes + os.fsencode(os.path.realpath(profile_dir))
    return uuid.UUID(bytes=hashlib.sha256(raw).digest()[:16])


class SecretVault(Protocol):
    """A missing account returns None. Backend errors must raise VaultError."""
    def get(self, account: str) -> Optional[bytes]: ...
    def put(self, account: str, value: bytes) -> None: ...


def _put(vault, account, value):
    if hasattr(vault, "put"):
        vault.put(account, value)
    else:
        vault[account] = value  # In-memory mapping for tests.


def _key(value):
    if not isinstance(value, bytes) or len(value) != 32:
        raise VaultError("Missing or invalid 32-byte Usque key / 未找到有效的 Usque 密钥。")
    return value


def _open_envelope(key, blob, magic, aad):
    if not blob.startswith(magic) or len(blob) < len(magic) + 28:
        raise UsqueStoreError("Invalid Usque envelope")
    end = len(magic) + 12
    try:
        return aes_256_gcm_decrypt(_key(key), blob[len(magic):end], blob[end:], aad)
    except CryptoError as exc:
        raise UsqueStoreError("Usque authentication failed") from exc


class DesktopChainCipher:
    def __init__(self, client_id: str, profile_dir: Path, vault: SecretVault):
        if client_id == "macos":
            self.v1, self.v2, self.legacy_key_id = MACOS_MAGIC_V1, MACOS_MAGIC_V2, MACOS_LEGACY_KEY_ID
        elif client_id == "linux":
            self.v1, self.v2, self.legacy_key_id = LINUX_MAGIC_V1, LINUX_MAGIC_V2, LINUX_LEGACY_KEY_ID
        else:
            raise UsqueStoreError("Expected macos or linux")
        self.vault = vault
        self.key_id = directory_key_id(profile_dir, self.legacy_key_id)

    def _load(self, key_id, create=False):
        account = f"{key_id}/{_RECORD}"
        value = self.vault.get(account)
        if value is None and create:
            _put(self.vault, account, os.urandom(32))
            value = self.vault.get(account)
        return _key(value)

    def seal(self, profile_id: str, plaintext: bytes) -> bytes:
        if len(plaintext) > MAX_RECORD_PLAINTEXT_BYTES:
            raise UsqueStoreError("Profile too large")
        aad = uuid.UUID(profile_id).bytes
        nonce = os.urandom(12)
        return self.v2 + nonce + aes_256_gcm_encrypt(self._load(self.key_id, True), nonce, plaintext, aad)

    def open(self, profile_id: str, ciphertext: bytes) -> bytes:
        size = len(ciphertext) - len(self.v2) - 28
        if not 0 <= size <= MAX_RECORD_PLAINTEXT_BYTES or len(ciphertext) > MAX_RECORD_CIPHERTEXT_BYTES:
            raise UsqueStoreError("Invalid profile size")
        magic = ciphertext[:len(self.v2)]
        if magic not in (self.v1, self.v2):
            raise UsqueStoreError("Unknown Usque envelope")
        key = self._load(self.key_id if magic == self.v2 else self.legacy_key_id)
        return _open_envelope(key, ciphertext, magic, uuid.UUID(profile_id).bytes)


VAULT_MAGIC = b"UsqueSealedVault\x01"
_VAULT_ACCOUNT = "vault-key-v1"
_MAX_VAULT = 4 * 1024 * 1024


def _account(name):
    raw = name.encode("utf-8")
    if name == _VAULT_ACCOUNT or not 1 <= len(raw) <= 256:
        raise VaultError("Invalid sealed vault account")
    return raw


def encode_sealed_vault(records: dict[str, bytes], retired: set[str]) -> bytes:
    if records.keys() & retired or max(len(records), len(retired)) > 16384:
        raise VaultError("Invalid sealed vault entries")
    out = bytearray()
    for names in (records, retired):
        out.extend(len(names).to_bytes(4, "big"))
        for name in sorted(names):
            raw = _account(name)
            out.extend(len(raw).to_bytes(2, "big") + raw)
            if names is records:
                value = records[name]
                if len(value) > 65536:
                    raise VaultError("Oversized vault value")
                out.extend(len(value).to_bytes(4, "big") + value)
            if len(out) + len(VAULT_MAGIC) + 28 > _MAX_VAULT:
                raise VaultError("Oversized vault")
    return bytes(out)


def decode_sealed_vault(payload: bytes) -> tuple[dict[str, bytes], set[str]]:
    if len(payload) + len(VAULT_MAGIC) + 28 > _MAX_VAULT:
        raise VaultError("Oversized vault")
    stream = io.BytesIO(payload)

    def take(n):
        data = stream.read(n)
        if len(data) != n:
            raise VaultError("Truncated vault")
        return data

    def length(width, limit):
        n = int.from_bytes(take(width), "big")
        if n > limit:
            raise VaultError("Invalid vault length")
        return n

    records, retired = {}, set()
    for tombstones in (False, True):
        for _ in range(length(4, 16384)):
            try:
                name = take(length(2, 256)).decode("utf-8")
            except UnicodeError as exc:
                raise VaultError("Invalid account encoding") from exc
            _account(name)
            if name in records or name in retired:
                raise VaultError("Duplicate vault entry")
            if tombstones:
                retired.add(name)
            else:
                records[name] = take(length(4, 65536))
    if stream.read(1):
        raise VaultError("Trailing vault data")
    return records, retired


def _bind(lib, name, result, *args):
    fn = getattr(lib, name)
    fn.restype, fn.argtypes = result, args
    return fn


class MacOsKeychainVault:
    """Binary generic passwords via Security.framework. Only add new keys."""
    def __init__(self):
        if sys.platform != "darwin":
            raise VaultError("macOS Keychain requires macOS")
        p, u, s = c.c_void_p, c.c_uint32, c.c_char_p
        try:
            lib = c.CDLL("/System/Library/Frameworks/Security.framework/Security")
            common = (p, u, s, u, s)
            self.find = _bind(lib, "SecKeychainFindGenericPassword", c.c_int, *common,
                              c.POINTER(u), c.POINTER(p), p)
            self.add = _bind(lib, "SecKeychainAddGenericPassword", c.c_int, *common, u, p, p)
            self.free = _bind(lib, "SecKeychainItemFreeContent", c.c_int, p, p)
        except (OSError, AttributeError) as exc:
            raise VaultError("macOS Keychain unavailable / 无法使用钥匙串。") from exc

    def get(self, account):
        name = account.encode()
        length, buf = c.c_uint32(), c.c_void_p()
        status = self.find(None, len(_SERVICE), _SERVICE, len(name), name,
                           c.byref(length), c.byref(buf), None)
        if status == -25300:  # errSecItemNotFound
            return None
        if status:
            raise VaultError(f"Unlock macOS Keychain / 请解锁钥匙串 ({status})")
        try:
            return c.string_at(buf, length.value)
        finally:
            self.free(None, buf)

    def put(self, account, value):
        name = account.encode()
        status = self.add(None, len(_SERVICE), _SERVICE, len(name), name, len(value), value, None)
        if status and status != -25299:  # Duplicate writers read back the existing key.
            raise VaultError(f"Cannot save to macOS Keychain / 无法写入钥匙串 ({status})")


class MacOsSealedVault:
    MAGIC = VAULT_MAGIC

    def __init__(self, data_dir: Path, keychain: Optional[SecretVault] = None):
        self.directory = Path(data_dir)
        self.path = self.directory / "secure-vault-v1.sealed"
        self.lock = self.directory / "secure-vault-v1.lock"
        self.keychain = MacOsKeychainVault() if keychain is None else keychain

    def _access(self, account, value=None):
        _account(account)
        _private_dir(self.directory)
        with _file_lock(self.lock):
            records, retired = {}, set()
            key = self.keychain.get(_VAULT_ACCOUNT)
            if _local(self.path):
                sealed = _read_local(self.path, _MAX_VAULT)
                payload = _open_envelope(key, sealed, self.MAGIC, self.MAGIC)
                records, retired = decode_sealed_vault(payload)
            if value is None:
                if account in retired or account in records:
                    return records.get(account)
                return self.keychain.get(account)
            records[account] = value
            retired.discard(account)
            payload = encode_sealed_vault(records, retired)
            if key is None:
                _put(self.keychain, _VAULT_ACCOUNT, os.urandom(32))
                key = self.keychain.get(_VAULT_ACCOUNT)
            nonce = os.urandom(12)
            sealed = self.MAGIC + nonce + aes_256_gcm_encrypt(_key(key), nonce, payload, self.MAGIC)
            _atomic_write(self.path, sealed)

    def get(self, account):
        try:
            return self._access(account)
        except (OSError, UsqueStoreError) as exc:
            raise VaultError(f"Cannot read macOS vault: {exc}") from exc

    def put(self, account, value):
        self._access(account, value)


_SECRET_HINT = ("Install libsecret-1 and unlock gnome-keyring or KWallet Secret Service / "
                "请安装 libsecret-1 并解锁 GNOME 密钥环或 KWallet。")


class _GList(c.Structure):
    _fields_ = [("data", c.c_void_p), ("next", c.c_void_p), ("prev", c.c_void_p)]


class LinuxSecretServiceVault:
    """One Secret Service connection per operation, binary values only."""
    def __init__(self):
        if not sys.platform.startswith("linux"):
            raise VaultError(_SECRET_HINT)
        try:
            lib = c.CDLL("libsecret-1.so.0")
            p, i, size, s = c.c_void_p, c.c_int, c.c_size_t, c.c_char_p
            self.service_type = _bind(lib, "secret_service_get_type", size)
            self.connect = _bind(lib, "secret_service_open_sync", p, size, s, i, p, p)
            self.search = _bind(lib, "secret_service_search_sync", c.POINTER(_GList), p, p, p, i, p, p)
            self.store = _bind(lib, "secret_service_store_sync", i, p, p, p, s, s, p, p, p)
            self.locked = _bind(lib, "secret_item_get_locked", i, p)
            self.secret = _bind(lib, "secret_item_get_secret", p, p)
            self.new_value = _bind(lib, "secret_value_new", p, p, c.c_ssize_t, s)
            self.read_value = _bind(lib, "secret_value_get", p, p, c.POINTER(size))
            self.free_value = _bind(lib, "secret_value_unref", None, p)
            self.new_table = _bind(lib, "g_hash_table_new", p, p, p)
            self.insert = _bind(lib, "g_hash_table_insert", i, p, s, s)
            self.free_table = _bind(lib, "g_hash_table_unref", None, p)
            self.hash, self.equal = lib.g_str_hash, lib.g_str_equal
            self.unref = _bind(lib, "g_object_unref", None, p)
            self.free_list = _bind(lib, "g_list_free_full", None, p, p)
            self.free_error = _bind(lib, "g_error_free", None, p)
        except (AttributeError, OSError) as exc:
            raise VaultError(_SECRET_HINT) from exc

    def _access(self, account, value=None):
        profile, record = account.split("/", 1)
        attributes = {b"application": _SERVICE, b"profile": profile.encode(), b"record": record.encode()}

        def call(fn, *args):
            error = c.c_void_p()
            result = fn(*args, None, c.byref(error))
            if error.value:
                self.free_error(error)
                raise VaultError(_SECRET_HINT)
            return result

        with ExitStack() as stack:
            service = call(self.connect, self.service_type(), None, 0)
            if not service:
                raise VaultError(_SECRET_HINT)
            stack.callback(self.unref, service)
            table = self.new_table(self.hash, self.equal)
            stack.callback(self.free_table, table)
            # Keep the attribute bytes alive until the table is freed.
            for k, v in attributes.items():
                self.insert(table, k, v)
            if value is not None:
                secret = self.new_value(_key(value), len(value), b"application/octet-stream")
                if not secret:
                    raise VaultError(_SECRET_HINT)
                stack.callback(self.free_value, secret)
                if not call(self.store, service, None, table, None, b"Usque account credential", secret):
                    raise VaultError(_SECRET_HINT)
                return
            items = call(self.search, service, None, table, 2 | 4 | 8)  # ALL, UNLOCK, LOAD_SECRETS
            if not items:
                return None
            stack.callback(self.free_list, items, self.unref)
            item = items.contents.data
            if items.contents.next or self.locked(item):
                raise VaultError("Ambiguous or locked key. " + _SECRET_HINT)
            secret = self.secret(item)
            if not secret:
                raise VaultError(_SECRET_HINT)
            stack.callback(self.free_value, secret)
            size = c.c_size_t()
            data = self.read_value(secret, c.byref(size))
            if not data or size.value != 32:
                raise VaultError("Invalid Secret Service key")
            return c.string_at(data, size.value)

    def get(self, account):
        return self._access(account)

    def put(self, account, value):
        self._access(account, value)


_GUIDE = """Usque Android / Android TV
解压 ZIP（如有），将文件夹复制到手机或电视。
打开 Usque → 链式代理 → OpenVPN → 批量导入 → 选择文件夹或多个 .ovpn 文件。
按提示填写凭据。导入后请妥善保管或删除含私钥的文件。

Extract the ZIP if needed and copy the folder to the phone or TV.
Open Usque → Chain Proxy → OpenVPN → Batch Import → select the folder or .ovpn files.
Enter credentials if prompted. Protect or delete files containing private keys after import.
"""


@dataclass(frozen=True)
class AndroidExportResult:
    bundle_dir: Optional[Path]
    zip_path: Optional[Path]
    files: list[str]
    manifest: dict[str, Any]

    @property
    def count(self) -> int:
        return len(self.files)


def _safe_name(name: str) -> str:
    name = unicodedata.normalize("NFKC", name).strip()
    if re.search(r"[/\\\x00]|^[a-zA-Z]:", name) or name.startswith(".."):
        raise UsqueStoreError("Unsafe profile path")
    name = re.sub(r"(?i)\.ovpn$", "", name)
    name = re.sub(r"[^\w. -]+", "_", name).strip(" .")
    if not name:
        raise UsqueStoreError("Empty profile name")
    if re.match(r"(?i)^(con|prn|aux|nul|com\d|lpt\d)(?:\s*\.|$)", name):
        name = "_" + name
    return name[:64].rstrip(" .")


class AndroidBatchExporter:
    """Export (name, ovpn_text) pairs. Passing only zip_path skips folder output."""
    def export_bundle(self, profiles: Iterable[tuple[str, str]], bundle_dir: Optional[Path] = None,
                      zip_path: Optional[Path] = None) -> AndroidExportResult:
        if bundle_dir is None and zip_path is None:
            bundle_dir = default_client_paths("android")[0]
        folder = Path(bundle_dir) if bundle_dir is not None else None
        archive = Path(zip_path) if zip_path is not None else None
        if archive and archive.suffix.lower() != ".zip":
            raise UsqueStoreError("Expected a .zip destination")
        entries, files, used = [], {}, set()
        if folder and _local(folder, True):
            used.update(p.name.casefold() for p in folder.iterdir())
        for name, config in profiles:
            base = _safe_name(name)
            filename = base + ".ovpn"
            index = 1
            while filename.casefold() in used:
                index += 1
                suffix = f" ({index})"
                filename = base[:64-len(suffix)].rstrip(" .") + suffix + ".ovpn"
            used.add(filename.casefold())
            if isinstance(config, bytes):
                try:
                    config = config.decode("utf-8")
                except UnicodeError as exc:
                    raise UsqueStoreError("Expected UTF-8 OpenVPN configuration") from exc
            parsed = validate_and_parse_openvpn(config, sanitize=True)
            validate_and_parse_openvpn(parsed.sanitized_config, sanitize=False)
            files[filename] = parsed.sanitized_config.encode("utf-8")
            entries.append(dict(filename=filename, protocol=parsed.protocol,
                                endpoint=dict(host=parsed.endpoint_host, port=parsed.endpoint_port),
                                requires_auth=parsed.requires_auth))
        if not entries:
            raise UsqueStoreError("No profiles to export / 没有可导出的配置。")
        manifest = dict(generated_at=datetime.now(timezone.utc).isoformat(), profiles=entries, count=len(entries))
        result = AndroidExportResult(folder, archive, list(files), manifest)
        files["manifest.json"] = json.dumps(manifest, ensure_ascii=False, indent=2).encode()
        files["IMPORT_ANDROID.txt"] = _GUIDE.encode()
        if folder:
            _private_dir(folder)
            for filename in files:
                _local(folder / filename)
            for filename, data in files.items():
                _atomic_write(folder / filename, data)
        if archive:
            _private_dir(archive.parent)
            buf = io.BytesIO()
            with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
                for filename, data in files.items():
                    zf.writestr(filename, data)
            _atomic_write(archive, buf.getvalue())
        return result


@dataclass(frozen=True)
class AdbDevice:
    serial: str
    state: str
    model: str
    product: str
    transport_id: str


@dataclass(frozen=True)
class AdbPushResult:
    serial: Optional[str]
    remote_dir: str
    pushed: list[str]
    failed: dict[str, str]

    @property
    def success(self) -> bool:
        return not self.failed


def _adb(argv):
    if os.name == "nt" and Path(argv[0]).suffix.lower() in (".cmd", ".bat"):
        raise UsqueStoreError("Select adb.exe directly")
    try:
        proc = subprocess.run(argv, capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=90)
    except FileNotFoundError as exc:
        raise UsqueStoreError("Install Android Platform Tools or specify adb_path / 找不到 adb。") from exc
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise UsqueStoreError("ADB failed or timed out / ADB 失败或超时。") from exc
    if proc.returncode:
        raise UsqueStoreError((proc.stderr or proc.stdout or "ADB failed").strip())
    return proc.stdout


def list_adb_devices(adb_path: Optional[str] = None) -> list[AdbDevice]:
    devices = []
    for line in _adb([adb_path or "adb", "devices", "-l"]).splitlines():
        parts = line.split()
        if len(parts) < 2 or line.lstrip().startswith(("List of devices", "*", "adb:")):
            continue
        attrs = dict(field.split(":", 1) for field in parts[2:] if ":" in field)
        state = "no permissions" if parts[1:3] == ["no", "permissions"] else parts[1]
        devices.append(AdbDevice(parts[0], state, attrs.get("model", ""),
                                 attrs.get("product", ""), attrs.get("transport_id", "")))
    return devices


def push_bundle_via_adb(bundle_dir: Path, serial: Optional[str] = None,
                        remote_dir: str = "/sdcard/Download/Usque_VPNGate",
                        adb_path: Optional[str] = None) -> AdbPushResult:
    if not re.fullmatch(r"/(sdcard|storage)(/[A-Za-z0-9_.-]+)+", remote_dir) or any(
            part in (".", "..") for part in remote_dir.split("/")):
        raise UsqueStoreError("Unsafe ADB destination / 无效的设备路径。")
    folder = Path(bundle_dir)
    if not _local(folder, True):
        raise UsqueStoreError("Bundle folder missing")
    paths = sorted(p for p in folder.iterdir() if p.suffix.lower() == ".ovpn" or p.name == "IMPORT_ANDROID.txt")
    if not any(p.suffix.lower() == ".ovpn" for p in paths):
        raise UsqueStoreError("No .ovpn files")
    for path in paths:
        _local(path)
        if path.suffix.lower() == ".ovpn":
            try:
                validate_and_parse_openvpn(_read_local(path, MAX_CONFIG_BYTES).decode(), sanitize=False)
            except UnicodeError as exc:
                raise UsqueStoreError("Invalid UTF-8 profile") from exc
    prefix = [adb_path or "adb"] + (["-s", serial] if serial else [])
    _adb(prefix + ["shell", "mkdir", "-p", remote_dir])
    result = AdbPushResult(serial, remote_dir, [], {})
    for path in paths:
        try:
            _adb(prefix + ["push", str(path.absolute()), remote_dir + "/" + path.name])
            result.pushed.append(path.name)
        except UsqueStoreError as exc:
            result.failed[path.name] = str(exc)
    return result
