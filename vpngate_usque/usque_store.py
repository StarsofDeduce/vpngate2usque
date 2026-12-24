"""
Native Windows Usque chain-profile storage reader/writer.

Implements exact byte-for-byte parity with GeorgeXie2333/usque-app:
  - crates/usque-core/src/chain_exit/store.rs   (Windows DPAPI + atomic file store)
  - crates/usque-core/src/chain_exit/openvpn.rs (OpenVPN directive validator)
  - crates/usque-core/src/chain_exit/mod.rs     (ChainProfileSummary & Record v3 schema)
"""

from __future__ import annotations

import contextlib
import ctypes
from ctypes import wintypes
import ipaddress
import json
import msvcrt
import os
import re
import secrets
import uuid
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Iterator, Optional

MAX_CONFIG_BYTES = 128 * 1024
MAX_RECORD_PLAINTEXT_BYTES = 192 * 1024
MAX_RECORD_CIPHERTEXT_BYTES = 256 * 1024
MAX_METADATA_BYTES = 256 * 1024
MAX_IMPORTED_PROFILES = 128

ALLOWED_CIPHERS = {
    "AES-128-CBC",
    "AES-256-CBC",
    "AES-128-GCM",
    "AES-256-GCM",
    "CHACHA20-POLY1305",
}
ALLOWED_AUTH_DIGESTS = {"SHA1", "SHA256", "SHA384", "SHA512"}
ALLOWED_INLINE_BLOCKS = {"ca", "cert", "key", "tls-auth", "tls-crypt"}
ALLOWED_REDIRECT_GW_FLAGS = {"def1", "ipv6", "!ipv4", "bypass-dhcp", "bypass-dns"}

CRYPTPROTECT_UI_FORBIDDEN = 0x1


class _DATA_BLOB(ctypes.Structure):
    _fields_ = [
        ("cbData", wintypes.DWORD),
        ("pbData", ctypes.POINTER(ctypes.c_char)),
    ]


class UsqueStoreError(RuntimeError):
    pass


def default_usque_data_dir() -> Path:
    local_app_data = os.environ.get("LOCALAPPDATA")
    if local_app_data:
        return Path(local_app_data) / "Usque"
    return Path.home() / "AppData" / "Local" / "Usque"


def _dpapi_crypt(profile_id: str, data: bytes, encrypt: bool) -> bytes:
    if os.name != "nt":
        raise UsqueStoreError("Usque DPAPI 导入仅支持 Windows 平台。")

    crypt32 = ctypes.windll.crypt32
    kernel32 = ctypes.windll.kernel32
    kernel32.LocalFree.argtypes = [ctypes.c_void_p]
    kernel32.LocalFree.restype = ctypes.c_void_p

    entropy = f"Usque/chain-profiles/v1/{profile_id}".encode("utf-8")
    in_buf = ctypes.create_string_buffer(data, len(data))
    ent_buf = ctypes.create_string_buffer(entropy, len(entropy))
    in_blob = _DATA_BLOB(len(data), in_buf)
    ent_blob = _DATA_BLOB(len(entropy), ent_buf)
    out_blob = _DATA_BLOB()

    if encrypt:
        ok = crypt32.CryptProtectData(
            ctypes.byref(in_blob),
            None,
            ctypes.byref(ent_blob),
            None,
            None,
            CRYPTPROTECT_UI_FORBIDDEN,
            ctypes.byref(out_blob),
        )
    else:
        ok = crypt32.CryptUnprotectData(
            ctypes.byref(in_blob),
            None,
            ctypes.byref(ent_blob),
            None,
            None,
            CRYPTPROTECT_UI_FORBIDDEN,
            ctypes.byref(out_blob),
        )

    if not ok or not out_blob.pbData:
        err = ctypes.get_last_error()
        op = "CryptProtectData" if encrypt else "CryptUnprotectData"
        raise UsqueStoreError(f"Windows DPAPI {op} 失败 (error={err})")

    try:
        return ctypes.string_at(out_blob.pbData, out_blob.cbData)
    finally:
        kernel32.LocalFree(out_blob.pbData)


def _split_words(line: str) -> Optional[list[str]]:
    """Exact port of openvpn.rs words()."""
    result: list[str] = []
    s = line
    while s:
        s = s.lstrip()
        if not s or s[0] in ("#", ";"):
            break
        if "\\" in s:
            return None
        if s[0] in ("'", '"'):
            quote = s[0]
            end = s.find(quote, 1)
            if end == -1:
                return None
            result.append(s[1:end])
            s = s[end + 1 :]
            if s and not s[0].isspace():
                return None
        else:
            m = re.search(r"\s", s)
            end = m.start() if m else len(s)
            token = s[:end]
            if "'" in token or '"' in token:
                return None
            result.append(token)
            s = s[end:]
    return result


def _parse_endpoint(host_raw: str, port_raw: str) -> tuple[str, int, Optional[bool]]:
    try:
        port = int(port_raw)
    except ValueError as exc:
        raise UsqueStoreError(f"无效端口: {port_raw}") from exc
    if not (1 <= port <= 65535):
        raise UsqueStoreError(f"端口超出范围: {port}")

    host = host_raw.lstrip("[").rstrip("]")
    try:
        ip = ipaddress.ip_address(host)
        if ip.is_unspecified or ip.is_loopback or ip.is_multicast or ip.is_link_local:
            raise UsqueStoreError(f"非法的端点 IP: {host}")
        if isinstance(ip, ipaddress.IPv4Address) and str(ip) == "255.255.255.255":
            raise UsqueStoreError(f"非法的广播 IP: {host}")
        return str(ip), port, (ip.version == 6)
    except ValueError:
        if not host or len(host) > 253 or not host.isascii():
            raise UsqueStoreError(f"无效主机名: {host}")
        labels = host.split(".")
        for lb in labels:
            if (
                not lb
                or len(lb) > 63
                or lb.startswith("-")
                or lb.endswith("-")
                or not all(c.isalnum() or c == "-" for c in lb)
            ):
                raise UsqueStoreError(f"无效主机名标签: {host}")
        return host.lower(), port, None


def _parse_proto(value: str) -> tuple[str, Optional[bool]]:
    if value in ("tcp", "tcp-client", "tcp4", "tcp6", "tcp4-client", "tcp6-client"):
        proto = "openvpn_tcp"
    elif value in ("udp", "udp4", "udp6"):
        proto = "openvpn_udp"
    else:
        raise UsqueStoreError(f"不支持的协议: {value}")
    ipv6: Optional[bool] = False if "4" in value else (True if "6" in value else None)
    return proto, ipv6


def _is_int_in_range(val: str, lo: int, hi: int) -> bool:
    return val.isdigit() and lo <= int(val) <= hi


@dataclass
class ParsedOpenVpn:
    endpoint_host: str
    endpoint_port: int
    protocol: str  # "openvpn_udp" or "openvpn_tcp"
    candidates: list[dict[str, Any]]
    remote_random: bool
    address_family: str
    requires_auth: bool
    requires_key_password: bool
    sanitized_config: str


def validate_and_parse_openvpn(ovpn_text: str, sanitize: bool = True) -> ParsedOpenVpn:
    """
    Validate an .ovpn configuration against Usque's exact rules in openvpn.rs.
    When sanitize=True, drops harmless directives that Usque's strict allowlist rejects
    (while still enforcing required directives like client, dev tun, remote, <ca>).
    """
    if not ovpn_text or len(ovpn_text.encode("utf-8")) > MAX_CONFIG_BYTES:
        raise UsqueStoreError("配置文件为空或超过 128 KB 限制")

    text = ovpn_text.lstrip("\ufeff")
    # Check disallowed control chars (matches ImportSecrets::validate)
    for ch in text:
        if ord(ch) < 32 and ch not in ("\r", "\n", "\t"):
            raise UsqueStoreError("配置文件包含非法控制字符")

    blocks: set[str] = set()
    directives: set[str] = set()
    active_block: Optional[str] = None
    remotes: list[tuple[str, int, Optional[bool], Optional[tuple[str, Optional[bool]]]]] = []
    remote_random = False
    client_cert_flag: Optional[bool] = None
    default_proto: Optional[tuple[str, Optional[bool]]] = None
    requires_auth = False
    requires_key_password = False
    kept_lines: list[str] = []

    for raw_line in text.splitlines():
        s = raw_line.strip()
        if active_block is not None:
            if s == f"</{active_block}>":
                active_block = None
            elif "<" in s or ">" in s or not s.isascii():
                raise UsqueStoreError(f"内联块 <{active_block}> 包含非法字符")
            if active_block == "key" and "ENCRYPTED" in s:
                requires_key_password = True
            kept_lines.append(raw_line)
            continue

        if not s or s.startswith("#") or s.startswith(";"):
            kept_lines.append(raw_line)
            continue

        if s.startswith("<"):
            if not s.endswith(">"):
                raise UsqueStoreError(f"无效内联块标签: {s}")
            bname = s[1:-1]
            if bname not in ALLOWED_INLINE_BLOCKS or bname in blocks:
                raise UsqueStoreError(f"不支持或重复的内联块: <{bname}>")
            blocks.add(bname)
            active_block = bname
            kept_lines.append(raw_line)
            continue

        parts = _split_words(s)
        if parts is None:
            if sanitize:
                continue
            raise UsqueStoreError(f"指令语法无效: {s}")
        if not parts:
            continue

        name = parts[0]
        args = parts[1:]

        if name != "remote" and name in directives:
            if sanitize:
                continue
            raise UsqueStoreError(f"重复指令: {name}")

        allowed = False
        if name in ("client", "tls-client", "nobind", "persist-key", "persist-tun", "auth-nocache", "pull") and len(args) == 0:
            allowed = True
        elif name in ("dev", "dev-type") and args == ["tun"]:
            allowed = True
        elif name == "remote" and len(args) in (1, 2, 3):
            host_s = args[0]
            port_s = args[1] if len(args) >= 2 else "1194"
            override_p = _parse_proto(args[2]) if len(args) == 3 else None
            h, p, is_v6 = _parse_endpoint(host_s, port_s)
            remotes.append((h, p, is_v6, override_p))
            allowed = True
        elif name == "proto" and len(args) == 1:
            default_proto = _parse_proto(args[0])
            allowed = True
        elif name == "remote-random" and len(args) == 0:
            remote_random = True
            allowed = True
        elif name == "setenv" and len(args) == 2 and args[0] == "CLIENT_CERT" and args[1] in ("0", "1"):
            client_cert_flag = args[1] == "1"
            allowed = True
        elif name == "mssfix" and (
            args == ["0"]
            or (len(args) == 1 and _is_int_in_range(args[0], 576, 65535))
            or (len(args) == 2 and _is_int_in_range(args[0], 576, 65535) and args[1] in ("mtu", "fixed"))
        ):
            allowed = True
        elif name == "auth-user-pass" and len(args) == 0:
            requires_auth = True
            allowed = True
        elif name in ("cipher", "data-ciphers-fallback") and len(args) == 1 and args[0] in ALLOWED_CIPHERS:
            allowed = True
        elif name == "data-ciphers" and len(args) == 1 and args[0] and all(c in ALLOWED_CIPHERS for c in args[0].split(":")):
            allowed = True
        elif name == "auth" and len(args) == 1 and args[0] in ALLOWED_AUTH_DIGESTS:
            allowed = True
        elif name == "remote-cert-tls" and args == ["server"]:
            allowed = True
        elif name == "verify-x509-name" and len(args) == 2 and args[0] and len(args[0]) <= 256 and args[1] in ("name", "name-prefix", "subject"):
            allowed = True
        elif name in ("tls-version-min", "tls-version-max") and len(args) == 1 and args[0] in ("1.2", "1.3"):
            allowed = True
        elif name == "key-direction" and len(args) == 1 and args[0] in ("0", "1"):
            allowed = True
        elif name == "resolv-retry" and args == ["infinite"]:
            allowed = True
        elif name == "verb" and len(args) == 1 and _is_int_in_range(args[0], 0, 3):
            allowed = True
        elif name in ("ping", "ping-restart", "connect-timeout", "connect-retry", "server-poll-timeout") and len(args) == 1 and _is_int_in_range(args[0], 1, 600):
            allowed = True
        elif name == "reneg-sec" and len(args) == 1 and _is_int_in_range(args[0], 0, 86400):
            allowed = True
        elif name == "keepalive" and len(args) == 2 and _is_int_in_range(args[0], 1, 600) and _is_int_in_range(args[1], 1, 600):
            allowed = True
        elif name == "tun-mtu" and len(args) == 1 and _is_int_in_range(args[0], 1280, 9000):
            allowed = True
        elif name == "explicit-exit-notify" and (len(args) == 0 or (len(args) == 1 and _is_int_in_range(args[0], 0, 10))):
            allowed = True
        elif name == "redirect-gateway" and all(a in ALLOWED_REDIRECT_GW_FLAGS for a in args):
            allowed = True

        if not allowed:
            if sanitize:
                continue
            raise UsqueStoreError(f"Usque 不支持的 OpenVPN 指令: {s}")

        directives.add(name)
        kept_lines.append(raw_line)

    if active_block is not None:
        raise UsqueStoreError(f"未闭合的内联块: <{active_block}>")
    if "client" not in directives or "dev" not in directives or "ca" not in blocks:
        raise UsqueStoreError("OpenVPN 配置不完整（缺少 client / dev tun / <ca>）")
    if ("cert" in blocks) != ("key" in blocks):
        raise UsqueStoreError("客户端证书 <cert> 与私钥 <key> 不匹配")

    has_cert = "cert" in blocks
    if client_cert_flag is not None and client_cert_flag != has_cert:
        raise UsqueStoreError("CLIENT_CERT 设置与证书块冲突")
    if not has_cert and not requires_auth:
        raise UsqueStoreError("OpenVPN 配置既无客户端证书也无 auth-user-pass")
    if not remotes:
        raise UsqueStoreError("OpenVPN 配置缺少 remote 端点")

    eff_default = default_proto if default_proto is not None else ("openvpn_udp", None)
    candidates: list[dict[str, Any]] = []
    selected_protocol: Optional[str] = None

    for host, port, addr_is_v6, override_p in remotes:
        if default_proto is not None and override_p is not None and override_p[0] != eff_default[0]:
            raise UsqueStoreError("remote 与 proto 协议冲突")
        proto, p_v6 = override_p if override_p is not None else eff_default
        if selected_protocol is not None and selected_protocol != proto:
            raise UsqueStoreError("不支持在单个配置中混用 TCP 与 UDP")
        selected_protocol = proto
        if addr_is_v6 is not None and p_v6 is not None and addr_is_v6 != p_v6:
            raise UsqueStoreError("IP 地址族与协议版本冲突")
        final_v6 = addr_is_v6 if addr_is_v6 is not None else p_v6
        cand = {"endpoint": {"host": host, "port": port}, "ipv6": final_v6}
        if cand not in candidates:
            candidates.append(cand)
        if len(candidates) > 16:
            raise UsqueStoreError("端点数量超过 16 个上限")

    first = candidates[0]
    first_v6 = first["ipv6"]
    if first_v6 is True:
        address_family = "IPv6"
    elif first_v6 is False:
        address_family = "IPv4"
    else:
        address_family = "IPv4/IPv6"

    sanitized_text = "\n".join(kept_lines) + "\n"
    if len(sanitized_text.encode("utf-8")) > MAX_CONFIG_BYTES:
        raise UsqueStoreError("清理后的配置超过 128 KB 限制")

    return ParsedOpenVpn(
        endpoint_host=first["endpoint"]["host"],
        endpoint_port=first["endpoint"]["port"],
        protocol=selected_protocol or "openvpn_udp",
        candidates=candidates,
        remote_random=remote_random,
        address_family=address_family,
        requires_auth=requires_auth,
        requires_key_password=requires_key_password,
        sanitized_config=sanitized_text,
    )


@dataclass
class UsqueProfileInfo:
    id: str
    revision: str
    edit_revision: str
    name: str
    protocol: str
    source: str
    host: str
    port: int
    address_family: str
    is_active: bool = False


class UsqueChainStore:
    """Manages Usque chain-profiles directory using exact Usque Windows DPAPI format."""

    def __init__(self, data_dir: Optional[Path] = None):
        self.data_dir = Path(data_dir) if data_dir else default_usque_data_dir()
        self.profiles_dir = self.data_dir / "chain-profiles"
        self.config_path = self.data_dir / "config.json"

    def get_active_profile_ids(self) -> set[str]:
        """Read config.json to find currently selected or scenario-retained chain profile IDs."""
        retained: set[str] = set()
        if not self.config_path.exists():
            return retained
        try:
            cfg = json.loads(self.config_path.read_text(encoding="utf-8"))
        except Exception:
            return retained

        net = cfg.get("network") or {}
        ce = net.get("chain_exit") or {}
        if ce.get("profile_id"):
            retained.add(str(ce["profile_id"]))

        for sc in cfg.get("scenarios") or []:
            sc_net = sc.get("network") or sc
            sc_ce = sc_net.get("chain_exit") or {}
            if sc_ce.get("profile_id"):
                retained.add(str(sc_ce["profile_id"]))
        return retained

    @contextlib.contextmanager
    def _exclusive_lock(self) -> Iterator[None]:
        self.profiles_dir.mkdir(parents=True, exist_ok=True)
        lock_path = self.profiles_dir / "catalog.json.lock"
        fh = open(lock_path, "a+b")
        try:
            fh.seek(0)
            msvcrt.locking(fh.fileno(), msvcrt.LK_LOCK, 1)
            try:
                yield
            finally:
                fh.seek(0)
                try:
                    msvcrt.locking(fh.fileno(), msvcrt.LK_UNLCK, 1)
                except OSError:
                    pass
        finally:
            fh.close()

    def _iter_profile_files(self) -> list[tuple[str, Path]]:
        if not self.profiles_dir.exists():
            return []
        found: list[tuple[str, Path]] = []
        for entry in self.profiles_dir.iterdir():
            if not entry.is_file() or not entry.name.endswith(".profile"):
                continue
            stem = entry.name[: -len(".profile")]
            try:
                parsed_uuid = str(uuid.UUID(stem))
            except ValueError:
                continue
            if parsed_uuid == stem:
                found.append((stem, entry))
        return found

    def _read_record(self, profile_id: str, path: Path) -> dict[str, Any]:
        raw = path.read_bytes()
        if len(raw) > MAX_RECORD_CIPHERTEXT_BYTES:
            raise UsqueStoreError(f"Profile {profile_id} 超过最大密文大小")
        plain = _dpapi_crypt(profile_id, raw, encrypt=False)
        return json.loads(plain.decode("utf-8"))

    def list_profiles(self) -> list[UsqueProfileInfo]:
        active_ids = self.get_active_profile_ids()
        results: list[UsqueProfileInfo] = []
        with self._exclusive_lock():
            for pid, path in self._iter_profile_files():
                try:
                    rec = self._read_record(pid, path)
                    summary = rec.get("summary") or {}
                    ep = summary.get("endpoint") or {}
                    results.append(
                        UsqueProfileInfo(
                            id=str(summary.get("id", pid)),
                            revision=str(summary.get("revision", "")),
                            edit_revision=str(summary.get("edit_revision", "")),
                            name=str(summary.get("name", "")),
                            protocol=str(summary.get("protocol", "")),
                            source=str(summary.get("source", "")),
                            host=str(ep.get("host", "")),
                            port=int(ep.get("port", 0) or 0),
                            address_family=str(summary.get("address_family", "IPv4")),
                            is_active=(pid in active_ids),
                        )
                    )
                except Exception:
                    # Skip unreadable foreign/corrupted files without breaking listing
                    continue
        results.sort(key=lambda x: (x.source, x.name.lower(), x.id))
        return results

    def import_openvpn(
        self,
        name: str,
        ovpn_text: str,
        username: str = "",
        password: str = "",
        private_key_password: str = "",
        dedupe: bool = True,
        replace_existing: bool = False,
    ) -> tuple[UsqueProfileInfo, str]:
        """
        Import an OpenVPN configuration into Usque's chain-profiles store.

        Returns (UsqueProfileInfo, status) where status is one of:
          - "imported"
          - "replaced"
          - "skipped" (when dedupe=True and matching endpoint/protocol already exists)
        """
        clean_name = re.sub(r"[\x00-\x1f\x7f-\x9f]+", " ", name).strip()
        if not clean_name or len(clean_name) > 64:
            raise UsqueStoreError(f"配置名称无效 (需 1-64 字符): {name!r}")

        parsed = validate_and_parse_openvpn(ovpn_text, sanitize=True)

        # If auth-user-pass is present and caller didn't pass credentials, VPNGate defaults to vpn/vpn
        eff_user = username
        eff_pass = password
        if parsed.requires_auth and not eff_user and not eff_pass:
            eff_user = "vpn"
            eff_pass = "vpn"

        active_ids = self.get_active_profile_ids()

        with self._exclusive_lock():
            existing_files = self._iter_profile_files()
            existing_records: list[tuple[str, Path, dict[str, Any]]] = []
            metadata_bytes = 0
            for pid, ppath in existing_files:
                try:
                    rec = self._read_record(pid, ppath)
                    existing_records.append((pid, ppath, rec))
                    metadata_bytes += len(
                        json.dumps(rec.get("summary", {}), separators=(",", ":"), ensure_ascii=False).encode("utf-8")
                    )
                except Exception:
                    continue

            # Check duplicate by (source=openvpn_custom, host, port, protocol) or exact name
            matched: Optional[tuple[str, Path, dict[str, Any]]] = None
            for pid, ppath, rec in existing_records:
                s = rec.get("summary") or {}
                ep = s.get("endpoint") or {}
                if s.get("source") == "openvpn_custom" and (
                    (
                        ep.get("host") == parsed.endpoint_host
                        and int(ep.get("port", 0) or 0) == parsed.endpoint_port
                        and s.get("protocol") == parsed.protocol
                    )
                    or s.get("name") == clean_name
                ):
                    matched = (pid, ppath, rec)
                    break

            if matched is not None and dedupe and not replace_existing:
                mpid, _, mrec = matched
                ms = mrec["summary"]
                mep = ms["endpoint"]
                return (
                    UsqueProfileInfo(
                        id=mpid,
                        revision=ms["revision"],
                        edit_revision=ms["edit_revision"],
                        name=ms["name"],
                        protocol=ms["protocol"],
                        source=ms["source"],
                        host=mep["host"],
                        port=int(mep["port"]),
                        address_family=ms["address_family"],
                        is_active=(mpid in active_ids),
                    ),
                    "skipped",
                )

            if matched is not None and replace_existing and matched[0] not in active_ids:
                profile_id = matched[0]
                status = "replaced"
            else:
                if len(existing_files) >= MAX_IMPORTED_PROFILES:
                    raise UsqueStoreError(
                        f"Usque 已达到最大链式配置数量上限 ({MAX_IMPORTED_PROFILES})，请先清理旧配置。"
                    )
                profile_id = str(uuid.uuid4())
                status = "imported"

            revision = str(uuid.uuid4())
            summary = {
                "id": profile_id,
                "revision": revision,
                "edit_revision": revision,
                "name": clean_name,
                "protocol": parsed.protocol,
                "source": "openvpn_custom",
                "endpoint": {
                    "host": parsed.endpoint_host,
                    "port": parsed.endpoint_port,
                },
                "candidates": parsed.candidates,
                "remote_random": parsed.remote_random,
                "address_family": parsed.address_family,
                "addresses": [],
                "dns_servers": [],
                "allowed_ips": [],
                "mtu": None,
                "requires_auth": parsed.requires_auth,
                "requires_key_password": parsed.requires_key_password,
            }
            record = {
                "version": 3,
                "summary": summary,
                "secrets": {
                    "configuration": parsed.sanitized_config,
                    "username": eff_user,
                    "password": eff_pass,
                    "private_key_password": private_key_password,
                },
            }

            new_meta_size = len(json.dumps(summary, separators=(",", ":"), ensure_ascii=False).encode("utf-8"))
            if metadata_bytes + new_meta_size > MAX_METADATA_BYTES:
                raise UsqueStoreError("Usque 链式配置元数据总大小超过 256 KB 上限，请先清理旧配置。")

            plaintext = json.dumps(record, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
            if len(plaintext) > MAX_RECORD_PLAINTEXT_BYTES:
                raise UsqueStoreError("序列化后的配置超过 192 KB 限制。")

            ciphertext = _dpapi_crypt(profile_id, plaintext, encrypt=True)
            if not ciphertext or len(ciphertext) > MAX_RECORD_CIPHERTEXT_BYTES:
                raise UsqueStoreError("DPAPI 加密结果超出大小限制。")

            # Atomic write matching ChainProfileStore::write (.chain-<rand> -> fsync -> replace)
            tmp_path = self.profiles_dir / f".chain-{secrets.token_hex(6)}"
            target_path = self.profiles_dir / f"{profile_id}.profile"
            try:
                with open(tmp_path, "wb") as f:
                    f.write(ciphertext)
                    f.flush()
                    os.fsync(f.fileno())
                os.replace(tmp_path, target_path)
            except Exception:
                if tmp_path.exists():
                    try:
                        tmp_path.unlink()
                    except OSError:
                        pass
                raise

            return (
                UsqueProfileInfo(
                    id=profile_id,
                    revision=revision,
                    edit_revision=revision,
                    name=clean_name,
                    protocol=parsed.protocol,
                    source="openvpn_custom",
                    host=parsed.endpoint_host,
                    port=parsed.endpoint_port,
                    address_family=parsed.address_family,
                    is_active=(profile_id in active_ids),
                ),
                status,
            )

    def remove_profile(self, profile_id: str) -> bool:
        """Safely remove a non-active chain profile by UUID."""
        active_ids = self.get_active_profile_ids()
        if profile_id in active_ids:
            raise UsqueStoreError(f"配置 {profile_id} 当前在 Usque 中被选中/使用中，不能删除。")
        with self._exclusive_lock():
            target = self.profiles_dir / f"{profile_id}.profile"
            if not target.exists():
                return False
            target.unlink()
            return True
