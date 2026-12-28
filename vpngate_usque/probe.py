"""Protocol-level OpenVPN UDP/TCP availability prober (direct & SOCKS5/HTTP proxy)."""

from __future__ import annotations

import ipaddress
import os
import socket
import struct
import threading
import time
import urllib.parse
from concurrent.futures import FIRST_COMPLETED, ThreadPoolExecutor, wait
from dataclasses import dataclass
from typing import Callable, Optional

from .vpngate import VpnGateNode, _validated_host

# OpenVPN control packet opcodes (upper 5 bits of first byte)
# P_CONTROL_HARD_RESET_CLIENT_V2 = 7 -> (7 << 3) | key_id(0) = 0x38
# P_CONTROL_HARD_RESET_SERVER_V2 = 8 -> (8 << 3) | key_id(0) = 0x40
OP_HARD_RESET_CLIENT_V2 = 7
OP_HARD_RESET_SERVER_V2 = 8


@dataclass
class ProbeResult:
    ok: bool
    rtt_ms: Optional[float]
    detail: str


def _build_hard_reset_v2() -> bytes:
    """Build a valid 14-byte OpenVPN P_CONTROL_HARD_RESET_CLIENT_V2 packet."""
    session_id = os.urandom(8)
    op_byte = (OP_HARD_RESET_CLIENT_V2 << 3) & 0xFF
    return bytes([op_byte]) + session_id + b"\x00" + struct.pack("!I", 0)


def _proxy_address(value: str, mixed: bool = False) -> Optional[tuple[str, int]]:
    if not value or any(c.isspace() or ord(c) < 32 or ord(c) == 127 for c in value):
        return None
    try:
        parsed = urllib.parse.urlsplit(value if "://" in value else "socks5://" + value)
        if parsed.scheme not in ("socks5", "socks5h", "socks"):
            if not mixed or parsed.scheme not in ("http", "https"):
                return None
        if parsed.hostname and parsed.port:
            return _endpoint(parsed.hostname, parsed.port)
    except ValueError:
        return None
    return None


def parse_socks5_proxy(proxy_url: Optional[str]) -> Optional[tuple[str, int]]:
    """Extract (host, port) from SOCKS5 URLs or bare host:port pairs."""
    return _proxy_address(proxy_url or "")


def detect_probe_socks5_proxy(explicit: Optional[str] = None) -> Optional[tuple[str, int]]:
    """
    Auto-detect a SOCKS5 proxy for OpenVPN handshake probing.
    Priority:
      1. explicit argument ('direct'/'none' -> None, or 'socks5://host:port' / 'host:port')
      2. ALL_PROXY env var if socks5
      3. Local Usque SOCKS5 listener 127.0.0.1:1080 if open
      4. Local HTTP_PROXY/HTTPS_PROXY port if it also speaks SOCKS5 (e.g. mixed-port 7890)
    """
    if explicit is not None:
        val = explicit.strip()
        if val.lower() in ("none", "direct"):
            return None
        if val.lower() != "auto":
            return _proxy_address(explicit, mixed=True)

    # Auto mode: check ALL_PROXY first
    for k in ("ALL_PROXY", "all_proxy"):
        v = os.environ.get(k, "").strip()
        parsed = parse_socks5_proxy(v)
        if parsed and _check_socks5_alive(*parsed):
            return parsed

    # Check Usque local WARP SOCKS5 listener (127.0.0.1:1080)
    if _check_socks5_alive("127.0.0.1", 1080):
        return ("127.0.0.1", 1080)

    # Check HTTPS_PROXY / HTTP_PROXY in case it's a mixed SOCKS5+HTTP port
    for k in ("HTTPS_PROXY", "https_proxy", "HTTP_PROXY", "http_proxy"):
        v = os.environ.get(k, "").strip()
        parsed = _proxy_address(v, mixed=True)
        if parsed and _check_socks5_alive(*parsed):
            return parsed

    return None


def _endpoint(host: str, port: int) -> tuple[str, int]:
    if not isinstance(port, int) or not 1 <= port <= 65535:
        raise ValueError("Invalid port")
    return _validated_host(host), port


def _error(label: str, exc: Exception) -> ProbeResult:
    detail = " ".join(str(exc).split())[:120] or type(exc).__name__
    return ProbeResult(False, None, f"{label}: {detail}")


def _check_socks5_alive(host: str, port: int, timeout: float = 0.6) -> bool:
    try:
        with socket.create_connection(_endpoint(host, port), timeout) as sock:
            sock.sendall(b"\x05\x01\x00")
            return _recv_exact(sock, 2) == b"\x05\x00"
    except (OSError, ValueError):
        return False


def _udp_exchange(host: str, port: int, packet: bytes, timeout: float) -> tuple[bytes, float]:
    host, port = _endpoint(host, port)
    family, kind, proto, _, address = socket.getaddrinfo(host, port, type=socket.SOCK_DGRAM)[0]
    with socket.socket(family, kind, proto) as sock:
        sock.settimeout(timeout)
        sock.connect(address)  # Only accept replies from this peer.
        start = time.perf_counter()
        sock.send(packet)
        data = sock.recv(2048)
        return data, round((time.perf_counter() - start) * 1000, 1)


def _udp_result(data: bytes, rtt: float, label: str) -> ProbeResult:
    opcode = data[0] >> 3
    if opcode == OP_HARD_RESET_SERVER_V2:
        return ProbeResult(True, rtt, f"{label} 握手成功 ({rtt:.0f}ms)")
    return ProbeResult(False, rtt, f"非预期响应 opcode={opcode}")


def probe_openvpn_udp_direct(ip: str, port: int, timeout: float = 3.0) -> ProbeResult:
    try:
        data, rtt = _udp_exchange(ip, port, _build_hard_reset_v2(), timeout)
        if not data:
            return ProbeResult(False, None, "空响应")
        return _udp_result(data, rtt, "UDP")
    except socket.timeout:
        return ProbeResult(False, None, "UDP 超时")
    except (OSError, ValueError, OverflowError) as exc:
        return _error("UDP 错误", exc)


def _socks_target(host: str, port: int) -> bytes:
    host, port = _endpoint(host, port)
    try:
        addr = ipaddress.ip_address(host)
    except ValueError:
        encoded = host.encode("ascii")
        target = bytes((3, len(encoded))) + encoded
    else:
        target = bytes((1 if addr.version == 4 else 4,)) + addr.packed
    return target + struct.pack("!H", port)


def _socks_request(sock: socket.socket, command: int, target: bytes) -> tuple[str, int]:
    def read(size: int) -> bytes:
        data = _recv_exact(sock, size)
        if len(data) != size:
            raise ValueError("SOCKS5 响应过短")
        return data

    sock.sendall(b"\x05\x01\x00")
    if read(2) != b"\x05\x00":
        raise ValueError("SOCKS5 认证失败")
    sock.sendall(bytes((5, command, 0)) + target)
    version, rep, reserved, atyp = read(4)
    if version != 5 or rep or reserved:
        if command == 3:
            raise ValueError(f"SOCKS5 UDP ASSOCIATE 失败 (rep={rep})")
        raise ValueError("SOCKS5 TCP 连接失败")
    if atyp in (1, 4):
        host = str(ipaddress.ip_address(read(4 if atyp == 1 else 16)))
    elif atyp == 3:
        host = read(read(1)[0]).decode("ascii")
    else:
        raise ValueError(f"不支持的 SOCKS5 ATYP={atyp}")
    return host, int.from_bytes(read(2), "big")


def probe_openvpn_udp_socks5(
    ip: str,
    port: int,
    proxy_host: str,
    proxy_port: int,
    timeout: float = 3.5,
) -> ProbeResult:
    try:
        target = _socks_target(ip, port)
        with socket.create_connection(_endpoint(proxy_host, proxy_port), timeout) as ctrl:
            wildcard = b"\x04" + bytes(18) if ctrl.family == socket.AF_INET6 else b"\x01" + bytes(6)
            host, relay_port = _socks_request(ctrl, 3, wildcard)
            if host in ("0.0.0.0", "::"):
                host = ctrl.getpeername()[0]
            packet = bytes(3) + target + _build_hard_reset_v2()
            data, rtt = _udp_exchange(host, relay_port, packet, timeout)
        if len(data) < 8:
            return ProbeResult(False, rtt, "SOCKS5 UDP 响应过短")
        if data[:3] != bytes(3) or data[3] not in (1, 3, 4):
            return ProbeResult(False, rtt, "SOCKS5 UDP 头解析失败")
        offset = {1: 10, 4: 22, 3: 7 + data[4]}[data[3]]
        if len(data) <= offset:
            return ProbeResult(False, rtt, "OpenVPN 空载荷")
        return _udp_result(data[offset:], rtt, "SOCKS5 UDP")
    except socket.timeout:
        return ProbeResult(False, None, "SOCKS5 UDP 超时")
    except (OSError, ValueError, OverflowError) as exc:
        return _error("SOCKS5 UDP 错误", exc)


def _tcp_exchange(sock: socket.socket, start: float, label: str) -> ProbeResult:
    packet = _build_hard_reset_v2()
    sock.sendall(struct.pack("!H", len(packet)) + packet)
    header = _recv_exact(sock, 2)
    if len(header) != 2:
        return ProbeResult(False, None, f"{label} 握手无响应")
    size = int.from_bytes(header, "big")
    body = _recv_exact(sock, size) if 0 < size <= 2048 else b""
    rtt = round((time.perf_counter() - start) * 1000, 1)
    if body and len(body) == size and body[0] >> 3 == OP_HARD_RESET_SERVER_V2:
        return ProbeResult(True, rtt, f"{label} 握手成功 ({rtt:.0f}ms)")
    return ProbeResult(False, rtt, f"{label} 非 OpenVPN 响应")


def probe_openvpn_tcp_direct(ip: str, port: int, timeout: float = 3.5) -> ProbeResult:
    try:
        start = time.perf_counter()
        with socket.create_connection(_endpoint(ip, port), timeout) as sock:
            return _tcp_exchange(sock, start, "TCP")
    except socket.timeout:
        return ProbeResult(False, None, "TCP 超时")
    except (OSError, ValueError, OverflowError) as exc:
        return _error("TCP 错误", exc)


def probe_openvpn_tcp_socks5(
    ip: str,
    port: int,
    proxy_host: str,
    proxy_port: int,
    timeout: float = 4.0,
) -> ProbeResult:
    try:
        target = _socks_target(ip, port)
        with socket.create_connection(_endpoint(proxy_host, proxy_port), timeout) as sock:
            start = time.perf_counter()
            _socks_request(sock, 1, target)
            return _tcp_exchange(sock, start, "SOCKS5 TCP")
    except socket.timeout:
        return ProbeResult(False, None, "SOCKS5 TCP 超时")
    except (OSError, ValueError, OverflowError) as exc:
        return _error("SOCKS5 TCP 错误", exc)


def _recv_exact(sock: socket.socket, n: int) -> bytes:
    buf = bytearray()
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            break
        buf.extend(chunk)
    return bytes(buf)


def probe_endpoint(
    ip: str,
    port: int,
    protocol: str = "udp",
    socks5_proxy: Optional[tuple[str, int]] = None,
    timeout: float = 3.0,
) -> ProbeResult:
    proto = protocol.lower()
    if proto.startswith("udp") or proto == "openvpn_udp":
        if socks5_proxy:
            return probe_openvpn_udp_socks5(ip, port, socks5_proxy[0], socks5_proxy[1], timeout=timeout)
        return probe_openvpn_udp_direct(ip, port, timeout=timeout)
    else:
        if socks5_proxy:
            return probe_openvpn_tcp_socks5(ip, port, socks5_proxy[0], socks5_proxy[1], timeout=timeout)
        return probe_openvpn_tcp_direct(ip, port, timeout=timeout)


def probe_nodes_batch(
    nodes: list[VpnGateNode],
    socks5_proxy: Optional[tuple[str, int]] = None,
    timeout: float = 3.0,
    workers: int = 20,
    on_progress: Optional[Callable[[int, int, VpnGateNode], None]] = None,
    cancel_event: Optional[threading.Event] = None,
) -> list[VpnGateNode]:
    """Apply completed probes on the caller thread. Cancellation leaves other nodes untouched."""
    total = len(nodes)
    if not total or (cancel_event is not None and cancel_event.is_set()):
        return nodes

    limit = max(1, min(workers, total))
    pool = ThreadPoolExecutor(max_workers=limit)
    pending = {}
    submitted = done = 0
    try:
        while done < total:
            while submitted < total and len(pending) < limit:
                if cancel_event is not None and cancel_event.is_set():
                    return nodes
                node = nodes[submitted]
                future = pool.submit(probe_endpoint, node.ip, node.port, node.protocol, socks5_proxy, timeout)
                pending[future] = node
                submitted += 1
            if cancel_event is not None and cancel_event.is_set():
                return nodes
            ready, _ = wait(pending, timeout=0.025 if cancel_event is not None else None,
                            return_when=FIRST_COMPLETED)
            for future in ready:
                if cancel_event is not None and cancel_event.is_set():
                    return nodes
                node = pending.pop(future)
                try:
                    result = future.result()
                except Exception as exc:
                    result = _error("测活异常", exc)
                node.probe_ok = result.ok
                node.probe_rtt_ms = result.rtt_ms
                node.probe_detail = result.detail
                done += 1
                if on_progress:
                    on_progress(done, total, node)
    finally:
        # Running socket operations finish independently and never mutate nodes.
        pool.shutdown(wait=not pending, cancel_futures=True)
    return nodes
