"""Protocol-level OpenVPN UDP/TCP availability prober (direct & SOCKS5/HTTP proxy)."""

from __future__ import annotations

import os
import socket
import struct
import time
import urllib.parse
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import dataclass
from typing import Callable, Optional

from .vpngate import VpnGateNode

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


def parse_socks5_proxy(proxy_url: Optional[str]) -> Optional[tuple[str, int]]:
    """Extract (host, port) if proxy_url is a SOCKS5/SOCKS5H or local mixed proxy."""
    if not proxy_url:
        return None
    s = proxy_url.strip()
    if not s or s.lower() in ("none", "direct"):
        return None
    if "://" not in s:
        s = "socks5://" + s
    parsed = urllib.parse.urlparse(s)
    scheme = (parsed.scheme or "").lower()
    if scheme in ("socks5", "socks5h", "socks"):
        if parsed.hostname and parsed.port:
            return parsed.hostname, parsed.port
    return None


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
            parsed = parse_socks5_proxy(val)
            if parsed:
                return parsed
            # Allow http://host:port if user passes a mixed port
            if "://" in val:
                u = urllib.parse.urlparse(val)
                if u.hostname and u.port:
                    return u.hostname, u.port
            return None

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
        if v:
            u = urllib.parse.urlparse(v if "://" in v else "http://" + v)
            if u.hostname and u.port and _check_socks5_alive(u.hostname, u.port):
                return (u.hostname, u.port)

    return None


def _check_socks5_alive(host: str, port: int, timeout: float = 0.6) -> bool:
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.settimeout(timeout)
    try:
        sock.connect((host, port))
        sock.sendall(b"\x05\x01\x00")
        resp = sock.recv(2)
        return resp == b"\x05\x00"
    except OSError:
        return False
    finally:
        sock.close()


def probe_openvpn_udp_direct(ip: str, port: int, timeout: float = 3.0) -> ProbeResult:
    pkt = _build_hard_reset_v2()
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.settimeout(timeout)
    t0 = time.perf_counter()
    try:
        sock.sendto(pkt, (ip, port))
        data, _ = sock.recvfrom(2048)
        rtt = round((time.perf_counter() - t0) * 1000.0, 1)
        if not data:
            return ProbeResult(False, None, "空响应")
        opcode = data[0] >> 3
        if opcode == OP_HARD_RESET_SERVER_V2:
            return ProbeResult(True, rtt, f"UDP 握手成功 ({rtt:.0f}ms)")
        return ProbeResult(False, rtt, f"非预期响应 opcode={opcode}")
    except socket.timeout:
        return ProbeResult(False, None, "UDP 超时")
    except OSError as exc:
        return ProbeResult(False, None, f"UDP 错误: {exc}")
    finally:
        sock.close()


def probe_openvpn_udp_socks5(
    ip: str,
    port: int,
    proxy_host: str,
    proxy_port: int,
    timeout: float = 3.5,
) -> ProbeResult:
    ctrl = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    ctrl.settimeout(timeout)
    udp: Optional[socket.socket] = None
    try:
        ctrl.connect((proxy_host, proxy_port))
        ctrl.sendall(b"\x05\x01\x00")
        if ctrl.recv(2) != b"\x05\x00":
            return ProbeResult(False, None, "SOCKS5 认证失败")

        # UDP ASSOCIATE (CMD=0x03), bind 0.0.0.0:0
        ctrl.sendall(b"\x05\x03\x00\x01\x00\x00\x00\x00\x00\x00")
        hdr = _recv_exact(ctrl, 4)
        if len(hdr) < 4 or hdr[1] != 0:
            return ProbeResult(False, None, f"SOCKS5 UDP ASSOCIATE 失败 (rep={hdr[1] if len(hdr) > 1 else '?'})")
        atyp = hdr[3]
        if atyp == 1:
            bnd_ip = socket.inet_ntoa(_recv_exact(ctrl, 4))
            fam = socket.AF_INET
        elif atyp == 4:
            bnd_ip = socket.inet_ntop(socket.AF_INET6, _recv_exact(ctrl, 16))
            fam = socket.AF_INET6
        elif atyp == 3:
            dlen = _recv_exact(ctrl, 1)[0]
            bnd_ip = _recv_exact(ctrl, dlen).decode("ascii", errors="ignore")
            fam = socket.AF_INET
        else:
            return ProbeResult(False, None, f"不支持的 SOCKS5 ATYP={atyp}")
        bnd_port = struct.unpack("!H", _recv_exact(ctrl, 2))[0]
        if bnd_ip in ("0.0.0.0", "::"):
            bnd_ip = proxy_host

        ovpn_pkt = _build_hard_reset_v2()
        s5_packet = (
            b"\x00\x00\x00\x01"
            + socket.inet_aton(ip)
            + struct.pack("!H", port)
            + ovpn_pkt
        )

        udp = socket.socket(fam, socket.SOCK_DGRAM)
        udp.settimeout(timeout)
        t0 = time.perf_counter()
        udp.sendto(s5_packet, (bnd_ip, bnd_port))
        data, _ = udp.recvfrom(2048)
        rtt = round((time.perf_counter() - t0) * 1000.0, 1)

        if len(data) < 11:
            return ProbeResult(False, rtt, "SOCKS5 UDP 响应过短")
        r_atyp = data[3]
        if r_atyp == 1:
            payload = data[10:]
        elif r_atyp == 4:
            payload = data[22:]
        elif r_atyp == 3:
            dlen = data[4]
            payload = data[7 + dlen :]
        else:
            return ProbeResult(False, rtt, "SOCKS5 UDP 头解析失败")

        if not payload:
            return ProbeResult(False, rtt, "OpenVPN 空载荷")
        opcode = payload[0] >> 3
        if opcode == OP_HARD_RESET_SERVER_V2:
            return ProbeResult(True, rtt, f"SOCKS5 UDP 握手成功 ({rtt:.0f}ms)")
        return ProbeResult(False, rtt, f"非预期响应 opcode={opcode}")
    except socket.timeout:
        return ProbeResult(False, None, "SOCKS5 UDP 超时")
    except OSError as exc:
        return ProbeResult(False, None, f"SOCKS5 UDP 错误: {exc}")
    finally:
        if udp is not None:
            udp.close()
        ctrl.close()


def probe_openvpn_tcp_direct(ip: str, port: int, timeout: float = 3.5) -> ProbeResult:
    pkt = _build_hard_reset_v2()
    framed = struct.pack("!H", len(pkt)) + pkt
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.settimeout(timeout)
    t0 = time.perf_counter()
    try:
        sock.connect((ip, port))
        sock.sendall(framed)
        hdr = _recv_exact(sock, 2)
        if len(hdr) < 2:
            return ProbeResult(False, None, "TCP 握手无响应")
        plen = struct.unpack("!H", hdr)[0]
        body = _recv_exact(sock, min(plen, 2048))
        rtt = round((time.perf_counter() - t0) * 1000.0, 1)
        if body and (body[0] >> 3) == OP_HARD_RESET_SERVER_V2:
            return ProbeResult(True, rtt, f"TCP 握手成功 ({rtt:.0f}ms)")
        return ProbeResult(False, rtt, "TCP 非 OpenVPN 响应")
    except socket.timeout:
        return ProbeResult(False, None, "TCP 超时")
    except OSError as exc:
        return ProbeResult(False, None, f"TCP 错误: {exc}")
    finally:
        sock.close()


def probe_openvpn_tcp_socks5(
    ip: str,
    port: int,
    proxy_host: str,
    proxy_port: int,
    timeout: float = 4.0,
) -> ProbeResult:
    pkt = _build_hard_reset_v2()
    framed = struct.pack("!H", len(pkt)) + pkt
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.settimeout(timeout)
    try:
        sock.connect((proxy_host, proxy_port))
        sock.sendall(b"\x05\x01\x00")
        if sock.recv(2) != b"\x05\x00":
            return ProbeResult(False, None, "SOCKS5 认证失败")
        t0 = time.perf_counter()
        sock.sendall(b"\x05\x01\x00\x01" + socket.inet_aton(ip) + struct.pack("!H", port))
        hdr = _recv_exact(sock, 4)
        if len(hdr) < 4 or hdr[1] != 0:
            return ProbeResult(False, None, "SOCKS5 TCP 连接失败")
        atyp = hdr[3]
        if atyp == 1:
            _recv_exact(sock, 6)
        elif atyp == 4:
            _recv_exact(sock, 18)
        elif atyp == 3:
            dlen = _recv_exact(sock, 1)[0]
            _recv_exact(sock, dlen + 2)
        sock.sendall(framed)
        len_hdr = _recv_exact(sock, 2)
        if len(len_hdr) < 2:
            return ProbeResult(False, None, "SOCKS5 TCP 握手无响应")
        plen = struct.unpack("!H", len_hdr)[0]
        body = _recv_exact(sock, min(plen, 2048))
        rtt = round((time.perf_counter() - t0) * 1000.0, 1)
        if body and (body[0] >> 3) == OP_HARD_RESET_SERVER_V2:
            return ProbeResult(True, rtt, f"SOCKS5 TCP 握手成功 ({rtt:.0f}ms)")
        return ProbeResult(False, rtt, "SOCKS5 TCP 非 OpenVPN 响应")
    except socket.timeout:
        return ProbeResult(False, None, "SOCKS5 TCP 超时")
    except OSError as exc:
        return ProbeResult(False, None, f"SOCKS5 TCP 错误: {exc}")
    finally:
        sock.close()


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
) -> list[VpnGateNode]:
    """Concurrently probe OpenVPN availability on all nodes, mutating probe_* fields in place."""
    total = len(nodes)
    if total == 0:
        return nodes

    done = 0
    with ThreadPoolExecutor(max_workers=max(1, min(workers, total))) as pool:
        future_map = {
            pool.submit(probe_endpoint, n.ip, n.port, n.protocol, socks5_proxy, timeout): n
            for n in nodes
        }
        for fut in as_completed(future_map):
            node = future_map[fut]
            try:
                res = fut.result()
            except Exception as exc:
                res = ProbeResult(False, None, f"测活异常: {exc}")
            node.probe_ok = res.ok
            node.probe_rtt_ms = res.rtt_ms
            node.probe_detail = res.detail
            done += 1
            if on_progress:
                on_progress(done, total, node)

    return nodes
